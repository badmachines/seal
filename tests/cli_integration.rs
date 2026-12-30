//! Integration tests for `seal` library contracts and end-to-end CLI execution.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

use seal::error::SealError;
use seal::model::{BundleFormat, OpReference, SecretName, SecretValue, UnsetMode, WriteStatus};
use seal::onepassword::OpRunner;
use seal::ops::{
    deliver_from_reader, doctor_with_age_probe, import_from_op, inspect_keys, list_bundles,
    merge_local_bundles, set_secret, unset_secret, verify_bundles,
};
use seal::policy::{BrokerPolicy, SopsConfig};
use seal::sops::{SopsRunner, inspect_bundle_metadata};
use tempfile::TempDir;

#[test]
fn secret_value_debug_is_redacted() {
    let secret = SecretValue::try_new("super-secret-token-value".to_owned()).unwrap();
    let debug = format!("{secret:?}");
    assert_eq!(debug, "SecretValue([REDACTED])");
    assert!(!debug.contains("super-secret"));
    assert!(matches!(
        SecretValue::try_new("abc\0def".to_owned()),
        Err(SealError::SecretContainsNull)
    ));
}

#[test]
fn secret_name_rejects_reserved_session_and_invalid_names() {
    assert_eq!(
        SecretName::parse("UMAMI_API_KEY").unwrap().as_str(),
        "UMAMI_API_KEY"
    );
    assert_eq!(
        SecretName::parse("_PRIVATE_1").unwrap().as_str(),
        "_PRIVATE_1"
    );

    for bad in [
        "",
        "1STARTS_WITH_DIGIT",
        "HAS-DASH",
        "HAS SPACE",
        "SOPS_AGE_KEY_FILE",
        "AGE_SECRET_KEY",
        "INFISICAL_TOKEN",
        "SEAL_AGE_KEY_FILE",
        "PATH",
        "HOME",
        "LD_PRELOAD",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "ZDOTDIR",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "PERL5LIB",
        "XDG_CONFIG_HOME",
        "LC_ALL",
        "BASH_FUNC_foo",
    ] {
        assert!(
            SecretName::parse(bad).is_err(),
            "expected SecretName::parse({bad:?}) to fail"
        );
    }
}

#[test]
fn op_reference_validation() {
    assert_eq!(
        OpReference::parse("op://Personal/Umami/credential")
            .unwrap()
            .as_str(),
        "op://Personal/Umami/credential"
    );
    assert_eq!(
        OpReference::parse("op://Personal/Umami/section/api_key")
            .unwrap()
            .as_str(),
        "op://Personal/Umami/section/api_key"
    );
    for bad in [
        "https://example.com",
        "op://OnlyVault",
        "op://Vault/ItemOnly",
        "op://Vault//field",
        "op://Vault/Item/field\n",
    ] {
        assert!(
            OpReference::parse(bad).is_err(),
            "expected OpReference::parse({bad:?}) to fail"
        );
    }
}

#[test]
fn sops_config_supports_csv_and_key_groups_first_match() {
    let yaml = r"
creation_rules:
  - path_regex: ^secrets/profiles/app\.sops\.json$
    age: >-
      age1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,
      age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  - path_regex: ^secrets/.*\.sops\.json$
    key_groups:
      - age:
          - age1cccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
";
    let cfg = SopsConfig::parse(yaml).unwrap();
    assert_eq!(cfg.rule_count(), 2);
    assert_eq!(
        cfg.expected_recipients("secrets/profiles/app.sops.json")
            .unwrap(),
        &[
            "age1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "age1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        ]
    );
    assert_eq!(
        cfg.expected_recipients("secrets/other.sops.json").unwrap(),
        &["age1cccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_owned()]
    );
    assert!(cfg.expected_recipients("README.md").is_none());
}

#[test]
fn broker_policy_rejects_mixed_companies_and_duplicates() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.json");
    fs::write(
        &policy_path,
        r#"{
  "runtime": {
    "profiles_directory": "/etc/sops-access/profiles"
  },
  "profiles": {
    "alpha": { "company": "acme", "source": "secrets/profiles/alpha.sops.json" },
    "beta": { "company": "acme", "source": "secrets/profiles/beta.sops.json" },
    "other": { "company": "globex", "source": "secrets/profiles/other.sops.json" }
  }
}"#,
    )
    .unwrap();

    let policy = BrokerPolicy::load(&policy_path).unwrap();
    let ok = policy
        .validate_profile_selection("alpha,beta", &policy_path)
        .unwrap();
    assert_eq!(ok.len(), 2);

    assert!(matches!(
        policy.validate_profile_selection("alpha,other", &policy_path),
        Err(SealError::MixedCompanies { .. })
    ));
    assert!(matches!(
        policy.validate_profile_selection("alpha,alpha", &policy_path),
        Err(SealError::DuplicateProfile { .. })
    ));
    assert!(matches!(
        policy.validate_profile_selection("missing", &policy_path),
        Err(SealError::ProfileNotFound { .. })
    ));
}

struct MockSops {
    store: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    set_calls: Mutex<Vec<(String, String)>>,
}

impl MockSops {
    fn new(initial: BTreeMap<String, BTreeMap<String, String>>) -> Self {
        Self {
            store: Mutex::new(initial),
            set_calls: Mutex::new(Vec::new()),
        }
    }
}

impl SopsRunner for MockSops {
    fn decrypt_map(
        &self,
        bundle: &Path,
        _format: BundleFormat,
    ) -> Result<BTreeMap<String, SecretValue>, SealError> {
        let store = self.store.lock().expect("mock store lock");
        let name = bundle
            .file_name()
            .expect("bundle file name")
            .to_string_lossy()
            .into_owned();
        let kv = store.get(&name).cloned().unwrap_or_default();
        kv.into_iter()
            .map(|(k, v)| Ok((k, SecretValue::try_new(v)?)))
            .collect()
    }

    fn encrypt_new(
        &self,
        _repo_root: &Path,
        _rel_path: &str,
        _format: BundleFormat,
        entries: &BTreeMap<SecretName, SecretValue>,
    ) -> Result<String, SealError> {
        let mut obj = serde_json::Map::new();
        for key in entries.keys() {
            obj.insert(
                key.to_string(),
                serde_json::Value::String("ENC[AES256_GCM,data:mock]".to_owned()),
            );
        }
        Ok(serde_json::to_string_pretty(&obj).expect("serialize mock json"))
    }

    fn set_key(
        &self,
        _repo_root: &Path,
        rel_path: &str,
        _format: BundleFormat,
        key: &SecretName,
        value: &SecretValue,
    ) -> Result<(), SealError> {
        self.set_calls
            .lock()
            .expect("mock set_calls lock")
            .push((rel_path.to_owned(), key.to_string()));
        let file_name = Path::new(rel_path)
            .file_name()
            .expect("rel_path file name")
            .to_string_lossy()
            .into_owned();
        self.store
            .lock()
            .expect("mock store lock")
            .entry(file_name)
            .or_default()
            .insert(key.to_string(), value.expose().to_owned());
        Ok(())
    }

    fn unset_key(
        &self,
        _repo_root: &Path,
        _rel_path: &str,
        _key: &SecretName,
    ) -> Result<(), SealError> {
        Ok(())
    }

    fn version(&self) -> Result<String, SealError> {
        Ok("sops 3.13.3".to_owned())
    }
}

struct MockOp {
    value: String,
}

impl OpRunner for MockOp {
    fn read_secret(&self, _reference: &OpReference) -> Result<SecretValue, SealError> {
        SecretValue::try_new(self.value.clone())
    }

    fn version(&self) -> Result<String, SealError> {
        Ok("2.30.0".to_owned())
    }
}

#[test]
fn import_from_op_and_deliver_are_idempotent() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();
    fs::write(
        repo.join(".sops.yaml"),
        "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: age1test\n",
    )
    .unwrap();
    let bundle_rel = PathBuf::from("secrets/app.sops.json");
    fs::write(repo.join(&bundle_rel), r#"{"EXISTING":"ENC[mock]"}"#).unwrap();

    let mut initial = BTreeMap::new();
    let mut kv = BTreeMap::new();
    kv.insert("EXISTING".to_owned(), "same-val".to_owned());
    initial.insert("app.sops.json".to_owned(), kv);

    let sops = MockSops::new(initial);
    let op = MockOp {
        value: "op-fetched-secret".to_owned(),
    };

    let outcome = import_from_op(
        &sops,
        &op,
        repo,
        &bundle_rel,
        &SecretName::parse("NEW_KEY").unwrap(),
        &OpReference::parse("op://Vault/Item/cred").unwrap(),
    )
    .unwrap();
    assert_eq!(outcome.status, WriteStatus::Written);

    let deliveries = r#"{
      "secrets/app.sops.json": {
        "EXISTING": "same-val",
        "NEW_KEY": "op-fetched-secret",
        "ROTATED": "fresh-val"
      }
    }"#;
    let results = deliver_from_reader(&sops, repo, deliveries.as_bytes()).unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status, WriteStatus::Unchanged);
    assert_eq!(results[1].status, WriteStatus::Unchanged);
    assert_eq!(results[2].status, WriteStatus::Written);
    assert_eq!(results[2].key, "ROTATED");

    // Duplicate normalized bundle paths in deliveries are rejected.
    let dup_deliveries = r#"{
      "secrets/app.sops.json": { "EXISTING": "a" },
      "./secrets/app.sops.json": { "EXISTING": "b" }
    }"#;
    assert!(matches!(
        deliver_from_reader(&sops, repo, dup_deliveries.as_bytes()),
        Err(SealError::InvalidDeliveries { .. })
    ));

    let second_bundle = repo.join("secrets/second.sops.json");
    fs::write(&second_bundle, r#"{"EXISTING":"ENC[mock]"}"#).unwrap();
    sops.store
        .lock()
        .unwrap()
        .insert("second.sops.json".to_owned(), {
            let mut m = BTreeMap::new();
            m.insert("EXISTING".to_owned(), "conflict".to_owned());
            m
        });
    assert!(matches!(
        merge_local_bundles(&sops, &[repo.join(&bundle_rel), second_bundle]),
        Err(SealError::DuplicateKeyAcrossSources { .. })
    ));
}

#[test]
fn malformed_yaml_error_never_echoes_plaintext_secret_snippet() {
    let dir = TempDir::new().unwrap();
    let bad_yaml = dir.path().join("broken.sops.yaml");
    let leaked_sentinel = "TOP_SECRET_SENTINEL_NEVER_ECHO_999";
    fs::write(
        &bad_yaml,
        format!("API_KEY: [unterminated {leaked_sentinel}"),
    )
    .unwrap();

    let err = inspect_bundle_metadata(&bad_yaml).unwrap_err();
    let rendered = err.to_string();
    assert!(
        !rendered.contains(leaked_sentinel),
        "YAML parse error leaked file snippet: {rendered}"
    );
    assert!(rendered.contains("invalid YAML"));
}

#[test]
fn opaque_yaml_json_and_regex_errors_never_leak_snippets() {
    let sentinel = "TOP_SECRET_OPAQUE_ERROR_SENTINEL_777";

    // SealError::Yaml from SopsConfig::parse
    let yaml_err = SopsConfig::parse(&format!("creation_rules: [unterminated {sentinel}"))
        .expect_err("malformed .sops.yaml must fail");
    match &yaml_err {
        SealError::Yaml { context, reason } => {
            assert!(
                context.contains(".sops.yaml"),
                "unexpected context: {context}"
            );
            assert!(
                reason.contains("invalid YAML"),
                "unexpected reason: {reason}"
            );
            assert!(
                !reason.contains(sentinel),
                "YAML reason leaked sentinel: {reason}"
            );
        }
        other => panic!("expected SealError::Yaml, got {other:?}"),
    }
    assert!(!yaml_err.to_string().contains(sentinel));

    // SealError::Json from BrokerPolicy::load
    let dir = TempDir::new().unwrap();
    let bad_policy = dir.path().join("policy.json");
    fs::write(&bad_policy, format!("{{\"secret\": \"{sentinel}\"")).unwrap();
    let json_err = BrokerPolicy::load(&bad_policy).expect_err("malformed policy.json must fail");
    match &json_err {
        SealError::Json { context, reason } => {
            assert!(
                context.contains("broker policy"),
                "unexpected context: {context}"
            );
            assert!(
                reason.contains("invalid JSON (line "),
                "unexpected reason: {reason}"
            );
            assert!(
                !reason.contains(sentinel),
                "JSON reason leaked sentinel: {reason}"
            );
        }
        other => panic!("expected SealError::Json, got {other:?}"),
    }
    assert!(!json_err.to_string().contains(sentinel));

    // SealError::Regex from SopsConfig::parse
    let bad_pattern = "[unclosed";
    let regex_err = SopsConfig::parse(&format!(
        "creation_rules:\n  - path_regex: \"{bad_pattern}\"\n    age: age1test\n"
    ))
    .expect_err("invalid path_regex must fail");
    match &regex_err {
        SealError::Regex { pattern, reason } => {
            assert_eq!(pattern, bad_pattern);
            assert!(!reason.is_empty(), "regex error reason should be non-empty");
        }
        other => panic!("expected SealError::Regex, got {other:?}"),
    }
    assert!(regex_err.to_string().contains(bad_pattern));
}

#[test]
fn verify_reports_invalid_secret_names_empty_recipients_and_drift_details() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();
    fs::write(
        repo.join(".sops.yaml"),
        r"creation_rules:
  - path_regex: ^secrets/zero\.sops\.json$
    age: ''
  - path_regex: ^secrets/drift\.sops\.json$
    age: age1expectedkey,age1sharedkey
",
    )
    .unwrap();

    fs::write(
        repo.join("secrets/zero.sops.json"),
        r#"{
  "PATH": "ENC[AES256_GCM,data:mock]",
  "sops": {
    "mac": "ENC[AES256_GCM,data:mac]",
    "age": [{ "recipient": "age1unexpected" }]
  }
}"#,
    )
    .unwrap();
    fs::write(
        repo.join("secrets/drift.sops.json"),
        r#"{
  "GOOD_KEY": "ENC[AES256_GCM,data:mock]",
  "sops": {
    "mac": "ENC[AES256_GCM,data:mac]",
    "age": [
      { "recipient": "age1sharedkey" },
      { "recipient": "age1stalekey" }
    ]
  }
}"#,
    )
    .unwrap();

    let report = verify_bundles(repo, &[]).unwrap();
    assert!(!report.ok);
    assert_eq!(report.checked, 2);
    assert_eq!(report.failed, 2);

    let zero = report
        .bundles
        .iter()
        .find(|b| b.path == "secrets/zero.sops.json")
        .unwrap();
    assert!(zero.errors.iter().any(|e| e.contains("session-owned")));
    assert!(
        zero.errors
            .iter()
            .any(|e| e.contains("zero age recipients"))
    );

    let drift = report
        .bundles
        .iter()
        .find(|b| b.path == "secrets/drift.sops.json")
        .unwrap();
    assert!(
        drift
            .errors
            .iter()
            .any(|e| e.contains("missing: [age1expectedkey]")
                && e.contains("unexpected: [age1stalekey]")),
        "expected detailed drift message, got: {:?}",
        drift.errors
    );
}

#[test]
fn inspect_keys_does_not_fall_through_to_policy_for_missing_file_paths() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let missing_policy = dir.path().join("no-policy.json");

    let err = inspect_keys("secrets/missing.sops.json", repo, &missing_policy).unwrap_err();
    assert!(
        matches!(err, SealError::BundleNotFound { .. }),
        "expected BundleNotFound for explicit path, got: {err:?}"
    );
}

#[test]
fn doctor_reports_config_and_policy_errors_and_list_bundles_fails_on_missing_root() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let sops = MockSops::new(BTreeMap::new());
    let op = MockOp {
        value: "v".to_owned(),
    };

    let report = doctor_with_age_probe(
        &sops,
        &op,
        repo,
        &dir.path().join("missing-policy.json"),
        || Some("v1.4.0".to_owned()),
    );
    assert!(report.ok);
    assert!(!report.sops_config_ok);
    assert!(report.sops_config_error.is_some());
    assert!(!report.broker_policy_ok);
    assert!(report.broker_policy_error.is_some());

    let _ = list_bundles(&dir.path().join("does-not-exist")).unwrap_err();
}

#[cfg(unix)]
#[test]
fn symlinked_repo_root_works_while_in_repo_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_repo = dir.path().join("real-repo");
    fs::create_dir_all(real_repo.join("secrets")).unwrap();
    fs::write(
        real_repo.join(".sops.yaml"),
        "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: age1test\n",
    )
    .unwrap();

    // Symlink pointing to the repo root itself (like macOS `/var -> /private/var`).
    let link_repo = dir.path().join("link-repo");
    symlink(&real_repo, &link_repo).unwrap();

    let sops = MockSops::new(BTreeMap::new());
    let created = set_secret(
        &sops,
        &link_repo,
        Path::new("secrets/new.sops.json"),
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(created.status, WriteStatus::Created);
    assert!(real_repo.join("secrets/new.sops.json").is_file());

    // Dangling symlink inside repo pointing outside must be refused.
    let outside = dir.path().join("outside-target.sops.json");
    let dangling_link = real_repo.join("secrets/evil.sops.json");
    symlink(&outside, &dangling_link).unwrap();

    let err = set_secret(
        &sops,
        &link_repo,
        Path::new("secrets/evil.sops.json"),
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap_err();
    assert!(
        matches!(err, SealError::SymlinkDisallowed { .. }),
        "expected SymlinkDisallowed for dangling symlink, got: {err:?}"
    );
    assert!(!outside.exists(), "must not create file through symlink");

    // Existing symlink inside repo must also be refused by unset.
    fs::write(&outside, r#"{"API_KEY":"ENC[mock]"}"#).unwrap();
    let unset_err = unset_secret(
        &sops,
        &link_repo,
        Path::new("secrets/evil.sops.json"),
        &SecretName::parse("API_KEY").unwrap(),
        UnsetMode::IfExists,
    )
    .unwrap_err();
    assert!(matches!(unset_err, SealError::SymlinkDisallowed { .. }));

    // Absolute new-file path under a symlinked repo root (including a new subdir) succeeds.
    let abs_new = link_repo.join("secrets/new-sub/app.sops.json");
    let created_abs = set_secret(
        &sops,
        &link_repo,
        &abs_new,
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(created_abs.status, WriteStatus::Created);
    assert!(real_repo.join("secrets/new-sub/app.sops.json").is_file());

    // Absolute path traversing an intra-repo directory symlink is rejected.
    fs::create_dir_all(real_repo.join("other")).unwrap();
    fs::write(
        real_repo.join("other/target.sops.json"),
        r#"{"API_KEY":"ENC[mock]"}"#,
    )
    .unwrap();
    symlink("../other", real_repo.join("secrets/alias")).unwrap();

    let alias_abs = real_repo.join("secrets/alias/target.sops.json");
    let alias_err = set_secret(
        &sops,
        &real_repo,
        &alias_abs,
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap_err();
    assert!(
        matches!(alias_err, SealError::SymlinkDisallowed { .. }),
        "expected SymlinkDisallowed for absolute intra-repo symlink, got: {alias_err:?}"
    );
}

struct E2eFixture {
    _dir: TempDir,
    repo: PathBuf,
    key_file: PathBuf,
    policy_path: PathBuf,
}

impl E2eFixture {
    fn setup() -> Option<Self> {
        let sops_ok = Command::new("sops")
            .args(["--disable-version-check", "--version"])
            .output()
            .is_ok_and(|o| o.status.success());
        let age_ok = Command::new("age-keygen")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !sops_ok || !age_ok {
            assert!(
                std::env::var_os("CI").is_none(),
                "sops and age-keygen must be installed and runnable in CI (sops_ok={sops_ok}, age_ok={age_ok})"
            );
            return None;
        }

        let dir = TempDir::new().expect("create tempdir");
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("secrets/profiles")).expect("create profiles dir");

        let key_file = dir.path().join("age.key");
        let keygen = Command::new("age-keygen")
            .arg("-o")
            .arg(&key_file)
            .output()
            .expect("run age-keygen");
        assert!(keygen.status.success(), "age-keygen failed");
        let key_contents = fs::read_to_string(&key_file).expect("read age.key");
        let public_key = key_contents
            .lines()
            .find_map(|line| line.strip_prefix("# public key: "))
            .expect("age-keygen writes public key comment")
            .trim()
            .to_owned();

        fs::write(
            repo.join(".sops.yaml"),
            format!(
                "creation_rules:\n  - path_regex: ^secrets/profiles/.*\\.sops\\.(json|ya?ml)$\n    age: {public_key}\n"
            ),
        )
        .expect("write .sops.yaml");

        let policy_path = dir.path().join("policy.json");
        fs::write(
            &policy_path,
            r#"{
  "runtime": { "profiles_directory": "/nonexistent" },
  "profiles": {
    "demo": { "company": "acme", "source": "secrets/profiles/demo.sops.json" }
  }
}"#,
        )
        .expect("write policy.json");

        Some(Self {
            _dir: dir,
            repo,
            key_file,
            policy_path,
        })
    }

    fn run_seal_with_env(
        &self,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        with_key: bool,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_seal"));
        cmd.args(["--repo", self.repo.to_str().expect("utf8 repo path")]);
        if with_key {
            cmd.args([
                "--age-key-file",
                self.key_file.to_str().expect("utf8 key path"),
            ]);
        } else {
            cmd.env_remove("SOPS_AGE_KEY_FILE");
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());

        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().expect("spawn seal");
        if let Some(bytes) = stdin_data {
            child
                .stdin
                .take()
                .expect("stdin pipe")
                .write_all(bytes)
                .expect("write stdin");
        }
        child.wait_with_output().expect("wait seal")
    }

    fn run_seal(&self, args: &[&str], stdin_data: Option<&[u8]>, with_key: bool) -> Output {
        self.run_seal_with_env(args, stdin_data, with_key, &[])
    }
}

#[test]
fn end_to_end_set_keys_deliver_list_and_verify() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "ephemeral-test-secret-alpha-123";
    let secret_two = "ephemeral-test-secret-beta-456";

    // 1. Create bundle via stdin and confirm idempotent second write.
    let out = fx.run_seal(
        &[
            "set",
            "secrets/profiles/demo.sops.json",
            "API_TOKEN",
            "--stdin",
        ],
        Some(format!("{secret_one}\n").as_bytes()),
        true,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("secrets/profiles/demo.sops.json API_TOKEN: created"));
    assert!(!stdout.contains(secret_one));

    let bytes_after_create = fs::read(fx.repo.join("secrets/profiles/demo.sops.json")).unwrap();
    let out_same = fx.run_seal(
        &[
            "set",
            "secrets/profiles/demo.sops.json",
            "API_TOKEN",
            "--stdin",
        ],
        Some(secret_one.as_bytes()),
        true,
    );
    assert!(out_same.status.success());
    assert!(String::from_utf8_lossy(&out_same.stdout).contains("unchanged"));
    assert_eq!(
        bytes_after_create,
        fs::read(fx.repo.join("secrets/profiles/demo.sops.json")).unwrap()
    );

    // 2. `seal list --bundles` discovers the created bundle.
    let list_out = fx.run_seal(&["--json", "list", "--bundles"], None, false);
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json[0]["path"], "secrets/profiles/demo.sops.json");

    // 3. `seal keys` works without any private age key.
    let keys_out = fx.run_seal(
        &["--json", "keys", "secrets/profiles/demo.sops.json"],
        None,
        false,
    );
    assert!(keys_out.status.success());
    let keys_json: serde_json::Value = serde_json::from_slice(&keys_out.stdout).unwrap();
    assert_eq!(keys_json["keys"], serde_json::json!(["API_TOKEN"]));
    assert!(!String::from_utf8_lossy(&keys_out.stdout).contains(secret_one));
    assert_eq!(
        inspect_keys("demo", &fx.repo, &fx.policy_path)
            .unwrap()
            .keys,
        vec!["API_TOKEN".to_owned()]
    );

    // 4. `seal deliver` updates only changed keys and never prints values.
    let deliver_json = format!(
        r#"{{"secrets/profiles/demo.sops.json":{{"API_TOKEN":"{secret_one}","SECOND_KEY":"{secret_two}"}}}}"#
    );
    let deliver_out = fx.run_seal(&["deliver"], Some(deliver_json.as_bytes()), true);
    assert!(deliver_out.status.success());
    let deliver_stdout = String::from_utf8_lossy(&deliver_out.stdout);
    assert!(deliver_stdout.contains("API_TOKEN: unchanged"));
    assert!(deliver_stdout.contains("SECOND_KEY: written"));
    assert!(!deliver_stdout.contains(secret_two));

    // 5. `seal verify` passes without private key.
    assert!(fx.run_seal(&["verify"], None, false).status.success());
}

#[test]
fn end_to_end_yaml_bundle_lifecycle() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "ephemeral-yaml-secret-one";
    let secret_two = "ephemeral-yaml-secret-two";

    let create = fx.run_seal(
        &[
            "set",
            "secrets/profiles/app.sops.yaml",
            "DB_PASSWORD",
            "--stdin",
        ],
        Some(secret_one.as_bytes()),
        true,
    );
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );

    let update = fx.run_seal(
        &[
            "set",
            "secrets/profiles/app.sops.yaml",
            "API_KEY",
            "--stdin",
        ],
        Some(secret_two.as_bytes()),
        true,
    );
    assert!(
        update.status.success(),
        "{}",
        String::from_utf8_lossy(&update.stderr)
    );

    let keys_out = fx.run_seal(
        &["--json", "keys", "secrets/profiles/app.sops.yaml"],
        None,
        false,
    );
    assert!(keys_out.status.success());
    let keys_json: serde_json::Value = serde_json::from_slice(&keys_out.stdout).unwrap();
    assert_eq!(
        keys_json["keys"],
        serde_json::json!(["API_KEY", "DB_PASSWORD"])
    );

    assert!(fx.run_seal(&["verify"], None, false).status.success());

    let run_out = fx.run_seal(
        &[
            "run",
            "--bundle",
            "secrets/profiles/app.sops.yaml",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let env_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(env_stdout.contains(&format!("DB_PASSWORD={secret_one}")));
    assert!(env_stdout.contains(&format!("API_KEY={secret_two}")));

    assert!(
        fx.run_seal(
            &["unset", "secrets/profiles/app.sops.yaml", "API_KEY"],
            None,
            true
        )
        .status
        .success()
    );
}

#[test]
fn end_to_end_run_strips_reserved_env_and_rejects_conflicting_args() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "ephemeral-run-secret-111";
    let secret_two = "ephemeral-run-secret-222";

    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "API_TOKEN",
                "--stdin"
            ],
            Some(secret_one.as_bytes()),
            true,
        )
        .status
        .success()
    );
    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "SECOND_KEY",
                "--stdin"
            ],
            Some(secret_two.as_bytes()),
            true,
        )
        .status
        .success()
    );

    // `seal run` rejects combining broker profiles and `--bundle`.
    let conflict = fx.run_seal(
        &[
            "run",
            "demo",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(!conflict.status.success());

    // `seal run --bundle` injects secrets and strips SOPS_*, AGE_*, INFISICAL_*, SEAL_*.
    let run_out = fx.run_seal_with_env(
        &[
            "run",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
        &[
            ("SOPS_TEST_LEAK", "must-strip"),
            ("AGE_TEST_LEAK", "must-strip"),
            ("INFISICAL_TOKEN", "must-strip"),
            ("SEAL_AGE_KEY_FILE", fx.key_file.to_str().unwrap()),
        ],
    );
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let env_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(env_stdout.contains(&format!("API_TOKEN={secret_one}")));
    assert!(env_stdout.contains(&format!("SECOND_KEY={secret_two}")));
    assert!(!env_stdout.contains("SOPS_AGE_KEY_FILE="));
    assert!(!env_stdout.contains("SOPS_TEST_LEAK="));
    assert!(!env_stdout.contains("AGE_TEST_LEAK="));
    assert!(!env_stdout.contains("INFISICAL_TOKEN="));
    assert!(!env_stdout.contains("SEAL_AGE_KEY_FILE="));
}

#[test]
fn end_to_end_unset_and_tamper_detection() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "ephemeral-unset-secret-111";
    let secret_two = "ephemeral-unset-secret-222";

    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "API_TOKEN",
                "--stdin"
            ],
            Some(secret_one.as_bytes()),
            true,
        )
        .status
        .success()
    );
    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "SECOND_KEY",
                "--stdin"
            ],
            Some(secret_two.as_bytes()),
            true,
        )
        .status
        .success()
    );

    // `seal unset` removes SECOND_KEY; `--if-exists` succeeds when already absent.
    assert!(
        fx.run_seal(
            &["unset", "secrets/profiles/demo.sops.json", "SECOND_KEY"],
            None,
            true
        )
        .status
        .success()
    );
    assert!(
        fx.run_seal(
            &[
                "unset",
                "secrets/profiles/demo.sops.json",
                "SECOND_KEY",
                "--if-exists",
            ],
            None,
            true,
        )
        .status
        .success()
    );
    assert_eq!(
        inspect_keys("demo", &fx.repo, &fx.policy_path)
            .unwrap()
            .keys,
        vec!["API_TOKEN".to_owned()]
    );

    // Tampered plaintext bundle fails `seal verify` cleanly (single error exit, no redundant stderr).
    fs::write(
        fx.repo.join("secrets/profiles/tampered.sops.json"),
        r#"{"LEAKED":"plaintext-not-encrypted"}"#,
    )
    .unwrap();
    let verify_fail = fx.run_seal(&["verify"], None, false);
    assert!(!verify_fail.status.success());
    assert!(
        String::from_utf8_lossy(&verify_fail.stderr)
            .trim()
            .is_empty(),
        "verify failure should report details on stdout, not duplicate on stderr"
    );
}
