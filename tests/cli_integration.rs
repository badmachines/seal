//! Integration tests for `seal` library contracts and end-to-end CLI execution.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

use seal::error::SealError;
use seal::model::{BundleFormat, OpReference, SecretName, SecretValue, WriteStatus};
use seal::onepassword::OpRunner;
use seal::ops::{deliver_from_reader, import_from_op, inspect_keys, merge_local_bundles};
use seal::policy::{BrokerPolicy, SopsConfig};
use seal::sops::SopsRunner;
use tempfile::TempDir;

#[test]
fn secret_value_debug_is_redacted() {
    let secret = SecretValue::new("super-secret-token-value".to_owned()).unwrap();
    let debug = format!("{secret:?}");
    assert_eq!(debug, "SecretValue([REDACTED])");
    assert!(!debug.contains("super-secret"));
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
        "PATH",
        "HOME",
        "LD_PRELOAD",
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
        Err(SealError::InvalidProfileName { .. })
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
        _age_key_file: Option<&Path>,
    ) -> Result<BTreeMap<String, SecretValue>, SealError> {
        let store = self.store.lock().expect("mock store lock");
        let name = bundle
            .file_name()
            .expect("bundle file name")
            .to_string_lossy()
            .into_owned();
        let kv = store.get(&name).cloned().unwrap_or_default();
        kv.into_iter()
            .map(|(k, v)| Ok((k, SecretValue::new(v)?)))
            .collect()
    }

    fn encrypt_new(
        &self,
        _repo_root: &Path,
        _rel_path: &str,
        _format: BundleFormat,
        entries: &BTreeMap<String, SecretValue>,
    ) -> Result<String, SealError> {
        let mut obj = serde_json::Map::new();
        for key in entries.keys() {
            obj.insert(
                key.clone(),
                serde_json::Value::String("ENC[AES256_GCM,data:mock]".to_owned()),
            );
        }
        Ok(serde_json::to_string_pretty(&obj).expect("serialize mock json"))
    }

    fn set_key(
        &self,
        _repo_root: &Path,
        rel_path: &str,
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
        SecretValue::new(self.value.clone())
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
        merge_local_bundles(&sops, &[repo.join(&bundle_rel), second_bundle], None),
        Err(SealError::DuplicateKeyAcrossSources { .. })
    ));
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
            .is_ok();
        let age_ok = Command::new("age-keygen").arg("--version").output().is_ok();
        if !sops_ok || !age_ok {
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
                "creation_rules:\n  - path_regex: ^secrets/profiles/.*\\.sops\\.json$\n    age: {public_key}\n"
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

    fn run_seal(&self, args: &[&str], stdin_data: Option<&[u8]>, with_key: bool) -> Output {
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
}

#[test]
fn end_to_end_set_keys_deliver_and_verify() {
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

    // 2. `seal keys` works without any private age key.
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

    // 3. `seal deliver` updates only changed keys and never prints values.
    let deliver_json = format!(
        r#"{{"secrets/profiles/demo.sops.json":{{"API_TOKEN":"{secret_one}","SECOND_KEY":"{secret_two}"}}}}"#
    );
    let deliver_out = fx.run_seal(&["deliver"], Some(deliver_json.as_bytes()), true);
    assert!(deliver_out.status.success());
    let deliver_stdout = String::from_utf8_lossy(&deliver_out.stdout);
    assert!(deliver_stdout.contains("API_TOKEN: unchanged"));
    assert!(deliver_stdout.contains("SECOND_KEY: written"));
    assert!(!deliver_stdout.contains(secret_two));

    // 4. `seal verify` passes without private key.
    assert!(fx.run_seal(&["verify"], None, false).status.success());
}

#[test]
fn end_to_end_run_unset_and_tamper_detection() {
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

    // `seal run --bundle` injects secrets and strips SOPS_AGE_KEY_FILE.
    let bundle_abs = fx.repo.join("secrets/profiles/demo.sops.json");
    let run_out = fx.run_seal(
        &[
            "run",
            "--bundle",
            bundle_abs.to_str().unwrap(),
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(run_out.status.success());
    let env_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(env_stdout.contains(&format!("API_TOKEN={secret_one}")));
    assert!(env_stdout.contains(&format!("SECOND_KEY={secret_two}")));
    assert!(!env_stdout.contains("SOPS_AGE_KEY_FILE="));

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

    // Tampered plaintext bundle fails `seal verify`.
    fs::write(
        fx.repo.join("secrets/profiles/tampered.sops.json"),
        r#"{"LEAKED":"plaintext-not-encrypted"}"#,
    )
    .unwrap();
    assert!(!fx.run_seal(&["verify"], None, false).status.success());
}
