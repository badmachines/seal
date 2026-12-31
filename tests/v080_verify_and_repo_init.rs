//! Integration tests for `v0.8.0` features:
//! - `seal verify --strict`, `--secrets-dir`, `--require-recipient`, and nested encrypted-leaf checks
//! - `seal init --mode repo` deterministic repository bootstrap

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bech32::{Bech32, Checksum, Hrp};
use seal::config::SealConfig;
use seal::error::SealError;
use seal::model::{AgeRecipient, VersionTag};
use seal::ops::{VerifyOptions, verify_bundles_with_options};
use seal::policy::SopsConfig;
use seal::repo_init::{
    PLACEHOLDER_OPS_KEY, PLACEHOLDER_RECOVERY_KEY, RepoInitOptions, init_repo, parse_envs_csv,
    validate_repo_vault,
};
use seal::sops::is_strict_sops_enc_value;
use tempfile::TempDir;
use x25519_dalek::{PublicKey, StaticSecret};

const VALID_ENC_STR: &str =
    "ENC[AES256_GCM,data:YWJjZGVm==,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:str]";
const VALID_ENC_EMPTY_STR: &str =
    "ENC[AES256_GCM,data:,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:str]";
const VALID_ENC_INT: &str =
    "ENC[AES256_GCM,data:MTIz,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:int]";
const VALID_ENC_FLOAT: &str =
    "ENC[AES256_GCM,data:My4xNA==,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:float]";
const VALID_ENC_BOOL: &str =
    "ENC[AES256_GCM,data:dHJ1ZQ==,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:bool]";
const VALID_ENC_BYTES: &str =
    "ENC[AES256_GCM,data:AQID,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:bytes]";
const VALID_ENC_MAC: &str =
    "ENC[AES256_GCM,data:bWFjZGF0YQ==,iv:MTIzNDU2Nzg5MDEy,tag:cXdlcnR5dWlvcA==,type:str]";

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TestBech32Long {}

impl Checksum for TestBech32Long {
    type MidstateRepr = u32;
    type CorrectionField = <Bech32 as Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: std::ops::RangeInclusive<usize> = Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32::TARGET_RESIDUE;
}

fn encode_test_bech32(hrp: &str, data: &[u8]) -> String {
    bech32::encode_lower::<TestBech32Long>(Hrp::parse_unchecked(hrp), data)
        .expect("encode test bech32")
}

fn gen_x25519_pair() -> (String, String) {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).expect("os rng");
    let sk = StaticSecret::from(seed);
    let pk = PublicKey::from(&sk);
    let pub_str = encode_test_bech32("age", pk.as_bytes());
    let sec_str = encode_test_bech32("age-secret-key-", &sk.to_bytes()).to_ascii_uppercase();
    (pub_str, sec_str)
}

fn gen_x25519_recipient() -> String {
    gen_x25519_pair().0
}

fn gen_tag_recipient() -> String {
    let mut bytes = [0x2a_u8; 33];
    bytes[0] = 0x02;
    encode_test_bech32("age1tag", &bytes)
}

fn gen_se_plugin_recipient() -> String {
    encode_test_bech32("age1se", &[0x33_u8; 33])
}

fn run_seal(repo: &Path, args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_seal");
    Command::new(bin)
        .arg("--repo")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn seal binary")
}

fn write_sops_yaml(repo: &Path, recipients: &[&str]) {
    let joined = recipients.join(",");
    fs::write(
        repo.join(".sops.yaml"),
        format!("creation_rules:\n  - path_regex: '^secrets/.*\\.sops\\.(json|yaml|yml)$'\n    age: {joined}\n"),
    )
    .expect("write .sops.yaml");
}

#[test]
fn strict_sops_enc_value_parser_handles_all_types_and_empty_data() {
    for good in [
        VALID_ENC_STR,
        VALID_ENC_EMPTY_STR,
        VALID_ENC_INT,
        VALID_ENC_FLOAT,
        VALID_ENC_BOOL,
        VALID_ENC_BYTES,
    ] {
        assert!(is_strict_sops_enc_value(good), "expected valid: {good}");
    }

    for bad in [
        "",
        "plaintext",
        "ENC[AES256_GCM,data:mock]",
        "ENC[AES256_GCM,data:abc,iv:,tag:def,type:str]",
        "ENC[AES256_GCM,data:abc,iv:def,tag:,type:str]",
        "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:null]",
        "ENC[AES256_GCM,data:a b,iv:def,tag:ghi,type:str]",
        "ENC[CHACHA20,data:abc,iv:def,tag:ghi,type:str]",
    ] {
        assert!(!is_strict_sops_enc_value(bad), "expected invalid: {bad}");
    }
}

#[test]
fn verify_strict_rejects_stray_files_and_symlinks_but_allows_doc_markers() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets/nested")).unwrap();

    let key = gen_x25519_recipient();
    write_sops_yaml(repo, &[&key]);

    // Allowed regular files inside secrets/.
    fs::write(repo.join("secrets/README.md"), "# Secrets\n").unwrap();
    fs::write(repo.join("secrets/AGENTS.md"), "# Agents\n").unwrap();
    fs::write(repo.join("secrets/.gitkeep"), "").unwrap();
    fs::write(repo.join("secrets/nested/.gitkeep"), "").unwrap();

    // Valid strictly encrypted bundle including encrypted empty string and nested types.
    fs::write(
        repo.join("secrets/app.sops.json"),
        format!(
            r#"{{
  "EMPTY_OK": "{VALID_ENC_EMPTY_STR}",
  "DB": {{
    "password": "{VALID_ENC_STR}",
    "port": "{VALID_ENC_INT}",
    "ratio": "{VALID_ENC_FLOAT}",
    "tls": "{VALID_ENC_BOOL}",
    "cert": "{VALID_ENC_BYTES}"
  }},
  "TOKENS": [
    "{VALID_ENC_STR}",
    {{ "nested": "{VALID_ENC_EMPTY_STR}" }}
  ],
  "sops": {{
    "mac": "{VALID_ENC_MAC}",
    "age": [{{ "recipient": "{key}" }}]
  }}
}}"#
        ),
    )
    .unwrap();

    let ok_out = run_seal(repo, &["--json", "verify", "--strict"]);
    assert!(
        ok_out.status.success(),
        "expected strict verify to pass; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["strict"], true);
    assert_eq!(ok_json["checked"], 1);
    assert_eq!(ok_json["failed"], 0);
    assert_eq!(ok_json["stray_files"].as_array().unwrap().len(), 0);
    assert_eq!(
        ok_json["missing_required_recipients"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Add a stray unencrypted file -> strict verify must FAIL.
    fs::write(repo.join("secrets/nested/plain.env"), "FOO=bar\n").unwrap();
    let stray_out = run_seal(repo, &["--json", "verify", "--strict"]);
    assert!(!stray_out.status.success());
    let stray_json: serde_json::Value = serde_json::from_slice(&stray_out.stdout).unwrap();
    assert_eq!(stray_json["ok"], false);
    assert_eq!(stray_json["strict"], true);
    let strays = stray_json["stray_files"].as_array().unwrap();
    assert_eq!(strays.len(), 1);
    assert_eq!(strays[0]["path"], "secrets/nested/plain.env");

    // Non-strict verify still passes (stray-file scanning is gated on --strict).
    let non_strict = run_seal(repo, &["--json", "verify"]);
    assert!(non_strict.status.success());
    let non_strict_json: serde_json::Value = serde_json::from_slice(&non_strict.stdout).unwrap();
    assert_eq!(non_strict_json["strict"], false);
    assert_eq!(non_strict_json["stray_files"].as_array().unwrap().len(), 0);

    // Clean up stray file, then test symlinks (Unix).
    fs::remove_file(repo.join("secrets/nested/plain.env")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().unwrap();
        let outside_file = outside.path().join("outside.txt");
        fs::write(&outside_file, "outside").unwrap();

        // Even a symlink named README.md or ending in .sops.json must be rejected.
        fs::remove_file(repo.join("secrets/README.md")).unwrap();
        symlink(&outside_file, repo.join("secrets/README.md")).unwrap();
        symlink(&outside_file, repo.join("secrets/link.sops.json")).unwrap();

        let sym_out = run_seal(repo, &["--json", "verify", "--strict"]);
        assert!(!sym_out.status.success());
        let sym_json: serde_json::Value = serde_json::from_slice(&sym_out.stdout).unwrap();
        assert_eq!(sym_json["ok"], false);
        let sym_paths: Vec<&str> = sym_json["stray_files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            sym_paths,
            vec!["secrets/README.md", "secrets/link.sops.json"]
        );
    }
}

#[test]
fn verify_strict_rejects_nested_unencrypted_json_without_leaking_values() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key = gen_x25519_recipient();
    write_sops_yaml(repo, &[&key]);

    let json_secret = "SUPER_SECRET_JSON_PLAINTEXT_DO_NOT_ECHO_991";
    fs::write(
        repo.join("secrets/nested.sops.json"),
        format!(
            r#"{{
  "db": {{
    "password": "{json_secret}",
    "port": 5432,
    "enabled": true,
    "empty_val": null,
    "good": "{VALID_ENC_STR}"
  }},
  "items": [
    "{VALID_ENC_STR}",
    {{ "token": "{json_secret}" }}
  ],
  "empty_obj": {{}},
  "sops": {{
    "mac": "{VALID_ENC_MAC}",
    "age": [{{ "recipient": "{key}" }}]
  }}
}}"#
        ),
    )
    .unwrap();

    let out = run_seal(repo, &["--json", "verify", "--strict"]);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        !stdout.contains(json_secret),
        "stdout leaked JSON secret: {stdout}"
    );
    assert!(
        !stderr.contains(json_secret),
        "stderr leaked JSON secret: {stderr}"
    );

    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["failed"], 1);
    let json_leaves: Vec<&str> = report["bundles"][0]["unencrypted_leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        json_leaves,
        vec![
            "db.empty_val",
            "db.enabled",
            "db.password",
            "db.port",
            "empty_obj",
            "items[1].token",
        ]
    );
}

#[test]
fn verify_strict_rejects_nested_unencrypted_yaml_without_leaking_values() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key = gen_x25519_recipient();
    write_sops_yaml(repo, &[&key]);

    let yaml_secret = "SUPER_SECRET_YAML_PLAINTEXT_DO_NOT_ECHO_882";
    fs::write(
        repo.join("secrets/nested.sops.yaml"),
        format!(
            r#"service:
  api_key: "{yaml_secret}"
  valid: "{VALID_ENC_STR}"
  list_vals:
    - "{VALID_ENC_EMPTY_STR}"
    - false
sops:
  mac: "{VALID_ENC_MAC}"
  age:
    - recipient: "{key}"
"#
        ),
    )
    .unwrap();

    let out = run_seal(repo, &["--json", "verify", "--strict"]);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        !stdout.contains(yaml_secret),
        "stdout leaked YAML secret: {stdout}"
    );
    assert!(
        !stderr.contains(yaml_secret),
        "stderr leaked YAML secret: {stderr}"
    );

    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], false);
    let yaml_leaves: Vec<&str> = report["bundles"][0]["unencrypted_leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(yaml_leaves, vec!["service.api_key", "service.list_vals[1]"]);
}

#[test]
fn verify_require_recipient_enforces_classic_and_tagged_keys_on_rules_and_bundles() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets/ops")).unwrap();

    let (recovery, recovery_priv) = gen_x25519_pair();
    let tag_se = gen_tag_recipient();
    let se_plugin = gen_se_plugin_recipient();
    let ops = gen_x25519_recipient();

    // Passing a private key to --require-recipient must fail AND never echo it.
    let bad_priv = run_seal(repo, &["verify", "--require-recipient", &recovery_priv]);
    assert!(!bad_priv.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_priv.stderr);
    assert!(
        !bad_stderr.contains(&recovery_priv),
        "stderr leaked private key: {bad_stderr}"
    );
    assert!(bad_stderr.contains("[REDACTED]"));

    // Configure two rules: tier0 has recovery + tag_se + se_plugin; ops has recovery + tag_se + ops.
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            r"creation_rules:
  - path_regex: '^secrets/tier0/.*\.sops\.json$'
    age: {recovery},{tag_se},{se_plugin}
  - path_regex: '^secrets/ops/.*\.sops\.json$'
    age: {recovery},{tag_se},{ops}
"
        ),
    )
    .unwrap();

    fs::write(
        repo.join("secrets/ops/app.sops.json"),
        format!(
            r#"{{
  "API_KEY": "{VALID_ENC_STR}",
  "sops": {{
    "mac": "{VALID_ENC_MAC}",
    "age": [
      {{ "recipient": "{recovery}" }},
      {{ "recipient": "{tag_se}" }},
      {{ "recipient": "{ops}" }}
    ]
  }}
}}"#
        ),
    )
    .unwrap();

    // Requiring both classic `age1...` recovery and `age1tag1...` succeeds!
    let pass = run_seal(
        repo,
        &[
            "--json",
            "verify",
            "--strict",
            "--require-recipient",
            &recovery,
            "--require-recipient",
            &tag_se,
        ],
    );
    assert!(
        pass.status.success(),
        "expected verify --require-recipient to pass: stdout={} stderr={}",
        String::from_utf8_lossy(&pass.stdout),
        String::from_utf8_lossy(&pass.stderr)
    );

    // Requiring `se_plugin` fails because `secrets/ops` rule AND `secrets/ops/app.sops.json` lack it!
    let fail = run_seal(
        repo,
        &[
            "--json",
            "verify",
            "--strict",
            "--require-recipient",
            &recovery,
            "--require-recipient",
            &se_plugin,
        ],
    );
    assert!(!fail.status.success());
    let fail_json: serde_json::Value = serde_json::from_slice(&fail.stdout).unwrap();
    assert_eq!(fail_json["ok"], false);
    let missing = fail_json["missing_required_recipients"].as_array().unwrap();
    assert_eq!(missing.len(), 2);
    assert!(missing.iter().any(|m| {
        m["scope"] == "creation_rule"
            && m["target"] == r"^secrets/ops/.*\.sops\.json$"
            && m["missing"][0] == se_plugin
    }));
    assert!(missing.iter().any(|m| {
        m["scope"] == "bundle"
            && m["target"] == "secrets/ops/app.sops.json"
            && m["missing"][0] == se_plugin
    }));

    // Custom --secrets-dir escaping --repo must fail cleanly.
    let bad_dir = verify_bundles_with_options(
        repo,
        &[],
        &VerifyOptions {
            strict: true,
            secrets_dir: PathBuf::from("../outside"),
            require_recipients: vec![AgeRecipient::parse(&recovery).unwrap()],
        },
    );
    assert!(matches!(bad_dir, Err(SealError::PathOutsideRepo { .. })));
}

#[test]
fn init_repo_dry_run_plans_files_and_rejects_private_key() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();

    let (recovery, recovery_priv) = gen_x25519_pair();
    let tag_se = gen_tag_recipient();
    let ops = gen_x25519_recipient();

    let dry = run_seal(
        repo,
        &[
            "--json",
            "init",
            "--mode",
            "repo",
            "--envs",
            "staging,prod,staging",
            "--recovery-key",
            &recovery,
            "--tier0-se-key",
            &tag_se,
            "--ops-key",
            &ops,
            "--vault-tier0",
            "Tier0Vault",
            "--vault-ops",
            "OpsVault",
            "--seal-version",
            "v0.8.0",
            "--dry-run",
        ],
    );
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["envs"], serde_json::json!(["staging", "prod"]));
    assert_eq!(dry_json["seal_version"], "v0.8.0");
    let dry_paths: Vec<&str> = dry_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        dry_paths,
        vec![
            ".sops.yaml",
            ".seal.toml",
            "mise.toml",
            ".github/workflows/sops-verify.yml",
            "secrets/.gitkeep",
        ]
    );
    assert!(!repo.join(".sops.yaml").exists());
    assert!(!repo.join(".seal.toml").exists());
    assert!(!repo.join("mise.toml").exists());
    assert!(!repo.join(".github").exists());
    assert!(!repo.join("secrets").exists());

    // Rejecting private AGE-SECRET-KEY-1... without echoing it.
    let bad_priv = run_seal(
        repo,
        &["init", "--mode", "repo", "--recovery-key", &recovery_priv],
    );
    assert!(!bad_priv.status.success());
    let bad_err = String::from_utf8_lossy(&bad_priv.stderr);
    assert!(
        !bad_err.contains(&recovery_priv),
        "stderr leaked private key: {bad_err}"
    );
    assert!(bad_err.contains("[REDACTED]"));
    assert!(!repo.join(".sops.yaml").exists());
}

#[test]
fn init_repo_bootstrap_passes_parsers_verify_strict_and_force_overwrite() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();

    let recovery = gen_x25519_recipient();
    let tag_se = gen_tag_recipient();
    let ops = gen_x25519_recipient();

    let real = run_seal(
        repo,
        &[
            "--json",
            "init",
            "--mode",
            "repo",
            "--envs",
            "staging,prod",
            "--recovery-key",
            &recovery,
            "--tier0-se-key",
            &tag_se,
            "--ops-key",
            &ops,
            "--vault-tier0",
            "Tier0Vault",
            "--vault-ops",
            "OpsVault",
            "--seal-version",
            "v0.8.0",
        ],
    );
    assert!(
        real.status.success(),
        "real init --mode repo failed: {}",
        String::from_utf8_lossy(&real.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real.stdout).unwrap();
    assert_eq!(real_json["dry_run"], false);
    assert!(
        real_json["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["written"] == true)
    );

    assert_generated_repo_files_valid(repo, &recovery, &tag_se, &ops);

    let verify = run_seal(
        repo,
        &[
            "--json",
            "verify",
            "--strict",
            "--require-recipient",
            &recovery,
        ],
    );
    assert!(
        verify.status.success(),
        "verify --strict on freshly initialized repo failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["strict"], true);
    assert_eq!(verify_json["checked"], 0);
    assert_eq!(verify_json["failed"], 0);
    assert_eq!(verify_json["stray_files"].as_array().unwrap().len(), 0);
    assert_eq!(
        verify_json["missing_required_recipients"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let no_force = run_seal(repo, &["init", "--mode", "repo"]);
    assert!(!no_force.status.success());
    assert!(String::from_utf8_lossy(&no_force.stderr).contains("--force"));

    let forced = run_seal(
        repo,
        &[
            "--json",
            "init",
            "--mode",
            "repo",
            "--no-ci",
            "--force",
            "--seal-version",
            "v0.9.0",
        ],
    );
    assert!(forced.status.success());
    let forced_json: serde_json::Value = serde_json::from_slice(&forced.stdout).unwrap();
    let forced_paths: Vec<&str> = forced_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(forced_paths, vec![".sops.yaml", ".seal.toml", "mise.toml"]);
    let updated_sops = fs::read_to_string(repo.join(".sops.yaml")).unwrap();
    assert!(updated_sops.contains(PLACEHOLDER_RECOVERY_KEY));
    assert!(updated_sops.contains(PLACEHOLDER_OPS_KEY));
}

fn assert_generated_repo_files_valid(repo: &Path, recovery: &str, tag_se: &str, ops: &str) {
    let sops_text = fs::read_to_string(repo.join(".sops.yaml")).expect("read .sops.yaml");
    let sops_cfg = SopsConfig::parse(&sops_text).expect("parse generated .sops.yaml");
    assert_eq!(sops_cfg.rule_count(), 5);
    let mut expected_tier0 = vec![recovery.to_owned(), tag_se.to_owned()];
    expected_tier0.sort();
    let mut expected_ops = vec![recovery.to_owned(), ops.to_owned()];
    expected_ops.sort();
    assert_eq!(
        sops_cfg
            .expected_recipients("secrets/tier0/root.sops.yaml")
            .expect("tier0 rule"),
        expected_tier0.as_slice()
    );
    assert_eq!(
        sops_cfg
            .expected_recipients("secrets/ops/host.sops.json")
            .expect("ops rule"),
        expected_ops.as_slice()
    );
    assert_eq!(
        sops_cfg
            .expected_recipients("secrets/staging/app.sops.json")
            .expect("staging rule"),
        expected_ops.as_slice()
    );
    assert_eq!(
        sops_cfg
            .expected_recipients("secrets/prod/app.sops.json")
            .expect("prod rule"),
        expected_ops.as_slice()
    );
    assert_eq!(
        sops_cfg
            .expected_recipients("unclassified/misc.sops.json")
            .expect("catch-all rule"),
        expected_tier0.as_slice()
    );

    let seal_toml = fs::read_to_string(repo.join(".seal.toml")).expect("read .seal.toml");
    assert!(
        seal_toml.find("parity = [").expect("parity") < seal_toml.find("[[keys]]").expect("keys")
    );
    let seal_cfg = SealConfig::parse(&seal_toml).expect("parse generated .seal.toml");
    assert_eq!(seal_cfg.key_rule_count(), 4);
    assert!(
        seal_cfg
            .key_op_ref("secrets/tier0/root.sops.yaml")
            .expect("tier0 op ref")
            .as_str()
            .starts_with("op://Tier0Vault/")
    );
    assert!(
        seal_cfg
            .key_op_ref("secrets/prod/app.sops.json")
            .expect("prod op ref")
            .as_str()
            .starts_with("op://OpsVault/")
    );

    let mise = fs::read_to_string(repo.join("mise.toml")).expect("read mise.toml");
    assert!(mise.contains("\"github:badmachines/seal\" = \"0.8.0\""));
    assert!(mise.contains("sops = \"3.13.3\""));
    assert!(mise.contains("age = \"1.4.0\""));
    assert!(mise.contains("\"1password-cli\" = \"2.44.0\""));
    assert!(mise.contains("gitleaks = \"8.30.1\""));

    let wf = fs::read_to_string(repo.join(".github/workflows/sops-verify.yml"))
        .expect("read sops-verify.yml");
    assert!(wf.contains("uses: badmachines/seal/.github/workflows/reusable-verify.yml@v0.8.0"));
    assert!(wf.contains("contents: read"));
    assert!(wf.contains(&format!("require_recipients: \"{recovery}\"")));
    assert!(repo.join("secrets/.gitkeep").is_file());
}

#[test]
fn init_repo_atomic_precheck_prevents_partial_writes_and_respects_no_ci() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();

    // Only `mise.toml` pre-exists (3rd file in plan) -> `.sops.yaml`, `.seal.toml`,
    // `.github/workflows/sops-verify.yml`, and `secrets/.gitkeep` must NOT be written!
    fs::write(repo.join("mise.toml"), "# existing\n").unwrap();

    let res = run_seal(repo, &["init", "--mode", "repo"]);
    assert!(!res.status.success());
    assert_eq!(
        fs::read_to_string(repo.join("mise.toml")).unwrap(),
        "# existing\n"
    );
    assert!(!repo.join(".sops.yaml").exists());
    assert!(!repo.join(".seal.toml").exists());
    assert!(!repo.join(".github").exists());
    assert!(!repo.join("secrets").exists());

    // Remove `mise.toml`, test `--no-ci` omits `.github/workflows/sops-verify.yml`.
    fs::remove_file(repo.join("mise.toml")).unwrap();
    let no_ci = run_seal(
        repo,
        &[
            "init",
            "--mode",
            "repo",
            "--no-ci",
            "--seal-version",
            "v0.8.0",
        ],
    );
    assert!(no_ci.status.success());
    assert!(repo.join(".sops.yaml").is_file());
    assert!(repo.join(".seal.toml").is_file());
    assert!(repo.join("mise.toml").is_file());
    assert!(repo.join("secrets/.gitkeep").is_file());
    assert!(!repo.join(".github").exists());
}

#[cfg(unix)]
#[test]
fn init_repo_refuses_symlinks_on_targets_and_parents_before_writing_anything() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let outside_dir = outside.path().join("ext");
    fs::create_dir(&outside_dir).unwrap();

    // Case 1: `.github` is a symlink -> must fail before writing `.sops.yaml`, `.seal.toml`, or `mise.toml`.
    let dir1 = TempDir::new().unwrap();
    symlink(&outside_dir, dir1.path().join(".github")).unwrap();
    let err1 = init_repo(&RepoInitOptions::with_defaults(dir1.path().to_path_buf())).unwrap_err();
    assert!(matches!(err1, SealError::SymlinkDisallowed { .. }));
    assert!(!dir1.path().join(".sops.yaml").exists());
    assert!(!dir1.path().join(".seal.toml").exists());
    assert!(!dir1.path().join("mise.toml").exists());
    assert!(!dir1.path().join("secrets").exists());

    // Case 2: `secrets` is a symlink -> must fail before writing anything.
    let dir2 = TempDir::new().unwrap();
    symlink(&outside_dir, dir2.path().join("secrets")).unwrap();
    let err2 = init_repo(&RepoInitOptions {
        no_ci: true,
        ..RepoInitOptions::with_defaults(dir2.path().to_path_buf())
    })
    .unwrap_err();
    assert!(matches!(err2, SealError::SymlinkDisallowed { .. }));
    assert!(!dir2.path().join(".sops.yaml").exists());

    // Case 3: `.seal.toml` is a symlink even with `--force` -> must fail before writing anything.
    let dir3 = TempDir::new().unwrap();
    let target = outside.path().join("target.toml");
    fs::write(&target, "parity = []\n").unwrap();
    symlink(&target, dir3.path().join(".seal.toml")).unwrap();
    let err3 = init_repo(&RepoInitOptions {
        force: true,
        envs: parse_envs_csv("prod").unwrap(),
        vault_tier0: validate_repo_vault("V0").unwrap(),
        vault_ops: validate_repo_vault("V1").unwrap(),
        seal_version: VersionTag::parse("v0.8.0").unwrap(),
        ..RepoInitOptions::with_defaults(dir3.path().to_path_buf())
    })
    .unwrap_err();
    assert!(matches!(err3, SealError::SymlinkDisallowed { .. }));
    assert!(!dir3.path().join(".sops.yaml").exists());
    assert_eq!(fs::read_to_string(&target).unwrap(), "parity = []\n");
}

#[test]
fn verify_strict_checks_mac_duplicate_recipients_empty_rules_and_custom_secrets_dir() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("vault/secrets")).unwrap();

    let key = gen_x25519_recipient();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: '^vault/secrets/.*\\.sops\\.json$'\n    age: {key}\n"
        ),
    )
    .unwrap();

    // Weak non-strict MAC + duplicate sops.age recipient must fail under --strict.
    fs::write(
        repo.join("vault/secrets/bad.sops.json"),
        format!(
            r#"{{
  "API_KEY": "{VALID_ENC_STR}",
  "sops": {{
    "mac": "ENC[mock]",
    "age": [
      {{ "recipient": "{key}" }},
      {{ "recipient": "{key}" }}
    ]
  }}
}}"#
        ),
    )
    .unwrap();
    fs::write(repo.join("vault/secrets/stray.txt"), "not encrypted").unwrap();

    let out = run_seal(
        repo,
        &[
            "--json",
            "verify",
            "--strict",
            "--secrets-dir",
            "vault/secrets",
        ],
    );
    assert!(!out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["stray_files"][0]["path"], "vault/secrets/stray.txt");
    let errs: Vec<&str> = report["bundles"][0]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    assert!(errs.iter().any(|e| e.contains("sops.mac")));
    assert!(errs.iter().any(|e| e.contains("duplicate age recipients")));

    // Empty creation_rules in `.sops.yaml` fails strict verify with config_errors.
    let empty_dir = TempDir::new().unwrap();
    fs::write(empty_dir.path().join(".sops.yaml"), "creation_rules: []\n").unwrap();
    let empty_out = run_seal(empty_dir.path(), &["--json", "verify", "--strict"]);
    assert!(!empty_out.status.success());
    let empty_json: serde_json::Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(empty_json["ok"], false);
    assert!(
        empty_json["config_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap().contains("creation_rule"))
    );
}

#[test]
fn init_repo_rejects_cross_mode_flags_invalid_envs_and_leaked_ops_keys() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let (recovery, priv_key) = gen_x25519_pair();
    let ops = gen_x25519_recipient();

    // Cross-mode flag conflicts.
    assert!(
        !run_seal(repo, &["init", "--mode", "repo", "--user", "dev"])
            .status
            .success()
    );
    assert!(
        !run_seal(repo, &["init", "--mode", "op", "--no-ci"])
            .status
            .success()
    );
    assert!(
        !run_seal(
            repo,
            &[
                "init", "--mode", "broker", "--user", "dev", "--envs", "prod"
            ]
        )
        .status
        .success()
    );

    // Invalid `--envs` slugs.
    for bad_env in ["tier0", "ops", "Prod", ""] {
        assert!(
            !run_seal(repo, &["init", "--mode", "repo", "--envs", bad_env])
                .status
                .success(),
            "expected --envs {bad_env:?} to fail"
        );
    }

    // Private key on `--ops-key` and `--tier0-se-key` rejected without echoing key.
    for flag in ["--ops-key", "--tier0-se-key"] {
        let res = run_seal(repo, &["init", "--mode", "repo", flag, &priv_key]);
        assert!(!res.status.success());
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            !stderr.contains(&priv_key),
            "flag {flag} leaked private key: {stderr}"
        );
    }

    // Single env (`--envs prod`) without `--tier0-se-key`, human-readable output,
    // emits `parity = []` and passes `seal verify --strict`.
    let single = run_seal(
        repo,
        &[
            "init",
            "--mode",
            "repo",
            "--envs",
            "prod",
            "--recovery-key",
            &recovery,
            "--ops-key",
            &ops,
            "--seal-version",
            "v0.8.0",
        ],
    );
    assert!(
        single.status.success(),
        "{}",
        String::from_utf8_lossy(&single.stderr)
    );
    let stdout = String::from_utf8_lossy(&single.stdout);
    assert!(stdout.contains("mode=repo"));
    assert!(stdout.contains(".sops.yaml"));
    let seal_toml = fs::read_to_string(repo.join(".seal.toml")).unwrap();
    assert!(seal_toml.contains("parity = []"));
    let sops_yaml = fs::read_to_string(repo.join(".sops.yaml")).unwrap();
    assert!(!sops_yaml.contains("tier0_se"));
    assert!(run_seal(repo, &["verify", "--strict"]).status.success());
}

#[test]
fn verify_never_echoes_private_key_in_sops_age_recipient_drift() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let (expected_pub, leaked_priv) = gen_x25519_pair();
    write_sops_yaml(repo, &[&expected_pub]);

    fs::write(
        repo.join("secrets/leaked_recipient.sops.json"),
        format!(
            r#"{{
  "API_KEY": "{VALID_ENC_STR}",
  "sops": {{
    "mac": "{VALID_ENC_MAC}",
    "age": [
      {{ "recipient": "{leaked_priv}" }}
    ]
  }}
}}"#
        ),
    )
    .unwrap();

    for args in [
        &["verify"][..],
        &["--json", "verify"][..],
        &["verify", "--strict"][..],
        &["--json", "verify", "--strict"][..],
    ] {
        let out = run_seal(repo, args);
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(&leaked_priv),
            "stdout leaked private key for {args:?}: {stdout}"
        );
        assert!(
            !stderr.contains(&leaked_priv),
            "stderr leaked private key for {args:?}: {stderr}"
        );
        assert!(
            stdout.contains("[REDACTED]"),
            "expected [REDACTED] marker in stdout for {args:?}: {stdout}"
        );
    }
}

#[test]
fn verify_strict_catches_plaintext_bundles_under_target_node_modules_and_nested_git() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets/target")).unwrap();
    fs::create_dir_all(repo.join("secrets/node_modules")).unwrap();
    fs::create_dir_all(repo.join("secrets/.git")).unwrap();

    let key = gen_x25519_recipient();
    write_sops_yaml(repo, &[&key]);

    let leak_sentinel = "PLAINTEXT_UNDER_TARGET_SENTINEL_773";
    fs::write(
        repo.join("secrets/target/leak.sops.json"),
        format!(
            r#"{{
  "API_KEY": "{leak_sentinel}",
  "sops": {{
    "mac": "{VALID_ENC_MAC}",
    "age": [{{ "recipient": "{key}" }}]
  }}
}}"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("secrets/node_modules/leak.sops.yaml"),
        format!(
            r#"API_KEY: "{leak_sentinel}"
sops:
  mac: "{VALID_ENC_MAC}"
  age:
    - recipient: "{key}"
"#
        ),
    )
    .unwrap();

    let out = run_seal(repo, &["--json", "verify", "--strict"]);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(leak_sentinel));

    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["checked"], 2);
    assert_eq!(report["failed"], 2);

    let bundle_paths: Vec<&str> = report["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        bundle_paths,
        vec![
            "secrets/node_modules/leak.sops.yaml",
            "secrets/target/leak.sops.json",
        ]
    );
    let strays: Vec<&str> = report["stray_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["path"].as_str().unwrap())
        .collect();
    assert_eq!(strays, vec!["secrets/.git"]);
}

#[test]
fn verify_rejects_duplicate_json_keys_that_shadow_plaintext_values() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key = gen_x25519_recipient();
    write_sops_yaml(repo, &[&key]);

    let shadowed_secret = "SHADOWED_DUPLICATE_KEY_PLAINTEXT_664";
    fs::write(
        repo.join("secrets/dup.sops.json"),
        format!(
            r#"{{
  "API_KEY": "{shadowed_secret}",
  "API_KEY": "{VALID_ENC_STR}",
  "sops": {{
    "mac": "{VALID_ENC_MAC}",
    "age": [{{ "recipient": "{key}" }}]
  }}
}}"#
        ),
    )
    .unwrap();

    for args in [
        &["--json", "verify"][..],
        &["--json", "verify", "--strict"][..],
    ] {
        let out = run_seal(repo, args);
        assert!(
            !out.status.success(),
            "duplicate JSON key must fail {args:?}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains(shadowed_secret));
        assert!(!stderr.contains(shadowed_secret));
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["failed"], 1);
        assert!(
            report["bundles"][0]["errors"][0]
                .as_str()
                .unwrap()
                .contains("duplicate JSON key")
        );
    }
}
