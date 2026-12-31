//! Integration tests for `seal` library contracts and end-to-end CLI execution.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use bech32::{Bech32, Checksum, Hrp};
use seal::config::{
    AgeKeyResolver, AgeKeySources, AmbientKeyAvailability, ResolvedAgeKey, SealConfig, UserConfig,
};
use seal::error::SealError;
use seal::model::{
    BundleFormat, OpItemSegment, OpReference, RekeyStatus, SecretName, SecretValue, UnsetMode,
    UserConfigMode, WriteStatus,
};
use seal::onepassword::{OP_AGE_PRIVATE_KEY_FIELD, OpRunner};
use seal::ops::{
    AmbientSopsKeyEnv, DoctorEnv, ExplicitAgeKeyFlag, SetTargetState, deliver_from_reader,
    diff_keys, doctor_with_age_probe, filter_secrets, import_from_op, inspect_keys, keygen_to_op,
    list_bundles, merge_local_bundles, prepare_set_target, rekey_bundles, set_secret,
    set_secret_prepared, unset_secret, verify_bundles,
};
use seal::policy::{BrokerPolicy, SopsConfig};
use seal::sops::{SopsRunner, inspect_bundle_metadata};
use tempfile::TempDir;
use x25519_dalek::{PublicKey, StaticSecret};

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

fn gen_pq_recipient() -> String {
    let mut bytes = vec![0x42_u8; 1216];
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).expect("os rng");
    let pk = PublicKey::from(&StaticSecret::from(seed));
    bytes[1184..].copy_from_slice(pk.as_bytes());
    encode_test_bech32("age1pq", &bytes)
}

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

    let inline = ResolvedAgeKey::Inline(secret);
    assert!(!format!("{inline:?}").contains("super-secret"));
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
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OP_CONNECT_TOKEN",
        "OP_SESSION_my",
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

    let op_err = SecretName::parse("OP_SERVICE_ACCOUNT_TOKEN").unwrap_err();
    assert!(matches!(op_err, SealError::ReservedSecretName { .. }));
    assert!(
        op_err.to_string().contains("OP_"),
        "ReservedSecretName error should mention OP_: {op_err}"
    );
}

#[test]
fn op_reference_and_segment_validation_and_redaction() {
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

    // Pasting a private key where an op:// ref is expected must never echo the key.
    let (_, fake_priv) = gen_x25519_pair();
    let err = OpReference::parse(&fake_priv).unwrap_err();
    assert!(!err.to_string().contains(&fake_priv));
    assert!(err.to_string().contains("[REDACTED]"));

    // OpItemSegment validation
    assert_eq!(
        OpItemSegment::parse("Ops (Prod)").unwrap().as_str(),
        "Ops (Prod)"
    );
    for bad in ["", "   ", " leading", "trailing ", "a/b", "bad\nline"] {
        assert!(
            OpItemSegment::parse(bad).is_err(),
            "expected OpItemSegment::parse({bad:?}) to fail"
        );
    }
}

#[test]
fn sops_config_validates_x25519_pq_plugins_anchors_and_redacts_secrets() {
    let key_a = gen_x25519_recipient();
    let key_b = gen_x25519_recipient();
    let key_pq = gen_pq_recipient();
    let key_yubikey = encode_test_bech32("age1yubikey", &[0x11; 33]);
    let key_se = encode_test_bech32("age1se", &[0x22; 33]);

    let mut expected_pair = vec![key_a.clone(), key_b.clone()];
    expected_pair.sort();
    let mut expected_plugins = vec![key_pq.clone(), key_yubikey.clone(), key_se.clone()];
    expected_plugins.sort();

    let yaml = format!(
        r"
keys:
  - &alice {key_a}
  - &bob {key_b}
  - &pq_key {key_pq}
  - &yk {key_yubikey}
  - &se {key_se}
creation_rules:
  - path_regex: ^secrets/profiles/app\.sops\.json$
    age: >-
      {key_b},
      {key_a}
  - path_regex: ^secrets/anchors/.*\.sops\.json$
    key_groups:
      - age:
          - *alice
          - *bob
  - path_regex: ^secrets/.*\.sops\.json$
    key_groups:
      - age:
          - *pq_key
          - *yk
          - *se
"
    );
    let cfg = SopsConfig::parse(&yaml).unwrap();
    assert_eq!(cfg.rule_count(), 3);
    assert_eq!(
        cfg.expected_recipients("secrets/profiles/app.sops.json")
            .unwrap(),
        expected_pair.as_slice()
    );
    assert_eq!(
        cfg.expected_recipients("secrets/anchors/svc.sops.json")
            .unwrap(),
        expected_pair.as_slice()
    );
    assert_eq!(
        cfg.expected_recipients("secrets/other.sops.json").unwrap(),
        expected_plugins.as_slice()
    );
    assert!(cfg.expected_recipients("README.md").is_none());

    // Dummy, low-order, and uppercase recipients must fail validation.
    let low_order = encode_test_bech32("age", &[0_u8; 32]);
    for invalid in ["age1test", low_order.as_str(), &key_a.to_ascii_uppercase()] {
        let err = SopsConfig::parse(&format!(
            "creation_rules:\n  - path_regex: ^secrets/.*$\n    age: {invalid}\n"
        ))
        .expect_err("invalid recipient must be rejected");
        assert!(matches!(err, SealError::InvalidAgeRecipient { .. }));
    }

    // Accidental bare private key, plugin identity, or multi-line age-keygen paste
    // must be rejected AND never echoed in the error message.
    let (pub_k, priv_k) = gen_x25519_pair();
    let multiline_keygen = format!("# created: 2026-01-01\n# public key: {pub_k}\n{priv_k}");
    let fake_plugin_id =
        encode_test_bech32("age-plugin-yubikey-", &[0x55; 16]).to_ascii_uppercase();
    for secret_input in [
        priv_k.as_str(),
        multiline_keygen.as_str(),
        fake_plugin_id.as_str(),
    ] {
        let indented = secret_input.replace('\n', "\n      ");
        let err = SopsConfig::parse(&format!(
            "creation_rules:\n  - path_regex: ^secrets/.*$\n    age: |\n      {indented}\n"
        ))
        .expect_err("secret material in .sops.yaml must be rejected");
        assert!(matches!(err, SealError::InvalidAgeRecipient { .. }));
        let msg = err.to_string();
        assert!(!msg.contains(&priv_k), "error leaked private key: {msg}");
        assert!(
            !msg.contains(&fake_plugin_id),
            "error leaked plugin identity: {msg}"
        );
        assert!(msg.contains("[REDACTED]"));
    }
}

#[test]
fn seal_config_optional_loading_parsing_and_validation() {
    let dir = TempDir::new().unwrap();
    assert!(SealConfig::load_optional(dir.path()).unwrap().is_none());

    let valid_toml = r#"
parity = [
  ["secrets/staging.sops.json", "secrets/prod.sops.json"],
]

[[keys]]
path_regex = "^secrets/staging\\.sops\\.json$"
op_ref = "op://platform-staging/sops-age-key/private key"

[[keys]]
path_regex = "^secrets/.*\\.sops\\.json$"
op_ref = "op://platform-default/sops-age-key/private key"
"#;
    fs::write(dir.path().join(".seal.toml"), valid_toml).unwrap();
    let cfg = SealConfig::load_optional(dir.path()).unwrap().unwrap();
    assert_eq!(cfg.key_rule_count(), 2);
    assert_eq!(cfg.parity_group_count(), 1);
    assert_eq!(
        cfg.key_op_ref("secrets/staging.sops.json")
            .unwrap()
            .as_str(),
        "op://platform-staging/sops-age-key/private key"
    );
    assert_eq!(
        cfg.key_op_ref("secrets/prod.sops.json").unwrap().as_str(),
        "op://platform-default/sops-age-key/private key"
    );
    assert!(cfg.key_op_ref("other/app.sops.json").is_none());

    // Malformed TOML error is opaque and never echoes raw source snippets.
    let sentinel = "SECRET_TOML_SENTINEL_NEVER_ECHO_42";
    let parse_err = SealConfig::parse(&format!("keys = [unterminated \"{sentinel}\""))
        .expect_err("malformed TOML must fail");
    assert!(matches!(parse_err, SealError::Config { .. }));
    assert!(!parse_err.to_string().contains(sentinel));
    assert!(parse_err.to_string().contains("invalid TOML (line "));

    // Unknown field, bad regex, bad op_ref (with private key redacted), and bad parity groups fail.
    let (_, priv_k) = gen_x25519_pair();
    let priv_op_err = SealConfig::parse(&format!(
        "[[keys]]\npath_regex = \"^a$\"\nop_ref = \"{priv_k}\"\n"
    ))
    .unwrap_err();
    assert!(!priv_op_err.to_string().contains(&priv_k));

    for bad_toml in [
        "[[keys]]\npath_regex = \"^a$\"\nop_ref = \"op://v/i/f\"\nparity = [[\"a\", \"b\"]]\n",
        "[[keys]]\npath_regex = \"[unclosed\"\nop_ref = \"op://v/i/f\"\n",
        "parity = [[\"secrets/only-one.sops.json\"]]",
        "parity = [[\"secrets/a.sops.json\", \"secrets/a.sops.json\"]]",
        "parity = [[\"secrets/a.sops.json\", \"./secrets/a.sops.json\"]]",
        "parity = [[\"secrets/a.sops.json\", \"secrets/../secrets/a.sops.json\"]]",
        "parity = [[\"/abs/a.sops.json\", \"secrets/b.sops.json\"]]",
    ] {
        assert!(
            matches!(SealConfig::parse(bad_toml), Err(SealError::Config { .. })),
            "expected SealConfig::parse to reject: {bad_toml}"
        );
    }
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
    update_keys_calls: Mutex<Vec<(String, ResolvedAgeKey)>>,
    decrypt_keys_seen: Mutex<Vec<ResolvedAgeKey>>,
    decrypt_error: Option<String>,
}

impl MockSops {
    fn new(initial: BTreeMap<String, BTreeMap<String, String>>) -> Self {
        Self {
            store: Mutex::new(initial),
            set_calls: Mutex::new(Vec::new()),
            update_keys_calls: Mutex::new(Vec::new()),
            decrypt_keys_seen: Mutex::new(Vec::new()),
            decrypt_error: None,
        }
    }

    fn failing_decrypt(stderr: &str) -> Self {
        Self {
            store: Mutex::new(BTreeMap::new()),
            set_calls: Mutex::new(Vec::new()),
            update_keys_calls: Mutex::new(Vec::new()),
            decrypt_keys_seen: Mutex::new(Vec::new()),
            decrypt_error: Some(stderr.to_owned()),
        }
    }
}

impl SopsRunner for MockSops {
    fn decrypt_map(
        &self,
        bundle: &Path,
        _format: BundleFormat,
        age_key: &ResolvedAgeKey,
    ) -> Result<BTreeMap<String, SecretValue>, SealError> {
        self.decrypt_keys_seen
            .lock()
            .expect("mock decrypt_keys_seen lock")
            .push(age_key.clone());
        if let Some(stderr) = &self.decrypt_error {
            return Err(SealError::ExternalCommandFailed {
                program: "sops".to_owned(),
                status: Some(128),
                stderr: stderr.clone(),
            });
        }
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
        _age_key: &ResolvedAgeKey,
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
        _age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError> {
        Ok(())
    }

    fn update_keys(
        &self,
        _repo_root: &Path,
        rel_path: &str,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError> {
        self.update_keys_calls
            .lock()
            .expect("mock update_keys_calls lock")
            .push((rel_path.to_owned(), age_key.clone()));
        Ok(())
    }

    fn version(&self) -> Result<String, SealError> {
        Ok("sops 3.13.3".to_owned())
    }
}

struct MockOp {
    values: BTreeMap<String, String>,
    default_value: String,
    read_count: AtomicUsize,
    created: Mutex<Vec<(String, String, String, String)>>,
}

impl MockOp {
    fn fixed(value: &str) -> Self {
        Self {
            values: BTreeMap::new(),
            default_value: value.to_owned(),
            read_count: AtomicUsize::new(0),
            created: Mutex::new(Vec::new()),
        }
    }

    fn with_map(values: BTreeMap<String, String>) -> Self {
        Self {
            values,
            default_value: "default-op-secret".to_owned(),
            read_count: AtomicUsize::new(0),
            created: Mutex::new(Vec::new()),
        }
    }

    fn reads(&self) -> usize {
        self.read_count.load(Ordering::SeqCst)
    }
}

impl OpRunner for MockOp {
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError> {
        self.read_count.fetch_add(1, Ordering::SeqCst);
        let value = self
            .values
            .get(&reference.as_str().to_ascii_lowercase())
            .or_else(|| self.values.get(reference.as_str()))
            .cloned()
            .unwrap_or_else(|| self.default_value.clone());
        SecretValue::try_new(value)
    }

    fn create_age_key_item(
        &self,
        vault: &OpItemSegment,
        title: &OpItemSegment,
        public_key: &str,
        private_key: &SecretValue,
    ) -> Result<OpReference, SealError> {
        self.created.lock().expect("mock created lock").push((
            vault.as_str().to_owned(),
            title.as_str().to_owned(),
            public_key.to_owned(),
            private_key.expose().to_owned(),
        ));
        OpReference::parse(&format!(
            "op://vault123id/item456id/{OP_AGE_PRIVATE_KEY_FIELD}"
        ))
    }

    fn version(&self) -> Result<String, SealError> {
        Ok("2.30.0".to_owned())
    }
}

#[test]
fn age_key_resolver_precedence_case_insensitive_cache_and_debug_redaction() {
    let shared_ref_lower = "op://platform/shared-age-key/private key";
    let shared_ref_upper = "op://Platform/Shared-Age-Key/Private Key";
    let override_ref = "op://platform/override-age-key/private key";
    let seal_cfg = SealConfig::parse(&format!(
        r#"
[[keys]]
path_regex = "^secrets/a\\.sops\\.json$"
op_ref = "{shared_ref_lower}"

[[keys]]
path_regex = "^secrets/b\\.sops\\.json$"
op_ref = "{shared_ref_upper}"
"#
    ))
    .unwrap();

    // 1. Explicit --age-key-file returns ResolvedAgeKey::File and never invokes op.
    let op_file = MockOp::fixed("AGE-SECRET-KEY-SHOULD-NOT-BE-READ");
    let resolver_file = AgeKeyResolver::new(
        &op_file,
        AgeKeySources {
            explicit_file: Some(PathBuf::from("/tmp/explicit.key")),
            seal_config: Some(seal_cfg.clone()),
            ..AgeKeySources::default()
        },
    );
    assert_eq!(
        resolver_file.resolve(Some("secrets/a.sops.json")).unwrap(),
        ResolvedAgeKey::File(PathBuf::from("/tmp/explicit.key"))
    );
    assert_eq!(op_file.reads(), 0);

    // 2. Explicit --age-key-op-ref overrides .seal.toml and caches.
    let op_map = BTreeMap::from([
        (
            shared_ref_lower.to_owned(),
            "AGE-SECRET-KEY-SHARED-VALUE".to_owned(),
        ),
        (
            override_ref.to_owned(),
            "AGE-SECRET-KEY-OVERRIDE-VALUE".to_owned(),
        ),
    ]);
    let op_override = MockOp::with_map(op_map.clone());
    let resolver_override = AgeKeyResolver::new(
        &op_override,
        AgeKeySources {
            explicit_op_ref: Some(OpReference::parse(override_ref).unwrap()),
            seal_config: Some(seal_cfg.clone()),
            ..AgeKeySources::default()
        },
    );
    let expected_override = ResolvedAgeKey::Inline(
        SecretValue::try_new("AGE-SECRET-KEY-OVERRIDE-VALUE".to_owned()).unwrap(),
    );
    assert_eq!(
        resolver_override
            .resolve(Some("secrets/a.sops.json"))
            .unwrap(),
        expected_override
    );
    assert_eq!(
        resolver_override
            .resolve(Some("secrets/b.sops.json"))
            .unwrap(),
        expected_override
    );
    assert_eq!(op_override.reads(), 1);
    assert!(!format!("{resolver_override:?}").contains("AGE-SECRET-KEY-OVERRIDE-VALUE"));

    // 3. Case-insensitive cache hit across two .seal.toml rules, plus Tier 4 ambient fallback.
    let op_ci = MockOp::with_map(op_map);
    let resolver_ci = AgeKeyResolver::new(
        &op_ci,
        AgeKeySources {
            seal_config: Some(seal_cfg),
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );
    let _ = resolver_ci.resolve(Some("secrets/a.sops.json")).unwrap();
    let _ = resolver_ci.resolve(Some("secrets/b.sops.json")).unwrap();
    assert_eq!(op_ci.reads(), 1);
    assert_eq!(
        resolver_ci.resolve(Some("other/x.sops.json")).unwrap(),
        ResolvedAgeKey::Ambient
    );
}

#[test]
fn age_key_resolver_user_config_and_not_initialized() {
    let shared_ref = "op://platform/shared-age-key/private key";
    let seal_cfg = SealConfig::parse(&format!(
        "[[keys]]\npath_regex = \"^secrets/a\\\\.sops\\\\.json$\"\nop_ref = \"{shared_ref}\"\n"
    ))
    .unwrap();
    let op_map = BTreeMap::from([(
        shared_ref.to_owned(),
        "AGE-SECRET-KEY-SHARED-VALUE".to_owned(),
    )]);
    let op_user = MockOp::with_map(op_map);

    // Tier 3 user config sits between .seal.toml (Tier 2) and ambient (Tier 4).
    let resolver_user_file = AgeKeyResolver::new(
        &op_user,
        AgeKeySources {
            seal_config: Some(seal_cfg),
            user_config: Some(UserConfig::File {
                age_key_file: PathBuf::from("/tmp/user.key"),
            }),
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );
    assert!(matches!(
        resolver_user_file
            .resolve(Some("secrets/a.sops.json"))
            .unwrap(),
        ResolvedAgeKey::Inline(_)
    ));
    assert_eq!(
        resolver_user_file
            .resolve(Some("other/x.sops.json"))
            .unwrap(),
        ResolvedAgeKey::File(PathBuf::from("/tmp/user.key"))
    );

    // Tier 3 user config in `op` mode without default op_ref is STRICT: returns
    // an actionable Config error even when ambient SOPS keys exist.
    let resolver_op_no_ref = AgeKeyResolver::new(
        &op_user,
        AgeKeySources {
            user_config: Some(UserConfig::Op { op_ref: None }),
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );
    assert!(matches!(
        resolver_op_no_ref.resolve(Some("other/x.sops.json")),
        Err(SealError::Config { .. })
    ));

    // Tier 5: nothing configured returns NotInitialized.
    let resolver_uninit = AgeKeyResolver::new(&op_user, AgeKeySources::default());
    assert!(matches!(
        resolver_uninit.resolve(Some("other/x.sops.json")),
        Err(SealError::NotInitialized)
    ));
}

#[test]
fn multi_bundle_deliver_rekey_and_merge_cache_shared_op_ref() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key_expected = gen_x25519_recipient();
    let key_stale = gen_x25519_recipient();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: {key_expected}\n"
        ),
    )
    .unwrap();

    let shared_ref = "op://platform/shared-age-key/private key";
    let seal_cfg = SealConfig::parse(&format!(
        "[[keys]]\npath_regex = \"^secrets/.*\\\\.sops\\\\.json$\"\nop_ref = \"{shared_ref}\"\n"
    ))
    .unwrap();

    let bundle_a = repo.join("secrets/a.sops.json");
    let bundle_b = repo.join("secrets/b.sops.json");
    let drifted_json = format!(
        r#"{{"KEY_A":"ENC[AES256_GCM,data:mock]","sops":{{"mac":"ENC[mock]","age":[{{"recipient":"{key_stale}"}}]}}}}"#
    );
    fs::write(&bundle_a, &drifted_json).unwrap();
    fs::write(&bundle_b, &drifted_json).unwrap();

    let op_map = BTreeMap::from([(
        shared_ref.to_owned(),
        "AGE-SECRET-KEY-SHARED-VALUE".to_owned(),
    )]);
    let initial = BTreeMap::from([
        (
            "a.sops.json".to_owned(),
            BTreeMap::from([("KEY_A".to_owned(), "old-a".to_owned())]),
        ),
        (
            "b.sops.json".to_owned(),
            BTreeMap::from([("KEY_B".to_owned(), "old-b".to_owned())]),
        ),
    ]);

    // Multi-bundle deliver calls op.read_secret ONLY ONCE for shared op:// ref.
    let sops_deliver = MockSops::new(initial.clone());
    let op_deliver = MockOp::with_map(op_map.clone());
    let keys_deliver = AgeKeyResolver::new(
        &op_deliver,
        AgeKeySources {
            seal_config: Some(seal_cfg.clone()),
            ..AgeKeySources::default()
        },
    );
    let deliveries = r#"{
      "secrets/a.sops.json": { "KEY_A": "new-a" },
      "secrets/b.sops.json": { "KEY_B": "new-b" }
    }"#;
    let deliver_out =
        deliver_from_reader(&sops_deliver, &keys_deliver, repo, deliveries.as_bytes()).unwrap();
    assert_eq!(deliver_out.len(), 2);
    assert_eq!(op_deliver.reads(), 1);

    // Multi-bundle rekey calls op.read_secret ONLY ONCE for shared op:// ref.
    let sops_rekey = MockSops::new(BTreeMap::new());
    let op_rekey = MockOp::with_map(op_map.clone());
    let keys_rekey = AgeKeyResolver::new(
        &op_rekey,
        AgeKeySources {
            seal_config: Some(seal_cfg.clone()),
            ..AgeKeySources::default()
        },
    );
    let rekey_out = rekey_bundles(&sops_rekey, &keys_rekey, repo, &[]).unwrap();
    assert_eq!(rekey_out.len(), 2);
    assert!(rekey_out.iter().all(|r| r.status == RekeyStatus::Rekeyed));
    assert_eq!(op_rekey.reads(), 1);

    // Multi-bundle merge_local_bundles calls op.read_secret ONLY ONCE for shared op:// ref.
    let sops_merge = MockSops::new(initial);
    let op_merge = MockOp::with_map(op_map);
    let keys_merge = AgeKeyResolver::new(
        &op_merge,
        AgeKeySources {
            seal_config: Some(seal_cfg),
            ..AgeKeySources::default()
        },
    );
    let merged =
        merge_local_bundles(&sops_merge, &keys_merge, Some(repo), &[bundle_a, bundle_b]).unwrap();
    assert_eq!(merged.len(), 2);
    assert_eq!(op_merge.reads(), 1);
    let expected_inline = ResolvedAgeKey::Inline(
        SecretValue::try_new("AGE-SECRET-KEY-SHARED-VALUE".to_owned()).unwrap(),
    );
    assert_eq!(
        *sops_merge.decrypt_keys_seen.lock().unwrap(),
        vec![expected_inline.clone(), expected_inline]
    );
}

#[test]
fn rekey_bundles_prevalidates_deduplicates_and_rejects_escaping_paths() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key_expected = gen_x25519_recipient();
    let key_stale = gen_x25519_recipient();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/good\\.sops\\.json$\n    age: {key_expected}\n"
        ),
    )
    .unwrap();
    fs::write(
        repo.join("secrets/good.sops.json"),
        format!(
            r#"{{"A":"ENC[mock]","sops":{{"mac":"ENC[mock]","age":[{{"recipient":"{key_stale}"}}]}}}}"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("secrets/unmatched.sops.json"),
        r#"{"A":"ENC[mock]","sops":{"mac":"ENC[mock]","age":[]}}"#,
    )
    .unwrap();

    let sops = MockSops::new(BTreeMap::new());
    let op = MockOp::fixed("unused");
    let keys = AgeKeyResolver::new(
        &op,
        AgeKeySources {
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );

    // Bundle 2 lacks a creation rule -> bundle 1 must NOT be mutated.
    let err = rekey_bundles(
        &sops,
        &keys,
        repo,
        &[
            PathBuf::from("secrets/good.sops.json"),
            PathBuf::from("secrets/unmatched.sops.json"),
        ],
    )
    .unwrap_err();
    assert!(matches!(err, SealError::NoMatchingCreationRule { .. }));
    assert!(sops.update_keys_calls.lock().unwrap().is_empty());

    // Escaping path is rejected before any mutation.
    let escape_err =
        rekey_bundles(&sops, &keys, repo, &[PathBuf::from("../outside.sops.json")]).unwrap_err();
    assert!(matches!(escape_err, SealError::PathOutsideRepo { .. }));

    // Duplicate explicit paths are deduplicated into a single rekey operation.
    let outcomes = rekey_bundles(
        &sops,
        &keys,
        repo,
        &[
            PathBuf::from("secrets/good.sops.json"),
            PathBuf::from("./secrets/good.sops.json"),
        ],
    )
    .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, RekeyStatus::Rekeyed);
    assert_eq!(sops.update_keys_calls.lock().unwrap().len(), 1);
}

#[test]
fn import_from_op_and_deliver_are_idempotent() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let recipient = gen_x25519_recipient();
    fs::create_dir_all(repo.join("secrets")).unwrap();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: {recipient}\n"
        ),
    )
    .unwrap();
    let bundle_rel = PathBuf::from("secrets/app.sops.json");
    fs::write(repo.join(&bundle_rel), r#"{"EXISTING":"ENC[mock]"}"#).unwrap();

    let mut initial = BTreeMap::new();
    let mut kv = BTreeMap::new();
    kv.insert("EXISTING".to_owned(), "same-val".to_owned());
    initial.insert("app.sops.json".to_owned(), kv);

    let sops = MockSops::new(initial);
    let op = MockOp::fixed("op-fetched-secret");
    let keys = AgeKeyResolver::new(
        &op,
        AgeKeySources {
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );

    let outcome = import_from_op(
        &sops,
        &op,
        &keys,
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
    let results = deliver_from_reader(&sops, &keys, repo, deliveries.as_bytes()).unwrap();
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
        deliver_from_reader(&sops, &keys, repo, dup_deliveries.as_bytes()),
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
        merge_local_bundles(
            &sops,
            &keys,
            Some(repo),
            &[repo.join(&bundle_rel), second_bundle]
        ),
        Err(SealError::DuplicateKeyAcrossSources { .. })
    ));
}

#[test]
fn keygen_to_op_stores_valid_x25519_keypair_and_never_leaks_private_key() {
    let op = MockOp::fixed("unused");
    let vault = OpItemSegment::parse("Ops (Prod)").unwrap();
    let title = OpItemSegment::parse("staging-sops-key").unwrap();
    let outcome = keygen_to_op(&op, &vault, &title).unwrap();

    assert_eq!(
        outcome.op_ref.as_str(),
        "op://vault123id/item456id/private key"
    );
    assert!(outcome.public_key.starts_with("age1"));

    let created = op.created.lock().unwrap();
    assert_eq!(created.len(), 1);
    let (stored_vault, stored_title, stored_pub, stored_priv) = &created[0];
    assert_eq!(stored_vault, "Ops (Prod)");
    assert_eq!(stored_title, "staging-sops-key");
    assert_eq!(stored_pub, &outcome.public_key);
    assert!(stored_priv.starts_with("AGE-SECRET-KEY-1"));

    // Verify wire compatibility with real `age-keygen -y` when installed.
    if let Ok(mut child) = Command::new("age-keygen")
        .arg("-y")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{stored_priv}\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            outcome.public_key
        );
    }

    // Ensure private key NEVER appears in Debug or serialized JSON output.
    let debug_text = format!("{outcome:?}");
    let json_text = serde_json::to_string(&outcome).unwrap();
    assert!(!debug_text.contains(stored_priv));
    assert!(!debug_text.contains("AGE-SECRET-KEY"));
    assert!(!json_text.contains(stored_priv));
    assert!(!json_text.contains("AGE-SECRET-KEY"));
}

#[test]
fn filter_secrets_enforces_allowlist_dedups_and_fails_on_missing_key() {
    let mut secrets = BTreeMap::new();
    secrets.insert(
        SecretName::parse("A").unwrap(),
        SecretValue::try_new("1".to_owned()).unwrap(),
    );
    secrets.insert(
        SecretName::parse("B").unwrap(),
        SecretValue::try_new("2".to_owned()).unwrap(),
    );
    secrets.insert(
        SecretName::parse("C").unwrap(),
        SecretValue::try_new("3".to_owned()).unwrap(),
    );

    // Duplicate entries in `--only` are safely deduplicated.
    let only = vec![
        SecretName::parse("A").unwrap(),
        SecretName::parse("C").unwrap(),
        SecretName::parse("A").unwrap(),
    ];
    let filtered = filter_secrets(secrets.clone(), &only, Path::new("app.sops.json")).unwrap();
    assert_eq!(filtered.len(), 2);
    assert_eq!(
        filtered
            .get(&SecretName::parse("A").unwrap())
            .unwrap()
            .expose(),
        "1"
    );
    assert_eq!(
        filtered
            .get(&SecretName::parse("C").unwrap())
            .unwrap()
            .expose(),
        "3"
    );
    assert!(!filtered.contains_key(&SecretName::parse("B").unwrap()));

    let missing = vec![
        SecretName::parse("A").unwrap(),
        SecretName::parse("MISSING").unwrap(),
    ];
    let err = filter_secrets(secrets, &missing, Path::new("app.sops.json")).unwrap_err();
    assert!(matches!(err, SealError::KeyNotFound { ref key, .. } if key == "MISSING"));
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

    let yaml_err = SopsConfig::parse(&format!("creation_rules: [unterminated {sentinel}"))
        .expect_err("malformed .sops.yaml must fail");
    match &yaml_err {
        SealError::Yaml { context, reason } => {
            assert!(context.contains(".sops.yaml"));
            assert!(reason.contains("invalid YAML"));
            assert!(!reason.contains(sentinel));
        }
        other => panic!("expected SealError::Yaml, got {other:?}"),
    }
    assert!(!yaml_err.to_string().contains(sentinel));

    let dir = TempDir::new().unwrap();
    let bad_policy = dir.path().join("policy.json");
    fs::write(&bad_policy, format!("{{\"secret\": \"{sentinel}\"")).unwrap();
    let json_err = BrokerPolicy::load(&bad_policy).expect_err("malformed policy.json must fail");
    match &json_err {
        SealError::Json { context, reason } => {
            assert!(context.contains("broker policy"));
            assert!(reason.contains("invalid JSON (line "));
            assert!(!reason.contains(sentinel));
        }
        other => panic!("expected SealError::Json, got {other:?}"),
    }
    assert!(!json_err.to_string().contains(sentinel));

    let bad_pattern = "[unclosed";
    let recipient = gen_x25519_recipient();
    let regex_err = SopsConfig::parse(&format!(
        "creation_rules:\n  - path_regex: \"{bad_pattern}\"\n    age: {recipient}\n"
    ))
    .expect_err("invalid path_regex must fail");
    match &regex_err {
        SealError::Regex { pattern, reason } => {
            assert_eq!(pattern, bad_pattern);
            assert_ne!(reason, "");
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

    let key_expected = gen_x25519_recipient();
    let key_shared = gen_x25519_recipient();
    let key_stale = gen_x25519_recipient();
    let key_unexpected = gen_x25519_recipient();

    fs::write(
        repo.join(".sops.yaml"),
        format!(
            r"creation_rules:
  - path_regex: ^secrets/zero\.sops\.json$
    age: ''
  - path_regex: ^secrets/drift\.sops\.json$
    age: {key_expected},{key_shared}
"
        ),
    )
    .unwrap();

    fs::write(
        repo.join("secrets/zero.sops.json"),
        format!(
            r#"{{
  "PATH": "ENC[AES256_GCM,data:mock]",
  "sops": {{
    "mac": "ENC[AES256_GCM,data:mac]",
    "age": [{{ "recipient": "{key_unexpected}" }}]
  }}
}}"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("secrets/drift.sops.json"),
        format!(
            r#"{{
  "GOOD_KEY": "ENC[AES256_GCM,data:mock]",
  "sops": {{
    "mac": "ENC[AES256_GCM,data:mac]",
    "age": [
      {{ "recipient": "{key_shared}" }},
      {{ "recipient": "{key_stale}" }}
    ]
  }}
}}"#
        ),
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
            .any(|e| e.contains(&format!("missing: [{key_expected}]"))
                && e.contains(&format!("unexpected: [{key_stale}]")))
    );
}

#[test]
fn verify_enforces_seal_toml_parity_groups_on_repo_wide_runs() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key_shared = gen_x25519_recipient();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/(staging|prod)\\.sops\\.json$\n    age: {key_shared}\n"
        ),
    )
    .unwrap();
    fs::write(
        repo.join(".seal.toml"),
        "parity = [\n  [\"secrets/staging.sops.json\", \"secrets/prod.sops.json\"],\n]\n",
    )
    .unwrap();
    fs::write(
        repo.join("secrets/staging.sops.json"),
        format!(
            r#"{{
  "SHARED_KEY": "ENC[AES256_GCM,data:mock]",
  "STAGING_ONLY": "ENC[AES256_GCM,data:mock]",
  "sops": {{
    "mac": "ENC[AES256_GCM,data:mac]",
    "age": [{{ "recipient": "{key_shared}" }}]
  }}
}}"#
        ),
    )
    .unwrap();
    fs::write(
        repo.join("secrets/prod.sops.json"),
        format!(
            r#"{{
  "SHARED_KEY": "ENC[AES256_GCM,data:mock]",
  "sops": {{
    "mac": "ENC[AES256_GCM,data:mac]",
    "age": [{{ "recipient": "{key_shared}" }}]
  }}
}}"#
        ),
    )
    .unwrap();

    let report = verify_bundles(repo, &[]).unwrap();
    assert!(!report.ok);
    assert_eq!(report.checked, 2);
    assert_eq!(report.failed, 0);
    assert_eq!(report.parity.len(), 1);
    assert!(!report.parity[0].ok);
    assert!(
        report.parity[0]
            .errors
            .iter()
            .any(|e| e.contains("secrets/prod.sops.json") && e.contains("STAGING_ONLY"))
    );

    // Explicit path verification skips repo-wide parity groups.
    let single = verify_bundles(repo, &[PathBuf::from("secrets/prod.sops.json")]).unwrap();
    assert!(single.ok);
    assert_eq!(single.parity, Vec::new());
}

#[test]
fn inspect_keys_does_not_fall_through_to_policy_for_missing_file_paths() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let missing_policy = dir.path().join("no-policy.json");

    let err = inspect_keys("secrets/missing.sops.json", repo, &missing_policy).unwrap_err();
    assert!(matches!(err, SealError::BundleNotFound { .. }));
}

#[test]
fn doctor_reports_key_source_seal_config_and_op_service_account_status() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let sops = MockSops::new(BTreeMap::new());
    let op = MockOp::fixed("v");
    let missing_policy = dir.path().join("missing-policy.json");

    let default_env = DoctorEnv::default();
    let report = doctor_with_age_probe(&sops, &op, repo, &missing_policy, &default_env, || {
        Some("v1.4.0".to_owned())
    });
    assert!(report.ok);
    assert_eq!(report.age_key_source, "unconfigured");
    assert!(!report.user_config.present);
    assert!(report.user_config.ok);
    assert!(!report.op_service_account_token_set);
    assert!(!report.seal_config.present);
    assert!(report.seal_config.ok);
    assert!(!report.sops_config.ok);
    assert!(report.sops_config.error.is_some());
    assert!(!report.broker_policy.ok);
    assert!(report.broker_policy.error.is_some());

    // Default SOPS key file detection (Tier 4).
    let default_key_env = DoctorEnv {
        default_sops_key_file_exists: true,
        ..DoctorEnv::default()
    };
    let report_default_key =
        doctor_with_age_probe(&sops, &op, repo, &missing_policy, &default_key_env, || {
            Some("v1.4.0".to_owned())
        });
    assert_eq!(report_default_key.age_key_source, "default-key-file");

    // Valid user config (Tier 3) beats Tier 4 ambient env.
    let user_cfg_path = dir.path().join("seal-user/config.toml");
    UserConfig::Op { op_ref: None }
        .write_atomic(&user_cfg_path, false)
        .unwrap();
    let user_cfg_env = DoctorEnv {
        user_config_path: Some(user_cfg_path.clone()),
        ambient_sops_key: AmbientSopsKeyEnv::File,
        ..DoctorEnv::default()
    };
    let report_user_cfg =
        doctor_with_age_probe(&sops, &op, repo, &missing_policy, &user_cfg_env, || {
            Some("v1.4.0".to_owned())
        });
    assert!(report_user_cfg.user_config.present);
    assert!(report_user_cfg.user_config.ok);
    assert_eq!(report_user_cfg.user_config.mode, Some(UserConfigMode::Op));
    assert_eq!(report_user_cfg.age_key_source, "user-config:op");

    fs::write(
        repo.join(".seal.toml"),
        r#"
parity = [["secrets/a.sops.json", "secrets/b.sops.json"]]
[[keys]]
path_regex = "^secrets/.*$"
op_ref = "op://vault/item/private key"
"#,
    )
    .unwrap();
    let sa_env = DoctorEnv {
        explicit_flag: ExplicitAgeKeyFlag::None,
        ambient_sops_key: AmbientSopsKeyEnv::File,
        default_sops_key_file_exists: false,
        user_config_path: Some(user_cfg_path.clone()),
        op_service_account_token_set: true,
    };
    let report_toml = doctor_with_age_probe(&sops, &op, repo, &missing_policy, &sa_env, || {
        Some("v1.4.0".to_owned())
    });
    assert_eq!(report_toml.age_key_source, ".seal.toml");
    assert!(report_toml.op_service_account_token_set);
    assert!(report_toml.seal_config.present);
    assert!(report_toml.seal_config.ok);
    assert_eq!(report_toml.seal_config.key_rules, 1);
    assert_eq!(report_toml.seal_config.parity_groups, 1);

    let op_ref_env = DoctorEnv {
        explicit_flag: ExplicitAgeKeyFlag::OpRef,
        ..DoctorEnv::default()
    };
    let report_op_ref =
        doctor_with_age_probe(&sops, &op, repo, &missing_policy, &op_ref_env, || None);
    assert_eq!(report_op_ref.age_key_source, "--age-key-op-ref");

    fs::write(repo.join(".seal.toml"), "keys = [broken").unwrap();
    fs::write(&user_cfg_path, "mode = \"broken\"\n").unwrap();
    let cmd_env = DoctorEnv {
        ambient_sops_key: AmbientSopsKeyEnv::Cmd,
        user_config_path: Some(user_cfg_path),
        ..DoctorEnv::default()
    };
    let report_bad_toml =
        doctor_with_age_probe(&sops, &op, repo, &missing_policy, &cmd_env, || None);
    assert!(report_bad_toml.seal_config.present);
    assert!(!report_bad_toml.seal_config.ok);
    assert!(report_bad_toml.seal_config.error.is_some());
    assert!(report_bad_toml.user_config.present);
    assert!(!report_bad_toml.user_config.ok);
    assert!(report_bad_toml.user_config.error.is_some());
    assert_eq!(report_bad_toml.age_key_source, "env:SOPS_AGE_KEY_CMD");

    let _ = list_bundles(&dir.path().join("does-not-exist")).unwrap_err();
}

#[test]
fn existing_bundle_set_and_import_fail_fast_before_op_read_and_decrypt_once() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    let recipient = gen_x25519_recipient();
    fs::create_dir_all(repo.join("secrets")).unwrap();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: {recipient}\n"
        ),
    )
    .unwrap();
    let existing_rel = PathBuf::from("secrets/existing.sops.json");
    fs::write(repo.join(&existing_rel), r#"{"EXISTING":"ENC[mock]"}"#).unwrap();

    // 1. Failing decrypt on an existing bundle fails BEFORE calling op.read_secret in import_from_op.
    let failing_sops = MockSops::failing_decrypt("failed to load age identities");
    let op_fail = MockOp::fixed("should-never-be-read");
    let keys_ambient = AgeKeyResolver::new(
        &op_fail,
        AgeKeySources {
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );
    let err = import_from_op(
        &failing_sops,
        &op_fail,
        &keys_ambient,
        repo,
        &existing_rel,
        &SecretName::parse("NEW_KEY").unwrap(),
        &OpReference::parse("op://Vault/Item/cred").unwrap(),
    )
    .unwrap_err();
    assert!(matches!(err, SealError::ExternalCommandFailed { .. }));
    assert_eq!(
        op_fail.reads(),
        0,
        "op.read_secret must not be called when existing bundle decryption fails"
    );
    assert_eq!(failing_sops.decrypt_keys_seen.lock().unwrap().len(), 1);

    // 2. Brand-new bundle requires ZERO private key and never fails with NotInitialized or calls decrypt_map/op.
    let op_new = MockOp::fixed("should-not-resolve-age-key");
    let keys_uninit = AgeKeyResolver::new(&op_new, AgeKeySources::default());
    let new_rel = PathBuf::from("secrets/brand-new.sops.json");
    let prepared_new = prepare_set_target(&failing_sops, &keys_uninit, repo, &new_rel).unwrap();
    assert_eq!(prepared_new.state(), SetTargetState::New);
    assert_eq!(failing_sops.decrypt_keys_seen.lock().unwrap().len(), 1);
    assert_eq!(op_new.reads(), 0);
    let created = set_secret_prepared(
        &failing_sops,
        prepared_new,
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("fresh-secret".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(created.status, WriteStatus::Created);
    assert_eq!(failing_sops.decrypt_keys_seen.lock().unwrap().len(), 1);
    assert_eq!(op_new.reads(), 0);

    // 3. Existing bundle decrypts ONCE during prepare_set_target and is NOT decrypted again in set_secret_prepared.
    let initial = BTreeMap::from([(
        "existing.sops.json".to_owned(),
        BTreeMap::from([("EXISTING".to_owned(), "same-val".to_owned())]),
    )]);
    let sops_ok = MockSops::new(initial);
    let keys_ok = AgeKeyResolver::new(
        &op_new,
        AgeKeySources {
            ambient: AmbientKeyAvailability::Available,
            ..AgeKeySources::default()
        },
    );

    let prepared_same = prepare_set_target(&sops_ok, &keys_ok, repo, &existing_rel).unwrap();
    assert_eq!(prepared_same.state(), SetTargetState::Existing);
    assert_eq!(sops_ok.decrypt_keys_seen.lock().unwrap().len(), 1);
    assert!(!format!("{prepared_same:?}").contains("same-val"));

    let unchanged = set_secret_prepared(
        &sops_ok,
        prepared_same,
        &SecretName::parse("EXISTING").unwrap(),
        &SecretValue::try_new("same-val".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(unchanged.status, WriteStatus::Unchanged);
    assert_eq!(sops_ok.decrypt_keys_seen.lock().unwrap().len(), 1);
    assert!(sops_ok.set_calls.lock().unwrap().is_empty());

    let prepared_change = prepare_set_target(&sops_ok, &keys_ok, repo, &existing_rel).unwrap();
    assert_eq!(sops_ok.decrypt_keys_seen.lock().unwrap().len(), 2);
    let written = set_secret_prepared(
        &sops_ok,
        prepared_change,
        &SecretName::parse("EXISTING").unwrap(),
        &SecretValue::try_new("rotated-val".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(written.status, WriteStatus::Written);
    assert_eq!(sops_ok.decrypt_keys_seen.lock().unwrap().len(), 2);
    assert_eq!(sops_ok.set_calls.lock().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn user_config_atomic_write_enforces_permissions_force_and_symlink_safety() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TempDir::new().unwrap();
    let cfg_dir = dir.path().join("private-seal");
    let cfg_path = cfg_dir.join("config.toml");

    let cfg = UserConfig::Op {
        op_ref: Some(OpReference::parse("op://Platform/age-key/private key").unwrap()),
    };
    cfg.write_atomic(&cfg_path, false).unwrap();

    let dir_mode = fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
    let file_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "user config parent dir must be 0700");
    assert_eq!(file_mode, 0o600, "user config file must be 0600");

    // Refuses overwrite without force.
    let err = UserConfig::Ambient
        .write_atomic(&cfg_path, false)
        .unwrap_err();
    assert!(matches!(err, SealError::ConfigAlreadyExists { .. }));

    // Overwrites cleanly with force.
    UserConfig::Ambient.write_atomic(&cfg_path, true).unwrap();
    assert_eq!(
        UserConfig::load_optional(&cfg_path).unwrap(),
        Some(UserConfig::Ambient)
    );

    // Rejects symlink even with force.
    let link_path = dir.path().join("symlink.toml");
    symlink(&cfg_path, &link_path).unwrap();
    assert!(matches!(
        UserConfig::Ambient.write_atomic(&link_path, true),
        Err(SealError::SymlinkDisallowed { .. })
    ));
    assert!(matches!(
        UserConfig::load_optional(&link_path),
        Err(SealError::SymlinkDisallowed { .. })
    ));

    // Pre-existing parent directory permissions are never modified, while file stays 0600.
    let existing_dir = dir.path().join("existing-shared");
    fs::create_dir(&existing_dir).unwrap();
    fs::set_permissions(&existing_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let existing_cfg = existing_dir.join("custom.toml");
    UserConfig::Ambient
        .write_atomic(&existing_cfg, false)
        .unwrap();
    assert_eq!(
        fs::metadata(&existing_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "pre-existing parent directory permissions must not be mutated"
    );
    assert_eq!(
        fs::metadata(&existing_cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Symlinked parent directory is rejected.
    let link_dir = dir.path().join("link-dir");
    symlink(&existing_dir, &link_dir).unwrap();
    assert!(matches!(
        UserConfig::Ambient.write_atomic(&link_dir.join("config.toml"), false),
        Err(SealError::SymlinkDisallowed { .. })
    ));
}

#[test]
fn rekey_and_deliver_pre_resolve_keys_before_mutating_any_bundle() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("secrets")).unwrap();

    let key_expected = gen_x25519_recipient();
    let key_stale = gen_x25519_recipient();
    fs::write(
        repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: {key_expected}\n"
        ),
    )
    .unwrap();
    let drifted = format!(
        r#"{{"K":"ENC[AES256_GCM,data:mock]","sops":{{"mac":"ENC[mock]","age":[{{"recipient":"{key_stale}"}}]}}}}"#
    );
    fs::write(repo.join("secrets/a.sops.json"), &drifted).unwrap();
    fs::write(repo.join("secrets/b.sops.json"), &drifted).unwrap();

    // Only `secrets/a.sops.json` matches `.seal.toml`; `secrets/b.sops.json` is unconfigured.
    let seal_cfg = SealConfig::parse(
        "[[keys]]\npath_regex = \"^secrets/a\\\\.sops\\\\.json$\"\nop_ref = \"op://vault/a/private key\"\n",
    )
    .unwrap();
    let op = MockOp::fixed("AGE-SECRET-KEY-MOCK-A");
    let keys = AgeKeyResolver::new(
        &op,
        AgeKeySources {
            seal_config: Some(seal_cfg),
            ..AgeKeySources::default()
        },
    );

    let sops_rekey = MockSops::new(BTreeMap::new());
    let rekey_err = rekey_bundles(&sops_rekey, &keys, repo, &[]).unwrap_err();
    assert!(matches!(rekey_err, SealError::NotInitialized));
    assert!(
        sops_rekey.update_keys_calls.lock().unwrap().is_empty(),
        "rekey must not mutate bundle A before bundle B fails key resolution"
    );

    let sops_deliver = MockSops::new(BTreeMap::new());
    let deliveries = r#"{
      "secrets/a.sops.json": { "K": "new-a" },
      "secrets/b.sops.json": { "K": "new-b" }
    }"#;
    let deliver_err =
        deliver_from_reader(&sops_deliver, &keys, repo, deliveries.as_bytes()).unwrap_err();
    assert!(matches!(deliver_err, SealError::NotInitialized));
    assert!(
        sops_deliver.set_calls.lock().unwrap().is_empty(),
        "deliver must not mutate bundle A before bundle B fails key resolution"
    );
    assert!(
        sops_deliver.decrypt_keys_seen.lock().unwrap().is_empty(),
        "deliver must not decrypt bundle A before bundle B fails key resolution"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_repo_root_works_while_in_repo_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_repo = dir.path().join("real-repo");
    let recipient = gen_x25519_recipient();
    fs::create_dir_all(real_repo.join("secrets")).unwrap();
    fs::write(
        real_repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/.*\\.sops\\.json$\n    age: {recipient}\n"
        ),
    )
    .unwrap();

    let link_repo = dir.path().join("link-repo");
    symlink(&real_repo, &link_repo).unwrap();

    let sops = MockSops::new(BTreeMap::new());
    let op = MockOp::fixed("unused");
    let keys = AgeKeyResolver::new(&op, AgeKeySources::default());

    let created = set_secret(
        &sops,
        &keys,
        &link_repo,
        Path::new("secrets/new.sops.json"),
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(created.status, WriteStatus::Created);
    assert!(real_repo.join("secrets/new.sops.json").is_file());

    let outside = dir.path().join("outside-target.sops.json");
    let dangling_link = real_repo.join("secrets/evil.sops.json");
    symlink(&outside, &dangling_link).unwrap();

    let err = set_secret(
        &sops,
        &keys,
        &link_repo,
        Path::new("secrets/evil.sops.json"),
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap_err();
    assert!(matches!(err, SealError::SymlinkDisallowed { .. }));
    assert!(!outside.exists());

    fs::write(&outside, r#"{"API_KEY":"ENC[mock]"}"#).unwrap();
    let unset_err = unset_secret(
        &sops,
        &keys,
        &link_repo,
        Path::new("secrets/evil.sops.json"),
        &SecretName::parse("API_KEY").unwrap(),
        UnsetMode::IfExists,
    )
    .unwrap_err();
    assert!(matches!(unset_err, SealError::SymlinkDisallowed { .. }));

    // Rekey rejects symlinked bundle inside repo as well.
    let rekey_err = rekey_bundles(
        &sops,
        &keys,
        &link_repo,
        &[PathBuf::from("secrets/evil.sops.json")],
    )
    .unwrap_err();
    assert!(matches!(rekey_err, SealError::SymlinkDisallowed { .. }));

    let abs_new = link_repo.join("secrets/new-sub/app.sops.json");
    let created_abs = set_secret(
        &sops,
        &keys,
        &link_repo,
        &abs_new,
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap();
    assert_eq!(created_abs.status, WriteStatus::Created);
    assert!(real_repo.join("secrets/new-sub/app.sops.json").is_file());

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
        &keys,
        &real_repo,
        &alias_abs,
        &SecretName::parse("API_KEY").unwrap(),
        &SecretValue::try_new("val".to_owned()).unwrap(),
    )
    .unwrap_err();
    assert!(matches!(alias_err, SealError::SymlinkDisallowed { .. }));
}

struct E2eFixture {
    dir: TempDir,
    repo: PathBuf,
    key_file: PathBuf,
    public_key: String,
    secret_key: String,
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
        let secret_key = key_contents
            .lines()
            .find(|line| line.starts_with("AGE-SECRET-KEY-"))
            .expect("age-keygen writes AGE-SECRET-KEY line")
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
            dir,
            repo,
            key_file,
            public_key,
            secret_key,
            policy_path,
        })
    }

    #[cfg(unix)]
    fn write_mock_op(&self) -> (PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let mock_op = self.dir.path().join("mock-op");
        let argv_log = self.dir.path().join("op-argv.log");
        let stdin_log = self.dir.path().join("op-stdin.json");
        let script = format!(
            r#"#!/bin/sh
set -eu
if [ "$1" = "--version" ]; then
  printf '2.30.0\n'
  exit 0
fi
if [ "$1" = "read" ]; then
  printf '%s' '{secret_key}'
  exit 0
fi
if [ "$1" = "item" ] && [ "$2" = "create" ]; then
  printf '%s\n' "$@" > '{argv_log}'
  cat > '{stdin_log}'
  printf '{{"id":"item789abc","vault":{{"id":"vault456def","name":"Platform"}},"fields":[{{"id":"private_key","type":"CONCEALED","label":"private key","value":"%s"}}]}}' '{secret_key}'
  exit 0
fi
exit 1
"#,
            secret_key = self.secret_key,
            argv_log = argv_log.display(),
            stdin_log = stdin_log.display(),
        );
        fs::write(&mock_op, script).expect("write mock op script");
        let mut perms = fs::metadata(&mock_op)
            .expect("stat mock op script")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_op, perms).expect("chmod mock op script");
        (mock_op, argv_log, stdin_log)
    }

    fn run_seal_with_env(
        &self,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        with_key: bool,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_seal"));
        let isolated_user_config = self.dir.path().join("isolated-user-config.toml");
        cmd.env("SEAL_CONFIG", &isolated_user_config);
        cmd.args(["--repo", self.repo.to_str().expect("utf8 repo path")]);
        if with_key {
            cmd.args([
                "--age-key-file",
                self.key_file.to_str().expect("utf8 key path"),
            ]);
        } else {
            cmd.env_remove("SOPS_AGE_KEY_FILE");
            cmd.env_remove("SOPS_AGE_KEY");
            cmd.env_remove("SOPS_AGE_KEY_CMD");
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

    let list_out = fx.run_seal(&["--json", "list", "--bundles"], None, false);
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json[0]["path"], "secrets/profiles/demo.sops.json");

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

    let deliver_json = format!(
        r#"{{"secrets/profiles/demo.sops.json":{{"API_TOKEN":"{secret_one}","SECOND_KEY":"{secret_two}"}}}}"#
    );
    let deliver_out = fx.run_seal(&["deliver"], Some(deliver_json.as_bytes()), true);
    assert!(deliver_out.status.success());
    let deliver_stdout = String::from_utf8_lossy(&deliver_out.stdout);
    assert!(deliver_stdout.contains("API_TOKEN: unchanged"));
    assert!(deliver_stdout.contains("SECOND_KEY: written"));
    assert!(!deliver_stdout.contains(secret_two));

    assert!(fx.run_seal(&["verify"], None, false).status.success());
}

#[test]
fn end_to_end_yaml_bundle_lifecycle() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "ephemeral-yaml-secret-one";
    let secret_two = "ephemeral-yaml-secret-two";

    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/app.sops.yaml",
                "DB_PASSWORD",
                "--stdin",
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
                "secrets/profiles/app.sops.yaml",
                "API_KEY",
                "--stdin",
            ],
            Some(secret_two.as_bytes()),
            true,
        )
        .status
        .success()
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
    assert!(run_out.status.success());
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
fn end_to_end_run_strips_reserved_and_op_env_and_rejects_conflicts() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "ephemeral-run-secret-111";
    let secret_two = "ephemeral-run-secret-222";

    for (k, v) in [("API_TOKEN", secret_one), ("SECOND_KEY", secret_two)] {
        assert!(
            fx.run_seal(
                &["set", "secrets/profiles/demo.sops.json", k, "--stdin"],
                Some(v.as_bytes()),
                true,
            )
            .status
            .success()
        );
    }

    assert!(
        !fx.run_seal(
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
        )
        .status
        .success()
    );
    assert!(
        !fx.run_seal(
            &["run", "demo", "--only", "API_TOKEN", "--", "/usr/bin/env"],
            None,
            true,
        )
        .status
        .success()
    );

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
            ("OP_SERVICE_ACCOUNT_TOKEN", "ops_must_strip"),
            ("OP_CONNECT_TOKEN", "connect_must_strip"),
            ("OP_SESSION_my", "session_must_strip"),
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
    for stripped in [
        "SOPS_AGE_KEY_FILE=",
        "SOPS_TEST_LEAK=",
        "AGE_TEST_LEAK=",
        "INFISICAL_TOKEN=",
        "SEAL_AGE_KEY_FILE=",
        "OP_SERVICE_ACCOUNT_TOKEN=",
        "OP_CONNECT_TOKEN=",
        "OP_SESSION_my=",
    ] {
        assert!(
            !env_stdout.contains(stripped),
            "expected {stripped} to be stripped from child env"
        );
    }
}

#[test]
fn end_to_end_run_only_enforces_allowlist_and_multi_bundle_diagnostics() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    for (path, k, v) in [
        ("secrets/profiles/demo.sops.json", "API_TOKEN", "only-111"),
        ("secrets/profiles/demo.sops.json", "SECOND_KEY", "only-222"),
        ("secrets/profiles/extra.sops.json", "THIRD_KEY", "only-333"),
    ] {
        assert!(
            fx.run_seal(&["set", path, k, "--stdin"], Some(v.as_bytes()), true)
                .status
                .success()
        );
    }

    let only_out = fx.run_seal(
        &[
            "run",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--bundle",
            "secrets/profiles/extra.sops.json",
            "--only",
            "API_TOKEN,THIRD_KEY,API_TOKEN",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(
        only_out.status.success(),
        "{}",
        String::from_utf8_lossy(&only_out.stderr)
    );
    let only_stdout = String::from_utf8_lossy(&only_out.stdout);
    assert!(only_stdout.contains("API_TOKEN=only-111"));
    assert!(only_stdout.contains("THIRD_KEY=only-333"));
    assert!(!only_stdout.contains("SECOND_KEY="));

    // Missing `--only` key across multiple bundles names both bundles, not just the first.
    let missing_only = fx.run_seal(
        &[
            "run",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--bundle",
            "secrets/profiles/extra.sops.json",
            "--only",
            "API_TOKEN,NO_SUCH_KEY",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(!missing_only.status.success());
    let stderr = String::from_utf8_lossy(&missing_only.stderr);
    assert!(stderr.contains("NO_SUCH_KEY"));
    assert!(stderr.contains("demo.sops.json"));
    assert!(stderr.contains("extra.sops.json"));
}

#[test]
fn end_to_end_diff_with_profiles_and_verify_parity() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };

    for (path, key, val) in [
        ("secrets/profiles/demo.sops.json", "SHARED_KEY", "demo-val"),
        ("secrets/profiles/demo.sops.json", "DEMO_EXTRA", "demo-only"),
        ("secrets/profiles/prod.sops.json", "SHARED_KEY", "prod-val"),
    ] {
        assert!(
            fx.run_seal(&["set", path, key, "--stdin"], Some(val.as_bytes()), true)
                .status
                .success()
        );
    }

    // `seal diff` resolves broker profile name on left + bundle path on right without any age key.
    let diff_out = fx.run_seal(
        &[
            "--policy",
            fx.policy_path.to_str().unwrap(),
            "--json",
            "diff",
            "demo",
            "secrets/profiles/prod.sops.json",
        ],
        None,
        false,
    );
    assert!(!diff_out.status.success());
    let diff_json: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_json["in_sync"], false);
    assert_eq!(diff_json["only_in_left"], serde_json::json!(["DEMO_EXTRA"]));
    assert_eq!(diff_json["only_in_right"], serde_json::json!([]));
    assert!(!String::from_utf8_lossy(&diff_out.stdout).contains("demo-only"));

    assert!(
        diff_keys(
            "demo",
            "secrets/profiles/demo.sops.json",
            &fx.repo,
            &fx.policy_path
        )
        .unwrap()
        .in_sync
    );

    fs::write(
        fx.repo.join(".seal.toml"),
        "parity = [\n  [\"secrets/profiles/demo.sops.json\", \"secrets/profiles/prod.sops.json\"],\n]\n",
    )
    .unwrap();
    let verify_drift = fx.run_seal(&["--json", "verify"], None, false);
    assert!(!verify_drift.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_drift.stdout).unwrap();
    assert_eq!(verify_json["ok"], false);
    assert_eq!(verify_json["parity"][0]["ok"], false);

    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/prod.sops.json",
                "DEMO_EXTRA",
                "--stdin",
            ],
            Some(b"prod-matching-val"),
            true,
        )
        .status
        .success()
    );
    assert!(
        fx.run_seal(
            &[
                "--policy",
                fx.policy_path.to_str().unwrap(),
                "diff",
                "demo",
                "secrets/profiles/prod.sops.json",
            ],
            None,
            false,
        )
        .status
        .success()
    );
    assert!(fx.run_seal(&["verify"], None, false).status.success());
}

#[test]
fn end_to_end_rekey_with_yaml_anchors_is_idempotent() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };

    for path in [
        "secrets/profiles/staging.sops.json",
        "secrets/profiles/prod.sops.json",
    ] {
        assert!(
            fx.run_seal(&["set", path, "SHARED_KEY", "--stdin"], Some(b"val"), true)
                .status
                .success()
        );
    }

    let second_pub = gen_x25519_recipient();
    fs::write(
        fx.repo.join(".sops.yaml"),
        format!(
            r"keys:
  - &primary {primary}
  - &secondary {second_pub}
creation_rules:
  - path_regex: ^secrets/profiles/staging\.sops\.json$
    key_groups:
      - age:
          - *primary
          - *secondary
  - path_regex: ^secrets/profiles/prod\.sops\.json$
    key_groups:
      - age:
          - *primary
",
            primary = fx.public_key
        ),
    )
    .unwrap();

    let prod_bytes_before = fs::read(fx.repo.join("secrets/profiles/prod.sops.json")).unwrap();
    let rekey_out = fx.run_seal(&["--json", "rekey"], None, true);
    assert!(
        rekey_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rekey_out.stderr)
    );
    let rekey_json: serde_json::Value = serde_json::from_slice(&rekey_out.stdout).unwrap();
    let entries = rekey_json.as_array().unwrap();
    let prod_entry = entries
        .iter()
        .find(|e| e["bundle"] == "secrets/profiles/prod.sops.json")
        .unwrap();
    let staging_entry = entries
        .iter()
        .find(|e| e["bundle"] == "secrets/profiles/staging.sops.json")
        .unwrap();
    assert_eq!(prod_entry["status"], "unchanged");
    assert_eq!(staging_entry["status"], "rekeyed");
    assert_eq!(staging_entry["recipient_count"], 2);
    assert_eq!(
        prod_bytes_before,
        fs::read(fx.repo.join("secrets/profiles/prod.sops.json")).unwrap()
    );

    assert!(fx.run_seal(&["verify"], None, false).status.success());

    let staging_bytes_after = fs::read(fx.repo.join("secrets/profiles/staging.sops.json")).unwrap();
    let rekey_again = fx.run_seal(&["--json", "rekey"], None, true);
    assert!(rekey_again.status.success());
    let again_json: serde_json::Value = serde_json::from_slice(&rekey_again.stdout).unwrap();
    assert!(
        again_json
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["status"] == "unchanged")
    );
    assert_eq!(
        staging_bytes_after,
        fs::read(fx.repo.join("secrets/profiles/staging.sops.json")).unwrap()
    );
}

#[cfg(unix)]
#[test]
fn end_to_end_op_age_key_loading_and_check() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };

    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "API_TOKEN",
                "--stdin",
            ],
            Some(b"op-loaded-secret-val"),
            true,
        )
        .status
        .success()
    );

    let (mock_op, _, _) = fx.write_mock_op();

    // 1. `--age-key-op-ref` decrypts via SOPS_AGE_KEY and overrides broken FILE/CMD/SSH env vars.
    let run_op_ref = fx.run_seal_with_env(
        &[
            "--op-bin",
            mock_op.to_str().unwrap(),
            "--age-key-op-ref",
            "op://Platform/demo-age-key/private key",
            "run",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--",
            "/usr/bin/env",
        ],
        None,
        false,
        &[
            ("SOPS_AGE_KEY_FILE", "/nonexistent/broken.key"),
            ("SOPS_AGE_KEY_CMD", "/bin/false"),
            ("SOPS_AGE_SSH_PRIVATE_KEY_CMD", "/bin/false"),
        ],
    );
    assert!(
        run_op_ref.status.success(),
        "{}",
        String::from_utf8_lossy(&run_op_ref.stderr)
    );
    assert!(String::from_utf8_lossy(&run_op_ref.stdout).contains("API_TOKEN=op-loaded-secret-val"));

    // 2. `.seal.toml` `[[keys]]` rule + `seal --json check` without leaking token.
    fs::write(
        fx.repo.join(".seal.toml"),
        "[[keys]]\npath_regex = \"^secrets/profiles/demo\\\\.sops\\\\.json$\"\nop_ref = \"op://Platform/demo-age-key/private key\"\n",
    )
    .unwrap();
    let check_out = fx.run_seal_with_env(
        &["--op-bin", mock_op.to_str().unwrap(), "--json", "check"],
        None,
        false,
        &[("OP_SERVICE_ACCOUNT_TOKEN", "ops_dummy_token_never_printed")],
    );
    assert!(check_out.status.success());
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(!check_stdout.contains("ops_dummy_token_never_printed"));
    let check_json: serde_json::Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["age_key_source"], ".seal.toml");
    assert_eq!(check_json["op_service_account_token_set"], true);
    assert_eq!(check_json["seal_config"]["present"], true);
    assert_eq!(check_json["seal_config"]["ok"], true);
    assert_eq!(check_json["seal_config"]["key_rules"], 1);
}

#[cfg(unix)]
#[test]
fn end_to_end_relative_repo_matches_seal_toml_and_blocks_cwd_spoof() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };

    assert!(
        fx.run_seal(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "API_TOKEN",
                "--stdin",
            ],
            Some(b"rel-repo-secret-val"),
            true,
        )
        .status
        .success()
    );
    let (mock_op, _, _) = fx.write_mock_op();
    fs::write(
        fx.repo.join(".seal.toml"),
        r#"
[[keys]]
path_regex = "^secrets/profiles/demo\\.sops\\.json$"
op_ref = "op://Platform/demo-age-key/private key"

[[keys]]
path_regex = "^outside\\.sops\\.json$"
op_ref = "op://Platform/demo-age-key/private key"
"#,
    )
    .unwrap();

    let run_with_op = |cwd: &Path, repo_arg: &str, bundle_arg: &str| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .current_dir(cwd)
            .env_remove("SOPS_AGE_KEY_FILE")
            .env_remove("SOPS_AGE_KEY")
            .env("SOPS_AGE_KEY_CMD", "/bin/false")
            .args([
                "--repo",
                repo_arg,
                "--op-bin",
                mock_op.to_str().unwrap(),
                "run",
                "--bundle",
                bundle_arg,
                "--",
                "/usr/bin/env",
            ])
            .output()
            .unwrap()
    };

    // 1. Relative `--repo repo` matches `.seal.toml`.
    let run_rel_repo = run_with_op(fx.dir.path(), "repo", "secrets/profiles/demo.sops.json");
    assert!(
        run_rel_repo.status.success(),
        "{}",
        String::from_utf8_lossy(&run_rel_repo.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run_rel_repo.stdout).contains("API_TOKEN=rel-repo-secret-val")
    );

    // 2. Subdir invocation `--repo ../.. --bundle demo.sops.json` matches `.seal.toml`.
    let run_from_subdir = run_with_op(&fx.repo.join("secrets/profiles"), "../..", "demo.sops.json");
    assert!(
        run_from_subdir.status.success(),
        "{}",
        String::from_utf8_lossy(&run_from_subdir.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run_from_subdir.stdout).contains("API_TOKEN=rel-repo-secret-val")
    );

    // 3. CWD-relative out-of-repo file `outside.sops.json` CANNOT spoof repo's `.seal.toml` rule!
    let outside_dir = TempDir::new().unwrap();
    fs::copy(
        fx.repo.join("secrets/profiles/demo.sops.json"),
        outside_dir.path().join("outside.sops.json"),
    )
    .unwrap();
    let spoof_attempt = run_with_op(
        outside_dir.path(),
        fx.repo.to_str().unwrap(),
        "outside.sops.json",
    );
    assert!(
        !spoof_attempt.status.success(),
        "CWD-relative out-of-repo bundle must not spoof repo .seal.toml key"
    );
}

#[cfg(unix)]
#[test]
fn end_to_end_keygen_cli_returns_canonical_id_ref_and_never_prints_private_key() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let (mock_op, argv_log, stdin_log) = fx.write_mock_op();

    let keygen_out = fx.run_seal(
        &[
            "--op-bin",
            mock_op.to_str().unwrap(),
            "--json",
            "keygen",
            "--op-vault",
            "Ops (Prod)",
            "--op-title",
            "new-sops-key",
        ],
        None,
        false,
    );
    assert!(
        keygen_out.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let keygen_stdout = String::from_utf8_lossy(&keygen_out.stdout);
    let keygen_stderr = String::from_utf8_lossy(&keygen_out.stderr);
    assert!(!keygen_stdout.contains("AGE-SECRET-KEY"));
    assert!(!keygen_stderr.contains("AGE-SECRET-KEY"));

    let keygen_json: serde_json::Value = serde_json::from_slice(&keygen_out.stdout).unwrap();
    let returned_pub = keygen_json["public_key"].as_str().unwrap();
    assert!(returned_pub.starts_with("age1"));
    assert_eq!(
        keygen_json["op_ref"],
        "op://vault456def/item789abc/private key"
    );

    let recorded_argv = fs::read_to_string(&argv_log).unwrap();
    assert!(!recorded_argv.contains("AGE-SECRET-KEY"));
    assert!(recorded_argv.contains("--vault\nOps (Prod)\n"));

    let recorded_stdin: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&stdin_log).unwrap()).unwrap();
    assert_eq!(recorded_stdin["title"], "new-sops-key");
    assert_eq!(recorded_stdin["category"], "SECURE_NOTE");
    let fields = recorded_stdin["fields"].as_array().unwrap();
    let priv_field = fields.iter().find(|f| f["label"] == "private key").unwrap();
    let pub_field = fields.iter().find(|f| f["label"] == "public key").unwrap();
    assert_eq!(priv_field["type"], "CONCEALED");
    assert_eq!(pub_field["type"], "STRING");
    assert_eq!(pub_field["value"], returned_pub);
    assert!(
        priv_field["value"]
            .as_str()
            .unwrap()
            .starts_with("AGE-SECRET-KEY-1")
    );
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

#[test]
fn end_to_end_set_existing_bundle_fails_before_reading_stdin_without_key() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let empty_home = TempDir::new().unwrap();
    let empty_home_str = empty_home.path().to_str().unwrap();
    let isolated_env = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
    ];

    // 1. Creating a brand-new bundle requires ZERO private key and ZERO initialization.
    let created = fx.run_seal_with_env(
        &[
            "set",
            "secrets/profiles/demo.sops.json",
            "API_TOKEN",
            "--stdin",
        ],
        Some(b"initial-secret-val\n"),
        false,
        &isolated_env,
    );
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(String::from_utf8_lossy(&created.stdout).contains("created"));

    // 2. Updating the existing bundle while unconfigured fails with NotInitialized
    //    even with empty/no stdin (before reading stdin!).
    let uninit_fail = fx.run_seal_with_env(
        &[
            "set",
            "secrets/profiles/demo.sops.json",
            "API_TOKEN",
            "--stdin",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(!uninit_fail.status.success());
    let uninit_stderr = String::from_utf8_lossy(&uninit_fail.stderr);
    assert!(
        uninit_stderr.contains("seal is not initialized"),
        "expected NotInitialized error, got: {uninit_stderr}"
    );
    assert!(
        !uninit_stderr.contains("must not be empty"),
        "must fail before reading empty stdin, got: {uninit_stderr}"
    );

    // 3. With user config initialized to `ambient` (and no key file on disk),
    //    `seal set` on the existing bundle fails inside `sops decrypt` BEFORE reading
    //    empty stdin, and preserves the missing `keys.txt` path in sanitized stderr.
    let user_cfg = empty_home.path().join("seal/config.toml");
    let init_ambient = fx.run_seal_with_env(
        &[
            "--user-config",
            user_cfg.to_str().unwrap(),
            "init",
            "--mode",
            "ambient",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(
        init_ambient.status.success(),
        "{}",
        String::from_utf8_lossy(&init_ambient.stderr)
    );

    let missing_key_fail = fx.run_seal_with_env(
        &[
            "--user-config",
            user_cfg.to_str().unwrap(),
            "set",
            "secrets/profiles/demo.sops.json",
            "API_TOKEN",
            "--stdin",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(!missing_key_fail.status.success());
    let missing_stderr = String::from_utf8_lossy(&missing_key_fail.stderr);
    assert!(
        !missing_stderr.contains("must not be empty"),
        "must fail during sops decrypt before reading empty stdin, got: {missing_stderr}"
    );
    assert!(
        missing_stderr.contains("keys.txt"),
        "sanitized stderr should preserve missing key path, got: {missing_stderr}"
    );
}

#[test]
fn end_to_end_unconfigured_zero_decryption_and_not_initialized_guardrails() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let empty_home = TempDir::new().unwrap();
    let empty_home_str = empty_home.path().to_str().unwrap();
    let user_cfg = empty_home.path().join("seal/config.toml");
    let user_cfg_str = user_cfg.to_str().unwrap();
    let isolated_env = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
        ("SEAL_CONFIG", user_cfg_str),
    ];

    assert!(
        fx.run_seal_with_env(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "API_TOKEN",
                "--stdin",
            ],
            Some(b"init-e2e-secret"),
            false,
            &isolated_env,
        )
        .status
        .success()
    );

    // Zero-decryption commands succeed while unconfigured.
    for cmd_args in [
        &["list", "--bundles"][..],
        &["keys", "secrets/profiles/demo.sops.json"][..],
        &["verify"][..],
        &[
            "diff",
            "secrets/profiles/demo.sops.json",
            "secrets/profiles/demo.sops.json",
        ][..],
        &["completions", "zsh"][..],
    ] {
        let out = fx.run_seal_with_env(cmd_args, None, false, &isolated_env);
        assert!(
            out.status.success(),
            "zero-decryption command {cmd_args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // `seal check` reports not initialized + unconfigured.
    let check_uninit = fx.run_seal_with_env(&["--json", "check"], None, false, &isolated_env);
    assert!(check_uninit.status.success());
    let check_json: serde_json::Value = serde_json::from_slice(&check_uninit.stdout).unwrap();
    assert_eq!(check_json["user_config"]["present"], false);
    assert_eq!(check_json["user_config"]["ok"], true);
    assert_eq!(check_json["age_key_source"], "unconfigured");

    let check_text = fx.run_seal_with_env(&["check"], None, false, &isolated_env);
    assert!(check_text.status.success());
    assert!(String::from_utf8_lossy(&check_text.stdout).contains("user-config\tnot initialized"));

    // Decryption-requiring commands fail fast with NotInitialized on non-TTY.
    let run_uninit = fx.run_seal_with_env(
        &[
            "run",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--",
            "/usr/bin/env",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(!run_uninit.status.success());
    assert!(String::from_utf8_lossy(&run_uninit.stderr).contains("seal is not initialized"));

    let deliver_uninit = fx.run_seal_with_env(
        &["deliver"],
        Some(br#"{"secrets/profiles/demo.sops.json":{"API_TOKEN":"x"}}"#),
        false,
        &isolated_env,
    );
    assert!(!deliver_uninit.status.success());
    assert!(String::from_utf8_lossy(&deliver_uninit.stderr).contains("seal is not initialized"));

    // Non-interactive `seal init` without `--mode` fails cleanly (never hangs).
    let init_no_mode = fx.run_seal_with_env(&["init"], None, false, &isolated_env);
    assert!(!init_no_mode.status.success());
}

#[cfg(unix)]
#[test]
fn end_to_end_init_file_mode_permissions_and_check() {
    use std::os::unix::fs::PermissionsExt;

    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let empty_home = TempDir::new().unwrap();
    let empty_home_str = empty_home.path().to_str().unwrap();
    let user_cfg = empty_home.path().join("seal/config.toml");
    let user_cfg_str = user_cfg.to_str().unwrap();
    let isolated_env = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
        ("SEAL_CONFIG", user_cfg_str),
    ];

    assert!(
        fx.run_seal_with_env(
            &[
                "set",
                "secrets/profiles/demo.sops.json",
                "API_TOKEN",
                "--stdin",
            ],
            Some(b"init-file-secret"),
            false,
            &isolated_env,
        )
        .status
        .success()
    );

    let init_file = fx.run_seal_with_env(
        &[
            "--json",
            "init",
            "--mode",
            "file",
            "--key-file",
            fx.key_file.to_str().unwrap(),
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(
        init_file.status.success(),
        "{}",
        String::from_utf8_lossy(&init_file.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_file.stdout).unwrap();
    assert_eq!(init_json["mode"], "file");
    assert_eq!(
        fs::metadata(user_cfg.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&user_cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Refuses overwrite without `--force`.
    let init_dup = fx.run_seal_with_env(&["init", "--mode", "ambient"], None, false, &isolated_env);
    assert!(!init_dup.status.success());
    assert!(String::from_utf8_lossy(&init_dup.stderr).contains("--force"));

    // `seal check` reports user-config ok (file) + user-config:file.
    let check_file = fx.run_seal_with_env(&["check"], None, false, &isolated_env);
    assert!(check_file.status.success());
    let check_file_out = String::from_utf8_lossy(&check_file.stdout);
    assert!(check_file_out.contains("user-config\tok\tfile"));
    assert!(check_file_out.contains("age-key-source\tuser-config:file"));

    let run_with_user_cfg = fx.run_seal_with_env(
        &[
            "run",
            "--bundle",
            "secrets/profiles/demo.sops.json",
            "--",
            "/usr/bin/env",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(
        run_with_user_cfg.status.success(),
        "{}",
        String::from_utf8_lossy(&run_with_user_cfg.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run_with_user_cfg.stdout).contains("API_TOKEN=init-file-secret")
    );
}

#[cfg(unix)]
#[test]
fn end_to_end_init_op_mode_force_and_precedence() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let empty_home = TempDir::new().unwrap();
    let empty_home_str = empty_home.path().to_str().unwrap();
    let user_cfg = empty_home.path().join("seal/config.toml");
    let user_cfg_str = user_cfg.to_str().unwrap();
    let isolated_env = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
        ("SEAL_CONFIG", user_cfg_str),
    ];

    let bundle = "secrets/profiles/demo.sops.json";
    assert!(
        fx.run_seal_with_env(
            &["set", bundle, "API_TOKEN", "--stdin"],
            Some(b"init-op-secret"),
            false,
            &isolated_env,
        )
        .status
        .success()
    );

    // Rejects `--key-file` with `--mode op`.
    let key_str = fx.key_file.to_str().unwrap();
    let bad_combo = fx.run_seal_with_env(
        &["init", "--mode", "op", "--key-file", key_str],
        None,
        false,
        &isolated_env,
    );
    assert!(!bad_combo.status.success());

    // Ambient `SEAL_AGE_KEY_OP_REF` does NOT block `seal init --mode file --key-file`.
    let op_ref = "op://Platform/demo-age-key/private key";
    let env_with_op_ref = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
        ("SEAL_CONFIG", user_cfg_str),
        ("SEAL_AGE_KEY_OP_REF", op_ref),
    ];
    let init_file_under_op_env = fx.run_seal_with_env(
        &["init", "--mode", "file", "--key-file", key_str],
        None,
        false,
        &env_with_op_ref,
    );
    assert!(
        init_file_under_op_env.status.success(),
        "{}",
        String::from_utf8_lossy(&init_file_under_op_env.stderr)
    );

    // Allows ambient `SEAL_AGE_KEY_FILE` when initializing `--mode op --force`.
    let (mock_op, _, _) = fx.write_mock_op();
    let mock_op_str = mock_op.to_str().unwrap();
    let env_with_file = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
        ("SEAL_CONFIG", user_cfg_str),
        ("SEAL_AGE_KEY_FILE", key_str),
    ];
    let init_args = [
        "--op-bin",
        mock_op_str,
        "init",
        "--mode",
        "op",
        "--op-ref",
        op_ref,
        "--force",
    ];
    let init_op = fx.run_seal_with_env(&init_args, None, false, &env_with_file);
    assert!(
        init_op.status.success(),
        "{}",
        String::from_utf8_lossy(&init_op.stderr)
    );
    assert!(String::from_utf8_lossy(&init_op.stdout).contains("op signin"));

    let run_args = [
        "--op-bin",
        mock_op_str,
        "run",
        "--bundle",
        bundle,
        "--",
        "/usr/bin/env",
    ];
    let run_op_user_cfg = fx.run_seal_with_env(&run_args, None, false, &isolated_env);
    assert!(
        run_op_user_cfg.status.success(),
        "{}",
        String::from_utf8_lossy(&run_op_user_cfg.stderr)
    );
    assert!(String::from_utf8_lossy(&run_op_user_cfg.stdout).contains("API_TOKEN=init-op-secret"));
}

#[test]
fn end_to_end_explicit_age_key_file_and_op_ref_conflict_on_decrypt() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let conflict = fx.run_seal(
        &[
            "--age-key-file",
            fx.key_file.to_str().unwrap(),
            "--age-key-op-ref",
            "op://Platform/demo-age-key/private key",
            "check",
        ],
        None,
        false,
    );
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("cannot be used together"));
}

#[cfg(unix)]
#[test]
fn end_to_end_unconfigured_unset_import_rekey_keygen_broker_and_bare_config_path() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let empty_home = TempDir::new().unwrap();
    let empty_home_str = empty_home.path().to_str().unwrap();
    let user_cfg = empty_home.path().join("seal/config.toml");
    let isolated_env = [
        ("HOME", empty_home_str),
        ("XDG_CONFIG_HOME", empty_home_str),
        ("SEAL_CONFIG", user_cfg.to_str().unwrap()),
    ];
    let bundle = "secrets/profiles/demo.sops.json";

    assert!(
        fx.run_seal_with_env(
            &["set", bundle, "API_TOKEN", "--stdin"],
            Some(b"secret-val"),
            false,
            &isolated_env,
        )
        .status
        .success()
    );

    // `unset`, `import-op`, and `rekey` (on a drifted bundle) fail fast with NotInitialized.
    let unset_uninit =
        fx.run_seal_with_env(&["unset", bundle, "API_TOKEN"], None, false, &isolated_env);
    assert!(!unset_uninit.status.success());
    assert!(String::from_utf8_lossy(&unset_uninit.stderr).contains("seal is not initialized"));

    let (mock_op, _, _) = fx.write_mock_op();
    let mock_op_str = mock_op.to_str().unwrap();
    let import_uninit = fx.run_seal_with_env(
        &[
            "--op-bin",
            mock_op_str,
            "import-op",
            bundle,
            "API_TOKEN",
            "op://Vault/Item/field",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(!import_uninit.status.success());
    assert!(String::from_utf8_lossy(&import_uninit.stderr).contains("seal is not initialized"));

    let extra_pub = gen_x25519_recipient();
    fs::write(
        fx.repo.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/profiles/.*\\.sops\\.json$\n    age: {},{extra_pub}\n",
            fx.public_key
        ),
    )
    .unwrap();
    let rekey_uninit = fx.run_seal_with_env(&["rekey"], None, false, &isolated_env);
    assert!(!rekey_uninit.status.success());
    assert!(String::from_utf8_lossy(&rekey_uninit.stderr).contains("seal is not initialized"));

    // `keygen` and broker `run <profile>` NEVER fail with NotInitialized while unconfigured.
    let keygen_ok = fx.run_seal_with_env(
        &[
            "--op-bin",
            mock_op_str,
            "keygen",
            "--op-vault",
            "Ops",
            "--op-title",
            "age-key",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(keygen_ok.status.success());

    let broker_run = fx.run_seal_with_env(
        &[
            "--policy",
            fx.dir.path().join("no-policy.json").to_str().unwrap(),
            "run",
            "demo",
            "--",
            "/usr/bin/env",
        ],
        None,
        false,
        &isolated_env,
    );
    assert!(!broker_run.status.success());
    assert!(!String::from_utf8_lossy(&broker_run.stderr).contains("seal is not initialized"));

    // Bare relative `--user-config seal.toml` writes cleanly into current directory.
    let bare_out = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_home.path())
        .args(["--user-config", "seal.toml", "init", "--mode", "ambient"])
        .output()
        .unwrap();
    assert!(
        bare_out.status.success(),
        "{}",
        String::from_utf8_lossy(&bare_out.stderr)
    );
    assert!(empty_home.path().join("seal.toml").is_file());
}

#[test]
fn cli_skill_flag_emits_verbatim_skill_md_without_initializing() {
    let empty_dir = TempDir::new().unwrap();
    let empty_str = empty_dir.path().to_str().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_dir.path())
        .env_clear()
        .env("HOME", empty_str)
        .env("XDG_CONFIG_HOME", empty_str)
        .env("PATH", "")
        .arg("--skill")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "expected `seal --skill` to succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let disk_skill = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/SKILL.md")).unwrap();
    assert_eq!(seal::SKILL_MD, disk_skill);
    assert_eq!(output.stdout, disk_skill.as_bytes());

    // Validate YAML frontmatter (`name: seal` and `description:`) and conciseness.
    let text = String::from_utf8(output.stdout).unwrap();
    let rest = text
        .strip_prefix("---\n")
        .expect("SKILL.md must start with YAML frontmatter delimiter");
    let (frontmatter, body) = rest
        .split_once("\n---\n")
        .expect("SKILL.md must have closing YAML frontmatter delimiter");
    assert!(frontmatter.lines().any(|line| line.trim() == "name: seal"));
    assert!(
        frontmatter
            .lines()
            .any(|line| line.trim_start().starts_with("description:"))
    );
    assert_ne!(body.trim(), "");

    let line_count = text.lines().count();
    assert!(
        (80..=170).contains(&line_count),
        "SKILL.md should stay concise (80..=170 lines), got {line_count}"
    );

    // Ensure `seal --skill` wrote nothing to the empty directory.
    assert!(fs::read_dir(empty_dir.path()).unwrap().next().is_none());

    // Ambient SEAL_* environment variables (including empty or invalid
    // SEAL_AGE_KEY_OP_REF) must not break `seal --skill`.
    for bad_op_ref in ["", "not-a-ref"] {
        let with_env = Command::new(env!("CARGO_BIN_EXE_seal"))
            .current_dir(empty_dir.path())
            .env_clear()
            .env("SEAL_REPO", empty_str)
            .env("SEAL_CONFIG", empty_dir.path().join("config.toml"))
            .env("SEAL_AGE_KEY_OP_REF", bad_op_ref)
            .arg("--skill")
            .output()
            .unwrap();
        assert!(
            with_env.status.success(),
            "expected `seal --skill` to succeed with SEAL_AGE_KEY_OP_REF={bad_op_ref:?}, stderr: {}",
            String::from_utf8_lossy(&with_env.stderr)
        );
        assert_eq!(with_env.stdout, disk_skill.as_bytes());
    }
}

#[test]
fn cli_no_args_and_skill_exclusivity_and_help_version() {
    let empty_dir = TempDir::new().unwrap();

    // `seal` with no args exits non-zero with standard clap usage output.
    let no_args = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_dir.path())
        .output()
        .unwrap();
    assert!(!no_args.status.success());
    assert!(
        String::from_utf8_lossy(&no_args.stderr).contains("Usage: seal"),
        "expected clap usage message, got: {}",
        String::from_utf8_lossy(&no_args.stderr)
    );

    // Global flag without subcommand also exits non-zero.
    let flag_only = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_dir.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(!flag_only.status.success());

    // `seal --skill` is exclusive with subcommands and other CLI flags.
    for rejected in [
        &["--skill", "check"][..],
        &["--skill", "keys", "foo"][..],
        &["--skill", "--json"][..],
        &["--json", "--skill"][..],
        &["--skill", "--skill"][..],
        &["--skill", "--repo", "."][..],
        &["check", "--skill"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_seal"))
            .current_dir(empty_dir.path())
            .args(rejected)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected `seal {}` to be rejected",
            rejected.join(" ")
        );
    }

    // `--help` and `--version` still succeed cleanly.
    let help = Command::new(env!("CARGO_BIN_EXE_seal"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--skill"));

    let version = Command::new(env!("CARGO_BIN_EXE_seal"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn cli_update_check_never_triggers_not_initialized_and_emits_structured_json() {
    let empty_dir = TempDir::new().unwrap();
    let empty_str = empty_dir.path().to_str().unwrap();
    let current_tag = format!("v{}", env!("CARGO_PKG_VERSION"));

    // Matching `--version` resolves offline as UpToDate without requiring `seal init` or `curl`.
    let up_to_date = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_dir.path())
        .env_clear()
        .env("HOME", empty_str)
        .env("XDG_CONFIG_HOME", empty_str)
        .env("PATH", "")
        .args(["--json", "update", "--check", "--version", &current_tag])
        .output()
        .unwrap();
    assert!(
        up_to_date.status.success(),
        "expected `seal update --check --version {current_tag}` to succeed, stderr: {}",
        String::from_utf8_lossy(&up_to_date.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&up_to_date.stdout).unwrap();
    assert_eq!(json["status"], "up_to_date");
    assert_eq!(json["current_version"], current_tag);
    assert_eq!(json["target_version"], current_tag);
    assert!(json["target"].as_str().is_some_and(|t| !t.is_empty()));
    assert!(json["install_path"].as_str().is_some_and(|p| !p.is_empty()));

    // Without `--version` and with empty PATH, `seal update --check` fails on `curl`, never `NotInitialized`.
    let no_curl = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_dir.path())
        .env_clear()
        .env("HOME", empty_str)
        .env("XDG_CONFIG_HOME", empty_str)
        .env("PATH", "")
        .args(["update", "--check"])
        .output()
        .unwrap();
    assert!(!no_curl.status.success());
    let no_curl_stderr = String::from_utf8_lossy(&no_curl.stderr);
    assert!(!no_curl_stderr.contains("seal is not initialized"));

    // Malformed `--version` tag is rejected immediately.
    let bad_tag = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(empty_dir.path())
        .args(["update", "--check", "--version", "../v0.6.0"])
        .output()
        .unwrap();
    assert!(!bad_tag.status.success());
    assert!(String::from_utf8_lossy(&bad_tag.stderr).contains("invalid version tag"));
}

#[cfg(unix)]
#[test]
fn end_to_end_run_positional_bundle_and_broker_only_rejection() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "positional-run-secret-111";
    let secret_two = "positional-run-secret-222";
    let bundle = "secrets/profiles/demo.sops.json";

    for (k, v) in [("API_TOKEN", secret_one), ("SECOND_KEY", secret_two)] {
        assert!(
            fx.run_seal(&["set", bundle, k, "--stdin"], Some(v.as_bytes()), true)
                .status
                .success()
        );
    }

    // 1. Positional bundle path injects all secrets and strips reserved env vars.
    let pos_run = fx.run_seal_with_env(
        &["run", bundle, "--", "/usr/bin/env"],
        None,
        true,
        &[("OP_SERVICE_ACCOUNT_TOKEN", "ops_must_strip")],
    );
    assert!(
        pos_run.status.success(),
        "{}",
        String::from_utf8_lossy(&pos_run.stderr)
    );
    let pos_stdout = String::from_utf8_lossy(&pos_run.stdout);
    assert!(pos_stdout.contains(&format!("API_TOKEN={secret_one}")));
    assert!(pos_stdout.contains(&format!("SECOND_KEY={secret_two}")));
    assert!(!pos_stdout.contains("OP_SERVICE_ACCOUNT_TOKEN"));

    // 2. Positional bundle path supports `--only`.
    let pos_only = fx.run_seal(
        &["run", bundle, "--only", "API_TOKEN", "--", "/usr/bin/env"],
        None,
        true,
    );
    assert!(
        pos_only.status.success(),
        "{}",
        String::from_utf8_lossy(&pos_only.stderr)
    );
    let only_stdout = String::from_utf8_lossy(&pos_only.stdout);
    assert!(only_stdout.contains(&format!("API_TOKEN={secret_one}")));
    assert!(!only_stdout.contains("SECOND_KEY="));

    // 3. Legacy host broker profile with `--only` is cleanly rejected (explicit `--policy`
    //    keeps this test hermetic on hosts that also have `/etc/seal/broker.toml` installed).
    let policy_str = fx.policy_path.to_str().unwrap();
    let broker_only = fx.run_seal(
        &[
            "--policy",
            policy_str,
            "run",
            "demo",
            "--only",
            "API_TOKEN",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(!broker_only.status.success());
    let broker_only_stderr = String::from_utf8_lossy(&broker_only.stderr);
    assert!(
        broker_only_stderr.contains("--only"),
        "expected clear --only rejection, got: {broker_only_stderr}"
    );

    // 4. Invalid broker profile name returns InvalidProfileName (both with valid policy and on non-broker hosts without policy).
    let bad_profile = fx.run_seal(
        &[
            "--policy",
            policy_str,
            "run",
            "BAD_PROFILE",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(!bad_profile.status.success());
    let bad_profile_stderr = String::from_utf8_lossy(&bad_profile.stderr);
    assert!(
        bad_profile_stderr.contains("invalid profile name"),
        "expected InvalidProfileName, got: {bad_profile_stderr}"
    );
    assert!(!bad_profile_stderr.contains("bundle not found"));

    let missing_policy = fx.dir.path().join("absent-policy.json");
    let bad_profile_no_policy = fx.run_seal(
        &[
            "--policy",
            missing_policy.to_str().unwrap(),
            "run",
            "BAD_PROFILE",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(!bad_profile_no_policy.status.success());
    assert!(
        String::from_utf8_lossy(&bad_profile_no_policy.stderr).contains("invalid profile name")
    );
}

#[cfg(unix)]
#[test]
fn end_to_end_run_positional_target_disambiguation_and_uninit_guardrail() {
    let Some(fx) = E2eFixture::setup() else {
        return;
    };
    let secret_one = "disambig-run-secret-111";
    let bundle = "secrets/profiles/demo.sops.json";
    let policy_str = fx.policy_path.to_str().unwrap();

    assert!(
        fx.run_seal(
            &["set", bundle, "API_TOKEN", "--stdin"],
            Some(secret_one.as_bytes()),
            true,
        )
        .status
        .success()
    );

    // 1. Bare bundle filename (`demo.sops.json`) and dot-relative path resolve as local bundles.
    let bare_bundle_run = Command::new(env!("CARGO_BIN_EXE_seal"))
        .current_dir(fx.repo.join("secrets/profiles"))
        .env("SEAL_AGE_KEY_FILE", &fx.key_file)
        .args([
            "--repo",
            fx.repo.to_str().unwrap(),
            "run",
            "demo.sops.json",
            "--",
            "/usr/bin/env",
        ])
        .output()
        .unwrap();
    assert!(
        bare_bundle_run.status.success(),
        "{}",
        String::from_utf8_lossy(&bare_bundle_run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bare_bundle_run.stdout)
            .contains(&format!("API_TOKEN={secret_one}"))
    );

    let dot_rel_run = fx.run_seal(
        &[
            "run",
            "./secrets/profiles/demo.sops.json",
            "--",
            "/usr/bin/env",
        ],
        None,
        true,
    );
    assert!(
        dot_rel_run.status.success(),
        "{}",
        String::from_utf8_lossy(&dot_rel_run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&dot_rel_run.stdout).contains(&format!("API_TOKEN={secret_one}"))
    );

    // 2. Non-sops paths (`foo/bar`, `.sops.yaml`) route to bundle validation;
    // comma-separated broker profiles (`alpha,beta`) route to broker policy validation.
    for (target, expected_stderr) in [
        ("foo/bar", "bundle not found"),
        (".sops.yaml", "unsupported bundle extension"),
        ("alpha,beta", "is not declared in"),
    ] {
        let out = fx.run_seal(
            &["--policy", policy_str, "run", target, "--", "/usr/bin/env"],
            None,
            true,
        );
        assert!(!out.status.success(), "expected failure for {target}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_stderr),
            "target={target}: expected {expected_stderr:?}, got: {stderr}"
        );
    }

    // 4. Positional bundle path respects unconfigured NotInitialized guardrail.
    let empty_home = TempDir::new().unwrap();
    let empty_home_str = empty_home.path().to_str().unwrap();
    let user_cfg = empty_home.path().join("seal/config.toml");
    let uninit = fx.run_seal_with_env(
        &["run", bundle, "--", "/usr/bin/env"],
        None,
        false,
        &[
            ("HOME", empty_home_str),
            ("XDG_CONFIG_HOME", empty_home_str),
            ("SEAL_CONFIG", user_cfg.to_str().unwrap()),
        ],
    );
    assert!(!uninit.status.success());
    assert!(String::from_utf8_lossy(&uninit.stderr).contains("seal is not initialized"));
}

#[test]
fn blueprint_broker_toml_example_parses_against_schema_v1() {
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/blueprint/ansible/broker.toml.example"
    ));
    let content = fs::read_to_string(path).expect("read blueprint/ansible/broker.toml.example");
    let cfg = seal::broker::config::BrokerConfig::parse(&content, path).expect(
        "blueprint/ansible/broker.toml.example must parse cleanly with BrokerConfig::parse",
    );

    assert_eq!(
        cfg.schema_version,
        seal::broker::config::BROKER_SCHEMA_VERSION
    );
    assert_eq!(cfg.runtime.target_user, "dev");
    assert!(cfg.runtime.no_new_privs);
    assert!(!cfg.bundles.enabled);
    assert!(!cfg.bundles.allow_write);

    let mcp = cfg
        .profiles
        .get("acme-mcp")
        .expect("acme-mcp profile must exist");
    assert_eq!(mcp.target_user.as_deref(), Some("mcp-proxy"));
    assert_eq!(
        mcp.allowed_callers.as_deref(),
        Some(&["root".to_owned()][..])
    );

    let obs = cfg
        .profiles
        .get("acme-observability")
        .expect("acme-observability profile must exist");
    assert_eq!(obs.target_user.as_deref(), Some("mcp-proxy"));
    assert_eq!(
        obs.allowed_callers.as_deref(),
        Some(&["root".to_owned()][..])
    );

    assert!(
        cfg.profiles.contains_key("acme-staging"),
        "acme-staging dev profile must exist"
    );
}
