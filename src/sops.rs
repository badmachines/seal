//! SOPS process runner and zero-decryption bundle metadata inspection.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};
use zeroize::Zeroizing;

use crate::age_keys::validate_age_recipient;
use crate::config::ResolvedAgeKey;
use crate::error::SealError;
use crate::model::{BundleFormat, DeserializedSecret, SecretName, SecretValue};
use crate::policy::require_regular_bundle_file;
use crate::process::{parse_version_line, run_secret_command};

#[doc(inline)]
pub use crate::process::sanitize_stderr;

/// Prefix marking a SOPS-encrypted scalar value.
const SOPS_ENC_PREFIX: &str = "ENC[";

/// Ambient SOPS recipient-override variables stripped during `encrypt_new` and
/// `update_keys` so `.sops.yaml` creation rules remain the sole authority.
const SOPS_RECIPIENT_OVERRIDE_VARS: &[&str] = &[
    "SOPS_AGE_RECIPIENTS",
    "SOPS_KMS_ARN",
    "SOPS_PGP_FP",
    "SOPS_GCP_KMS_IDS",
    "SOPS_AZURE_KEYVAULT_URLS",
    "SOPS_VAULT_URIS",
    "SOPS_HUAWEICLOUD_KMS_IDS",
];

/// Ambient SOPS SSH-key variables stripped whenever an explicit `age` key
/// (`File` or `Inline`) is supplied so SOPS does not additively invoke SSH keys.
const SOPS_SSH_KEY_VARS: &[&str] = &[
    "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
    "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
];

/// Whether to strip ambient SOPS recipient-override environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecipientEnv {
    /// Inherit recipient-related environment variables.
    Inherit,
    /// Strip `SOPS_*` recipient-override variables so `.sops.yaml` rules win.
    StripOverrides,
}

/// Unencrypted structural metadata extracted from a SOPS bundle without
/// decrypting any secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleMetadata {
    /// Sorted list of top-level secret key names (excluding `sops`).
    pub keys: Vec<String>,
    /// Sorted leaf key paths (e.g. `API_KEY`, `db.password`, `items[0]`) whose
    /// values are not SOPS-encrypted (`ENC[...]`).
    pub unencrypted_keys: Vec<String>,
    /// Sorted leaf key paths failing strict SOPS AES-256-GCM envelope validation.
    pub strict_unencrypted_leaves: Vec<String>,
    /// Total count of leaf values matching the strict SOPS AES-256-GCM envelope.
    pub strict_encrypted_leaf_count: usize,
    /// Whether `sops.mac` is present and starts with `ENC[`.
    pub has_valid_mac: bool,
    /// Whether `sops.mac` matches the strict SOPS AES-256-GCM envelope format.
    pub has_strict_mac: bool,
    /// Sorted unique list of `sops.age[*].recipient` strings.
    pub age_recipients: Vec<String>,
    /// Structural or validation errors found in `sops.age` metadata entries.
    pub age_metadata_errors: Vec<String>,
}

/// Returns `true` iff `raw` matches the strict SOPS AES-256-GCM ciphertext
/// envelope `ENC[AES256_GCM,data:...,iv:...,tag:...,type:(str|int|float|bool|bytes)]`.
///
/// Empty `data:` is permitted to allow encrypted empty strings.
#[must_use]
pub fn is_strict_sops_enc_value(raw: &str) -> bool {
    let Some(inner) = raw
        .strip_prefix("ENC[AES256_GCM,")
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return false;
    };

    let mut parts = inner.split(',');
    let (Some(data_part), Some(iv_part), Some(tag_part), Some(type_part), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };

    let Some(data) = data_part.strip_prefix("data:") else {
        return false;
    };
    let Some(iv) = iv_part.strip_prefix("iv:") else {
        return false;
    };
    let Some(tag) = tag_part.strip_prefix("tag:") else {
        return false;
    };
    let Some(kind) = type_part.strip_prefix("type:") else {
        return false;
    };

    is_base64_chars(data)
        && !iv.is_empty()
        && is_base64_chars(iv)
        && !tag.is_empty()
        && is_base64_chars(tag)
        && matches!(kind, "str" | "int" | "float" | "bool" | "bytes")
}

fn is_base64_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn walk_encrypted_leaves(
    value: &JsonValue,
    key_path: &str,
    unencrypted_keys: &mut Vec<String>,
    strict_unencrypted_leaves: &mut Vec<String>,
    strict_encrypted_leaf_count: &mut usize,
) {
    match value {
        JsonValue::Object(map) => {
            if map.is_empty() {
                unencrypted_keys.push(key_path.to_owned());
                strict_unencrypted_leaves.push(key_path.to_owned());
                return;
            }
            for (child_key, child_val) in map {
                let child_path = format!("{key_path}.{child_key}");
                walk_encrypted_leaves(
                    child_val,
                    &child_path,
                    unencrypted_keys,
                    strict_unencrypted_leaves,
                    strict_encrypted_leaf_count,
                );
            }
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                unencrypted_keys.push(key_path.to_owned());
                strict_unencrypted_leaves.push(key_path.to_owned());
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{key_path}[{idx}]");
                walk_encrypted_leaves(
                    item,
                    &child_path,
                    unencrypted_keys,
                    strict_unencrypted_leaves,
                    strict_encrypted_leaf_count,
                );
            }
        }
        JsonValue::String(text) => {
            if !text.starts_with(SOPS_ENC_PREFIX) {
                unencrypted_keys.push(key_path.to_owned());
            }
            if is_strict_sops_enc_value(text) {
                *strict_encrypted_leaf_count += 1;
            } else {
                strict_unencrypted_leaves.push(key_path.to_owned());
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {
            unencrypted_keys.push(key_path.to_owned());
            strict_unencrypted_leaves.push(key_path.to_owned());
        }
    }
}

struct UniqueJsonValue(JsonValue);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueJsonVisitor;

        impl<'de> Visitor<'de> for UniqueJsonVisitor {
            type Value = UniqueJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                JsonNumber::from_f64(v)
                    .map(|num| UniqueJsonValue(JsonValue::Number(num)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(JsonValue::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<UniqueJsonValue>()? {
                    items.push(item.0);
                }
                Ok(UniqueJsonValue(JsonValue::Array(items)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = JsonMap::new();
                while let Some((key, value)) = map.next_entry::<String, UniqueJsonValue>()? {
                    if entries.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                    entries.insert(key, value.0);
                }
                Ok(UniqueJsonValue(JsonValue::Object(entries)))
            }
        }

        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

fn parse_unique_json(content: &str, path: &Path) -> Result<JsonValue, SealError> {
    serde_json::from_str::<UniqueJsonValue>(content)
        .map(|wrapper| wrapper.0)
        .map_err(|err| {
            let label = if err.is_data() && err.to_string().contains("duplicate JSON key") {
                "duplicate JSON key"
            } else {
                "invalid JSON"
            };
            SealError::MalformedBundle {
                path: path.to_path_buf(),
                reason: format!("{label} (line {}, column {})", err.line(), err.column()),
            }
        })
}

/// Inspects a SOPS JSON or YAML bundle without decrypting it.
///
/// Parse errors intentionally report only structural line/column information
/// and never echo raw lines from the file.
///
/// # Errors
///
/// Returns [`SealError::BundleNotFound`], [`SealError::NotARegularFile`],
/// [`SealError::UnsupportedBundleFormat`], [`SealError::Io`], or
/// [`SealError::MalformedBundle`].
pub fn inspect_bundle_metadata(path: &Path) -> Result<BundleMetadata, SealError> {
    require_regular_bundle_file(path)?;

    let format = BundleFormat::from_path(path)?;
    let content = fs::read_to_string(path).map_err(|source| SealError::Io {
        context: format!("reading bundle {}", path.display()),
        source,
    })?;

    let root: JsonValue = match format {
        BundleFormat::Json => parse_unique_json(&content, path)?,
        BundleFormat::Yaml => serde_saphyr::from_str(&content).map_err(|err| {
            let reason = match err.location() {
                Some(loc) => format!(
                    "invalid YAML (line {}, column {})",
                    loc.line(),
                    loc.column()
                ),
                None => "invalid YAML syntax".to_owned(),
            };
            SealError::MalformedBundle {
                path: path.to_path_buf(),
                reason,
            }
        })?,
    };

    let Some(map) = root.as_object() else {
        return Err(SealError::MalformedBundle {
            path: path.to_path_buf(),
            reason: "top-level document must be a mapping/object".to_owned(),
        });
    };

    let mut keys = Vec::new();
    let mut unencrypted_keys = Vec::new();
    let mut strict_unencrypted_leaves = Vec::new();
    let mut strict_encrypted_leaf_count = 0_usize;

    for (key, value) in map {
        if key == "sops" {
            continue;
        }
        keys.push(key.clone());
        walk_encrypted_leaves(
            value,
            key,
            &mut unencrypted_keys,
            &mut strict_unencrypted_leaves,
            &mut strict_encrypted_leaf_count,
        );
    }
    keys.sort();
    unencrypted_keys.sort();
    strict_unencrypted_leaves.sort();

    let sops_meta = map.get("sops").and_then(JsonValue::as_object);
    let mac_str = sops_meta
        .and_then(|sops| sops.get("mac"))
        .and_then(JsonValue::as_str);
    let has_valid_mac = mac_str.is_some_and(|mac| mac.starts_with(SOPS_ENC_PREFIX));
    let has_strict_mac = mac_str.is_some_and(is_strict_sops_enc_value);

    let (recipients, age_metadata_errors) = extract_sops_age_metadata(sops_meta);

    Ok(BundleMetadata {
        keys,
        unencrypted_keys,
        strict_unencrypted_leaves,
        strict_encrypted_leaf_count,
        has_valid_mac,
        has_strict_mac,
        age_recipients: recipients.into_iter().collect(),
        age_metadata_errors,
    })
}

fn extract_sops_age_metadata(
    sops_meta: Option<&serde_json::Map<String, JsonValue>>,
) -> (BTreeSet<String>, Vec<String>) {
    let mut recipients = BTreeSet::new();
    let mut errors = Vec::new();
    let mut saw_duplicate = false;

    let Some(age_val) = sops_meta.and_then(|sops| sops.get("age")) else {
        return (recipients, errors);
    };

    let Some(age_entries) = age_val.as_array() else {
        errors.push("sops.age must be a list".to_owned());
        return (recipients, errors);
    };

    for (idx, entry) in age_entries.iter().enumerate() {
        let Some(obj) = entry.as_object() else {
            errors.push(format!("sops.age[{idx}] must be a mapping/object"));
            continue;
        };
        let Some(recipient) = obj.get("recipient").and_then(JsonValue::as_str) else {
            errors.push(format!("sops.age[{idx}] is missing a string recipient"));
            continue;
        };
        if let Err(err) = validate_age_recipient(recipient) {
            errors.push(format!("sops.age[{idx}]: {err}"));
        }
        if !recipients.insert(recipient.to_owned()) && !saw_duplicate {
            saw_duplicate = true;
            errors.push("duplicate age recipients in sops.age metadata".to_owned());
        }
    }

    (recipients, errors)
}

/// Trait abstracting `sops` subprocess invocations for testability.
pub trait SopsRunner {
    /// Decrypts a SOPS bundle to a flat key/value map in memory.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if decryption fails or the bundle is not a flat string map.
    fn decrypt_map(
        &self,
        bundle: &Path,
        format: BundleFormat,
        age_key: &ResolvedAgeKey,
    ) -> Result<BTreeMap<String, SecretValue>, SealError>;

    /// Encrypts a brand-new bundle using `.sops.yaml` rules from `repo_root`,
    /// returning the encrypted document text.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if encryption fails.
    fn encrypt_new(
        &self,
        repo_root: &Path,
        rel_path: &str,
        format: BundleFormat,
        entries: &BTreeMap<SecretName, SecretValue>,
    ) -> Result<String, SealError>;

    /// Updates or adds a single key in an existing bundle using `sops set --value-stdin`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `sops set` fails.
    fn set_key(
        &self,
        repo_root: &Path,
        rel_path: &str,
        format: BundleFormat,
        key: &SecretName,
        value: &SecretValue,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError>;

    /// Removes a key from an existing bundle using `sops unset`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `sops unset` fails.
    fn unset_key(
        &self,
        repo_root: &Path,
        rel_path: &str,
        key: &SecretName,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError>;

    /// Re-encrypts data keys in `rel_path` to match `.sops.yaml` creation rules
    /// using `sops --config <repo/.sops.yaml> updatekeys -y -- <rel_path>`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `sops updatekeys` fails.
    fn update_keys(
        &self,
        repo_root: &Path,
        rel_path: &str,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError>;

    /// Returns the first non-empty line of `sops --version`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `sops` cannot be executed or prints no version.
    fn version(&self) -> Result<String, SealError>;
}

/// Production [`SopsRunner`] backed by the system `sops` executable.
#[derive(Debug, Clone)]
pub struct ProcessSops {
    binary: PathBuf,
}

impl ProcessSops {
    /// Creates a new runner invoking `binary` (e.g. `sops` or `/usr/local/bin/sops`).
    #[must_use]
    pub fn new(binary: PathBuf) -> Self {
        Self { binary }
    }

    fn run_command(
        &self,
        cwd: Option<&Path>,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        recipient_env: RecipientEnv,
        age_key: &ResolvedAgeKey,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--disable-version-check").args(args);

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        if recipient_env == RecipientEnv::StripOverrides {
            for var in SOPS_RECIPIENT_OVERRIDE_VARS {
                cmd.env_remove(var);
            }
        }
        apply_age_key_env(&mut cmd, age_key);

        let label = self.binary.display().to_string();
        run_secret_command(&mut cmd, &label, stdin_bytes)
    }
}

fn apply_age_key_env(cmd: &mut Command, age_key: &ResolvedAgeKey) {
    match age_key {
        ResolvedAgeKey::Ambient => {}
        ResolvedAgeKey::File(path) => {
            cmd.env_remove("SOPS_AGE_KEY");
            cmd.env_remove("SOPS_AGE_KEY_CMD");
            strip_ssh_and_op_env(cmd);
            cmd.env("SOPS_AGE_KEY_FILE", path);
        }
        ResolvedAgeKey::Inline(key) => {
            cmd.env_remove("SOPS_AGE_KEY_FILE");
            cmd.env_remove("SOPS_AGE_KEY_CMD");
            strip_ssh_and_op_env(cmd);
            cmd.env("SOPS_AGE_KEY", key.expose());
        }
    }
}

fn strip_ssh_and_op_env(cmd: &mut Command) {
    for var in SOPS_SSH_KEY_VARS {
        cmd.env_remove(var);
    }
    for (key, _) in env::vars_os() {
        if key.to_string_lossy().starts_with("OP_") {
            cmd.env_remove(&key);
        }
    }
}

impl SopsRunner for ProcessSops {
    fn decrypt_map(
        &self,
        bundle: &Path,
        format: BundleFormat,
        age_key: &ResolvedAgeKey,
    ) -> Result<BTreeMap<String, SecretValue>, SealError> {
        let path_str = bundle.to_string_lossy();
        let stdout_bytes = self.run_command(
            None,
            &[
                "decrypt",
                "--input-type",
                format.sops_type(),
                "--output-type",
                "json",
                "--",
                &path_str,
            ],
            None,
            RecipientEnv::Inherit,
            age_key,
        )?;

        let parsed: BTreeMap<String, DeserializedSecret> = serde_json::from_slice(&stdout_bytes)
            .map_err(|err| SealError::MalformedBundle {
                path: bundle.to_path_buf(),
                reason: format!(
                    "decrypted bundle must be a flat string JSON object (line {}, column {})",
                    err.line(),
                    err.column()
                ),
            })?;
        drop(stdout_bytes);

        let mut map = BTreeMap::new();
        for (k, v) in parsed {
            map.insert(k, v.into_secret_value()?);
        }
        Ok(map)
    }

    fn encrypt_new(
        &self,
        repo_root: &Path,
        rel_path: &str,
        format: BundleFormat,
        entries: &BTreeMap<SecretName, SecretValue>,
    ) -> Result<String, SealError> {
        let mut plain: BTreeMap<&str, &str> = BTreeMap::new();
        for (k, v) in entries {
            plain.insert(k.as_str(), v.expose());
        }
        let payload =
            Zeroizing::new(serde_json::to_vec(&plain).map_err(|err| SealError::Json {
                context: "serializing new bundle payload".to_owned(),
                reason: format!("serialization failed ({:?})", err.classify()),
            })?);

        let config_path = repo_root.join(".sops.yaml");
        let config_str = config_path.to_string_lossy();

        let mut encrypted_bytes = self.run_command(
            Some(repo_root),
            &[
                "--config",
                &config_str,
                "encrypt",
                "--input-type",
                "json",
                "--output-type",
                format.sops_type(),
                "--filename-override",
                rel_path,
            ],
            Some(&payload),
            RecipientEnv::StripOverrides,
            &ResolvedAgeKey::Ambient,
        )?;

        String::from_utf8(std::mem::take(&mut *encrypted_bytes))
            .ok()
            .ok_or_else(|| SealError::InvalidUtf8 {
                context: "reading encrypted sops output".to_owned(),
            })
    }

    fn set_key(
        &self,
        repo_root: &Path,
        rel_path: &str,
        format: BundleFormat,
        key: &SecretName,
        value: &SecretValue,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError> {
        let json_val =
            Zeroizing::new(
                serde_json::to_vec(value.expose()).map_err(|err| SealError::Json {
                    context: format!("serializing value for key {key}"),
                    reason: format!("serialization failed ({:?})", err.classify()),
                })?,
            );
        let key_expr = format!("[\"{}\"]", key.as_str());
        let _ = self.run_command(
            Some(repo_root),
            &[
                "set",
                "--input-type",
                format.sops_type(),
                "--output-type",
                format.sops_type(),
                "--value-stdin",
                "--",
                rel_path,
                &key_expr,
            ],
            Some(&json_val),
            RecipientEnv::Inherit,
            age_key,
        )?;
        Ok(())
    }

    fn unset_key(
        &self,
        repo_root: &Path,
        rel_path: &str,
        key: &SecretName,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError> {
        let key_expr = format!("[\"{}\"]", key.as_str());
        let _ = self.run_command(
            Some(repo_root),
            &["unset", "--", rel_path, &key_expr],
            None,
            RecipientEnv::Inherit,
            age_key,
        )?;
        Ok(())
    }

    fn update_keys(
        &self,
        repo_root: &Path,
        rel_path: &str,
        age_key: &ResolvedAgeKey,
    ) -> Result<(), SealError> {
        let config_path = repo_root.join(".sops.yaml");
        let config_str = config_path.to_string_lossy();
        let _ = self.run_command(
            Some(repo_root),
            &["--config", &config_str, "updatekeys", "-y", "--", rel_path],
            None,
            RecipientEnv::StripOverrides,
            age_key,
        )?;
        Ok(())
    }

    fn version(&self) -> Result<String, SealError> {
        let stdout_bytes = self.run_command(
            None,
            &["--version"],
            None,
            RecipientEnv::Inherit,
            &ResolvedAgeKey::Ambient,
        )?;
        let label = self.binary.display().to_string();
        parse_version_line(&stdout_bytes, &label, "sops")
    }
}
