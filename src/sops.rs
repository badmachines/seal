//! SOPS process runner and zero-decryption bundle metadata inspection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value as JsonValue;

use crate::error::SealError;
use crate::model::{BundleFormat, SecretName, SecretValue};

/// Prefix marking a SOPS-encrypted scalar value.
const SOPS_ENC_PREFIX: &str = "ENC[";

/// Unencrypted structural metadata extracted from a SOPS bundle without
/// decrypting any secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleMetadata {
    /// Sorted list of top-level secret key names (excluding `sops`).
    pub keys: Vec<String>,
    /// Keys whose values are not SOPS-encrypted (`ENC[...]`).
    pub unencrypted_keys: Vec<String>,
    /// Whether `sops.mac` is present and starts with `ENC[`.
    pub has_valid_mac: bool,
    /// Sorted unique list of `sops.age[*].recipient` strings.
    pub age_recipients: Vec<String>,
}

/// Inspects a SOPS JSON or YAML bundle without decrypting it.
///
/// # Errors
///
/// Returns [`SealError::BundleNotFound`], [`SealError::UnsupportedBundleFormat`],
/// [`SealError::Io`], or [`SealError::MalformedBundle`].
pub fn inspect_bundle_metadata(path: &Path) -> Result<BundleMetadata, SealError> {
    if !path.is_file() {
        return Err(SealError::BundleNotFound {
            path: path.to_path_buf(),
        });
    }
    let format = BundleFormat::from_path(path)?;
    let content = fs::read_to_string(path).map_err(|source| SealError::Io {
        context: format!("reading bundle {}", path.display()),
        source,
    })?;

    let root: JsonValue = match format {
        BundleFormat::Json => {
            serde_json::from_str(&content).map_err(|err| SealError::MalformedBundle {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?
        }
        BundleFormat::Yaml => {
            serde_saphyr::from_str(&content).map_err(|err| SealError::MalformedBundle {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?
        }
    };

    let Some(map) = root.as_object() else {
        return Err(SealError::MalformedBundle {
            path: path.to_path_buf(),
            reason: "top-level document must be a mapping/object".to_owned(),
        });
    };

    let mut keys = Vec::new();
    let mut unencrypted_keys = Vec::new();

    for (key, value) in map {
        if key == "sops" {
            continue;
        }
        keys.push(key.clone());
        let is_enc = value
            .as_str()
            .is_some_and(|text| text.starts_with(SOPS_ENC_PREFIX));
        if !is_enc {
            unencrypted_keys.push(key.clone());
        }
    }
    keys.sort();
    unencrypted_keys.sort();

    let sops_meta = map.get("sops").and_then(JsonValue::as_object);
    let has_valid_mac = sops_meta
        .and_then(|meta| meta.get("mac"))
        .and_then(JsonValue::as_str)
        .is_some_and(|mac| mac.starts_with(SOPS_ENC_PREFIX));

    let mut recipients = BTreeSet::new();
    if let Some(age_entries) = sops_meta
        .and_then(|meta| meta.get("age"))
        .and_then(JsonValue::as_array)
    {
        for entry in age_entries {
            if let Some(recipient) = entry.get("recipient").and_then(JsonValue::as_str) {
                recipients.insert(recipient.to_owned());
            }
        }
    }

    Ok(BundleMetadata {
        keys,
        unencrypted_keys,
        has_valid_mac,
        age_recipients: recipients.into_iter().collect(),
    })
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
        age_key_file: Option<&Path>,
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
        entries: &BTreeMap<String, SecretValue>,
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
        key: &SecretName,
        value: &SecretValue,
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
    ) -> Result<(), SealError>;

    /// Returns the first line of `sops --version`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `sops` cannot be executed.
    fn version(&self) -> Result<String, SealError>;
}

/// Production [`SopsRunner`] backed by the system `sops` executable.
#[derive(Debug, Clone)]
pub struct ProcessSops {
    binary: PathBuf,
    age_key_file: Option<PathBuf>,
}

impl ProcessSops {
    /// Creates a new runner invoking `binary` (e.g. `sops` or `/usr/local/bin/sops`).
    #[must_use]
    pub fn new(binary: PathBuf, age_key_file: Option<PathBuf>) -> Self {
        Self {
            binary,
            age_key_file,
        }
    }

    fn run_command(
        &self,
        cwd: Option<&Path>,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        age_key_override: Option<&Path>,
    ) -> Result<String, SealError> {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--disable-version-check")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        if let Some(key_file) = age_key_override.or(self.age_key_file.as_deref()) {
            cmd.env("SOPS_AGE_KEY_FILE", key_file);
        }
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().map_err(|source| SealError::Io {
            context: format!("spawning {}", self.binary.display()),
            source,
        })?;

        if let Some(bytes) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            stdin.write_all(bytes).map_err(|source| SealError::Io {
                context: format!("writing stdin to {}", self.binary.display()),
                source,
            })?;
        }

        let output = child.wait_with_output().map_err(|source| SealError::Io {
            context: format!("waiting on {}", self.binary.display()),
            source,
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: output.status.code(),
                stderr,
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl SopsRunner for ProcessSops {
    fn decrypt_map(
        &self,
        bundle: &Path,
        format: BundleFormat,
        age_key_file: Option<&Path>,
    ) -> Result<BTreeMap<String, SecretValue>, SealError> {
        let path_str = bundle.to_string_lossy();
        let stdout = self.run_command(
            None,
            &[
                "decrypt",
                "--input-type",
                format.sops_type(),
                "--output-type",
                "json",
                &path_str,
            ],
            None,
            age_key_file,
        )?;

        let parsed: JsonValue =
            serde_json::from_str(&stdout).map_err(|source| SealError::Json {
                context: format!("parsing decrypted output of {}", bundle.display()),
                source,
            })?;
        let Some(obj) = parsed.as_object() else {
            return Err(SealError::MalformedBundle {
                path: bundle.to_path_buf(),
                reason: "decrypted bundle must be a flat JSON object".to_owned(),
            });
        };

        let mut map = BTreeMap::new();
        for (k, v) in obj {
            let Some(text) = v.as_str() else {
                return Err(SealError::MalformedBundle {
                    path: bundle.to_path_buf(),
                    reason: format!("key {k:?} must decrypt to a string value"),
                });
            };
            map.insert(k.clone(), SecretValue::new(text.to_owned())?);
        }
        Ok(map)
    }

    fn encrypt_new(
        &self,
        repo_root: &Path,
        rel_path: &str,
        format: BundleFormat,
        entries: &BTreeMap<String, SecretValue>,
    ) -> Result<String, SealError> {
        let mut obj = serde_json::Map::with_capacity(entries.len());
        for (k, v) in entries {
            obj.insert(k.clone(), JsonValue::String(v.expose().to_owned()));
        }
        let payload =
            serde_json::to_vec(&JsonValue::Object(obj)).map_err(|source| SealError::Json {
                context: "serializing new bundle payload".to_owned(),
                source,
            })?;

        self.run_command(
            Some(repo_root),
            &[
                "encrypt",
                "--input-type",
                "json",
                "--output-type",
                format.sops_type(),
                "--filename-override",
                rel_path,
                "/dev/stdin",
            ],
            Some(&payload),
            None,
        )
    }

    fn set_key(
        &self,
        repo_root: &Path,
        rel_path: &str,
        key: &SecretName,
        value: &SecretValue,
    ) -> Result<(), SealError> {
        let json_val = serde_json::to_vec(&JsonValue::String(value.expose().to_owned())).map_err(
            |source| SealError::Json {
                context: format!("serializing value for key {key}"),
                source,
            },
        )?;
        let key_expr = format!("[\"{}\"]", key.as_str());
        let _ = self.run_command(
            Some(repo_root),
            &["set", "--value-stdin", rel_path, &key_expr],
            Some(&json_val),
            None,
        )?;
        Ok(())
    }

    fn unset_key(
        &self,
        repo_root: &Path,
        rel_path: &str,
        key: &SecretName,
    ) -> Result<(), SealError> {
        let key_expr = format!("[\"{}\"]", key.as_str());
        let _ = self.run_command(Some(repo_root), &["unset", rel_path, &key_expr], None, None)?;
        Ok(())
    }

    fn version(&self) -> Result<String, SealError> {
        let stdout = self.run_command(None, &["--version"], None, None)?;
        Ok(stdout.lines().next().unwrap_or_default().trim().to_owned())
    }
}
