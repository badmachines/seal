//! SOPS process runner and zero-decryption bundle metadata inspection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value as JsonValue;
use zeroize::{Zeroize, Zeroizing};

use crate::error::SealError;
use crate::model::{BundleFormat, DeserializedSecret, SecretName, SecretValue};
use crate::policy::require_regular_bundle_file;

/// Prefix marking a SOPS-encrypted scalar value.
const SOPS_ENC_PREFIX: &str = "ENC[";

/// Maximum characters preserved from external tool stderr excerpts.
const MAX_STDERR_EXCERPT_CHARS: usize = 400;

/// Ambient SOPS recipient-override variables stripped during `encrypt_new` so
/// `.sops.yaml` creation rules remain the sole authority.
const SOPS_RECIPIENT_OVERRIDE_VARS: &[&str] = &[
    "SOPS_AGE_RECIPIENTS",
    "SOPS_KMS_ARN",
    "SOPS_PGP_FP",
    "SOPS_GCP_KMS_IDS",
    "SOPS_AZURE_KEYVAULT_URLS",
    "SOPS_VAULT_URIS",
    "SOPS_HUAWEICLOUD_KMS_IDS",
];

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
        BundleFormat::Json => {
            serde_json::from_str(&content).map_err(|err| SealError::MalformedBundle {
                path: path.to_path_buf(),
                reason: format!(
                    "invalid JSON (line {}, column {})",
                    err.line(),
                    err.column()
                ),
            })?
        }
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
        .and_then(|sops| sops.get("mac"))
        .and_then(JsonValue::as_str)
        .is_some_and(|mac| mac.starts_with(SOPS_ENC_PREFIX));

    let mut recipients = BTreeSet::new();
    if let Some(age_entries) = sops_meta
        .and_then(|sops| sops.get("age"))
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

/// Sanitizes and caps external command stderr output so diagnostics stay
/// concise and control-character-free.
#[must_use]
pub fn sanitize_stderr(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4)
        .map(|line| {
            line.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
        })
        .collect();
    let joined = lines.join(" | ");
    if joined.chars().count() > MAX_STDERR_EXCERPT_CHARS {
        let mut truncated: String = joined.chars().take(MAX_STDERR_EXCERPT_CHARS).collect();
        truncated.push_str("...");
        truncated
    } else {
        joined
    }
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
        strip_recipient_overrides: bool,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--disable-version-check")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        if strip_recipient_overrides {
            for var in SOPS_RECIPIENT_OVERRIDE_VARS {
                cmd.env_remove(var);
            }
        }
        if let Some(key_file) = self.age_key_file.as_deref() {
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

        let mut write_err: Option<io::Error> = None;
        if let Some(bytes) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            if let Err(err) = stdin.write_all(bytes) {
                write_err = Some(err);
            }
            drop(stdin);
        }

        let output = child.wait_with_output().map_err(|source| SealError::Io {
            context: format!("waiting on {}", self.binary.display()),
            source,
        })?;

        if !output.status.success() {
            let mut stdout_to_scrub = output.stdout;
            stdout_to_scrub.zeroize();
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: output.status.code(),
                stderr: sanitize_stderr(&output.stderr),
            });
        }

        if let Some(source) = write_err {
            let mut stdout_to_scrub = output.stdout;
            stdout_to_scrub.zeroize();
            return Err(SealError::Io {
                context: format!("writing stdin to {}", self.binary.display()),
                source,
            });
        }

        Ok(Zeroizing::new(output.stdout))
    }
}

impl SopsRunner for ProcessSops {
    fn decrypt_map(
        &self,
        bundle: &Path,
        format: BundleFormat,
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
            false,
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
            true,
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
            false,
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
        let _ = self.run_command(
            Some(repo_root),
            &["unset", "--", rel_path, &key_expr],
            None,
            false,
        )?;
        Ok(())
    }

    fn version(&self) -> Result<String, SealError> {
        let stdout_bytes = self.run_command(None, &["--version"], None, false)?;
        let text = String::from_utf8_lossy(&stdout_bytes);
        let line = text.lines().next().unwrap_or_default().trim();
        if line.is_empty() {
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: Some(0),
                stderr: "sops --version produced empty output".to_owned(),
            });
        }
        Ok(line.to_owned())
    }
}
