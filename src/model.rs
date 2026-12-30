//! Domain types and structured output models for `seal`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SealError;

/// Environment variable prefixes reserved for secret-management tooling.
pub const RESERVED_PREFIXES: &[&str] = &["SOPS_", "AGE_", "INFISICAL_", "SEAL_"];

/// Exact environment variable names owned by the interactive shell/session or
/// runtime dynamic loaders/interpreters.
pub const SESSION_EXACT_NAMES: &[&str] = &[
    "HOME",
    "PATH",
    "PS1",
    "PS2",
    "PWD",
    "EDITOR",
    "XAUTHORITY",
    "USER",
    "LOGNAME",
    "TERM",
    "TERMINFO",
    "SHELL",
    "MAIL",
    "IFS",
    "ENV",
    "BASH_ENV",
    "ZDOTDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYLIB",
    "RUBYOPT",
];

/// Environment variable prefixes owned by the interactive shell/session or
/// dynamic loader.
pub const SESSION_PREFIXES: &[&str] = &["XDG_", "LC_", "BASH_FUNC_", "DYLD_"];

/// A validated secret environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SecretName(String);

impl SecretName {
    /// Parses and validates a secret variable name, rejecting reserved and
    /// session-owned environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidSecretName`], [`SealError::ReservedSecretName`],
    /// or [`SealError::SessionSecretName`] when the name violates policy.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        let mut chars = raw.chars();
        let Some(first) = chars.next() else {
            return Err(SealError::InvalidSecretName {
                name: raw.to_owned(),
            });
        };
        if !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(SealError::InvalidSecretName {
                name: raw.to_owned(),
            });
        }
        if is_reserved_env_name(raw) {
            return Err(SealError::ReservedSecretName {
                name: raw.to_owned(),
            });
        }
        if is_session_env_name(raw) {
            return Err(SealError::SessionSecretName {
                name: raw.to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated variable name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for SecretName {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Returns `true` when `name` starts with a reserved secret-tool prefix.
#[must_use]
pub fn is_reserved_env_name(name: &str) -> bool {
    RESERVED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Returns `true` when `name` is owned by the shell/session or loader environment.
#[must_use]
pub fn is_session_env_name(name: &str) -> bool {
    SESSION_EXACT_NAMES.contains(&name)
        || SESSION_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// A validated broker profile name (`[a-z0-9][a-z0-9-]*`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ProfileName(String);

impl ProfileName {
    /// Parses and validates a profile name.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidProfileName`] if the name is empty or contains
    /// disallowed characters.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        let mut chars = raw.chars();
        let Some(first) = chars.next() else {
            return Err(SealError::InvalidProfileName {
                name: raw.to_owned(),
            });
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit())
            || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(SealError::InvalidProfileName {
                name: raw.to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the profile name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ProfileName {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated 1Password secret reference (`op://<vault>/<item>/<field>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpReference(String);

impl OpReference {
    /// Parses and validates a 1Password `op://` URI.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidOpRef`] if the reference is malformed.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        let Some(rest) = raw.strip_prefix("op://") else {
            return Err(SealError::InvalidOpRef {
                reference: raw.to_owned(),
            });
        };
        if raw.chars().any(char::is_control) {
            return Err(SealError::InvalidOpRef {
                reference: raw.to_owned(),
            });
        }
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() < 3 || segments.iter().any(|segment| segment.trim().is_empty()) {
            return Err(SealError::InvalidOpRef {
                reference: raw.to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the reference as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for OpReference {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for OpReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A non-empty secret value scrubbed from memory on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    /// Constructs a validated secret value, scrubbing `raw` on validation error.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::EmptySecretValue`] or [`SealError::SecretContainsNull`].
    pub fn try_new(mut raw: String) -> Result<Self, SealError> {
        if raw.is_empty() {
            return Err(SealError::EmptySecretValue);
        }
        if raw.contains('\0') {
            raw.zeroize();
            return Err(SealError::SecretContainsNull);
        }
        Ok(Self(raw))
    }

    /// Exposes the inner secret slice solely for passing to `sops` stdin or a
    /// child process environment.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SecretValue {
    type Error = SealError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

/// Internal serde helper that scrubs deserialized secret strings on drop even
/// if parsing or validation fails partway through a JSON/YAML object.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct DeserializedSecret(String);

impl DeserializedSecret {
    pub(crate) fn into_secret_value(mut self) -> Result<SecretValue, SealError> {
        SecretValue::try_new(std::mem::take(&mut self.0))
    }
}

impl<'de> Deserialize<'de> for DeserializedSecret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Supported SOPS file serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleFormat {
    /// `.sops.json`
    Json,
    /// `.sops.yaml` or `.sops.yml`
    Yaml,
}

impl BundleFormat {
    /// Infers the SOPS bundle format from a file path, rejecting bare config
    /// files like `.sops.yaml`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::UnsupportedBundleFormat`] for unrecognized extensions.
    pub fn from_path(path: &Path) -> Result<Self, SealError> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name
            .strip_suffix(".sops.json")
            .is_some_and(|stem| !stem.is_empty())
        {
            Ok(Self::Json)
        } else if name
            .strip_suffix(".sops.yaml")
            .or_else(|| name.strip_suffix(".sops.yml"))
            .is_some_and(|stem| !stem.is_empty())
        {
            Ok(Self::Yaml)
        } else {
            Err(SealError::UnsupportedBundleFormat {
                path: path.to_path_buf(),
            })
        }
    }

    /// Returns the `sops` `--input-type` / `--output-type` flag value.
    #[must_use]
    pub const fn sops_type(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Yaml => "yaml",
        }
    }
}

/// Behavior when `unset_secret` targets a key absent from a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsetMode {
    /// Return [`SealError::KeyNotFound`] if the key is absent.
    RequirePresent,
    /// Succeed with `removed: false` if the key is already absent.
    IfExists,
}

/// Outcome of writing a secret key into a SOPS bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WriteStatus {
    /// Created a new encrypted bundle containing the key.
    Created,
    /// Updated or inserted the key in an existing bundle.
    Written,
    /// Existing value already matched; bundle left byte-identical.
    Unchanged,
}

impl fmt::Display for WriteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created => f.write_str("created"),
            Self::Written => f.write_str("written"),
            Self::Unchanged => f.write_str("unchanged"),
        }
    }
}

/// Summary of a host broker profile entry from `policy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileEntry {
    /// Profile identifier.
    pub profile: String,
    /// Owning company or tenant label.
    pub company: String,
    /// Source bundle path recorded in policy.
    pub source: String,
}

/// Summary of a SOPS bundle discovered in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleSummary {
    /// Repository-relative bundle path.
    pub path: String,
    /// Bundle format (`json` or `yaml`).
    pub format: BundleFormat,
    /// Number of secret keys in the bundle.
    pub key_count: usize,
    /// Number of `age` recipients on the bundle.
    pub recipient_count: usize,
}

/// Secret key names discovered in a bundle or profile (never values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleKeys {
    /// Resolved target description (bundle path or profile name).
    pub target: String,
    /// Resolved bundle file path.
    pub path: PathBuf,
    /// Sorted list of secret key names.
    pub keys: Vec<String>,
}

/// Outcome of writing a single key in `seal set`, `seal import-op`, or `seal deliver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriteOutcome {
    /// Repository-relative bundle path.
    pub bundle: String,
    /// Secret key name.
    pub key: String,
    /// Write outcome.
    pub status: WriteStatus,
}

/// Outcome of `seal unset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsetOutcome {
    /// Bundle path.
    pub bundle: String,
    /// Secret key name.
    pub key: String,
    /// Whether the key was removed (`false` only under [`UnsetMode::IfExists`]).
    pub removed: bool,
}

/// Verification result for one SOPS bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleCheck {
    /// Repository-relative bundle path.
    pub path: String,
    /// Whether every check passed.
    pub ok: bool,
    /// Number of encrypted secret keys checked.
    pub key_count: usize,
    /// Number of `age` recipients verified.
    pub recipient_count: usize,
    /// List of failures found (empty when `ok == true`).
    pub errors: Vec<String>,
}

/// Aggregated report for `seal verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// Overall pass/fail status.
    pub ok: bool,
    /// Total bundles inspected.
    pub checked: usize,
    /// Bundles with one or more failures.
    pub failed: usize,
    /// Per-bundle check results.
    pub bundles: Vec<BundleCheck>,
}

/// Availability status of an external CLI tool checked by `seal check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolStatus {
    /// Tool name (`sops`, `age`, `op`).
    pub name: String,
    /// Whether the tool was executable.
    pub available: bool,
    /// First line of `--version` output when available.
    pub version: Option<String>,
}

/// Diagnostic report for `seal check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// Whether required tooling (`sops`) is ready.
    pub ok: bool,
    /// Individual tool statuses.
    pub tools: Vec<ToolStatus>,
    /// Whether `.sops.yaml` exists and parses cleanly in the repo root.
    pub sops_config_ok: bool,
    /// Number of creation rules in `.sops.yaml` when present.
    pub creation_rules: usize,
    /// Error summary when `.sops.yaml` could not be loaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sops_config_error: Option<String>,
    /// Whether the host broker policy exists and parses cleanly.
    pub broker_policy_ok: bool,
    /// Number of declared broker profiles when present.
    pub broker_profiles: usize,
    /// Error summary when broker policy could not be loaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker_policy_error: Option<String>,
}
