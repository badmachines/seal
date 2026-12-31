//! Domain types and structured output models for `seal`.

use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::age_keys::{contains_secret_marker, validate_age_recipient};
use crate::error::SealError;

/// Environment variable prefixes reserved for secret-management tooling.
pub const RESERVED_PREFIXES: &[&str] = &["SOPS_", "AGE_", "INFISICAL_", "SEAL_", "OP_"];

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
pub const SESSION_PREFIXES: &[&str] = &["XDG_", "LC_", "BASH_FUNC_", "DYLD_", "LD_"];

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

/// A cryptographically validated public `age` recipient (`age1...`,
/// `age1pq1...`, `age1tag1...`, `age1tagpq1...`, or plugin `age1<plugin>1...`).
///
/// Rejects private keys (`AGE-SECRET-KEY-1...`), plugin identities, uppercase
/// strings, and malformed Bech32 tokens without echoing secret material.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AgeRecipient(String);

impl AgeRecipient {
    /// Parses and cryptographically validates a public `age` recipient.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidAgeRecipient`] when invalid or secret material
    /// is provided.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        validate_age_recipient(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated public `age` recipient string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for AgeRecipient {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for AgeRecipient {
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
    /// Invalid values that do not begin with `op://` or that contain control
    /// characters or private-key markers are redacted in the returned error.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidOpRef`] if the reference is malformed.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        let Some(rest) = raw.strip_prefix("op://") else {
            return Err(SealError::InvalidOpRef {
                reference: redact_op_ref_for_error(raw),
            });
        };
        if raw.chars().any(char::is_control) || contains_secret_marker(raw) {
            return Err(SealError::InvalidOpRef {
                reference: redact_op_ref_for_error(raw),
            });
        }
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() < 3 || segments.iter().any(|segment| segment.trim().is_empty()) {
            return Err(SealError::InvalidOpRef {
                reference: redact_op_ref_for_error(raw),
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

fn redact_op_ref_for_error(raw: &str) -> String {
    let is_safe = raw.starts_with("op://")
        && raw.len() <= 256
        && !raw.chars().any(char::is_control)
        && !contains_secret_marker(raw);
    if is_safe {
        raw.to_owned()
    } else {
        "[REDACTED]".to_owned()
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

/// A validated 1Password vault name/ID or item title argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpItemSegment(String);

impl OpItemSegment {
    /// Parses and validates a 1Password vault or item title segment.
    ///
    /// Rejects empty/whitespace-only values, leading/trailing whitespace, `/`,
    /// and control characters.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidOpItemTarget`] when invalid.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        if raw.trim().is_empty() {
            return Err(SealError::InvalidOpItemTarget {
                field: "segment".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if raw != raw.trim() {
            return Err(SealError::InvalidOpItemTarget {
                field: "segment".to_owned(),
                reason: "must not have leading or trailing whitespace".to_owned(),
            });
        }
        if raw.contains('/') {
            return Err(SealError::InvalidOpItemTarget {
                field: "segment".to_owned(),
                reason: "must not contain '/'".to_owned(),
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(SealError::InvalidOpItemTarget {
                field: "segment".to_owned(),
                reason: "must not contain control characters".to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated segment as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for OpItemSegment {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for OpItemSegment {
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

/// Outcome of rekeying a single SOPS bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RekeyStatus {
    /// Bundle recipients were updated to match `.sops.yaml`.
    Rekeyed,
    /// Bundle recipients already matched `.sops.yaml`; file left untouched.
    Unchanged,
}

impl fmt::Display for RekeyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rekeyed => f.write_str("rekeyed"),
            Self::Unchanged => f.write_str("unchanged"),
        }
    }
}

/// Outcome of `seal rekey` for a single SOPS bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RekeyOutcome {
    /// Repository-relative bundle path.
    pub bundle: String,
    /// Whether the bundle was rekeyed or already matched `.sops.yaml`.
    pub status: RekeyStatus,
    /// Number of expected `age` recipients from `.sops.yaml`.
    pub recipient_count: usize,
}

/// Key-name diff between two SOPS bundles or broker profiles (zero decryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleDiff {
    /// Left target label.
    pub left: String,
    /// Resolved left bundle path.
    pub left_path: PathBuf,
    /// Right target label.
    pub right: String,
    /// Resolved right bundle path.
    pub right_path: PathBuf,
    /// Whether both targets define the exact same set of key names.
    pub in_sync: bool,
    /// Sorted keys present only in the left target.
    pub only_in_left: Vec<String>,
    /// Sorted keys present only in the right target.
    pub only_in_right: Vec<String>,
}

/// Result of `seal keygen` (never contains the private key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeygenOutcome {
    /// Generated `age1...` public recipient key.
    pub public_key: String,
    /// 1Password secret reference for the stored private key.
    pub op_ref: OpReference,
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
    /// Sorted unencrypted leaf key paths discovered in this bundle (never values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unencrypted_leaves: Vec<String>,
}

/// A stray file or disallowed symlink found under `--secrets-dir` in `--strict` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StrayFileFinding {
    /// Repository-relative forward-slash path of the offending entry.
    pub path: String,
    /// Sanitized reason the entry was rejected.
    pub reason: String,
}

/// A `.sops.yaml` creation rule or verified bundle missing required `age` recipient(s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingRecipientFinding {
    /// Scope of the failure (`"creation_rule"` or `"bundle"`).
    pub scope: String,
    /// Rule `path_regex` (for `"creation_rule"`) or repo-relative bundle path (for `"bundle"`).
    pub target: String,
    /// Sorted required `age` recipients absent from `target`.
    pub missing: Vec<String>,
}

/// Key-parity verification result for one `parity` group declared in `.seal.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParityCheck {
    /// Bundle paths declared in the parity group.
    pub bundles: Vec<String>,
    /// Whether every bundle in the group defines the exact same key names.
    pub ok: bool,
    /// Missing-key or inspection failures found in this parity group.
    pub errors: Vec<String>,
}

/// Aggregated report for `seal verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// Overall pass/fail status (bundles, parity groups, strict checks, and required recipients).
    pub ok: bool,
    /// Whether `--strict` verification mode was enabled.
    pub strict: bool,
    /// Total bundles inspected.
    pub checked: usize,
    /// Bundles with one or more failures.
    pub failed: usize,
    /// Per-bundle check results.
    pub bundles: Vec<BundleCheck>,
    /// Parity group check results from `.seal.toml` when running repo-wide verify.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parity: Vec<ParityCheck>,
    /// `.sops.yaml` structural errors discovered during strict verification.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub config_errors: Vec<String>,
    /// Stray non-bundle files or symlinks discovered under `--secrets-dir` in `--strict` mode.
    pub stray_files: Vec<StrayFileFinding>,
    /// `.sops.yaml` creation rules or bundles missing one or more `--require-recipient` keys.
    pub missing_required_recipients: Vec<MissingRecipientFinding>,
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

/// Status of `.sops.yaml` in the repository root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SopsConfigStatus {
    /// Whether `.sops.yaml` exists and parses cleanly in the repo root.
    pub ok: bool,
    /// Number of creation rules in `.sops.yaml` when present.
    pub creation_rules: usize,
    /// Error summary when `.sops.yaml` could not be loaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Status of the optional `.seal.toml` repository configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealConfigStatus {
    /// Whether `.seal.toml` exists in the repository root.
    pub present: bool,
    /// Whether `.seal.toml` parsed and validated cleanly (`true` when absent).
    pub ok: bool,
    /// Number of `[[keys]]` rules declared in `.seal.toml`.
    pub key_rules: usize,
    /// Number of `parity` groups declared in `.seal.toml`.
    pub parity_groups: usize,
    /// Error summary when `.seal.toml` exists but failed to load or validate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Key-resolution mode persisted in `~/.config/seal/config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserConfigMode {
    /// Resolve keys via 1Password (`op`) using repo `.seal.toml` rules and/or
    /// an optional user-level default `op_ref`.
    Op,
    /// Use an explicit local `age` private key file.
    File,
    /// Delegate to ambient `SOPS_AGE_KEY*` environment variables or default SOPS key file.
    Ambient,
}

impl UserConfigMode {
    /// Returns the canonical lowercase string name of the mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Op => "op",
            Self::File => "file",
            Self::Ambient => "ambient",
        }
    }
}

impl fmt::Display for UserConfigMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UserConfigMode {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "op" => Ok(Self::Op),
            "file" => Ok(Self::File),
            "ambient" => Ok(Self::Ambient),
            _ => Err(SealError::Config {
                context: "parsing user config mode".to_owned(),
                reason: "expected one of: op, file, ambient".to_owned(),
            }),
        }
    }
}

/// Status of the user-level `~/.config/seal/config.toml` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserConfigStatus {
    /// Whether the user config file exists on disk.
    pub present: bool,
    /// Whether the user config loaded and validated cleanly (`true` when absent).
    pub ok: bool,
    /// Resolved user config path, when determinable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Configured key mode (`op`, `file`, or `ambient`) when present and valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<UserConfigMode>,
    /// Error summary when the user config exists but failed to load or validate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of `seal init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InitOutcome {
    /// Path where the user config was written.
    pub path: PathBuf,
    /// Selected key resolution mode (`op`, `file`, or `ambient`).
    pub mode: UserConfigMode,
    /// Optional default 1Password `op://` reference (for `op` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_ref: Option<OpReference>,
    /// Configured `age` private key file path (for `file` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_key_file: Option<PathBuf>,
    /// Actionable next steps for the user.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
}

/// Status of the host broker `policy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokerPolicyStatus {
    /// Whether the host broker policy exists and parses cleanly.
    pub ok: bool,
    /// Number of declared broker profiles when present.
    pub profiles: usize,
    /// Error summary when broker policy could not be loaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Diagnostic report for `seal check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// Whether required tooling (`sops`) is ready.
    pub ok: bool,
    /// Individual tool statuses.
    pub tools: Vec<ToolStatus>,
    /// Label describing which `age` key source is active (never key values).
    pub age_key_source: String,
    /// Whether `OP_SERVICE_ACCOUNT_TOKEN` is set in the environment.
    pub op_service_account_token_set: bool,
    /// Status of the user-level `~/.config/seal/config.toml` configuration.
    pub user_config: UserConfigStatus,
    /// Status of `.sops.yaml` in the repository root.
    pub sops_config: SopsConfigStatus,
    /// Status of the optional `.seal.toml` repository configuration.
    pub seal_config: SealConfigStatus,
    /// Status of the host broker `policy.json`.
    pub broker_policy: BrokerPolicyStatus,
}

/// Canonical GitHub repository hosting `seal` releases.
pub const GITHUB_REPO: &str = "badmachines/seal";

/// External package manager detected as owning the installed `seal` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageManager {
    /// Installed via `mise`.
    Mise,
    /// Installed via Homebrew (`brew`).
    Homebrew,
    /// Installed via `cargo install`.
    Cargo,
}

impl PackageManager {
    /// Returns the canonical lowercase manager name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mise => "mise",
            Self::Homebrew => "homebrew",
            Self::Cargo => "cargo",
        }
    }

    /// Returns the recommended upgrade command for this package manager.
    #[must_use]
    pub fn upgrade_command(self, tag: &VersionTag) -> String {
        match self {
            Self::Mise => format!("mise upgrade github:{GITHUB_REPO}"),
            Self::Homebrew => "brew upgrade seal".to_owned(),
            Self::Cargo => format!(
                "cargo install --git https://github.com/{GITHUB_REPO}.git --tag {tag} --locked"
            ),
        }
    }
}

impl fmt::Display for PackageManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PrereleaseIdent {
    Numeric(u64),
    Alphanumeric(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alphanumeric(_)) => Ordering::Less,
            (Self::Alphanumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alphanumeric(a), Self::Alphanumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A strictly validated, normalized semantic version release tag (e.g. `v0.6.0`).
///
/// Implements Semantic Versioning 2.0.0 precedence ordering: numeric
/// `(major, minor, patch)` comparison followed by prerelease comparison where
/// normal releases sort higher than prereleases and numeric prerelease
/// identifiers sort numerically below alphanumeric identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VersionTag {
    raw: String,
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<PrereleaseIdent>,
}

impl VersionTag {
    /// Parses and normalizes a semantic version tag (`vX.Y.Z` or `X.Y.Z`, with
    /// optional `-prerelease`), rejecting leading zeros on numeric components,
    /// path separators, `..`, whitespace, and control characters.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidVersionTag`] when malformed.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        const MAX_TAG_LEN: usize = 64;

        let err = |reason: &str| SealError::InvalidVersionTag {
            tag: raw.to_owned(),
            reason: reason.to_owned(),
        };

        if raw.is_empty() {
            return Err(err("must not be empty"));
        }
        if raw.len() > MAX_TAG_LEN {
            return Err(err("exceeds maximum length of 64 characters"));
        }
        if raw.chars().any(char::is_control) {
            return Err(err("must not contain control characters"));
        }
        if raw.contains('/') || raw.contains('\\') || raw.contains("..") {
            return Err(err("must not contain path separators or '..'"));
        }
        if raw != raw.trim() {
            return Err(err("must not contain leading or trailing whitespace"));
        }

        let core = raw.strip_prefix('v').unwrap_or(raw);
        let (xyz, prerelease_raw) = match core.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (core, None),
        };

        let mut parts = xyz.split('.');
        let (Some(major_str), Some(minor_str), Some(patch_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(err("expected semver tag like v0.6.0 or 0.6.0"));
        };

        let major = parse_semver_u64(major_str, &err)?;
        let minor = parse_semver_u64(minor_str, &err)?;
        let patch = parse_semver_u64(patch_str, &err)?;

        let mut prerelease = Vec::new();
        if let Some(pre) = prerelease_raw {
            if pre.is_empty() {
                return Err(err("prerelease suffix must not be empty"));
            }
            for ident in pre.split('.') {
                if ident.is_empty()
                    || !ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(err(
                        "prerelease identifiers must be non-empty ASCII [0-9A-Za-z-]",
                    ));
                }
                if ident.bytes().all(|b| b.is_ascii_digit()) {
                    let num = parse_semver_u64(ident, &err)?;
                    prerelease.push(PrereleaseIdent::Numeric(num));
                } else {
                    prerelease.push(PrereleaseIdent::Alphanumeric(ident.to_owned()));
                }
            }
        }

        Ok(Self {
            raw: format!("v{core}"),
            major,
            minor,
            patch,
            prerelease,
        })
    }

    /// Returns the normalized tag including the leading `v` (e.g. `v0.6.0`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the semantic version without the leading `v` (e.g. `0.6.0`).
    #[must_use]
    pub fn without_v(&self) -> &str {
        self.raw.strip_prefix('v').unwrap_or(&self.raw)
    }
}

fn parse_semver_u64(part: &str, make_err: &dyn Fn(&str) -> SealError) -> Result<u64, SealError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(make_err("numeric version components must be ASCII digits"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(make_err(
            "numeric version components must not have leading zeros",
        ));
    }
    match part.parse::<u64>() {
        Ok(num) => Ok(num),
        Err(_parse_err) => Err(make_err("numeric version component overflows u64")),
    }
}

impl Ord for VersionTag {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for VersionTag {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for VersionTag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.raw)
    }
}

impl FromStr for VersionTag {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for VersionTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Outcome status of `seal update`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    /// Installed binary already matches (or is newer than) the target release version.
    UpToDate,
    /// A different release version is available (`--check` mode).
    UpdateAvailable,
    /// Binary was verified and atomically replaced with the target release.
    Updated,
}

impl fmt::Display for UpdateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpToDate => f.write_str("up-to-date"),
            Self::UpdateAvailable => f.write_str("update-available"),
            Self::Updated => f.write_str("updated"),
        }
    }
}

/// Structured result of `seal update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateOutcome {
    /// Currently installed version tag (e.g. `v0.6.0`).
    pub current_version: VersionTag,
    /// Resolved target release version tag (e.g. `v0.6.0`).
    pub target_version: VersionTag,
    /// Update status (`up_to_date`, `update_available`, or `updated`).
    pub status: UpdateStatus,
    /// Target platform triple (e.g. `x86_64-unknown-linux-musl`).
    pub target: String,
    /// Path of the installed `seal` executable.
    pub install_path: PathBuf,
    /// Package manager owning `install_path`, when detected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<PackageManager>,
    /// Recommended upgrade command when `managed_by` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_command: Option<String>,
}
