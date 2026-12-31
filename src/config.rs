//! Optional repository configuration (`.seal.toml`), user-level preferences
//! (`~/.config/seal/config.toml`), and 5-tier per-invocation `age` key
//! resolution with zeroized in-memory caching.

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use regex::Regex;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::age_keys::contains_secret_marker;
use crate::atomic_fs::{AtomicWritePermissions, write_file_atomic};
use crate::error::SealError;
use crate::model::{OpReference, SecretValue, UserConfigMode};
use crate::onepassword::OpRunner;

/// Default filename for optional repository-level `seal` configuration.
pub const SEAL_CONFIG_FILE: &str = ".seal.toml";

/// Default relative path under `$XDG_CONFIG_HOME` / `%APPDATA%` (or `$HOME/.config`)
/// for user-level non-secret preferences.
pub const USER_CONFIG_REL_PATH: &str = "seal/config.toml";

/// Resolved `age` private key source for a single SOPS operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedAgeKey {
    /// Inherit ambient `sops` environment variables and default key file.
    Ambient,
    /// Use an explicit `age` private key file (`SOPS_AGE_KEY_FILE`).
    File(PathBuf),
    /// Use an in-memory `age` private key (`SOPS_AGE_KEY`), scrubbed on drop.
    Inline(SecretValue),
}

/// Validated non-secret user preferences stored in `~/.config/seal/config.toml`.
///
/// Never stores private keys, tokens, or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserConfig {
    /// 1Password (`op`) key mode with an optional fallback `op://` reference.
    Op {
        /// Optional default 1Password `op://` reference when no `.seal.toml` rule matches.
        op_ref: Option<OpReference>,
    },
    /// Local `age` private key file mode.
    File {
        /// Validated absolute path to the `age` private key file.
        age_key_file: PathBuf,
    },
    /// Ambient SOPS environment / default key-file mode.
    Ambient,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUserConfig {
    mode: UserConfigMode,
    #[serde(default)]
    op_ref: Option<String>,
    #[serde(default)]
    age_key_file: Option<String>,
}

impl UserConfig {
    /// Returns the configured mode discriminant.
    #[must_use]
    pub const fn mode(&self) -> UserConfigMode {
        match self {
            Self::Op { .. } => UserConfigMode::Op,
            Self::File { .. } => UserConfigMode::File,
            Self::Ambient => UserConfigMode::Ambient,
        }
    }

    /// Returns the configured optional default `op://` reference, if any.
    #[must_use]
    pub const fn op_ref(&self) -> Option<&OpReference> {
        match self {
            Self::Op { op_ref } => op_ref.as_ref(),
            Self::File { .. } | Self::Ambient => None,
        }
    }

    /// Returns the configured local `age` key file path, if in [`Self::File`] mode.
    #[must_use]
    pub fn age_key_file(&self) -> Option<&Path> {
        match self {
            Self::File { age_key_file } => Some(age_key_file.as_path()),
            Self::Op { .. } | Self::Ambient => None,
        }
    }

    /// Loads and validates a user config file if it exists.
    ///
    /// Returns `Ok(None)` when `path` does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::SymlinkDisallowed`], [`SealError::NotARegularFile`],
    /// [`SealError::Io`], [`SealError::Config`], or [`SealError::InvalidOpRef`].
    pub fn load_optional(path: &Path) -> Result<Option<Self>, SealError> {
        let Some(content) = read_optional_regular_file(path)? else {
            return Ok(None);
        };
        Self::parse(&content).map(Some)
    }

    /// Parses and validates user config TOML text using the current process home directory.
    ///
    /// Parse errors report only structural line/column information and never
    /// echo raw file snippets.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Config`] or [`SealError::InvalidOpRef`].
    pub fn parse(input: &str) -> Result<Self, SealError> {
        let home = process_home_dir();
        Self::parse_with_home(input, home.as_deref())
    }

    fn parse_with_home(input: &str, home: Option<&OsStr>) -> Result<Self, SealError> {
        let raw: RawUserConfig = parse_toml_sanitized(input, "parsing user config")?;

        match raw.mode {
            UserConfigMode::Op => {
                if raw.age_key_file.is_some() {
                    return Err(SealError::Config {
                        context: "validating user config".to_owned(),
                        reason: "age_key_file is only allowed when mode = \"file\"".to_owned(),
                    });
                }
                let op_ref = raw.op_ref.as_deref().map(OpReference::parse).transpose()?;
                Ok(Self::Op { op_ref })
            }
            UserConfigMode::File => {
                if raw.op_ref.is_some() {
                    return Err(SealError::Config {
                        context: "validating user config".to_owned(),
                        reason: "op_ref is only allowed when mode = \"op\"".to_owned(),
                    });
                }
                let Some(raw_path) = raw.age_key_file.as_deref() else {
                    return Err(SealError::Config {
                        context: "validating user config".to_owned(),
                        reason: "age_key_file is required when mode = \"file\"".to_owned(),
                    });
                };
                let age_key_file = expand_age_key_file_path_with(raw_path, home)?;
                Ok(Self::File { age_key_file })
            }
            UserConfigMode::Ambient => {
                if raw.op_ref.is_some() || raw.age_key_file.is_some() {
                    return Err(SealError::Config {
                        context: "validating user config".to_owned(),
                        reason: "op_ref and age_key_file are disallowed when mode = \"ambient\""
                            .to_owned(),
                    });
                }
                Ok(Self::Ambient)
            }
        }
    }

    /// Serializes this user config into canonical TOML text after validating
    /// any manually constructed [`Self::File`] path.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Config`] if a `file` path is non-UTF-8, relative,
    /// empty, contains control characters, or contains secret-key markers.
    pub fn to_toml_string(&self) -> Result<String, SealError> {
        let mut out = format!(
            "mode = {}\n",
            format_toml_basic_string(self.mode().as_str())
        );
        match self {
            Self::Op {
                op_ref: Some(op_ref),
            } => {
                out.push_str("op_ref = ");
                out.push_str(&format_toml_basic_string(op_ref.as_str()));
                out.push('\n');
            }
            Self::File { age_key_file } => {
                let path_str = validate_serialized_age_key_file(age_key_file)?;
                out.push_str("age_key_file = ");
                out.push_str(&format_toml_basic_string(path_str));
                out.push('\n');
            }
            Self::Op { op_ref: None } | Self::Ambient => {}
        }
        Ok(out)
    }

    /// Atomically writes this user config to `path` with `0700` on newly
    /// created parent directories and `0600` file permissions on Unix.
    ///
    /// Refuses to overwrite an existing file unless `force` is `true`, and
    /// always rejects symlinks and non-regular files at `path` (as well as a
    /// symlinked parent directory).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::ConfigAlreadyExists`], [`SealError::SymlinkDisallowed`],
    /// [`SealError::NotARegularFile`], [`SealError::Config`], or [`SealError::Io`].
    pub fn write_atomic(&self, path: &Path, force: bool) -> Result<(), SealError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SealError::SymlinkDisallowed {
                        path: path.to_path_buf(),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(SealError::NotARegularFile {
                        path: path.to_path_buf(),
                    });
                }
                if !force {
                    return Err(SealError::ConfigAlreadyExists {
                        path: path.to_path_buf(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(SealError::Io {
                    context: format!("inspecting {}", path.display()),
                    source,
                });
            }
        }

        let serialized = self.to_toml_string()?;
        write_file_atomic(path, serialized.as_bytes(), AtomicWritePermissions::Private)
    }
}

fn validate_serialized_age_key_file(path: &Path) -> Result<&str, SealError> {
    let Some(path_str) = path.to_str() else {
        return Err(SealError::Config {
            context: "serializing user config".to_owned(),
            reason: "age_key_file path must be valid UTF-8".to_owned(),
        });
    };
    if path_str.trim().is_empty()
        || path_str.chars().any(char::is_control)
        || contains_secret_marker(path_str)
    {
        return Err(SealError::Config {
            context: "serializing user config".to_owned(),
            reason: "age_key_file must be a valid non-secret file path".to_owned(),
        });
    }
    if !path.is_absolute() {
        return Err(SealError::Config {
            context: "serializing user config".to_owned(),
            reason: "age_key_file must be an absolute path".to_owned(),
        });
    }
    Ok(path_str)
}

pub(crate) fn format_toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn read_optional_regular_file(path: &Path) -> Result<Option<String>, SealError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed {
                    path: path.to_path_buf(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(SealError::NotARegularFile {
                    path: path.to_path_buf(),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(SealError::Io {
                context: format!("inspecting {}", path.display()),
                source,
            });
        }
    }

    fs::read_to_string(path)
        .map(Some)
        .map_err(|source| SealError::Io {
            context: format!("reading {}", path.display()),
            source,
        })
}

fn parse_toml_sanitized<T: DeserializeOwned>(input: &str, context: &str) -> Result<T, SealError> {
    toml::from_str(input).map_err(|err| {
        let reason = match err.span() {
            Some(span) => {
                let (line, col) = byte_offset_to_line_col(input, span.start);
                format!("invalid TOML (line {line}, column {col})")
            }
            None => "invalid TOML syntax".to_owned(),
        };
        SealError::Config {
            context: context.to_owned(),
            reason,
        }
    })
}

fn process_home_dir() -> Option<OsString> {
    let home = env::var_os("HOME").filter(|h| !h.is_empty());
    #[cfg(windows)]
    {
        home.or_else(|| env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
    }
    #[cfg(not(windows))]
    {
        home
    }
}

/// Resolves the user config path from an optional explicit override (`--user-config`
/// / `SEAL_CONFIG`), `$XDG_CONFIG_HOME/seal/config.toml`, `%APPDATA%\seal\config.toml`
/// (on Windows), or `$HOME/.config/seal/config.toml`.
#[must_use]
pub fn resolve_user_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    let xdg = env::var_os("XDG_CONFIG_HOME");
    let appdata = env::var_os("APPDATA");
    let home = process_home_dir();
    resolve_user_config_path_with(
        explicit,
        xdg.as_deref(),
        appdata.as_deref(),
        home.as_deref(),
    )
}

fn resolve_user_config_path_with(
    explicit: Option<&Path>,
    xdg_config_home: Option<&OsStr>,
    appdata: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(path) = explicit
        && !path.as_os_str().is_empty()
    {
        return Some(path.to_path_buf());
    }
    if let Some(xdg) = xdg_config_home
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join(USER_CONFIG_REL_PATH));
    }
    if cfg!(windows)
        && let Some(dir) = appdata
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir).join(USER_CONFIG_REL_PATH));
    }
    if let Some(home_dir) = home
        && !home_dir.is_empty()
    {
        return Some(
            PathBuf::from(home_dir)
                .join(".config")
                .join(USER_CONFIG_REL_PATH),
        );
    }
    None
}

/// Returns SOPS's platform default `age` key file path (`keys.txt`), if determinable.
#[must_use]
pub fn default_sops_age_key_file() -> Option<PathBuf> {
    let xdg = env::var_os("XDG_CONFIG_HOME");
    let appdata = env::var_os("APPDATA");
    let home = process_home_dir();
    default_sops_age_key_file_with(xdg.as_deref(), appdata.as_deref(), home.as_deref())
}

fn default_sops_age_key_file_with(
    xdg_config_home: Option<&OsStr>,
    appdata: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config_home
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("sops/age/keys.txt"));
    }
    if cfg!(windows)
        && let Some(dir) = appdata
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir).join("sops/age/keys.txt"));
    }
    if let Some(home_dir) = home
        && !home_dir.is_empty()
    {
        if cfg!(target_os = "macos") {
            return Some(
                PathBuf::from(home_dir).join("Library/Application Support/sops/age/keys.txt"),
            );
        }
        return Some(PathBuf::from(home_dir).join(".config/sops/age/keys.txt"));
    }
    None
}

/// Validates and expands a local `age` private key file path (expanding a
/// leading `~/` — or `~\` on Windows — against `$HOME` / `%USERPROFILE%` and
/// requiring an absolute path).
///
/// # Errors
///
/// Returns [`SealError::Config`] if the path is empty, contains control
/// characters or private-key markers, cannot expand `~`, or is relative.
pub fn expand_age_key_file_path(raw: &str) -> Result<PathBuf, SealError> {
    let home = process_home_dir();
    expand_age_key_file_path_with(raw, home.as_deref())
}

fn expand_age_key_file_path_with(raw: &str, home: Option<&OsStr>) -> Result<PathBuf, SealError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SealError::Config {
            context: "validating age_key_file".to_owned(),
            reason: "age_key_file must not be empty".to_owned(),
        });
    }
    if trimmed.chars().any(char::is_control) || contains_secret_marker(trimmed) {
        return Err(SealError::Config {
            context: "validating age_key_file".to_owned(),
            reason: "age_key_file must be a file path, not a private key or control sequence"
                .to_owned(),
        });
    }

    let tilde_rest = trimmed
        .strip_prefix("~/")
        .or_else(|| cfg!(windows).then(|| trimmed.strip_prefix("~\\")).flatten());

    let expanded = if let Some(rest) = tilde_rest {
        if rest.is_empty()
            || rest.starts_with('/')
            || rest.starts_with('\\')
            || Path::new(rest).is_absolute()
        {
            return Err(SealError::Config {
                context: "validating age_key_file".to_owned(),
                reason: "age_key_file must point to a relative file path after '~/'".to_owned(),
            });
        }
        let Some(home_dir) = home.filter(|h| !h.is_empty()) else {
            return Err(SealError::Config {
                context: "expanding age_key_file".to_owned(),
                reason: "HOME is not set; provide an absolute path instead of '~/'".to_owned(),
            });
        };
        PathBuf::from(home_dir).join(rest)
    } else if trimmed == "~" {
        return Err(SealError::Config {
            context: "validating age_key_file".to_owned(),
            reason: "age_key_file must point to a key file, not '~'".to_owned(),
        });
    } else {
        PathBuf::from(trimmed)
    };

    if !expanded.is_absolute() {
        return Err(SealError::Config {
            context: "validating age_key_file".to_owned(),
            reason: "age_key_file must be an absolute path (or start with '~/')".to_owned(),
        });
    }

    Ok(expanded)
}

/// Whether an ambient SOPS `age` key source (`SOPS_AGE_KEY*` env var or
/// existing default SOPS `keys.txt`) is available on this host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AmbientKeyAvailability {
    /// No ambient `SOPS_AGE_KEY*` env var or default SOPS `keys.txt` was detected.
    #[default]
    Unavailable,
    /// At least one `SOPS_AGE_KEY*` env var is non-empty or the default SOPS
    /// `keys.txt` file exists.
    Available,
}

impl AmbientKeyAvailability {
    /// Detects ambient SOPS key availability from the current process
    /// environment and default SOPS key file location.
    #[must_use]
    pub fn detect() -> Self {
        let has_env = ["SOPS_AGE_KEY_CMD", "SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"]
            .iter()
            .any(|name| env::var_os(name).is_some_and(|val| !val.is_empty()));
        if has_env {
            return Self::Available;
        }
        if default_sops_age_key_file().is_some_and(|path| path.is_file()) {
            return Self::Available;
        }
        Self::Unavailable
    }
}

/// Parsed optional `.seal.toml` repository configuration.
#[derive(Debug, Clone)]
pub struct SealConfig {
    keys: Vec<CompiledKeyRule>,
    parity: Vec<Vec<String>>,
}

#[derive(Debug, Clone)]
struct CompiledKeyRule {
    regex: Regex,
    op_ref: OpReference,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSealConfig {
    #[serde(default)]
    keys: Vec<RawKeyRule>,
    #[serde(default)]
    parity: Vec<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeyRule {
    path_regex: String,
    op_ref: String,
}

impl SealConfig {
    /// Loads and validates `.seal.toml` from `repo_root` if present.
    ///
    /// Returns `Ok(None)` when `.seal.toml` does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::SymlinkDisallowed`], [`SealError::NotARegularFile`],
    /// [`SealError::Io`], [`SealError::Config`], or [`SealError::InvalidOpRef`].
    pub fn load_optional(repo_root: &Path) -> Result<Option<Self>, SealError> {
        let path = repo_root.join(SEAL_CONFIG_FILE);
        let Some(content) = read_optional_regular_file(&path)? else {
            return Ok(None);
        };
        Self::parse(&content).map(Some)
    }

    /// Parses and validates `.seal.toml` text.
    ///
    /// Parse failures are returned as opaque [`SealError::Config`] errors that
    /// report only structural line/column information and never echo raw TOML
    /// source snippets.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Config`] or [`SealError::InvalidOpRef`].
    pub fn parse(input: &str) -> Result<Self, SealError> {
        let context = format!("parsing {SEAL_CONFIG_FILE}");
        let raw: RawSealConfig = parse_toml_sanitized(input, &context)?;

        let mut keys = Vec::with_capacity(raw.keys.len());
        for rule in raw.keys {
            let regex = Regex::new(&rule.path_regex).map_err(|err| SealError::Config {
                context: format!(
                    "compiling path_regex {:?} in {SEAL_CONFIG_FILE}",
                    rule.path_regex
                ),
                reason: err.to_string(),
            })?;
            let op_ref = OpReference::parse(&rule.op_ref)?;
            keys.push(CompiledKeyRule { regex, op_ref });
        }

        let mut parity = Vec::with_capacity(raw.parity.len());
        for (idx, group) in raw.parity.into_iter().enumerate() {
            if group.len() < 2 {
                return Err(SealError::Config {
                    context: format!("validating parity in {SEAL_CONFIG_FILE}"),
                    reason: format!("parity group {idx} must contain at least 2 bundle paths"),
                });
            }
            let mut unique = BTreeSet::new();
            for entry in &group {
                validate_parity_path(idx, entry)?;
                if !unique.insert(entry.as_str()) {
                    return Err(SealError::Config {
                        context: format!("validating parity in {SEAL_CONFIG_FILE}"),
                        reason: format!(
                            "parity group {idx} contains duplicate bundle path {entry:?}"
                        ),
                    });
                }
            }
            parity.push(group);
        }

        Ok(Self { keys, parity })
    }

    /// Returns the first matching `op://` age-key reference for `rel_path`, if any.
    #[must_use]
    pub fn key_op_ref(&self, rel_path: &str) -> Option<&OpReference> {
        self.keys
            .iter()
            .find(|rule| rule.regex.is_match(rel_path))
            .map(|rule| &rule.op_ref)
    }

    /// Returns the number of configured `[[keys]]` rules.
    #[must_use]
    pub fn key_rule_count(&self) -> usize {
        self.keys.len()
    }

    /// Returns the declared bundle parity groups.
    #[must_use]
    pub fn parity_groups(&self) -> &[Vec<String>] {
        &self.parity
    }

    /// Returns the number of declared bundle parity groups.
    #[must_use]
    pub fn parity_group_count(&self) -> usize {
        self.parity.len()
    }
}

fn validate_parity_path(group_idx: usize, entry: &str) -> Result<(), SealError> {
    let invalid = |reason: &str| SealError::Config {
        context: format!("validating parity in {SEAL_CONFIG_FILE}"),
        reason: format!("parity group {group_idx} path {entry:?}: {reason}"),
    };

    if entry.trim().is_empty() || entry.chars().any(char::is_control) {
        return Err(SealError::Config {
            context: format!("validating parity in {SEAL_CONFIG_FILE}"),
            reason: format!("parity group {group_idx} contains an invalid bundle path"),
        });
    }
    if entry.contains('\\')
        || entry.starts_with('/')
        || entry.ends_with('/')
        || entry.contains("//")
    {
        return Err(invalid(
            "must be a normalized forward-slash repo-relative path",
        ));
    }
    for comp in Path::new(entry).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(invalid("must not contain '.', '..', or root segments"));
        }
    }
    Ok(())
}

/// Configuration and ambient inputs consulted by [`AgeKeyResolver`].
#[derive(Debug, Clone, Default)]
pub struct AgeKeySources {
    /// Tier 1: explicit `--age-key-file` / `SEAL_AGE_KEY_FILE`.
    pub explicit_file: Option<PathBuf>,
    /// Tier 1: explicit `--age-key-op-ref` / `SEAL_AGE_KEY_OP_REF`.
    pub explicit_op_ref: Option<OpReference>,
    /// Tier 2: repository `.seal.toml` configuration.
    pub seal_config: Option<SealConfig>,
    /// Tier 3: user-level `~/.config/seal/config.toml` preferences.
    pub user_config: Option<UserConfig>,
    /// Tier 4: whether ambient SOPS env vars or default `keys.txt` exist.
    pub ambient: AmbientKeyAvailability,
}

/// Resolves `age` private keys for SOPS decryption operations with an
/// invocation-scoped, zeroized in-memory cache for 1Password (`op://`) reads.
///
/// 5-tier precedence order:
/// 1. Explicit `--age-key-file` / `SEAL_AGE_KEY_FILE` (`ResolvedAgeKey::File`)
///    or `--age-key-op-ref` / `SEAL_AGE_KEY_OP_REF` (`ResolvedAgeKey::Inline`)
/// 2. Matching repository `.seal.toml` `[[keys]]` rule (`ResolvedAgeKey::Inline`)
/// 3. User `~/.config/seal/config.toml`:
///    - `mode = "op"` with `op_ref` (`ResolvedAgeKey::Inline`), or without
///      `op_ref` (`Err(SealError::Config)` — strict, never silently falls back to
///      ambient local key files)
///    - `mode = "file"` (`ResolvedAgeKey::File`)
///    - `mode = "ambient"` (`ResolvedAgeKey::Ambient`)
/// 4. Ambient `SOPS_AGE_KEY*` env var or existing default SOPS `keys.txt`
///    (`ResolvedAgeKey::Ambient`)
/// 5. Unconfigured (`Err(SealError::NotInitialized)`)
pub struct AgeKeyResolver<'a> {
    op: &'a dyn OpRunner,
    sources: AgeKeySources,
    cache: Mutex<HashMap<String, SecretValue>>,
}

impl<'a> AgeKeyResolver<'a> {
    /// Creates a new resolver with the given 1Password runner and key sources.
    #[must_use]
    pub fn new(op: &'a dyn OpRunner, sources: AgeKeySources) -> Self {
        Self {
            op,
            sources,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves the [`ResolvedAgeKey`] for a repository-relative bundle path.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::NotInitialized`] when no key source is configured
    /// across Tiers 1–4, [`SealError::Config`] when user config is in `op` mode
    /// without a default `op_ref` or matching `.seal.toml` rule, or any `op`
    /// error when fetching a 1Password key.
    pub fn resolve(&self, rel_path: Option<&str>) -> Result<ResolvedAgeKey, SealError> {
        // Tier 1: Explicit CLI / env flags.
        if let Some(path) = &self.sources.explicit_file {
            return Ok(ResolvedAgeKey::File(path.clone()));
        }
        if let Some(op_ref) = &self.sources.explicit_op_ref {
            return self.fetch_cached(op_ref).map(ResolvedAgeKey::Inline);
        }

        // Tier 2: Repository `.seal.toml` matching `[[keys]]` rule.
        if let Some(rel) = rel_path
            && let Some(cfg) = &self.sources.seal_config
            && let Some(op_ref) = cfg.key_op_ref(rel)
        {
            return self.fetch_cached(op_ref).map(ResolvedAgeKey::Inline);
        }

        // Tier 3: User `~/.config/seal/config.toml`.
        if let Some(user_cfg) = &self.sources.user_config {
            return match user_cfg {
                UserConfig::Op {
                    op_ref: Some(op_ref),
                } => self.fetch_cached(op_ref).map(ResolvedAgeKey::Inline),
                UserConfig::Op { op_ref: None } => Err(SealError::Config {
                    context: "resolving age key in 'op' mode".to_owned(),
                    reason: "no matching [[keys]] rule in .seal.toml and no default op_ref in user config; pass --age-key-op-ref, add a [[keys]] rule, or run `seal init --mode op --op-ref op://... --force`".to_owned(),
                }),
                UserConfig::File { age_key_file } => Ok(ResolvedAgeKey::File(age_key_file.clone())),
                UserConfig::Ambient => Ok(ResolvedAgeKey::Ambient),
            };
        }

        // Tier 4: Ambient SOPS environment or default `keys.txt`.
        if self.sources.ambient == AmbientKeyAvailability::Available {
            return Ok(ResolvedAgeKey::Ambient);
        }

        // Tier 5: Unconfigured.
        Err(SealError::NotInitialized)
    }

    fn fetch_cached(&self, op_ref: &OpReference) -> Result<SecretValue, SealError> {
        let cache_key = op_ref.as_str().to_ascii_lowercase();
        {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.get(&cache_key) {
                return Ok(cached.clone());
            }
        }

        let secret = self.op.read_secret(op_ref)?;
        let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(cache_key, secret.clone());
        drop(guard);
        Ok(secret)
    }
}

impl fmt::Debug for AgeKeyResolver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_count = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("AgeKeyResolver")
            .field("has_explicit_file", &self.sources.explicit_file.is_some())
            .field("explicit_op_ref", &self.sources.explicit_op_ref)
            .field("has_seal_config", &self.sources.seal_config.is_some())
            .field(
                "user_config_mode",
                &self.sources.user_config.as_ref().map(UserConfig::mode),
            )
            .field("ambient", &self.sources.ambient)
            .field("cached_keys", &cached_count)
            .finish_non_exhaustive()
    }
}

fn byte_offset_to_line_col(input: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(input.len());
    let prefix = input.get(..clamped).unwrap_or(input);
    let mut line = 1_usize;
    let mut col = 1_usize;
    for ch in prefix.chars() {
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    use super::{
        UserConfig, default_sops_age_key_file_with, expand_age_key_file_path_with,
        resolve_user_config_path_with,
    };
    use crate::error::SealError;
    use crate::model::UserConfigMode;

    #[test]
    fn user_config_path_resolution_precedence() {
        let explicit = Path::new("/custom/seal.toml");
        assert_eq!(
            resolve_user_config_path_with(
                Some(explicit),
                Some(OsStr::new("/xdg")),
                None,
                Some(OsStr::new("/home/dev")),
            ),
            Some(PathBuf::from("/custom/seal.toml"))
        );
        assert_eq!(
            resolve_user_config_path_with(
                Some(Path::new("")),
                Some(OsStr::new("/xdg")),
                None,
                Some(OsStr::new("/home/dev")),
            ),
            Some(PathBuf::from("/xdg/seal/config.toml"))
        );
        assert_eq!(
            resolve_user_config_path_with(
                None,
                Some(OsStr::new("")),
                None,
                Some(OsStr::new("/home/dev")),
            ),
            Some(PathBuf::from("/home/dev/.config/seal/config.toml"))
        );
        assert_eq!(resolve_user_config_path_with(None, None, None, None), None);
    }

    #[test]
    fn default_sops_key_file_respects_xdg_and_home() {
        assert_eq!(
            default_sops_age_key_file_with(
                Some(OsStr::new("/xdg")),
                None,
                Some(OsStr::new("/home/dev")),
            ),
            Some(PathBuf::from("/xdg/sops/age/keys.txt"))
        );
        let from_home =
            default_sops_age_key_file_with(None, None, Some(OsStr::new("/home/dev"))).unwrap();
        assert!(from_home.ends_with("sops/age/keys.txt"));
        assert_eq!(default_sops_age_key_file_with(None, None, None), None);
    }

    #[test]
    fn user_config_roundtrip_and_validation() {
        let op_cfg = UserConfig::parse_with_home(
            "mode = \"op\"\nop_ref = \"op://Platform/age-key/private key\"\n",
            Some(OsStr::new("/home/dev")),
        )
        .unwrap();
        assert_eq!(op_cfg.mode(), UserConfigMode::Op);
        assert_eq!(
            UserConfig::parse(&op_cfg.to_toml_string().unwrap()).unwrap(),
            op_cfg
        );

        let file_cfg = UserConfig::parse_with_home(
            "mode = \"file\"\nage_key_file = \"~/keys/age.key\"\n",
            Some(OsStr::new("/home/dev")),
        )
        .unwrap();
        assert_eq!(
            file_cfg.age_key_file(),
            Some(Path::new("/home/dev/keys/age.key"))
        );
        assert_eq!(
            UserConfig::parse(&file_cfg.to_toml_string().unwrap()).unwrap(),
            file_cfg
        );

        let amb_cfg = UserConfig::parse("mode = \"ambient\"\n").unwrap();
        assert_eq!(amb_cfg, UserConfig::Ambient);
        assert_eq!(
            UserConfig::parse(&amb_cfg.to_toml_string().unwrap()).unwrap(),
            amb_cfg
        );

        // Invalid combinations, tilde edge cases, and manually constructed secret/relative paths.
        assert!(matches!(
            UserConfig::parse("mode = \"file\"\n"),
            Err(SealError::Config { .. })
        ));
        assert!(matches!(
            UserConfig::parse("mode = \"op\"\nage_key_file = \"/tmp/a.key\"\n"),
            Err(SealError::Config { .. })
        ));
        assert!(matches!(
            UserConfig::parse("mode = \"ambient\"\nop_ref = \"op://v/i/f\"\n"),
            Err(SealError::Config { .. })
        ));
        assert!(matches!(
            UserConfig::parse("mode = \"op\"\nunknown_field = true\n"),
            Err(SealError::Config { .. })
        ));
        for bad_path in [
            "relative/age.key",
            "AGE-SECRET-KEY-1ABCDEF",
            "~",
            "~/",
            "~//etc/passwd",
        ] {
            assert!(
                matches!(
                    expand_age_key_file_path_with(bad_path, Some(OsStr::new("/home/dev"))),
                    Err(SealError::Config { .. })
                ),
                "expected {bad_path:?} to be rejected"
            );
        }
        assert!(matches!(
            UserConfig::File {
                age_key_file: PathBuf::from("relative/age.key")
            }
            .to_toml_string(),
            Err(SealError::Config { .. })
        ));
        assert!(matches!(
            UserConfig::File {
                age_key_file: PathBuf::from("/tmp/AGE-SECRET-KEY-1ABC")
            }
            .to_toml_string(),
            Err(SealError::Config { .. })
        ));
    }
}
