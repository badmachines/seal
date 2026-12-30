//! Optional repository configuration (`.seal.toml`) and per-invocation
//! 1Password `age` key resolution with zeroized in-memory caching.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use regex::Regex;
use serde::Deserialize;

use crate::error::SealError;
use crate::model::{OpReference, SecretValue};
use crate::onepassword::OpRunner;

/// Default filename for optional repository-level `seal` configuration.
pub const SEAL_CONFIG_FILE: &str = ".seal.toml";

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
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SealError::SymlinkDisallowed { path });
                }
                if !meta.file_type().is_file() {
                    return Err(SealError::NotARegularFile { path });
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

        let content = fs::read_to_string(&path).map_err(|source| SealError::Io {
            context: format!("reading {}", path.display()),
            source,
        })?;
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
        let raw: RawSealConfig = toml::from_str(input).map_err(|err| {
            let reason = match err.span() {
                Some(span) => {
                    let (line, col) = byte_offset_to_line_col(input, span.start);
                    format!("invalid TOML (line {line}, column {col})")
                }
                None => "invalid TOML syntax".to_owned(),
            };
            SealError::Config {
                context: format!("parsing {SEAL_CONFIG_FILE}"),
                reason,
            }
        })?;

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

/// Resolves `age` private keys for SOPS decryption operations with an
/// invocation-scoped, zeroized in-memory cache for 1Password (`op://`) reads.
///
/// Precedence order:
/// 1. Explicit `--age-key-file` / `SEAL_AGE_KEY_FILE` (`ResolvedAgeKey::File`)
/// 2. Explicit `--age-key-op-ref` / `SEAL_AGE_KEY_OP_REF` (`ResolvedAgeKey::Inline`)
/// 3. Matching `.seal.toml` `[[keys]]` rule (`ResolvedAgeKey::Inline`)
/// 4. Ambient `sops` environment (`ResolvedAgeKey::Ambient`)
pub struct AgeKeyResolver<'a> {
    op: &'a dyn OpRunner,
    explicit_file: Option<PathBuf>,
    explicit_op_ref: Option<OpReference>,
    seal_config: Option<SealConfig>,
    cache: Mutex<HashMap<String, SecretValue>>,
}

impl<'a> AgeKeyResolver<'a> {
    /// Creates a new resolver with the given 1Password runner and optional
    /// overrides/config.
    #[must_use]
    pub fn new(
        op: &'a dyn OpRunner,
        explicit_file: Option<PathBuf>,
        explicit_op_ref: Option<OpReference>,
        seal_config: Option<SealConfig>,
    ) -> Self {
        Self {
            op,
            explicit_file,
            explicit_op_ref,
            seal_config,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves the [`ResolvedAgeKey`] for a repository-relative bundle path.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if fetching the `age` key from 1Password fails.
    pub fn resolve(&self, rel_path: Option<&str>) -> Result<ResolvedAgeKey, SealError> {
        if let Some(path) = &self.explicit_file {
            return Ok(ResolvedAgeKey::File(path.clone()));
        }
        if let Some(op_ref) = &self.explicit_op_ref {
            return self.fetch_cached(op_ref).map(ResolvedAgeKey::Inline);
        }
        if let Some(rel) = rel_path
            && let Some(cfg) = &self.seal_config
            && let Some(op_ref) = cfg.key_op_ref(rel)
        {
            return self.fetch_cached(op_ref).map(ResolvedAgeKey::Inline);
        }
        Ok(ResolvedAgeKey::Ambient)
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
            .field("has_explicit_file", &self.explicit_file.is_some())
            .field("explicit_op_ref", &self.explicit_op_ref)
            .field("has_seal_config", &self.seal_config.is_some())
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
