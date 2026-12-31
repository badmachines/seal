//! Parsing for `.sops.yaml` creation rules, host broker `policy.json`,
//! canonical repository roots, and repository bundle discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use regex::Regex;
use serde::Deserialize;

use crate::age_keys::validate_age_recipient;
use crate::error::SealError;
use crate::model::{BundleFormat, ProfileName};

/// Default location of the host `sops-access` broker policy file.
pub const DEFAULT_POLICY_PATH: &str = "/etc/sops-access/policy.json";

/// Default path of the root-owned broker executable invoked via `sudo -n`.
pub const DEFAULT_BROKER_PATH: &str = "/usr/local/sbin/sops-workspace-run";

/// Canonicalized repository root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRoot(PathBuf);

/// A validated bundle path guaranteed to reside inside a [`RepoRoot`] without
/// traversing any symlinks inside the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoBundlePath {
    /// Canonical absolute path on disk.
    pub abs: PathBuf,
    /// Forward-slash repository-relative path matched against `.sops.yaml`.
    pub rel: String,
}

impl RepoRoot {
    /// Resolves and canonicalizes a repository root directory.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] if the path does not exist or is not a directory.
    pub fn open(path: &Path) -> Result<Self, SealError> {
        let canonical = fs::canonicalize(path).map_err(|source| SealError::Io {
            context: format!("resolving repository root {}", path.display()),
            source,
        })?;
        if !canonical.is_dir() {
            return Err(SealError::Io {
                context: format!("repository root {} is not a directory", path.display()),
                source: io::Error::new(io::ErrorKind::NotADirectory, "not a directory"),
            });
        }
        Ok(Self(canonical))
    }

    /// Returns the canonicalized repository root path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Normalizes `input` to a repository-relative path without touching disk
    /// for intra-repo components, rejecting paths that escape this repository.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::PathOutsideRepo`] if `input` escapes `self`.
    pub(crate) fn normalize_rel_path(&self, input: &Path) -> Result<PathBuf, SealError> {
        if input.is_absolute() {
            self.strip_repo_prefix(input)
        } else {
            let candidate = normalize_lexical(&self.0.join(input));
            candidate
                .strip_prefix(&self.0)
                .ok()
                .ok_or_else(|| SealError::PathOutsideRepo {
                    path: input.to_path_buf(),
                    repo_root: self.0.clone(),
                })
                .map(Path::to_path_buf)
        }
    }

    /// Resolves `input` inside this repository root, safely handling symlinked
    /// repository ancestors (such as macOS `/var -> /private/var`) while
    /// rejecting both out-of-repo paths and symlinks inside the repository.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::PathOutsideRepo`], [`SealError::SymlinkDisallowed`],
    /// or [`SealError::Io`].
    pub fn resolve_bundle_path(&self, input: &Path) -> Result<RepoBundlePath, SealError> {
        let rel_path = self.normalize_rel_path(input)?;

        // Walk each relative component from the canonical repo root and reject
        // any symlink (including dangling leaf symlinks) inside the repository.
        let mut cursor = self.0.clone();
        let mut segments = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(part) => {
                    cursor.push(part);
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(SealError::SymlinkDisallowed { path: cursor });
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(source) => {
                            return Err(SealError::Io {
                                context: format!("inspecting {}", cursor.display()),
                                source,
                            });
                        }
                    }
                    segments.push(part.to_string_lossy().into_owned());
                }
                Component::CurDir => {}
                _ => {
                    return Err(SealError::PathOutsideRepo {
                        path: input.to_path_buf(),
                        repo_root: self.0.clone(),
                    });
                }
            }
        }

        if segments.is_empty() {
            return Err(SealError::PathOutsideRepo {
                path: input.to_path_buf(),
                repo_root: self.0.clone(),
            });
        }

        Ok(RepoBundlePath {
            abs: cursor,
            rel: segments.join("/"),
        })
    }

    /// Walks normalized ancestors of an absolute `input` top-down to find the
    /// shallowest existing prefix that canonicalizes to this repository root.
    /// Stopping at the shallowest match prevents intra-repo symlinks deeper
    /// than the root from being canonicalized away before the component check.
    fn strip_repo_prefix(&self, input: &Path) -> Result<PathBuf, SealError> {
        let normalized = normalize_lexical(input);
        let ancestors: Vec<&Path> = normalized.ancestors().collect();
        for ancestor in ancestors.into_iter().rev() {
            match fs::canonicalize(ancestor) {
                Ok(canon) if canon == self.0 => {
                    let rel = normalized.strip_prefix(ancestor).ok().ok_or_else(|| {
                        SealError::PathOutsideRepo {
                            path: input.to_path_buf(),
                            repo_root: self.0.clone(),
                        }
                    })?;
                    return Ok(rel.to_path_buf());
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Ok(_) | Err(_) => {}
            }
        }
        Err(SealError::PathOutsideRepo {
            path: input.to_path_buf(),
            repo_root: self.0.clone(),
        })
    }

    /// Discovers all `.sops.json`, `.sops.yaml`, and `.sops.yml` files under
    /// this repository root, skipping `.git`, `target`, `node_modules`, and
    /// symlinks.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] on filesystem traversal errors.
    pub fn discover_bundles(&self) -> Result<Vec<RepoBundlePath>, SealError> {
        let mut found = Vec::new();
        walk_dir(&self.0, &self.0, &mut found)?;
        found.sort_by(|a, b| a.rel.cmp(&b.rel));
        Ok(found)
    }
}

/// Read-only view of a single compiled `.sops.yaml` creation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SopsRuleSummary<'a> {
    /// Raw `path_regex` string declared in `.sops.yaml`.
    pub path_regex: &'a str,
    /// Sorted unique `age` public recipients configured on this rule.
    pub age_recipients: &'a [String],
}

/// Parsed `.sops.yaml` configuration containing compiled creation rules.
#[derive(Debug, Clone)]
pub struct SopsConfig {
    rules: Vec<CompiledRule>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    pattern: String,
    regex: Regex,
    age_recipients: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawSopsConfig {
    #[serde(default)]
    creation_rules: Vec<RawCreationRule>,
}

#[derive(Debug, Deserialize)]
struct RawCreationRule {
    #[serde(default)]
    path_regex: Option<String>,
    #[serde(default)]
    age: Option<String>,
    #[serde(default)]
    key_groups: Vec<RawKeyGroup>,
}

#[derive(Debug, Deserialize)]
struct RawKeyGroup {
    #[serde(default)]
    age: Vec<String>,
}

impl SopsConfig {
    /// Loads and compiles `.sops.yaml` from `repo_root`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`], [`SealError::Yaml`], [`SealError::Regex`],
    /// or [`SealError::InvalidAgeRecipient`].
    pub fn load(repo_root: &Path) -> Result<Self, SealError> {
        let path = repo_root.join(".sops.yaml");
        let content = fs::read_to_string(&path).map_err(|source| SealError::Io {
            context: format!("reading {}", path.display()),
            source,
        })?;
        Self::parse(&content)
    }

    /// Parses `.sops.yaml` text into compiled creation rules, cryptographically
    /// validating every declared `age` recipient.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Yaml`], [`SealError::Regex`], or
    /// [`SealError::InvalidAgeRecipient`].
    pub fn parse(yaml: &str) -> Result<Self, SealError> {
        let raw: RawSopsConfig = serde_saphyr::from_str(yaml).map_err(|err| {
            let reason = match err.location() {
                Some(loc) => format!(
                    "invalid YAML (line {}, column {})",
                    loc.line(),
                    loc.column()
                ),
                None => "invalid YAML syntax".to_owned(),
            };
            SealError::Yaml {
                context: "parsing .sops.yaml".to_owned(),
                reason,
            }
        })?;

        let mut rules = Vec::with_capacity(raw.creation_rules.len());
        for rule in raw.creation_rules {
            let pattern = rule.path_regex.unwrap_or_else(|| ".*".to_owned());
            let regex = Regex::new(&pattern).map_err(|err| SealError::Regex {
                pattern: pattern.clone(),
                reason: err.to_string(),
            })?;

            let mut recipients = BTreeSet::new();
            if let Some(age_csv) = rule.age {
                for item in age_csv.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        validate_age_recipient(trimmed)?;
                        recipients.insert(trimmed.to_owned());
                    }
                }
            }
            for group in rule.key_groups {
                for item in group.age {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        validate_age_recipient(trimmed)?;
                        recipients.insert(trimmed.to_owned());
                    }
                }
            }

            rules.push(CompiledRule {
                pattern,
                regex,
                age_recipients: recipients.into_iter().collect(),
            });
        }

        Ok(Self { rules })
    }

    /// Returns the number of configured creation rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Iterates over all compiled creation rules in declaration order.
    pub fn rules(&self) -> impl Iterator<Item = SopsRuleSummary<'_>> {
        self.rules.iter().map(|rule| SopsRuleSummary {
            path_regex: &rule.pattern,
            age_recipients: rule.age_recipients.as_slice(),
        })
    }

    /// Finds the expected sorted `age` recipients for a repository-relative
    /// bundle path using SOPS first-match rule semantics.
    #[must_use]
    pub fn expected_recipients(&self, rel_path: &str) -> Option<&[String]> {
        self.rules
            .iter()
            .find(|rule| rule.regex.is_match(rel_path))
            .map(|rule| rule.age_recipients.as_slice())
    }
}

/// Host broker policy file (`/etc/sops-access/policy.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct BrokerPolicy {
    /// Runtime broker configuration paths.
    pub runtime: BrokerRuntime,
    /// Declared profiles keyed by profile name.
    #[serde(default)]
    pub profiles: BTreeMap<String, BrokerProfile>,
}

/// Runtime settings in `policy.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct BrokerRuntime {
    /// Directory containing deployed encrypted `<profile>.sops.json` files.
    pub profiles_directory: PathBuf,
}

/// Single profile declaration in `policy.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct BrokerProfile {
    /// Owning company or tenant identifier.
    pub company: String,
    /// Source bundle path in the infrastructure repository.
    pub source: String,
}

impl BrokerPolicy {
    /// Loads and parses a host broker policy JSON file.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::PolicyUnavailable`] if the file does not exist or
    /// cannot be read, or [`SealError::Json`] if malformed.
    pub fn load(path: &Path) -> Result<Self, SealError> {
        let content = fs::read_to_string(path).map_err(|source| SealError::PolicyUnavailable {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&content).map_err(|err| SealError::Json {
            context: format!("parsing broker policy {}", path.display()),
            reason: format!(
                "invalid JSON (line {}, column {})",
                err.line(),
                err.column()
            ),
        })
    }

    /// Validates a comma-separated list of profile names against the policy,
    /// rejecting duplicates and cross-company mixes.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidProfileName`], [`SealError::DuplicateProfile`],
    /// [`SealError::ProfileNotFound`], or [`SealError::MixedCompanies`].
    pub fn validate_profile_selection(
        &self,
        raw_list: &str,
        policy_path: &Path,
    ) -> Result<Vec<ProfileName>, SealError> {
        let parsed = parse_profile_list(raw_list)?;
        let mut first_profile: Option<(&str, &str)> = None;

        for profile in &parsed {
            let token = profile.as_str();
            let Some(meta) = self.profiles.get(token) else {
                return Err(SealError::ProfileNotFound {
                    profile: token.to_owned(),
                    policy_path: policy_path.to_path_buf(),
                });
            };
            if let Some((first_name, first_company)) = first_profile {
                if first_company != meta.company.as_str() {
                    return Err(SealError::MixedCompanies {
                        first: first_name.to_owned(),
                        first_company: first_company.to_owned(),
                        second: token.to_owned(),
                        second_company: meta.company.clone(),
                    });
                }
            } else {
                first_profile = Some((token, meta.company.as_str()));
            }
        }

        Ok(parsed)
    }
}

/// Parses and validates a comma-separated list of broker profile names without
/// consulting the host policy file, rejecting empty lists, invalid syntax, and
/// duplicates.
///
/// # Errors
///
/// Returns [`SealError::InvalidProfileName`] or [`SealError::DuplicateProfile`].
pub fn parse_profile_list(raw_list: &str) -> Result<Vec<ProfileName>, SealError> {
    if raw_list.is_empty() {
        return Err(SealError::InvalidProfileName {
            name: String::new(),
        });
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut parsed = Vec::new();
    for token in raw_list.split(',') {
        let profile = ProfileName::parse(token)?;
        if !seen.insert(token) {
            return Err(SealError::DuplicateProfile {
                profile: token.to_owned(),
            });
        }
        parsed.push(profile);
    }
    Ok(parsed)
}

/// Verifies that `path` exists as a regular file and is not a symlink.
///
/// # Errors
///
/// Returns [`SealError::BundleNotFound`], [`SealError::SymlinkDisallowed`],
/// [`SealError::NotARegularFile`], or [`SealError::Io`].
pub(crate) fn require_regular_bundle_file(path: &Path) -> Result<(), SealError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            SealError::BundleNotFound {
                path: path.to_path_buf(),
            }
        } else {
            SealError::Io {
                context: format!("inspecting bundle {}", path.display()),
                source: err,
            }
        }
    })?;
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
    Ok(())
}

/// Resolves an explicit bundle path, checking `repo_root` before the current
/// working directory for relative inputs, and returns an absolutized path
/// (preserving symlinks so downstream checks still reject them).
///
/// # Errors
///
/// Returns [`SealError::BundleNotFound`] or [`SealError::Io`].
pub fn resolve_bundle_input(candidate: &Path, repo_root: &Path) -> Result<PathBuf, SealError> {
    if candidate.is_absolute() {
        if fs::symlink_metadata(candidate).is_ok() {
            return Ok(candidate.to_path_buf());
        }
        return Err(SealError::BundleNotFound {
            path: candidate.to_path_buf(),
        });
    }

    let in_repo = repo_root.join(candidate);
    if fs::symlink_metadata(&in_repo).is_ok() {
        return std::path::absolute(&in_repo).map_err(|source| SealError::Io {
            context: format!("resolving bundle path {}", in_repo.display()),
            source,
        });
    }
    if fs::symlink_metadata(candidate).is_ok() {
        return std::path::absolute(candidate).map_err(|source| SealError::Io {
            context: format!("resolving bundle path {}", candidate.display()),
            source,
        });
    }

    Err(SealError::BundleNotFound { path: in_repo })
}

fn walk_dir(canon_root: &Path, dir: &Path, out: &mut Vec<RepoBundlePath>) -> Result<(), SealError> {
    let entries = fs::read_dir(dir).map_err(|source| SealError::Io {
        context: format!("reading directory {}", dir.display()),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| SealError::Io {
            context: format!("reading entry in {}", dir.display()),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| SealError::Io {
            context: format!("inspecting {}", path.display()),
            source,
        })?;

        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" || name == "node_modules" {
                continue;
            }
            walk_dir(canon_root, &path, out)?;
        } else if file_type.is_file() && BundleFormat::from_path(&path).is_ok() {
            let rel = path
                .strip_prefix(canon_root)
                .ok()
                .ok_or_else(|| SealError::PathOutsideRepo {
                    path: path.clone(),
                    repo_root: canon_root.to_path_buf(),
                })?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push(RepoBundlePath { abs: path, rel });
        }
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
