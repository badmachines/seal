//! Parsing for `.sops.yaml` creation rules, host broker `policy.json`, and
//! repository bundle discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Deserialize;

use crate::error::SealError;
use crate::model::{BundleFormat, ProfileName};

/// Default location of the host `sops-access` broker policy file.
pub const DEFAULT_POLICY_PATH: &str = "/etc/sops-access/policy.json";

/// Default path of the root-owned broker executable invoked via `sudo -n`.
pub const DEFAULT_BROKER_PATH: &str = "/usr/local/sbin/sops-workspace-run";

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
    /// Returns [`SealError::Io`], [`SealError::Yaml`], or [`SealError::Regex`].
    pub fn load(repo_root: &Path) -> Result<Self, SealError> {
        let path = repo_root.join(".sops.yaml");
        let content = fs::read_to_string(&path).map_err(|source| SealError::Io {
            context: format!("reading {}", path.display()),
            source,
        })?;
        Self::parse(&content)
    }

    /// Parses `.sops.yaml` text into compiled creation rules.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Yaml`] or [`SealError::Regex`].
    pub fn parse(yaml: &str) -> Result<Self, SealError> {
        let raw: RawSopsConfig =
            serde_saphyr::from_str(yaml).map_err(|source| SealError::Yaml {
                context: "parsing .sops.yaml".to_owned(),
                source: Box::new(source),
            })?;

        let mut rules = Vec::with_capacity(raw.creation_rules.len());
        for rule in raw.creation_rules {
            let pattern = rule.path_regex.unwrap_or_else(|| ".*".to_owned());
            let regex = Regex::new(&pattern).map_err(|source| SealError::Regex {
                pattern: pattern.clone(),
                source,
            })?;

            let mut recipients = BTreeSet::new();
            if let Some(age_csv) = rule.age {
                for item in age_csv.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        recipients.insert(trimmed.to_owned());
                    }
                }
            }
            for group in rule.key_groups {
                for item in group.age {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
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

    /// Finds the expected sorted `age` recipients for a repository-relative
    /// bundle path using SOPS first-match rule semantics.
    #[must_use]
    pub fn expected_recipients(&self, rel_path: &str) -> Option<&[String]> {
        self.rules
            .iter()
            .find(|rule| rule.regex.is_match(rel_path))
            .map(|rule| rule.age_recipients.as_slice())
    }

    /// Returns the matching `path_regex` pattern for a repo-relative path, if any.
    #[must_use]
    pub fn matching_pattern(&self, rel_path: &str) -> Option<&str> {
        self.rules
            .iter()
            .find(|rule| rule.regex.is_match(rel_path))
            .map(|rule| rule.pattern.as_str())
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
    /// Path to the host `sops` binary.
    #[serde(default)]
    pub sops_binary: Option<PathBuf>,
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
        serde_json::from_str(&content).map_err(|source| SealError::Json {
            context: format!("parsing broker policy {}", path.display()),
            source,
        })
    }

    /// Validates a comma-separated list of profile names against the policy,
    /// rejecting duplicates and cross-company mixes.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidProfileName`], [`SealError::ProfileNotFound`],
    /// or [`SealError::MixedCompanies`].
    pub fn validate_profile_selection(
        &self,
        raw_list: &str,
        policy_path: &Path,
    ) -> Result<Vec<ProfileName>, SealError> {
        if raw_list.is_empty() {
            return Err(SealError::InvalidProfileName {
                name: String::new(),
            });
        }
        let mut seen = BTreeSet::new();
        let mut parsed = Vec::new();
        let mut first_profile: Option<(String, String)> = None;

        for token in raw_list.split(',') {
            let profile = ProfileName::parse(token)?;
            if !seen.insert(profile.as_str().to_owned()) {
                return Err(SealError::InvalidProfileName {
                    name: format!("duplicate profile {token}"),
                });
            }
            let Some(meta) = self.profiles.get(profile.as_str()) else {
                return Err(SealError::ProfileNotFound {
                    profile: profile.to_string(),
                    policy_path: policy_path.to_path_buf(),
                });
            };
            if let Some((ref first_name, ref first_company)) = first_profile {
                if first_company != &meta.company {
                    return Err(SealError::MixedCompanies {
                        first: first_name.clone(),
                        first_company: first_company.clone(),
                        second: profile.to_string(),
                        second_company: meta.company.clone(),
                    });
                }
            } else {
                first_profile = Some((profile.to_string(), meta.company.clone()));
            }
            parsed.push(profile);
        }

        Ok(parsed)
    }
}

/// Discovers all `.sops.json`, `.sops.yaml`, and `.sops.yml` files under
/// `root`, skipping `.git` and `target` directories.
///
/// # Errors
///
/// Returns [`SealError::Io`] on filesystem traversal errors.
pub fn discover_bundles(root: &Path) -> Result<Vec<PathBuf>, SealError> {
    let mut found = Vec::new();
    walk_dir(root, &mut found)?;
    found.sort();
    Ok(found)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), SealError> {
    if !dir.exists() {
        return Ok(());
    }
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
            walk_dir(&path, out)?;
        } else if file_type.is_file() && BundleFormat::from_path(&path).is_ok() {
            out.push(path);
        }
    }
    Ok(())
}

/// Resolves a bundle path relative to `repo_root` and rejects paths escaping
/// outside `repo_root`.
///
/// # Errors
///
/// Returns [`SealError::PathOutsideRepo`] or [`SealError::Io`].
pub fn repo_relative_path(repo_root: &Path, input: &Path) -> Result<(PathBuf, String), SealError> {
    let canon_root = fs::canonicalize(repo_root).map_err(|source| SealError::Io {
        context: format!("canonicalizing repo root {}", repo_root.display()),
        source,
    })?;

    let candidate = if input.is_absolute() {
        input.to_path_buf()
    } else {
        canon_root.join(input)
    };

    let normalized = normalize_lexical(&candidate);
    let Ok(rel) = normalized.strip_prefix(&canon_root) else {
        return Err(SealError::PathOutsideRepo {
            path: input.to_path_buf(),
            repo_root: canon_root,
        });
    };

    let rel_str = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");

    Ok((normalized, rel_str))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;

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
