//! Deterministic repository bootstrap (`seal init --mode repo`).
//!
//! Atomically scaffolds `.sops.yaml`, `.seal.toml`, `mise.toml`,
//! `.github/workflows/sops-verify.yml` (unless `--no-ci`), and `secrets/.gitkeep`
//! (when `secrets/` does not yet exist), pre-checking every target path and
//! parent directory for symlinks and overwrite conflicts before writing any file.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::Serialize;

use crate::age_keys::contains_secret_marker;
use crate::atomic_fs::{AtomicWritePermissions, write_file_atomic};
use crate::config::{SealConfig, format_toml_basic_string};
use crate::error::SealError;
use crate::model::{AgeRecipient, OpItemSegment, OpReference, VersionTag};
use crate::policy::{RepoRoot, SopsConfig};

/// Default environment slugs scaffolded by `seal init --mode repo`.
pub const DEFAULT_REPO_ENVS: &[&str] = &["staging", "prod"];

/// Default Tier-0 1Password vault placeholder.
pub const DEFAULT_VAULT_TIER0: &str = "<VAULT_TIER0>";

/// Default Ops 1Password vault placeholder.
pub const DEFAULT_VAULT_OPS: &str = "<VAULT_OPS>";

/// Explicit placeholder emitted when `--recovery-key` is omitted.
pub const PLACEHOLDER_RECOVERY_KEY: &str = "age1<58-char-bech32-recovery-public-key>";

/// Explicit placeholder emitted when `--ops-key` is omitted.
pub const PLACEHOLDER_OPS_KEY: &str = "age1<58-char-bech32-ops-public-key>";

/// Pinned `sops` toolchain version written into `mise.toml`.
pub const PINNED_SOPS_VERSION: &str = "3.13.3";

/// Pinned `age` toolchain version written into `mise.toml`.
pub const PINNED_AGE_VERSION: &str = "1.4.0";

/// Pinned `1password-cli` toolchain version written into `mise.toml`.
pub const PINNED_OP_CLI_VERSION: &str = "2.44.0";

/// Pinned `gitleaks` toolchain version written into `mise.toml`.
pub const PINNED_GITLEAKS_VERSION: &str = "8.30.1";

const MAX_ENV_SLUG_LEN: usize = 64;
const RESERVED_ENV_SLUGS: &[&str] = &["tier0", "ops"];

/// A validated repository environment slug (`[a-z0-9][a-z0-9_-]*`, excluding
/// the built-in `tier0` and `ops` rules).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct EnvSlug(String);

impl EnvSlug {
    /// Parses and validates an environment slug.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Config`] if the slug is empty, too long, contains
    /// disallowed characters, or collides with reserved `tier0`/`ops` rules.
    pub fn parse(raw: &str) -> Result<Self, SealError> {
        let mut chars = raw.chars();
        let Some(first) = chars.next() else {
            return Err(SealError::Config {
                context: "validating --envs".to_owned(),
                reason: "environment slug must not be empty".to_owned(),
            });
        };
        if raw.len() > MAX_ENV_SLUG_LEN {
            return Err(SealError::Config {
                context: "validating --envs".to_owned(),
                reason: format!("environment slug {raw:?} exceeds {MAX_ENV_SLUG_LEN} characters"),
            });
        }
        if !(first.is_ascii_lowercase() || first.is_ascii_digit())
            || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        {
            return Err(SealError::Config {
                context: "validating --envs".to_owned(),
                reason: format!("invalid environment slug {raw:?}: expected [a-z0-9][a-z0-9_-]*"),
            });
        }
        if RESERVED_ENV_SLUGS.contains(&raw) {
            return Err(SealError::Config {
                context: "validating --envs".to_owned(),
                reason: format!(
                    "environment slug {raw:?} is reserved (tier0 and ops rules are generated automatically)"
                ),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated environment slug as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for EnvSlug {
    type Err = SealError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for EnvSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parses a comma-separated list of environment slugs, validating each slug
/// and deduplicating while preserving first-seen order.
///
/// # Errors
///
/// Returns [`SealError::Config`] when empty or containing any invalid slug.
pub fn parse_envs_csv(raw: &str) -> Result<Vec<EnvSlug>, SealError> {
    if raw.trim().is_empty() {
        return Err(SealError::Config {
            context: "validating --envs".to_owned(),
            reason: "--envs must contain at least one environment slug".to_owned(),
        });
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut envs = Vec::new();
    for segment in raw.split(',') {
        let slug = EnvSlug::parse(segment.trim())?;
        if seen.insert(slug.as_str().to_owned()) {
            envs.push(slug);
        }
    }
    Ok(envs)
}

/// Returns the default `seal` version tag (`v<CARGO_PKG_VERSION>`).
///
/// # Panics
///
/// Panics only if `CARGO_PKG_VERSION` is not a valid semver string.
#[must_use]
pub fn default_seal_version() -> VersionTag {
    VersionTag::parse(concat!("v", env!("CARGO_PKG_VERSION")))
        .expect("CARGO_PKG_VERSION is always a valid semver string")
}

/// Validates a 1Password vault segment for `seal init --mode repo`, rejecting
/// secret-key material without echoing it.
///
/// # Errors
///
/// Returns [`SealError::InvalidOpItemTarget`] when invalid.
pub fn validate_repo_vault(raw: &str) -> Result<OpItemSegment, SealError> {
    if contains_secret_marker(raw) {
        return Err(SealError::InvalidOpItemTarget {
            field: "vault".to_owned(),
            reason: "must not contain secret key material".to_owned(),
        });
    }
    OpItemSegment::parse(raw)
}

/// Options controlling `seal init --mode repo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInitOptions {
    /// Target repository root directory.
    pub repo_root: PathBuf,
    /// Validated environment slugs (default: `["staging", "prod"]`).
    pub envs: Vec<EnvSlug>,
    /// Optional validated Tier-0 master recovery public `age` recipient.
    pub recovery_key: Option<AgeRecipient>,
    /// Optional validated hardware Secure Enclave `age1tag1...` (or plugin) recipient for Tier-0.
    pub tier0_se_key: Option<AgeRecipient>,
    /// Optional validated Ops public `age` recipient.
    pub ops_key: Option<AgeRecipient>,
    /// 1Password Tier-0 vault name or ID (default `<VAULT_TIER0>`).
    pub vault_tier0: OpItemSegment,
    /// 1Password Ops vault name or ID (default `<VAULT_OPS>`).
    pub vault_ops: OpItemSegment,
    /// Pinned `seal` release version tag written to `mise.toml` and CI workflow.
    pub seal_version: VersionTag,
    /// Skip generating `.github/workflows/sops-verify.yml` when `true`.
    pub no_ci: bool,
    /// Overwrite existing target files when `true`.
    pub force: bool,
    /// Render and plan files without touching the filesystem when `true`.
    pub dry_run: bool,
}

impl RepoInitOptions {
    /// Constructs default options targeting `repo_root` with `staging,prod`,
    /// placeholder keys/vaults, and the current crate's version tag.
    ///
    /// # Panics
    ///
    /// Panics only if the compile-time default environment slugs, vault
    /// placeholders, or `CARGO_PKG_VERSION` violate their invariants.
    #[must_use]
    pub fn with_defaults(repo_root: PathBuf) -> Self {
        let envs = DEFAULT_REPO_ENVS
            .iter()
            .map(|slug| EnvSlug::parse(slug).expect("default env slug is valid"))
            .collect();
        let vault_tier0 =
            OpItemSegment::parse(DEFAULT_VAULT_TIER0).expect("default tier0 vault is valid");
        let vault_ops =
            OpItemSegment::parse(DEFAULT_VAULT_OPS).expect("default ops vault is valid");
        Self {
            repo_root,
            envs,
            recovery_key: None,
            tier0_se_key: None,
            ops_key: None,
            vault_tier0,
            vault_ops,
            seal_version: default_seal_version(),
            no_ci: false,
            force: false,
            dry_run: false,
        }
    }
}

/// Status of a single file planned or written by `seal init --mode repo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoInitFile {
    /// Repository-relative forward-slash path (e.g. `.sops.yaml`).
    pub path: String,
    /// Whether the file already existed on disk before this run.
    pub existed: bool,
    /// Whether the file was written (`false` in `--dry-run` mode).
    pub written: bool,
    /// Rendered file contents (included only in `--dry-run` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Structured result of `seal init --mode repo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoInitOutcome {
    /// Whether `--dry-run` was requested (no filesystem writes performed).
    pub dry_run: bool,
    /// Canonicalized repository root path.
    pub repo_root: PathBuf,
    /// Deduplicated environment slugs configured in `.sops.yaml` and `.seal.toml`.
    pub envs: Vec<String>,
    /// Pinned `seal` release tag written to `mise.toml` and CI workflow.
    pub seal_version: VersionTag,
    /// Planned or written files in deterministic order.
    pub files: Vec<RepoInitFile>,
    /// Actionable next steps for the operator.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
}

struct PlannedWrite {
    rel: String,
    abs: PathBuf,
    existed: bool,
    content: String,
}

/// Bootstraps a SOPS + `seal` repository layout atomically.
///
/// Validates all inputs, renders every file in memory, and pre-checks EVERY
/// target path and parent directory for symlinks, non-regular files, and
/// existing-file conflicts BEFORE writing any file so partial writes never
/// occur.
///
/// # Errors
///
/// Returns [`SealError`] if `repo_root` cannot be opened, any option is invalid,
/// any target path or parent is a symlink or non-regular file, any target file
/// already exists without `options.force`, or an atomic write fails.
pub fn init_repo(options: &RepoInitOptions) -> Result<RepoInitOutcome, SealError> {
    let repo = RepoRoot::open(&options.repo_root)?;
    let envs = normalize_envs(&options.envs)?;

    let sops_yaml = render_sops_yaml(
        &envs,
        options.recovery_key.as_ref(),
        options.tier0_se_key.as_ref(),
        options.ops_key.as_ref(),
    );
    if options.recovery_key.is_some() && options.ops_key.is_some() {
        let _ = SopsConfig::parse(&sops_yaml)?;
    }

    let seal_toml = render_seal_toml(&envs, &options.vault_tier0, &options.vault_ops)?;
    let _ = SealConfig::parse(&seal_toml)?;

    let mise_toml = render_mise_toml(&options.seal_version);
    let workflow_yml = (!options.no_ci)
        .then(|| render_sops_verify_workflow(&options.seal_version, options.recovery_key.as_ref()));

    let include_gitkeep = should_create_secrets_gitkeep(repo.as_path())?;

    let mut raw_plan: Vec<(&str, String)> = vec![
        (".sops.yaml", sops_yaml),
        (".seal.toml", seal_toml),
        ("mise.toml", mise_toml),
    ];
    if let Some(wf) = workflow_yml {
        raw_plan.push((".github/workflows/sops-verify.yml", wf));
    }
    if include_gitkeep {
        raw_plan.push(("secrets/.gitkeep", String::new()));
    }

    let mut planned = Vec::with_capacity(raw_plan.len());
    let mut conflicts = Vec::new();

    for (rel, content) in raw_plan {
        let (abs, existed) = preflight_repo_target(&repo, rel)?;
        if existed && !options.force && !options.dry_run {
            conflicts.push(rel.to_owned());
        }
        planned.push(PlannedWrite {
            rel: rel.to_owned(),
            abs,
            existed,
            content,
        });
    }

    if !conflicts.is_empty() {
        return Err(SealError::Config {
            context: "preflighting `seal init --mode repo`".to_owned(),
            reason: format!(
                "target file(s) already exist: {}; pass --force to overwrite",
                conflicts.join(", ")
            ),
        });
    }

    let next_steps = build_repo_init_next_steps(options);
    let env_strings: Vec<String> = envs.iter().map(|e| e.as_str().to_owned()).collect();

    if options.dry_run {
        let files = planned
            .into_iter()
            .map(|item| RepoInitFile {
                path: item.rel,
                existed: item.existed,
                written: false,
                content: Some(item.content),
            })
            .collect();
        return Ok(RepoInitOutcome {
            dry_run: true,
            repo_root: repo.as_path().to_path_buf(),
            envs: env_strings,
            seal_version: options.seal_version.clone(),
            files,
            next_steps,
        });
    }

    let mut files = Vec::with_capacity(planned.len());
    for item in planned {
        write_file_atomic(
            &item.abs,
            item.content.as_bytes(),
            AtomicWritePermissions::Default,
        )?;
        files.push(RepoInitFile {
            path: item.rel,
            existed: item.existed,
            written: true,
            content: None,
        });
    }

    Ok(RepoInitOutcome {
        dry_run: false,
        repo_root: repo.as_path().to_path_buf(),
        envs: env_strings,
        seal_version: options.seal_version.clone(),
        files,
        next_steps,
    })
}

fn normalize_envs(envs: &[EnvSlug]) -> Result<Vec<EnvSlug>, SealError> {
    if envs.is_empty() {
        return Err(SealError::Config {
            context: "validating --envs".to_owned(),
            reason: "at least one environment slug is required".to_owned(),
        });
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut deduped = Vec::with_capacity(envs.len());
    for env in envs {
        if seen.insert(env.as_str()) {
            deduped.push(env.clone());
        }
    }
    Ok(deduped)
}

fn should_create_secrets_gitkeep(repo_root: &Path) -> Result<bool, SealError> {
    let secrets_dir = repo_root.join("secrets");
    match fs::symlink_metadata(&secrets_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed { path: secrets_dir });
            }
            if !meta.file_type().is_dir() {
                return Err(SealError::Config {
                    context: "preflighting `seal init --mode repo`".to_owned(),
                    reason: format!("{} exists and is not a directory", secrets_dir.display()),
                });
            }
            Ok(false)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(source) => Err(SealError::Io {
            context: format!("inspecting {}", secrets_dir.display()),
            source,
        }),
    }
}

fn preflight_repo_target(repo: &RepoRoot, rel_path: &str) -> Result<(PathBuf, bool), SealError> {
    let resolved = repo.resolve_bundle_path(Path::new(rel_path))?;

    // Verify every existing parent directory inside the repo is a real directory
    // (symlinks were already rejected by `resolve_bundle_path`).
    let mut cursor = repo.as_path().to_path_buf();
    let components: Vec<_> = Path::new(&resolved.rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();

    if let Some((_leaf, parents)) = components.split_last() {
        for parent in parents {
            cursor.push(parent);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SealError::SymlinkDisallowed { path: cursor });
                    }
                    if !meta.file_type().is_dir() {
                        return Err(SealError::Config {
                            context: "preflighting `seal init --mode repo`".to_owned(),
                            reason: format!(
                                "parent path {} exists and is not a directory",
                                cursor.display()
                            ),
                        });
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
        }
    }

    let existed = match fs::symlink_metadata(&resolved.abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed { path: resolved.abs });
            }
            if !meta.file_type().is_file() {
                return Err(SealError::NotARegularFile { path: resolved.abs });
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(SealError::Io {
                context: format!("inspecting {}", resolved.abs.display()),
                source,
            });
        }
    };

    Ok((resolved.abs, existed))
}

/// Renders a YAML-anchored `.sops.yaml` for the given environments and optional
/// public `age` recipients.
#[must_use]
pub fn render_sops_yaml(
    envs: &[EnvSlug],
    recovery_key: Option<&AgeRecipient>,
    tier0_se_key: Option<&AgeRecipient>,
    ops_key: Option<&AgeRecipient>,
) -> String {
    let recovery = recovery_key.map_or(PLACEHOLDER_RECOVERY_KEY, AgeRecipient::as_str);
    let ops = ops_key.map_or(PLACEHOLDER_OPS_KEY, AgeRecipient::as_str);

    let mut out = String::new();
    out.push_str("# Managed by `seal init --mode repo`.\n");
    out.push_str("# Replace any placeholder keys below with real public age recipients from `seal keygen`.\n");
    out.push_str("# NEVER commit AGE-SECRET-KEY-1... or AGE-PLUGIN-... private keys to Git.\n\n");

    out.push_str("keys:\n");
    let _ = writeln!(out, "  recovery: &recovery \"{recovery}\"");
    if let Some(se_key) = tier0_se_key {
        let _ = writeln!(out, "  tier0_se: &tier0_se \"{}\"", se_key.as_str());
    }
    let _ = writeln!(out, "  ops: &ops \"{ops}\"");
    out.push('\n');

    out.push_str("creation_rules:\n");
    out.push_str("  # Tier-0 secrets: strictly human-only (never add *ops).\n");
    out.push_str("  - path_regex: '^secrets/tier0/.*\\.sops\\.(json|yaml|yml)$'\n");
    out.push_str("    key_groups:\n");
    out.push_str("      - age:\n");
    out.push_str("          - *recovery\n");
    if tier0_se_key.is_some() {
        out.push_str("          - *tier0_se\n");
    }
    out.push('\n');

    out.push_str("  # Shared operational / host profile bundles.\n");
    out.push_str("  - path_regex: '^secrets/ops/.*\\.sops\\.(json|yaml|yml)$'\n");
    out.push_str("    key_groups:\n");
    out.push_str("      - age:\n");
    out.push_str("          - *recovery\n");
    out.push_str("          - *ops\n");

    for env in envs {
        out.push('\n');
        let _ = writeln!(
            out,
            "  - path_regex: '^secrets/{}/.*\\.sops\\.(json|yaml|yml)$'",
            env.as_str()
        );
        out.push_str("    key_groups:\n");
        out.push_str("      - age:\n");
        out.push_str("          - *recovery\n");
        out.push_str("          - *ops\n");
    }

    out.push('\n');
    out.push_str("  # Fail-closed catch-all: unclassified bundles default to Tier-0 human-only.\n");
    out.push_str("  - path_regex: '\\.sops\\.(json|yaml|yml)$'\n");
    out.push_str("    key_groups:\n");
    out.push_str("      - age:\n");
    out.push_str("          - *recovery\n");
    if tier0_se_key.is_some() {
        out.push_str("          - *tier0_se\n");
    }

    out
}

/// Renders `.seal.toml` with top-level `parity = [...]` placed BEFORE all
/// `[[keys]]` blocks.
///
/// # Errors
///
/// Returns [`SealError::InvalidOpRef`] if the constructed `op://` reference is invalid.
pub fn render_seal_toml(
    envs: &[EnvSlug],
    vault_tier0: &OpItemSegment,
    vault_ops: &OpItemSegment,
) -> Result<String, SealError> {
    let tier0_ref = OpReference::parse(&format!(
        "op://{}/<RECOVERY_AGE_KEY_ITEM>/private key",
        vault_tier0.as_str()
    ))?;
    let ops_ref = OpReference::parse(&format!(
        "op://{}/<OPS_AGE_KEY_ITEM>/private key",
        vault_ops.as_str()
    ))?;

    let mut out = String::new();
    out.push_str("# Managed by `seal init --mode repo`.\n");
    out.push_str("# Top-level `parity = [...]` MUST remain above all `[[keys]]` blocks.\n\n");

    if envs.len() >= 2 {
        out.push_str("# Uncomment parity pairs below once both bundles exist:\n");
        out.push_str("parity = [\n");
        for pair in envs.windows(2) {
            let _ = writeln!(
                out,
                "  # [\"secrets/{}/app.sops.json\", \"secrets/{}/app.sops.json\"],",
                pair[0].as_str(),
                pair[1].as_str()
            );
        }
        out.push_str("]\n\n");
    } else {
        out.push_str("parity = []\n\n");
    }

    out.push_str("[[keys]]\n");
    out.push_str("path_regex = \"^secrets/tier0/.*\\\\.sops\\\\.(json|yaml|yml)$\"\n");
    let _ = writeln!(
        out,
        "op_ref = {}\n",
        format_toml_basic_string(tier0_ref.as_str())
    );

    out.push_str("[[keys]]\n");
    out.push_str("path_regex = \"^secrets/ops/.*\\\\.sops\\\\.(json|yaml|yml)$\"\n");
    let _ = writeln!(
        out,
        "op_ref = {}",
        format_toml_basic_string(ops_ref.as_str())
    );

    for env in envs {
        out.push('\n');
        out.push_str("[[keys]]\n");
        let regex = format!("^secrets/{}/.*\\.sops\\.(json|yaml|yml)$", env.as_str());
        let _ = writeln!(out, "path_regex = {}", format_toml_basic_string(&regex));
        let _ = writeln!(
            out,
            "op_ref = {}",
            format_toml_basic_string(ops_ref.as_str())
        );
    }

    Ok(out)
}

/// Renders a pinned `mise.toml` toolchain configuration.
#[must_use]
pub fn render_mise_toml(seal_version: &VersionTag) -> String {
    format!(
        "# Managed by `seal init --mode repo`.\n\
         # Install pinned tools locally with: `mise install`\n\n\
         [tools]\n\
         \"github:badmachines/seal\" = \"{seal_ver}\"\n\
         sops = \"{PINNED_SOPS_VERSION}\"\n\
         age = \"{PINNED_AGE_VERSION}\"\n\
         \"1password-cli\" = \"{PINNED_OP_CLI_VERSION}\"\n\
         gitleaks = \"{PINNED_GITLEAKS_VERSION}\"\n",
        seal_ver = seal_version.without_v()
    )
}

/// Renders a minimal GitHub Actions caller workflow invoking
/// `badmachines/seal/.github/workflows/reusable-verify.yml@<seal_version>`.
#[must_use]
pub fn render_sops_verify_workflow(
    seal_version: &VersionTag,
    recovery_key: Option<&AgeRecipient>,
) -> String {
    let mut out = format!(
        "name: SOPS Verify\n\n\
         on:\n  \
           pull_request:\n  \
           push:\n    \
             branches: [main]\n\n\
         permissions:\n  \
           contents: read\n\n\
         jobs:\n  \
           verify:\n    \
             uses: badmachines/seal/.github/workflows/reusable-verify.yml@{tag}\n    \
             with:\n      \
               seal_version: {tag}\n      \
               strict: true\n",
        tag = seal_version.as_str()
    );
    if let Some(key) = recovery_key {
        let _ = writeln!(out, "      require_recipients: \"{}\"", key.as_str());
    }
    out
}

fn build_repo_init_next_steps(options: &RepoInitOptions) -> Vec<String> {
    let mut steps = Vec::new();
    if options.recovery_key.is_none() || options.ops_key.is_none() {
        steps.push(
            "Replace placeholder public keys in `.sops.yaml` with keys generated via `seal keygen`."
                .to_owned(),
        );
    }
    steps.push(
        "Update `<RECOVERY_AGE_KEY_ITEM>` and `<OPS_AGE_KEY_ITEM>` in `.seal.toml` with canonical 1Password IDs."
            .to_owned(),
    );
    steps
        .push("Run `mise install` to install pinned seal, sops, age, op, and gitleaks.".to_owned());
    steps.push(
        "Run `seal verify --strict` to verify `.sops.yaml`, bundles, and secret hygiene."
            .to_owned(),
    );
    steps
}

#[cfg(test)]
mod tests {
    use super::{
        EnvSlug, PLACEHOLDER_OPS_KEY, PLACEHOLDER_RECOVERY_KEY, parse_envs_csv, render_mise_toml,
        render_seal_toml, render_sops_verify_workflow, render_sops_yaml, validate_repo_vault,
    };
    use crate::config::SealConfig;
    use crate::model::{OpItemSegment, VersionTag};

    #[test]
    fn env_slug_validation_and_dedup() {
        let envs = parse_envs_csv("staging, prod, staging, dev_1, qa-2").unwrap();
        let names: Vec<&str> = envs.iter().map(EnvSlug::as_str).collect();
        assert_eq!(names, vec!["staging", "prod", "dev_1", "qa-2"]);

        for bad in [
            "", "Prod", "-staging", "_staging", "tier0", "ops", "a/b", "a.b",
        ] {
            let _ = EnvSlug::parse(bad).unwrap_err();
        }
        let _ = parse_envs_csv("").unwrap_err();
        let _ = parse_envs_csv("staging,").unwrap_err();
    }

    #[test]
    fn vault_validation_redacts_secret_markers() {
        let err = validate_repo_vault("AGE-SECRET-KEY-1TOPSECRET").unwrap_err();
        assert!(!err.to_string().contains("AGE-SECRET-KEY-1TOPSECRET"));
        assert_eq!(
            validate_repo_vault("<VAULT_TIER0>").unwrap().as_str(),
            "<VAULT_TIER0>"
        );
    }

    #[test]
    fn rendered_templates_have_expected_structure() {
        let envs = parse_envs_csv("staging,prod").unwrap();
        let sops = render_sops_yaml(&envs, None, None, None);
        assert!(sops.contains(PLACEHOLDER_RECOVERY_KEY));
        assert!(sops.contains(PLACEHOLDER_OPS_KEY));
        assert!(!sops.contains("tier0_se"));

        let seal_toml = render_seal_toml(
            &envs,
            &OpItemSegment::parse("Tier0Vault").unwrap(),
            &OpItemSegment::parse("OpsVault").unwrap(),
        )
        .unwrap();
        let parity_idx = seal_toml.find("parity = [").unwrap();
        let keys_idx = seal_toml.find("[[keys]]").unwrap();
        assert!(parity_idx < keys_idx);
        let parsed = SealConfig::parse(&seal_toml).unwrap();
        assert_eq!(parsed.key_rule_count(), 4);
        assert_eq!(parsed.parity_group_count(), 0);

        let tag = VersionTag::parse("v0.8.0").unwrap();
        let mise = render_mise_toml(&tag);
        assert!(mise.contains("\"github:badmachines/seal\" = \"0.8.0\""));
        assert!(mise.contains("sops = \"3.13.3\""));
        assert!(mise.contains("age = \"1.4.0\""));
        assert!(mise.contains("\"1password-cli\" = \"2.44.0\""));
        assert!(mise.contains("gitleaks = \"8.30.1\""));

        let wf = render_sops_verify_workflow(&tag, None);
        assert!(wf.contains("uses: badmachines/seal/.github/workflows/reusable-verify.yml@v0.8.0"));
        assert!(wf.contains("contents: read"));
        assert!(wf.contains("strict: true"));
    }
}
