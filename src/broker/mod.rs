//! Root-gated secret broker (`seal broker`) and host bootstrap (`seal init --mode broker`).
//!
//! Replaces host-specific Ruby/shell secret brokers with a single strongly-typed,
//! static Rust gatekeeper that enforces command allowlists and filesystem safety
//! invariants strictly BEFORE decrypting any SOPS bundle.

pub mod config;
pub mod policy;
pub mod privilege;
pub mod write;

#[doc(inline)]
pub use self::write::{
    broker_config_allows_write, broker_deliver_from_reader, broker_deliver_from_reader_with_host,
    broker_set_key, broker_set_key_with_host, broker_unset_key, broker_unset_key_with_host,
};

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::atomic_fs::normalize_parent_dir;
use crate::error::SealError;
use crate::model::{BundleFormat, DeserializedSecret, OpReference, SecretName, SecretValue};
use crate::policy::parse_profile_list;
use crate::process::run_secret_command;

use self::config::{
    BROKER_SCHEMA_VERSION, BrokerConfig, BrokerKeySource, DEFAULT_ENV_PEEL_DEPTH,
    DEFAULT_FORBIDDEN_TEMP_PREFIXES, DEFAULT_SAFE_ENV_PASSTHROUGH_EXACT,
    DEFAULT_SAFE_ENV_PASSTHROUGH_PREFIXES, is_dangerous_env_name, is_valid_username,
};
use self::policy::{
    ExecPlan, ensure_no_intra_root_symlink, evaluate_command, evaluate_command_intersection,
    find_matching_root, reject_if_in_temp,
};
use self::privilege::{BrokerHost, PasswdEntry, RealHost, random_hex_suffix};

/// Default location of the root-owned broker configuration file.
pub const DEFAULT_BROKER_CONFIG_PATH: &str = "/etc/seal/broker.toml";

/// Default location of the managed sudoers drop-in written by `seal init --mode broker`.
pub const DEFAULT_BROKER_SUDOERS_PATH: &str = "/etc/sudoers.d/90-seal-broker";

/// Default location of the root-owned `seal` binary referenced in sudoers.
pub const DEFAULT_BROKER_SEAL_BIN: &str = "/usr/local/bin/seal";

/// Standard `secure_path` written into the managed sudoers rule.
pub const SUDOERS_SECURE_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const DEFAULT_CHILD_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const DEFAULT_CHILD_SHELL: &str = "/bin/sh";

/// Effective access mode for `[bundles]` (`seal broker exec` and writes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrokerBundlesMode {
    /// Repository-bundle `exec` and write operations are disabled.
    Disabled,
    /// Repository-bundle `exec` is enabled; brokered writes are disabled.
    ReadOnly,
    /// Both repository-bundle `exec` and brokered writes are enabled.
    ReadWrite,
}

impl BrokerBundlesMode {
    /// Converts validated `(enabled, allow_write)` flags into a mode enum.
    #[must_use]
    pub const fn from_flags(enabled: bool, allow_write: bool) -> Self {
        match (enabled, allow_write) {
            (false, _) => Self::Disabled,
            (true, false) => Self::ReadOnly,
            (true, true) => Self::ReadWrite,
        }
    }

    /// Returns `true` when `seal broker exec` is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Returns `true` when brokered writes (`set`/`unset`/`deliver`) are enabled.
    #[must_use]
    pub const fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    /// Returns the kebab-case text label for this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ReadOnly => "read-only",
            Self::ReadWrite => "read-write",
        }
    }
}

/// Summary report produced by `seal broker check` (zero decryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokerCheckReport {
    /// Whether all config, binary, user, key-source, profile, and bundle checks passed.
    pub ok: bool,
    /// Path to the validated broker configuration file.
    pub config_path: PathBuf,
    /// Parsed schema version.
    pub schema_version: u32,
    /// Default runtime `target_user`.
    pub target_user: String,
    /// Whether `no_new_privs` is enabled.
    pub no_new_privs: bool,
    /// Number of declared profiles validated.
    pub profiles_checked: usize,
    /// Access mode for `[bundles]` (`disabled`, `read-only`, or `read-write`).
    pub bundles_mode: BrokerBundlesMode,
    /// Any readiness errors discovered (empty when `ok == true`).
    pub errors: Vec<String>,
}

/// Summary of one profile emitted by `seal broker list` (zero decryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokerProfileSummary {
    /// Profile name.
    pub name: String,
    /// Optional company/tenant label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// Effective target user dropped to for this profile.
    pub target_user: String,
    /// Configured bundle path.
    pub bundle: PathBuf,
    /// Number of allowlisted command rules.
    pub allowed_commands: usize,
    /// Optional explicit key-allowlist count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_keys: Option<usize>,
}

/// Output produced by `seal broker list` (zero decryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokerListReport {
    /// Path to the loaded broker configuration file.
    pub config_path: PathBuf,
    /// Configured profiles in sorted order.
    pub profiles: Vec<BrokerProfileSummary>,
    /// Access mode for `[bundles]` (`disabled`, `read-only`, or `read-write`).
    pub bundles_mode: BrokerBundlesMode,
    /// Allowed roots for `seal broker exec`.
    pub bundles_allowed_roots: Vec<PathBuf>,
}

/// Options for `sudo seal init --mode broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerInitOptions {
    /// Unprivileged target username (must exist and must not be `root`).
    pub target_user: String,
    /// Path to the root-owned `seal` binary (default `/usr/local/bin/seal`).
    pub seal_bin: PathBuf,
    /// Path to the `sops` binary.
    pub sops_bin: PathBuf,
    /// Optional path to the 1Password `op` binary.
    pub op_bin: Option<PathBuf>,
    /// Optional path to a host `age` private key file.
    pub host_key_file: Option<PathBuf>,
    /// Optional path to a root-only 1Password Service Account token file.
    pub op_token_file: Option<PathBuf>,
    /// Optional default 1Password `op://` reference for the `age` private key.
    pub op_ref: Option<OpReference>,
    /// Optional global repository roots added to `[policy].allowed_repo_roots`.
    pub repo_roots: Vec<PathBuf>,
    /// Target path for `broker.toml` (default `/etc/seal/broker.toml`).
    pub config_path: PathBuf,
    /// Target path for the sudoers drop-in (default `/etc/sudoers.d/90-seal-broker`).
    pub sudoers_path: PathBuf,
    /// Skip writing and validating the sudoers drop-in.
    pub no_sudoers: bool,
    /// Overwrite an existing `broker.toml` file.
    pub force: bool,
    /// Validate inputs and render outputs without creating directories or writing files.
    pub dry_run: bool,
}

/// Outcome returned by `sudo seal init --mode broker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokerInitOutcome {
    /// Whether `--dry-run` was requested (no filesystem writes performed).
    pub dry_run: bool,
    /// Target broker config path.
    pub config_path: PathBuf,
    /// Profiles directory created alongside `config_path`.
    pub profiles_dir: PathBuf,
    /// Sudoers drop-in path when sudoers generation is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sudoers_path: Option<PathBuf>,
    /// Validated target user.
    pub target_user: String,
    /// Validated root-owned `seal` binary path.
    pub seal_bin: PathBuf,
    /// Rendered TOML config preview (included in `--dry-run` output).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_preview: Option<String>,
    /// Rendered sudoers rule preview (included in `--dry-run` output when sudoers is enabled).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sudoers_preview: Option<String>,
    /// Actionable next steps for the operator.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
}

/// Prepared, fully validated broker execution ready for privilege drop and `execve`.
#[derive(Clone)]
pub struct PreparedBrokerExec {
    /// Resolved target user account to drop privileges to.
    pub target: PasswdEntry,
    /// Whether Linux `PR_SET_NO_NEW_PRIVS=1` should be set before `execve`.
    pub no_new_privs: bool,
    /// Canonicalized command plan.
    pub plan: ExecPlan,
    /// Complete scrubbed child environment (`KEY=VALUE` pairs, including injected secrets).
    child_env: Vec<(String, Zeroizing<String>)>,
}

impl std::fmt::Debug for PreparedBrokerExec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env_keys: Vec<&str> = self.child_env.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("PreparedBrokerExec")
            .field("target", &self.target)
            .field("no_new_privs", &self.no_new_privs)
            .field("plan", &self.plan)
            .field("env_keys", &env_keys)
            .finish()
    }
}

impl PreparedBrokerExec {
    /// Returns the sorted list of environment variable names prepared for the child
    /// (never exposes secret values).
    #[must_use]
    pub fn env_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.child_env.iter().map(|(k, _)| k.as_str()).collect();
        names.sort_unstable();
        names
    }

    /// Builds a clean [`Command`] with `env_clear()` and the prepared child environment.
    #[must_use]
    pub fn to_command(&self) -> Command {
        let mut cmd = Command::new(&self.plan.program);
        cmd.args(&self.plan.args).env_clear();
        for (key, value) in &self.child_env {
            cmd.env(key, value.as_str());
        }
        cmd
    }
}

/// Enforces the belt-and-suspenders sudo/setuid `--config` lock: whenever
/// `SUDO_USER` or `SUDO_UID` is present in the environment (or the binary was
/// launched setuid), only `/etc/seal/broker.toml` is accepted.
///
/// # Errors
///
/// Returns [`SealError::BrokerDenied`] if invoked under `sudo`/setuid with a
/// non-default `config_path` (or if `SUDO_UID` is malformed).
pub fn enforce_sudo_config_lock(
    config_path: &Path,
    host: &dyn BrokerHost,
) -> Result<(), SealError> {
    if host.is_setuid() {
        return Err(SealError::BrokerDenied {
            reason: "setuid execution of seal broker is forbidden (use sudo)".to_owned(),
        });
    }
    let under_sudo = host.sudo_user().is_some() || host.sudo_uid()?.is_some();
    if under_sudo && config_path != Path::new(DEFAULT_BROKER_CONFIG_PATH) {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "overriding --config under sudo is forbidden (must use {DEFAULT_BROKER_CONFIG_PATH})"
            ),
        });
    }
    Ok(())
}

/// Validates broker configuration, file security, binaries, target users, key
/// sources, profiles, and bundles without decrypting any secrets.
///
/// # Errors
///
/// Returns [`SealError`] if the config file fails permission/ownership, lock,
/// or TOML schema validation.
pub fn check_broker(config_path: &Path) -> Result<BrokerCheckReport, SealError> {
    check_broker_with_host(config_path, &RealHost::new())
}

/// Host-injectable version of [`check_broker`] for unprivileged testing.
///
/// # Errors
///
/// Returns [`SealError`] if the config file fails permission/ownership, lock,
/// or TOML schema validation.
pub fn check_broker_with_host(
    config_path: &Path,
    host: &dyn BrokerHost,
) -> Result<BrokerCheckReport, SealError> {
    enforce_sudo_config_lock(config_path, host)?;
    let config = BrokerConfig::load(config_path, host)?;

    let mut errors = Vec::new();
    check_runtime_readiness(&config.runtime, host, &mut errors);
    check_profiles_readiness(&config, config_path, host, &mut errors);
    if config.bundles.enabled {
        check_bundles_readiness(&config, config_path, host, &mut errors);
    }

    Ok(BrokerCheckReport {
        ok: errors.is_empty(),
        config_path: config_path.to_path_buf(),
        schema_version: config.schema_version,
        target_user: config.runtime.target_user,
        no_new_privs: config.runtime.no_new_privs,
        profiles_checked: config.profiles.len(),
        bundles_mode: BrokerBundlesMode::from_flags(
            config.bundles.enabled,
            config.bundles.allow_write,
        ),
        errors,
    })
}

fn check_runtime_readiness(
    runtime: &config::RuntimeConfig,
    host: &dyn BrokerHost,
    errors: &mut Vec<String>,
) {
    match host.lookup_user(&runtime.target_user) {
        Ok(entry) if entry.uid == 0 => {
            errors.push("runtime.target_user resolved to uid 0 (root is forbidden)".to_owned());
        }
        Ok(_) => {}
        Err(err) => errors.push(format!("runtime.target_user: {err}")),
    }

    if let Err(err) = verify_root_executable(&runtime.sops_binary, "runtime.sops_binary", host) {
        errors.push(err);
    }
    if let Some(ref op_bin) = runtime.op_binary
        && let Err(err) = verify_root_executable(op_bin, "runtime.op_binary", host)
    {
        errors.push(err);
    }
    if let Some(ref token_file) = runtime.op_token_file
        && let Err(err) = verify_root_secret_file(token_file, "runtime.op_token_file", host)
    {
        errors.push(err);
    }
    if let Some(ref key_file) = runtime.host_key_file
        && let Err(err) = verify_root_secret_file(key_file, "runtime.host_key_file", host)
    {
        errors.push(err);
    }
}

fn check_profiles_readiness(
    config: &BrokerConfig,
    config_path: &Path,
    host: &dyn BrokerHost,
    errors: &mut Vec<String>,
) {
    for (name, profile) in &config.profiles {
        let target_user = config.effective_profile_target_user(profile);
        match host.lookup_user(target_user) {
            Ok(entry) if entry.uid == 0 => {
                errors.push(format!(
                    "profile {name:?}: target_user {target_user:?} resolved to uid 0"
                ));
            }
            Ok(_) => {}
            Err(err) => errors.push(format!("profile {name:?}: target_user: {err}")),
        }

        if let Err(err) = verify_regular_non_symlink_bundle(&profile.bundle, host) {
            errors.push(format!("profile {name:?}: {err}"));
        }

        match config.resolve_profile_key_source(name, profile, config_path) {
            Ok(key_source) => {
                check_key_source_readiness(&key_source, &format!("profile {name:?}"), host, errors);
            }
            Err(err) => errors.push(err.to_string()),
        }
    }
}

fn check_bundles_readiness(
    config: &BrokerConfig,
    config_path: &Path,
    host: &dyn BrokerHost,
    errors: &mut Vec<String>,
) {
    for root in &config.bundles.allowed_roots {
        match fs::canonicalize(root) {
            Ok(canon) if canon.is_dir() => {}
            Ok(_) => errors.push(format!(
                "bundles.allowed_roots entry {} is not a directory",
                root.display()
            )),
            Err(err) => errors.push(format!(
                "bundles.allowed_roots entry {} is unavailable: {err}",
                root.display()
            )),
        }
    }
    match config.resolve_bundles_key_source(config_path) {
        Ok(key_source) => check_key_source_readiness(&key_source, "bundles", host, errors),
        Err(err) => errors.push(err.to_string()),
    }
}

fn check_key_source_readiness(
    key_source: &BrokerKeySource,
    scope: &str,
    host: &dyn BrokerHost,
    errors: &mut Vec<String>,
) {
    match key_source {
        BrokerKeySource::HostKeyFile(path) => {
            if let Err(err) = verify_root_secret_file(path, &format!("{scope} host_key_file"), host)
            {
                errors.push(err);
            }
        }
        BrokerKeySource::OnePassword {
            op_binary,
            op_token_file,
            ..
        } => {
            if let Err(err) = verify_root_executable(op_binary, &format!("{scope} op_binary"), host)
            {
                errors.push(err);
            }
            if let Err(err) =
                verify_root_secret_file(op_token_file, &format!("{scope} op_token_file"), host)
            {
                errors.push(err);
            }
        }
    }
}

/// Lists configured broker profiles and `exec` mode availability (zero decryption).
///
/// # Errors
///
/// Returns [`SealError`] if the config file fails security or schema validation.
pub fn list_broker(config_path: &Path) -> Result<BrokerListReport, SealError> {
    list_broker_with_host(config_path, &RealHost::new())
}

/// Host-injectable version of [`list_broker`] for unprivileged testing.
///
/// # Errors
///
/// Returns [`SealError`] if the config file fails security or schema validation.
pub fn list_broker_with_host(
    config_path: &Path,
    host: &dyn BrokerHost,
) -> Result<BrokerListReport, SealError> {
    enforce_sudo_config_lock(config_path, host)?;
    let config = BrokerConfig::load(config_path, host)?;

    let profiles = config
        .profiles
        .iter()
        .map(|(name, profile)| BrokerProfileSummary {
            name: name.clone(),
            company: profile.company.clone(),
            target_user: config.effective_profile_target_user(profile).to_owned(),
            bundle: profile.bundle.clone(),
            allowed_commands: profile.allowed_commands.len(),
            allowed_keys: profile.allowed_keys.as_ref().map(Vec::len),
        })
        .collect();

    Ok(BrokerListReport {
        config_path: config_path.to_path_buf(),
        profiles,
        bundles_mode: BrokerBundlesMode::from_flags(
            config.bundles.enabled,
            config.bundles.allow_write,
        ),
        bundles_allowed_roots: config.bundles.allowed_roots,
    })
}

/// Executes `seal broker run <PROFILES> [--only K1,K2] -- <CMD...>` on the real host.
///
/// # Errors
///
/// Returns [`SealError`] if validation, authorization, policy, decryption,
/// privilege drop, or `execve` fails.
pub fn run_profiles(
    config_path: &Path,
    profiles_csv: &str,
    only: &[SecretName],
    command: &[String],
) -> Result<i32, SealError> {
    let host = RealHost::new();
    let prepared = prepare_run_execution(
        config_path,
        profiles_csv,
        only,
        command,
        env::vars_os(),
        &host,
    )?;
    execute_prepared(&prepared, &host)
}

/// Validates caller, config, profile boundaries, `--only`/`allowed_keys`, and
/// strict command policy intersection BEFORE decrypting any profile bundle into
/// zeroized RAM, returning a [`PreparedBrokerExec`] ready for privilege drop.
///
/// # Errors
///
/// Returns [`SealError`] on any authorization, policy, decryption, or env violation.
pub fn prepare_run_execution<I>(
    config_path: &Path,
    profiles_csv: &str,
    only: &[SecretName],
    command: &[String],
    ambient_env: I,
    host: &dyn BrokerHost,
) -> Result<PreparedBrokerExec, SealError>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    enforce_sudo_config_lock(config_path, host)?;
    if host.geteuid() != 0 {
        return Err(SealError::BrokerNotRoot {
            context: "seal broker run".to_owned(),
        });
    }
    host.harden_process()?;

    let config = BrokerConfig::load(config_path, host)?;
    if command.is_empty() {
        return Err(SealError::MissingRunCommand);
    }

    let requested = parse_profile_list(profiles_csv)?;
    let caller = resolve_caller_username(host)?;
    let selection = resolve_and_authorize_profiles(&config, &requested, &caller, config_path)?;
    let target = resolve_non_root_target(selection.target_user, host)?;

    // Validate `--only` keys against dangerous names and pre-check `allowed_keys`
    // before touching SOPS or 1Password.
    let validated_only = validate_only_keys(only, &selection.profiles)?;

    // Enforce strict command intersection across ALL requested profiles BEFORE decryption!
    let rule_sets: Vec<&[config::CommandRule]> = selection
        .profiles
        .iter()
        .map(|(_, p)| p.allowed_commands.as_slice())
        .collect();
    let plan =
        evaluate_command_intersection(command, &rule_sets, &config.policy, target.uid, host)?;

    let merged = decrypt_and_merge_profiles(&config, &selection.profiles, config_path, host)?;
    let final_secrets = apply_only_filter(merged, &validated_only)?;
    let child_env =
        build_scrubbed_child_env(&config.runtime, &target, &plan, &final_secrets, ambient_env)?;

    Ok(PreparedBrokerExec {
        target,
        no_new_privs: config.runtime.no_new_privs,
        plan,
        child_env,
    })
}

struct ResolvedProfileSelection<'a> {
    profiles: Vec<(&'a str, &'a config::ProfileConfig)>,
    target_user: &'a str,
}

fn resolve_and_authorize_profiles<'a>(
    config: &'a BrokerConfig,
    requested: &'a [crate::model::ProfileName],
    caller: &str,
    config_path: &Path,
) -> Result<ResolvedProfileSelection<'a>, SealError> {
    let mut resolved = Vec::with_capacity(requested.len());
    let mut first_company: Option<(&str, &str)> = None;
    let mut agreed_target_user: Option<(&str, &str)> = None;

    for profile_name in requested {
        let name = profile_name.as_str();
        let Some(profile) = config.profiles.get(name) else {
            return Err(SealError::ProfileNotFound {
                profile: name.to_owned(),
                policy_path: config_path.to_path_buf(),
            });
        };

        if let Some(ref company) = profile.company {
            if let Some((first_name, first_comp)) = first_company {
                if first_comp != company.as_str() {
                    return Err(SealError::MixedCompanies {
                        first: first_name.to_owned(),
                        first_company: first_comp.to_owned(),
                        second: name.to_owned(),
                        second_company: company.clone(),
                    });
                }
            } else {
                first_company = Some((name, company.as_str()));
            }
        }

        let eff_target = config.effective_profile_target_user(profile);
        if let Some((first_name, first_target)) = agreed_target_user {
            if first_target != eff_target {
                return Err(SealError::BrokerDenied {
                    reason: format!(
                        "profiles {first_name:?} (target_user={first_target:?}) and {name:?} (target_user={eff_target:?}) disagree on target_user"
                    ),
                });
            }
        } else {
            agreed_target_user = Some((name, eff_target));
        }

        authorize_caller(
            caller,
            profile.allowed_callers.as_deref(),
            &config.runtime.target_user,
            &format!("profile {name:?}"),
        )?;

        resolved.push((name, profile));
    }

    let (_, target_user) = agreed_target_user.ok_or_else(|| SealError::BrokerDenied {
        reason: "no profiles selected".to_owned(),
    })?;
    Ok(ResolvedProfileSelection {
        profiles: resolved,
        target_user,
    })
}

fn decrypt_and_merge_profiles(
    config: &BrokerConfig,
    resolved_profiles: &[(&str, &config::ProfileConfig)],
    config_path: &Path,
    host: &dyn BrokerHost,
) -> Result<BTreeMap<SecretName, SecretValue>, SealError> {
    verify_root_executable(&config.runtime.sops_binary, "runtime.sops_binary", host)
        .map_err(|reason| SealError::BrokerDenied { reason })?;

    let mut decrypt_tasks = Vec::with_capacity(resolved_profiles.len());
    for &(name, profile) in resolved_profiles {
        verify_regular_non_symlink_bundle(&profile.bundle, host)
            .map_err(|reason| SealError::BrokerDenied { reason })?;
        let key_source = config.resolve_profile_key_source(name, profile, config_path)?;
        verify_key_source_security(&key_source, host)?;
        decrypt_tasks.push((name, profile, key_source));
    }

    let mut op_key_cache: BTreeMap<String, SecretValue> = BTreeMap::new();
    let mut merged: BTreeMap<SecretName, SecretValue> = BTreeMap::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();

    for (name, profile, key_source) in decrypt_tasks {
        let format = BundleFormat::from_path(&profile.bundle)?;
        let decrypted = decrypt_bundle_isolated(
            &config.runtime.sops_binary,
            &profile.bundle,
            format,
            &key_source,
            &mut op_key_cache,
        )?;
        for (raw_key, value) in decrypted {
            let secret_name = validate_broker_secret_name(&raw_key)?;
            if let Some(ref allowed) = profile.allowed_keys
                && !allowed.contains(&secret_name)
            {
                continue;
            }
            if let Some(prev) = owner.get(secret_name.as_str()) {
                op_key_cache.clear();
                return Err(SealError::DuplicateKeyAcrossSources {
                    key: secret_name.as_str().to_owned(),
                    first: prev.clone(),
                    second: name.to_owned(),
                });
            }
            owner.insert(secret_name.as_str().to_owned(), name.to_owned());
            merged.insert(secret_name, value);
        }
    }
    op_key_cache.clear();
    Ok(merged)
}

/// Executes `seal broker exec <BUNDLES> -- <CMD...>` on the real host.
///
/// # Errors
///
/// Returns [`SealError`] if validation, authorization, policy, decryption,
/// privilege drop, or `execve` fails.
pub fn exec_bundles(
    config_path: &Path,
    bundles_csv: &str,
    command: &[String],
) -> Result<i32, SealError> {
    let host = RealHost::new();
    let prepared =
        prepare_exec_execution(config_path, bundles_csv, command, env::vars_os(), &host)?;
    execute_prepared(&prepared, &host)
}

/// Validates caller, `[bundles] enabled = true`, bundle containment under
/// `allowed_roots`, and command policy BEFORE decrypting any bundle into
/// zeroized RAM, returning a [`PreparedBrokerExec`].
///
/// # Errors
///
/// Returns [`SealError`] on any authorization, path, policy, or decryption failure.
pub fn prepare_exec_execution<I>(
    config_path: &Path,
    bundles_csv: &str,
    command: &[String],
    ambient_env: I,
    host: &dyn BrokerHost,
) -> Result<PreparedBrokerExec, SealError>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    enforce_sudo_config_lock(config_path, host)?;
    if host.geteuid() != 0 {
        return Err(SealError::BrokerNotRoot {
            context: "seal broker exec".to_owned(),
        });
    }
    host.harden_process()?;

    let config = BrokerConfig::load(config_path, host)?;
    if !config.bundles.enabled {
        return Err(SealError::BrokerDenied {
            reason: "repo-bundle exec mode is disabled ([bundles].enabled = false)".to_owned(),
        });
    }
    if command.is_empty() {
        return Err(SealError::MissingRunCommand);
    }

    let caller = resolve_caller_username(host)?;
    authorize_caller(
        &caller,
        config.bundles.allowed_callers.as_deref(),
        &config.runtime.target_user,
        "[bundles] exec",
    )?;
    let target = resolve_non_root_target(&config.runtime.target_user, host)?;

    // Validate all requested bundle paths BEFORE evaluating/decrypting.
    let raw_bundles = parse_bundle_csv(bundles_csv)?;
    let denied_regexes: Vec<Regex> = config
        .bundles
        .denied_path_patterns
        .iter()
        .map(|p| {
            Regex::new(p).map_err(|err| SealError::BrokerConfig {
                path: config_path.to_path_buf(),
                reason: format!("invalid bundles.denied_path_patterns regex {p:?}: {err}"),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut validated_bundles = Vec::with_capacity(raw_bundles.len());
    let mut seen_canon = BTreeSet::new();
    for raw_bundle in raw_bundles {
        let (canon, _matched_root) = validate_exec_bundle_path(
            Path::new(&raw_bundle),
            &config.bundles.allowed_roots,
            &denied_regexes,
            &config.policy,
            target.uid,
            host,
        )?;
        if !seen_canon.insert(canon.clone()) {
            return Err(SealError::BrokerDenied {
                reason: format!("duplicate bundle path {}", canon.display()),
            });
        }
        validated_bundles.push((raw_bundle, canon));
    }

    // Validate `<CMD...>` against `bundles.allowed_commands` + global policy BEFORE decryption!
    let plan = evaluate_command(
        command,
        &config.bundles.allowed_commands,
        &config.policy,
        target.uid,
        host,
    )?;

    // Verify sops binary and key source BEFORE decryption.
    verify_root_executable(&config.runtime.sops_binary, "runtime.sops_binary", host)
        .map_err(|reason| SealError::BrokerDenied { reason })?;
    let key_source = config.resolve_bundles_key_source(config_path)?;
    verify_key_source_security(&key_source, host)?;

    let mut op_key_cache: BTreeMap<String, SecretValue> = BTreeMap::new();
    let mut merged: BTreeMap<SecretName, SecretValue> = BTreeMap::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();

    for (raw_label, canon_bundle) in validated_bundles {
        let format = BundleFormat::from_path(&canon_bundle)?;
        let decrypted = decrypt_bundle_isolated(
            &config.runtime.sops_binary,
            &canon_bundle,
            format,
            &key_source,
            &mut op_key_cache,
        )?;
        for (raw_key, value) in decrypted {
            let secret_name = validate_broker_secret_name(&raw_key)?;
            if let Some(prev) = owner.get(secret_name.as_str()) {
                op_key_cache.clear();
                return Err(SealError::DuplicateKeyAcrossSources {
                    key: secret_name.as_str().to_owned(),
                    first: prev.clone(),
                    second: raw_label,
                });
            }
            owner.insert(secret_name.as_str().to_owned(), raw_label.clone());
            merged.insert(secret_name, value);
        }
    }
    op_key_cache.clear();

    let child_env =
        build_scrubbed_child_env(&config.runtime, &target, &plan, &merged, ambient_env)?;

    Ok(PreparedBrokerExec {
        target,
        no_new_privs: config.runtime.no_new_privs,
        plan,
        child_env,
    })
}

/// Drops privileges to `prepared.target`, enforces `PR_SET_DUMPABLE=0` and
/// optional `PR_SET_NO_NEW_PRIVS=1`, and replaces the current process via `execve`.
///
/// # Errors
///
/// Returns [`SealError::BrokerPrivilege`] or [`SealError::Io`] if privilege
/// drop or `exec` fails.
pub fn execute_prepared(
    prepared: &PreparedBrokerExec,
    host: &dyn BrokerHost,
) -> Result<i32, SealError> {
    host.drop_privileges(&prepared.target, prepared.no_new_privs)?;
    let mut cmd = prepared.to_command();
    let label = prepared.plan.program.display().to_string();

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        let err = cmd.exec();
        Err(SealError::Io {
            context: format!("exec {label}"),
            source: err,
        })
    }

    #[cfg(not(unix))]
    {
        let _ = (&mut cmd, label);
        Err(SealError::BrokerUnsupportedPlatform)
    }
}

/// Bootstraps `/etc/seal/broker.toml` and (unless `--no-sudoers`) a
/// `visudo`-verified `/etc/sudoers.d/90-seal-broker` rule via
/// `sudo seal init --mode broker --user <USER>`.
///
/// # Errors
///
/// Returns [`SealError`] if the caller is not root, `--seal-bin` is unsafe,
/// `--user` is missing or `root`, `visudo` fails, or writing files fails.
pub fn init_broker(options: &BrokerInitOptions) -> Result<BrokerInitOutcome, SealError> {
    init_broker_with_host(options, &RealHost::new())
}

/// Host-injectable version of [`init_broker`] for unprivileged testing.
///
/// # Errors
///
/// Returns [`SealError`] if any security check, `visudo` validation, or atomic
/// file write fails.
pub fn init_broker_with_host(
    options: &BrokerInitOptions,
    host: &dyn BrokerHost,
) -> Result<BrokerInitOutcome, SealError> {
    if host.geteuid() != 0 {
        return Err(SealError::BrokerNotRoot {
            context: "seal init --mode broker".to_owned(),
        });
    }

    if !is_valid_username(&options.target_user) || options.target_user == "root" {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "invalid --user {:?}: must be a valid non-root username",
                options.target_user
            ),
        });
    }
    let target = resolve_non_root_target(&options.target_user, host)?;

    // Strictly verify `--seal-bin` is safe for sudoers NOPASSWD execution.
    verify_safe_sudoers_seal_bin(&options.seal_bin, host)?;
    verify_absolute_option(&options.sops_bin, "--sops-bin")?;
    verify_absolute_option(&options.config_path, "--config")?;
    if !options.no_sudoers {
        verify_absolute_option(&options.sudoers_path, "--sudoers")?;
    }
    if let Some(ref op_bin) = options.op_bin {
        verify_absolute_option(op_bin, "--op-bin")?;
    }
    if let Some(ref key_file) = options.host_key_file {
        verify_absolute_option(key_file, "--host-key-file")?;
    }
    if let Some(ref token_file) = options.op_token_file {
        verify_absolute_option(token_file, "--op-token-file")?;
    }
    for root in &options.repo_roots {
        verify_absolute_option(root, "--repo-root")?;
    }

    // Preflight target config path (refuse symlink/dir, honor --force).
    preflight_broker_write_target(&options.config_path, options.force, options.dry_run, host)?;
    if !options.no_sudoers {
        preflight_sudoers_target(&options.sudoers_path, host)?;
    }

    let rendered_config = render_broker_toml(options, &target.home);
    // Guarantee the rendered template always parses cleanly against schema v1.
    let _parsed = BrokerConfig::parse(&rendered_config, &options.config_path)?;

    let rendered_sudoers =
        (!options.no_sudoers).then(|| render_sudoers_rule(&options.target_user, &options.seal_bin));

    let config_dir = normalize_parent_dir(&options.config_path).to_path_buf();
    let profiles_dir = config_dir.join("profiles");

    let next_steps = build_broker_init_next_steps(options, &profiles_dir);

    if options.dry_run {
        return Ok(BrokerInitOutcome {
            dry_run: true,
            config_path: options.config_path.clone(),
            profiles_dir,
            sudoers_path: (!options.no_sudoers).then(|| options.sudoers_path.clone()),
            target_user: options.target_user.clone(),
            seal_bin: options.seal_bin.clone(),
            config_preview: Some(rendered_config),
            sudoers_preview: rendered_sudoers,
            next_steps,
        });
    }

    // Stage and validate sudoers with `visudo -cf` BEFORE modifying anything on disk,
    // so a visudo failure leaves both `/etc/sudoers.d/` and `/etc/seal/broker.toml` untouched.
    let staged_sudoers = if let Some(ref sudoers_text) = rendered_sudoers {
        let sudoers_dir = normalize_parent_dir(&options.sudoers_path);
        ensure_dir_with_mode(sudoers_dir, 0o750, host)?;
        let staged = stage_temp_file(
            sudoers_dir,
            ".seal-sudoers-tmp",
            sudoers_text.as_bytes(),
            0o440,
            host,
        )?;
        host.validate_sudoers(&staged.path)?;
        Some(staged)
    } else {
        None
    };

    // Create `/etc/seal` (0755 root:root) and `/etc/seal/profiles` (0750 root:root).
    ensure_dir_with_mode(&config_dir, 0o755, host)?;
    ensure_dir_with_mode(&profiles_dir, 0o750, host)?;

    // Atomically write `/etc/seal/broker.toml` (0644 root:root).
    let staged_config = stage_temp_file(
        &config_dir,
        ".seal-broker-toml-tmp",
        rendered_config.as_bytes(),
        0o644,
        host,
    )?;
    staged_config.commit(&options.config_path)?;

    // Atomically install the already-validated sudoers file (0440 root:root).
    if let Some(staged) = staged_sudoers {
        staged.commit(&options.sudoers_path)?;
    }

    Ok(BrokerInitOutcome {
        dry_run: false,
        config_path: options.config_path.clone(),
        profiles_dir,
        sudoers_path: (!options.no_sudoers).then(|| options.sudoers_path.clone()),
        target_user: options.target_user.clone(),
        seal_bin: options.seal_bin.clone(),
        config_preview: None,
        sudoers_preview: None,
        next_steps,
    })
}

/// Renders a clean, fail-closed `schema_version = 1` `/etc/seal/broker.toml`.
#[must_use]
pub fn render_broker_toml(options: &BrokerInitOptions, target_home: &Path) -> String {
    let mut out = String::new();
    out.push_str("# Managed by `seal init --mode broker`.\n");
    out.push_str("# Root-owned fail-closed configuration for `seal broker`.\n\n");
    let _ = writeln!(out, "schema_version = {BROKER_SCHEMA_VERSION}\n");

    out.push_str("[runtime]\n");
    let _ = writeln!(out, "target_user = {}", toml_quote(&options.target_user));
    let _ = writeln!(
        out,
        "target_home = {}",
        toml_quote(&target_home.to_string_lossy())
    );
    let _ = writeln!(
        out,
        "sops_binary = {}",
        toml_quote(&options.sops_bin.to_string_lossy())
    );
    if let Some(ref op_bin) = options.op_bin {
        let _ = writeln!(out, "op_binary = {}", toml_quote(&op_bin.to_string_lossy()));
    } else {
        out.push_str("# op_binary = \"/usr/local/bin/op\"\n");
    }
    if let Some(ref token_file) = options.op_token_file {
        let _ = writeln!(
            out,
            "op_token_file = {}",
            toml_quote(&token_file.to_string_lossy())
        );
    } else {
        out.push_str("# op_token_file = \"/etc/seal/op-sa-token\"\n");
    }
    if let Some(ref op_ref) = options.op_ref {
        let _ = writeln!(out, "op_ref = {}", toml_quote(op_ref.as_str()));
    } else {
        out.push_str("# op_ref = \"op://Vault/Item/private key\"\n");
    }
    if let Some(ref key_file) = options.host_key_file {
        let _ = writeln!(
            out,
            "host_key_file = {}",
            toml_quote(&key_file.to_string_lossy())
        );
    } else {
        out.push_str("# host_key_file = \"/etc/seal/age.key\"\n");
    }
    out.push_str("no_new_privs = true\n\n");

    out.push_str("[policy]\n");
    let _ = writeln!(out, "max_env_peel_depth = {DEFAULT_ENV_PEEL_DEPTH}");
    let _ = writeln!(
        out,
        "safe_env_passthrough_exact = {}",
        toml_str_array(DEFAULT_SAFE_ENV_PASSTHROUGH_EXACT)
    );
    let _ = writeln!(
        out,
        "safe_env_passthrough_prefixes = {}",
        toml_str_array(DEFAULT_SAFE_ENV_PASSTHROUGH_PREFIXES)
    );
    let _ = writeln!(
        out,
        "forbidden_temp_prefixes = {}",
        toml_str_array(DEFAULT_FORBIDDEN_TEMP_PREFIXES)
    );
    out.push_str("extra_denied_basenames = []\n");
    let repo_root_strs: Vec<String> = options
        .repo_roots
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let repo_root_refs: Vec<&str> = repo_root_strs.iter().map(String::as_str).collect();
    let _ = writeln!(
        out,
        "allowed_repo_roots = {}\n",
        toml_str_array(&repo_root_refs)
    );

    out.push_str("[profiles]\n");
    out.push_str("# Add named profiles below. Every profile must declare a non-empty allowed_commands list.\n");
    out.push_str("# [profiles.example]\n");
    out.push_str("# bundle = \"/etc/seal/profiles/example.sops.json\"\n");
    out.push_str("# allowed_commands = [\n");
    out.push_str("#   {\n");
    out.push_str("#     kind = \"exact_binary\",\n");
    out.push_str("#     path = \"/usr/bin/just\",\n");
    out.push_str("#     require_cwd_in_roots = [\"/srv/repos/example\"],\n");
    out.push_str("#     forbidden_flags = [\"-f\", \"--justfile\", \"-d\", \"--working-directory\", \"-g\", \"--global-justfile\", \"--evaluate\", \"--dump\", \"--shell\", \"--shell-arg\", \"--shell-command\", \"--command\", \"--chooser\", \"--dotenv-command\", \"-E\", \"--dotenv-path\", \"-F\", \"--dotenv-filename\"],\n");
    out.push_str("#   },\n");
    out.push_str("# ]\n\n");

    out.push_str("[bundles]\n");
    out.push_str("# Keep Tier-0 bundles encrypted to a separate age key not configured here.\n");
    out.push_str("enabled = false\n");
    out.push_str("allow_write = false\n");
    out.push_str("allowed_roots = []\n");
    out.push_str("denied_path_patterns = []\n");
    out.push_str("allowed_commands = []\n");
    out
}

/// Renders the managed sudoers drop-in granting narrowly scoped `NOPASSWD`
/// execution of `seal broker` subcommands.
#[must_use]
pub fn render_sudoers_rule(target_user: &str, seal_bin: &Path) -> String {
    let bin = seal_bin.to_string_lossy();
    format!(
        "# Managed by `seal init --mode broker`. Do not edit directly; re-run with --force.\n\
         Defaults!{bin} env_reset, secure_path=\"{SUDOERS_SECURE_PATH}\"\n\
         {target_user} ALL=(root) NOPASSWD: {bin} broker list, {bin} broker list --json, {bin} broker check, {bin} broker check --json, {bin} broker run *, {bin} broker exec *, {bin} broker set *, {bin} broker unset *, {bin} broker deliver, {bin} broker deliver --json\n"
    )
}

fn build_broker_init_next_steps(options: &BrokerInitOptions, profiles_dir: &Path) -> Vec<String> {
    let mut steps = Vec::new();
    if options.host_key_file.is_none() && options.op_ref.is_none() {
        steps.push(format!(
            "Configure host_key_file or op_binary + op_token_file + op_ref in {}",
            options.config_path.display()
        ));
    }
    steps.push(format!(
        "Deploy encrypted profile bundles into {} and declare [profiles.<name>] rules in {}",
        profiles_dir.display(),
        options.config_path.display()
    ));
    steps.push(format!(
        "Validate the configuration without decrypting: sudo {} broker check",
        options.seal_bin.display()
    ));
    steps
}

struct StagedTempFile {
    path: PathBuf,
    persisted: bool,
}

impl StagedTempFile {
    fn commit(mut self, target: &Path) -> Result<(), SealError> {
        fs::rename(&self.path, target).map_err(|source| SealError::Io {
            context: format!("renaming {} to {}", self.path.display(), target.display()),
            source,
        })?;
        self.persisted = true;
        Ok(())
    }
}

impl Drop for StagedTempFile {
    fn drop(&mut self) {
        if !self.persisted {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn stage_temp_file(
    parent: &Path,
    prefix: &str,
    bytes: &[u8],
    mode: u32,
    host: &dyn BrokerHost,
) -> Result<StagedTempFile, SealError> {
    let parent_info = host.lstat_security(parent)?;
    if parent_info.is_symlink || !parent_info.is_dir {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "staging parent directory {} must be a regular non-symlink directory",
                parent.display()
            ),
        });
    }
    if parent_info.uid != host.root_uid() || parent_info.is_group_or_world_writable() {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "staging parent directory {} must be root-owned and not group/world-writable",
                parent.display()
            ),
        });
    }

    let suffix = random_hex_suffix()?;
    let tmp_path = parent.join(format!("{prefix}-{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW)
    };

    let mut file = opts.open(&tmp_path).map_err(|source| SealError::Io {
        context: format!("creating staged file {}", tmp_path.display()),
        source,
    })?;
    let staged = StagedTempFile {
        path: tmp_path.clone(),
        persisted: false,
    };

    file.write_all(bytes).map_err(|source| SealError::Io {
        context: format!("writing staged file {}", tmp_path.display()),
        source,
    })?;
    file.sync_all().map_err(|source| SealError::Io {
        context: format!("syncing staged file {}", tmp_path.display()),
        source,
    })?;
    host.fchown_file(&file, 0, 0)?;
    set_open_file_mode(&file, mode, &tmp_path)?;
    drop(file);
    Ok(staged)
}

fn set_open_file_mode(file: &fs::File, mode: u32, path: &Path) -> Result<(), SealError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777))
            .map_err(|source| SealError::Io {
                context: format!("fchmod {:04o} on {}", mode & 0o777, path.display()),
                source,
            })
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode, path);
        Ok(())
    }
}

fn ensure_dir_with_mode(dir: &Path, mode: u32, host: &dyn BrokerHost) -> Result<(), SealError> {
    if let Ok(info) = host.lstat_security(dir) {
        if info.is_symlink {
            return Err(SealError::SymlinkDisallowed {
                path: dir.to_path_buf(),
            });
        }
        if !info.is_dir {
            return Err(SealError::Io {
                context: format!("expected directory at {}", dir.display()),
                source: io::Error::new(io::ErrorKind::NotADirectory, "not a directory"),
            });
        }
        if info.uid != host.root_uid() || info.is_group_or_world_writable() {
            return Err(SealError::BrokerDenied {
                reason: format!(
                    "directory {} must be root-owned and not group/world-writable",
                    dir.display()
                ),
            });
        }
        Ok(())
    } else {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(mode)
        };
        builder.create(dir).map_err(|source| SealError::Io {
            context: format!("creating directory {}", dir.display()),
            source,
        })?;
        host.chown_root(dir)?;
        set_unix_mode(dir, mode)?;
        Ok(())
    }
}

fn set_unix_mode(path: &Path, mode: u32) -> Result<(), SealError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|source| {
            SealError::Io {
                context: format!("setting mode {:04o} on {}", mode, path.display()),
                source,
            }
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

fn verify_safe_sudoers_seal_bin(seal_bin: &Path, host: &dyn BrokerHost) -> Result<(), SealError> {
    verify_absolute_option(seal_bin, "--seal-bin")?;
    let Some(bin_str) = seal_bin.to_str() else {
        return Err(SealError::BrokerDenied {
            reason: "--seal-bin must be valid UTF-8".to_owned(),
        });
    };
    if bin_str.is_empty()
        || !bin_str.starts_with('/')
        || seal_bin
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || !bin_str
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '+' | '-'))
    {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "--seal-bin {} contains characters unsafe for sudoers (allowed: [A-Za-z0-9/._+-], no '..')",
                seal_bin.display()
            ),
        });
    }

    host.verify_root_ancestors(seal_bin, "--seal-bin")
        .map_err(|reason| SealError::BrokerDenied { reason })?;

    let info = host.lstat_security(seal_bin).map_err(|err| match err {
        SealError::BrokerUnsupportedPlatform => SealError::BrokerUnsupportedPlatform,
        other => SealError::BrokerDenied {
            reason: format!("--seal-bin {} is unavailable: {other}", seal_bin.display()),
        },
    })?;

    if info.is_symlink {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "--seal-bin {} must be a regular non-symlink file",
                seal_bin.display()
            ),
        });
    }
    if !info.is_file {
        return Err(SealError::BrokerDenied {
            reason: format!("--seal-bin {} must be a regular file", seal_bin.display()),
        });
    }
    if info.uid != host.root_uid() {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "--seal-bin {} must be owned by root (uid {}), found uid {}",
                seal_bin.display(),
                host.root_uid(),
                info.uid
            ),
        });
    }
    if info.is_group_or_world_writable() {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "--seal-bin {} must not be group- or world-writable (mode {:04o})",
                seal_bin.display(),
                info.mode & 0o777
            ),
        });
    }
    if !info.is_executable() {
        return Err(SealError::BrokerDenied {
            reason: format!("--seal-bin {} is not executable", seal_bin.display()),
        });
    }
    Ok(())
}

fn verify_absolute_option(path: &Path, flag: &str) -> Result<(), SealError> {
    if !path.is_absolute() || path.to_string_lossy().contains('\0') {
        return Err(SealError::Config {
            context: format!("validating {flag}"),
            reason: format!("{flag} must be an absolute path without NUL bytes"),
        });
    }
    Ok(())
}

fn preflight_broker_write_target(
    path: &Path,
    force: bool,
    dry_run: bool,
    host: &dyn BrokerHost,
) -> Result<(), SealError> {
    match host.lstat_security(path) {
        Ok(info) => {
            if info.is_symlink {
                return Err(SealError::SymlinkDisallowed {
                    path: path.to_path_buf(),
                });
            }
            if !info.is_file {
                return Err(SealError::NotARegularFile {
                    path: path.to_path_buf(),
                });
            }
            if !force && !dry_run {
                return Err(SealError::ConfigAlreadyExists {
                    path: path.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(SealError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn preflight_sudoers_target(path: &Path, host: &dyn BrokerHost) -> Result<(), SealError> {
    match host.lstat_security(path) {
        Ok(info) => {
            if info.is_symlink {
                return Err(SealError::SymlinkDisallowed {
                    path: path.to_path_buf(),
                });
            }
            if !info.is_file {
                return Err(SealError::NotARegularFile {
                    path: path.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(SealError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn resolve_caller_username(host: &dyn BrokerHost) -> Result<String, SealError> {
    let sudo_uid = host.sudo_uid()?;
    let sudo_user = host.sudo_user();

    match (sudo_uid, sudo_user) {
        (Some(uid), maybe_name) => {
            let entry = host.lookup_uid(uid)?;
            if let Some(ref su) = maybe_name
                && !su.is_empty()
                && su != &entry.name
            {
                return Err(SealError::BrokerDenied {
                    reason: format!(
                        "SUDO_USER ({su:?}) does not match SUDO_UID {uid} ({:?})",
                        entry.name
                    ),
                });
            }
            Ok(entry.name)
        }
        (None, Some(su)) if !su.is_empty() => Ok(su),
        _ => Ok("root".to_owned()),
    }
}

fn authorize_caller(
    caller: &str,
    allowed_callers: Option<&[String]>,
    runtime_target_user: &str,
    scope: &str,
) -> Result<(), SealError> {
    let permitted = match allowed_callers {
        Some(list) => list.iter().any(|allowed| allowed == caller),
        None => caller == runtime_target_user || caller == "root",
    };
    if !permitted {
        return Err(SealError::BrokerDenied {
            reason: format!("caller {caller:?} is not authorized for {scope}"),
        });
    }
    Ok(())
}

fn resolve_non_root_target(
    username: &str,
    host: &dyn BrokerHost,
) -> Result<PasswdEntry, SealError> {
    let entry = host.lookup_user(username)?;
    if entry.uid == 0 {
        return Err(SealError::BrokerPrivilege {
            context: format!("resolving target user {username:?}"),
            reason: "target user must not have uid 0 (root)".to_owned(),
        });
    }
    Ok(entry)
}

fn validate_only_keys(
    only: &[SecretName],
    profiles: &[(&str, &config::ProfileConfig)],
) -> Result<Vec<SecretName>, SealError> {
    if only.is_empty() {
        return Ok(Vec::new());
    }
    let mut deduped = Vec::with_capacity(only.len());
    let mut seen = BTreeSet::new();
    for key in only {
        if is_dangerous_env_name(key.as_str()) {
            return Err(SealError::BrokerDenied {
                reason: format!("--only key {:?} is forbidden", key.as_str()),
            });
        }
        if seen.insert(key.as_str()) {
            deduped.push(key.clone());
        }
    }

    // Fail closed BEFORE decryption if every requested profile restricts
    // `allowed_keys` and a requested `--only` key is permitted by none of them.
    if profiles.iter().all(|(_, p)| p.allowed_keys.is_some()) {
        for key in &deduped {
            let allowed_anywhere = profiles.iter().any(|(_, p)| {
                p.allowed_keys
                    .as_ref()
                    .is_some_and(|keys| keys.contains(key))
            });
            if !allowed_anywhere {
                return Err(SealError::BrokerDenied {
                    reason: format!(
                        "requested --only key {:?} is not permitted by any selected profile's allowed_keys",
                        key.as_str()
                    ),
                });
            }
        }
    }
    Ok(deduped)
}

fn apply_only_filter(
    mut merged: BTreeMap<SecretName, SecretValue>,
    only: &[SecretName],
) -> Result<BTreeMap<SecretName, SecretValue>, SealError> {
    if only.is_empty() {
        return Ok(merged);
    }
    let mut filtered = BTreeMap::new();
    for key in only {
        let Some(value) = merged.remove(key) else {
            return Err(SealError::BrokerDenied {
                reason: format!(
                    "requested --only key {:?} is missing or excluded by allowed_keys",
                    key.as_str()
                ),
            });
        };
        filtered.insert(key.clone(), value);
    }
    Ok(filtered)
}

fn validate_broker_secret_name(raw: &str) -> Result<SecretName, SealError> {
    let parsed = SecretName::parse(raw)?;
    if is_dangerous_env_name(parsed.as_str()) {
        return Err(SealError::SessionSecretName {
            name: raw.to_owned(),
        });
    }
    Ok(parsed)
}

fn parse_bundle_csv(raw_csv: &str) -> Result<Vec<String>, SealError> {
    if raw_csv.is_empty() {
        return Err(SealError::BrokerDenied {
            reason: "at least one bundle path is required".to_owned(),
        });
    }
    let mut out = Vec::new();
    for piece in raw_csv.split(',') {
        let trimmed = piece.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(SealError::BrokerDenied {
                reason: "bundle path list contains an empty or NUL-containing entry".to_owned(),
            });
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn validate_exec_bundle_path(
    raw_path: &Path,
    allowed_roots: &[PathBuf],
    denied_patterns: &[Regex],
    policy: &config::PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<(PathBuf, PathBuf), SealError> {
    let abs_path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        host.current_dir()?.join(raw_path)
    };

    let leaf_info = host.lstat_security(&abs_path).map_err(|err| match err {
        SealError::BrokerUnsupportedPlatform => SealError::BrokerUnsupportedPlatform,
        other => SealError::BrokerDenied {
            reason: format!("bundle {} is unavailable: {other}", raw_path.display()),
        },
    })?;
    if leaf_info.is_symlink {
        return Err(SealError::SymlinkDisallowed {
            path: raw_path.to_path_buf(),
        });
    }
    if !leaf_info.is_file {
        return Err(SealError::NotARegularFile {
            path: raw_path.to_path_buf(),
        });
    }

    let canon = fs::canonicalize(&abs_path).map_err(|err| SealError::BrokerDenied {
        reason: format!("cannot resolve bundle {}: {err}", raw_path.display()),
    })?;
    let _format = BundleFormat::from_path(&canon)?;
    reject_if_in_temp(&canon, policy)?;

    let matched_root = find_matching_root(&canon, allowed_roots, false).ok_or_else(|| {
        SealError::BrokerDenied {
            reason: format!(
                "bundle {} is outside [bundles].allowed_roots",
                raw_path.display()
            ),
        }
    })?;

    ensure_no_intra_root_symlink(&abs_path, &matched_root, &canon, host)
        .map_err(|reason| SealError::BrokerDenied { reason })?;

    let canon_str = canon.to_string_lossy();
    for regex in denied_patterns {
        if regex.is_match(&canon_str) {
            return Err(SealError::BrokerDenied {
                reason: format!("bundle {} is denied by policy pattern", raw_path.display()),
            });
        }
    }

    let canon_info = host.lstat_security(&canon)?;
    if canon_info.is_symlink || !canon_info.is_file {
        return Err(SealError::SymlinkDisallowed { path: canon });
    }
    if canon_info.uid != host.root_uid() && canon_info.uid != target_uid {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "bundle {} has untrusted owner uid {}",
                canon.display(),
                canon_info.uid
            ),
        });
    }
    if canon_info.is_group_or_world_writable() {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "bundle {} must not be group- or world-writable (mode {:04o})",
                canon.display(),
                canon_info.mode & 0o777
            ),
        });
    }
    Ok((canon, matched_root))
}

fn verify_root_executable(path: &Path, label: &str, host: &dyn BrokerHost) -> Result<(), String> {
    let canon = fs::canonicalize(path)
        .map_err(|err| format!("{label} ({}) is unavailable: {err}", path.display()))?;
    let info = host
        .lstat_security(&canon)
        .map_err(|err| format!("{label} ({}) cannot be inspected: {err}", canon.display()))?;
    if !info.is_file {
        return Err(format!(
            "{label} ({}) is not a regular file",
            canon.display()
        ));
    }
    if info.uid != host.root_uid() {
        return Err(format!(
            "{label} ({}) must be owned by root (uid {}), found uid {}",
            canon.display(),
            host.root_uid(),
            info.uid
        ));
    }
    if info.is_group_or_world_writable() {
        return Err(format!(
            "{label} ({}) must not be group- or world-writable (mode {:04o})",
            canon.display(),
            info.mode & 0o777
        ));
    }
    if !info.is_executable() {
        return Err(format!("{label} ({}) is not executable", canon.display()));
    }
    host.verify_root_ancestors(&canon, label)?;
    Ok(())
}

fn verify_root_secret_file(path: &Path, label: &str, host: &dyn BrokerHost) -> Result<(), String> {
    let info = host
        .lstat_security(path)
        .map_err(|err| format!("{label} ({}) is unavailable: {err}", path.display()))?;
    if info.is_symlink {
        return Err(format!(
            "{label} ({}) must not be a symlink",
            path.display()
        ));
    }
    if !info.is_file {
        return Err(format!(
            "{label} ({}) must be a regular file",
            path.display()
        ));
    }
    if info.uid != host.root_uid() {
        return Err(format!(
            "{label} ({}) must be owned by root (uid {}), found uid {}",
            path.display(),
            host.root_uid(),
            info.uid
        ));
    }
    if info.is_group_or_world_accessible() {
        return Err(format!(
            "{label} ({}) must not be group- or world-accessible (mode {:04o}; expected 0400 or 0600)",
            path.display(),
            info.mode & 0o777
        ));
    }
    host.verify_root_ancestors(path, label)?;
    Ok(())
}

fn verify_regular_non_symlink_bundle(path: &Path, host: &dyn BrokerHost) -> Result<(), String> {
    let info = host
        .lstat_security(path)
        .map_err(|err| format!("bundle {} is unavailable: {err}", path.display()))?;
    if info.is_symlink {
        return Err(format!("bundle {} must not be a symlink", path.display()));
    }
    if !info.is_file {
        return Err(format!("bundle {} must be a regular file", path.display()));
    }
    BundleFormat::from_path(path).map_err(|err| err.to_string())?;
    Ok(())
}

fn verify_key_source_security(
    key_source: &BrokerKeySource,
    host: &dyn BrokerHost,
) -> Result<(), SealError> {
    match key_source {
        BrokerKeySource::HostKeyFile(path) => verify_root_secret_file(path, "host_key_file", host)
            .map_err(|reason| SealError::BrokerDenied { reason }),
        BrokerKeySource::OnePassword {
            op_binary,
            op_token_file,
            ..
        } => {
            verify_root_executable(op_binary, "op_binary", host)
                .map_err(|reason| SealError::BrokerDenied { reason })?;
            verify_root_secret_file(op_token_file, "op_token_file", host)
                .map_err(|reason| SealError::BrokerDenied { reason })
        }
    }
}

fn decrypt_bundle_isolated(
    sops_binary: &Path,
    bundle_path: &Path,
    format: BundleFormat,
    key_source: &BrokerKeySource,
    op_key_cache: &mut BTreeMap<String, SecretValue>,
) -> Result<BTreeMap<String, SecretValue>, SealError> {
    let mut cmd = Command::new(sops_binary);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/root")
        .arg("--disable-version-check")
        .arg("decrypt")
        .arg("--input-type")
        .arg(format.sops_type())
        .arg("--output-type")
        .arg("json")
        .arg("--")
        .arg(bundle_path);

    match key_source {
        BrokerKeySource::HostKeyFile(key_file) => {
            cmd.env("SOPS_AGE_KEY_FILE", key_file);
        }
        BrokerKeySource::OnePassword {
            op_binary,
            op_token_file,
            op_ref,
        } => {
            let age_key = if let Some(cached) = op_key_cache.get(op_ref.as_str()) {
                cached.clone()
            } else {
                let fetched = fetch_op_age_key_isolated(op_binary, op_token_file, op_ref)?;
                op_key_cache.insert(op_ref.as_str().to_owned(), fetched.clone());
                fetched
            };
            cmd.env("SOPS_AGE_KEY", age_key.expose());
        }
    }

    let label = sops_binary.display().to_string();
    let stdout_bytes = run_secret_command(&mut cmd, &label, None)?;

    let parsed: BTreeMap<String, DeserializedSecret> = serde_json::from_slice(&stdout_bytes)
        .map_err(|err| SealError::MalformedBundle {
            path: bundle_path.to_path_buf(),
            reason: format!(
                "decrypted bundle must be a flat string JSON object (line {}, column {})",
                err.line(),
                err.column()
            ),
        })?;
    drop(stdout_bytes);

    let mut out = BTreeMap::new();
    for (k, v) in parsed {
        out.insert(k, v.into_secret_value()?);
    }
    Ok(out)
}

fn fetch_op_age_key_isolated(
    op_binary: &Path,
    op_token_file: &Path,
    op_ref: &OpReference,
) -> Result<SecretValue, SealError> {
    let mut token =
        Zeroizing::new(
            fs::read_to_string(op_token_file).map_err(|source| SealError::Io {
                context: format!("reading 1Password token file {}", op_token_file.display()),
                source,
            })?,
        );
    while token.ends_with(['\n', '\r']) {
        token.pop();
    }
    if token.is_empty() || token.contains('\0') {
        return Err(SealError::BrokerDenied {
            reason: "1Password Service Account token file is empty or contains NUL bytes"
                .to_owned(),
        });
    }

    let mut cmd = Command::new(op_binary);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/root")
        .env("OP_SERVICE_ACCOUNT_TOKEN", token.as_str())
        .args(["read", "--no-newline", op_ref.as_str()]);

    let label = op_binary.display().to_string();
    let mut bytes = run_secret_command(&mut cmd, &label, None)?;
    drop(token);

    let owned = std::mem::take(&mut *bytes);
    drop(bytes);

    let mut raw = match String::from_utf8(owned) {
        Ok(s) => s,
        Err(err) => {
            let mut invalid = err.into_bytes();
            invalid.zeroize();
            return Err(SealError::InvalidUtf8 {
                context: format!("reading 1Password reference {}", op_ref.as_str()),
            });
        }
    };
    while raw.ends_with(['\n', '\r']) {
        raw.pop();
    }
    SecretValue::try_new(raw)
}

fn build_scrubbed_child_env<I>(
    runtime: &config::RuntimeConfig,
    target: &PasswdEntry,
    plan: &ExecPlan,
    secrets: &BTreeMap<SecretName, SecretValue>,
    ambient_env: I,
) -> Result<Vec<(String, Zeroizing<String>)>, SealError>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut env_map: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();

    // Strict ambient allowlist: preserve ONLY safe terminal/locale display
    // variables (`TERM`, `COLORTERM`, `LANG`, `TZ`, `NO_COLOR`, `CI`, `LC_*`).
    // Every other ambient variable (proxies, tool overrides, secret vars, sudo
    // metadata, etc.) is dropped unconditionally.
    for (raw_key, raw_val) in ambient_env {
        let Some(key) = raw_key.to_str() else {
            continue;
        };
        let Some(val) = raw_val.to_str() else {
            continue;
        };
        if !should_preserve_ambient_env(key) {
            continue;
        }
        env_map.insert(key.to_owned(), Zeroizing::new(val.to_owned()));
    }

    // Set canonical unprivileged target-user session variables.
    let home = if target.name == runtime.target_user {
        runtime.target_home.to_string_lossy().into_owned()
    } else {
        target.home.to_string_lossy().into_owned()
    };
    let path = runtime
        .default_path
        .clone()
        .unwrap_or_else(|| DEFAULT_CHILD_PATH.to_owned());
    let shell = runtime.default_shell.as_ref().map_or_else(
        || DEFAULT_CHILD_SHELL.to_owned(),
        |p| p.to_string_lossy().into_owned(),
    );

    env_map.insert("HOME".to_owned(), Zeroizing::new(home));
    env_map.insert("USER".to_owned(), Zeroizing::new(target.name.clone()));
    env_map.insert("LOGNAME".to_owned(), Zeroizing::new(target.name.clone()));
    env_map.insert("SHELL".to_owned(), Zeroizing::new(shell));
    env_map.insert("PATH".to_owned(), Zeroizing::new(path));

    // Apply validated `/usr/bin/env` passthrough variables (rejecting collisions with secrets).
    for (k, v) in &plan.passthrough_env {
        if secrets.keys().any(|s| s.as_str() == k) {
            return Err(SealError::BrokerDenied {
                reason: format!(
                    "/usr/bin/env passthrough variable {k:?} collides with a decrypted secret"
                ),
            });
        }
        env_map.insert(k.clone(), Zeroizing::new(v.clone()));
    }

    // Inject decrypted secrets.
    for (k, v) in secrets {
        env_map.insert(k.as_str().to_owned(), Zeroizing::new(v.expose().to_owned()));
    }

    Ok(env_map.into_iter().collect())
}

fn should_preserve_ambient_env(name: &str) -> bool {
    matches!(
        name,
        "TERM" | "COLORTERM" | "LANG" | "TZ" | "NO_COLOR" | "CI"
    ) || name.starts_with("LC_")
}

fn toml_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn toml_str_array(items: &[&str]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| toml_quote(item)).collect();
    format!("[{}]", quoted.join(", "))
}
