//! Child process execution with scoped secret injection.

use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::SealError;
use crate::model::is_reserved_env_name;
use crate::ops::merge_local_bundles;
use crate::policy::BrokerPolicy;
use crate::sops::SopsRunner;

/// Execution mode for `seal run`.
#[derive(Clone, Copy)]
pub enum RunTarget<'a> {
    /// Delegate decryption and privilege separation to the host root broker.
    Broker {
        /// Path to the host broker `policy.json`.
        policy_path: &'a Path,
        /// Path to the host broker wrapper binary.
        broker_path: &'a Path,
        /// Comma-separated host broker profile names.
        profiles_csv: &'a str,
    },
    /// Decrypt one or more local SOPS bundle files directly in memory.
    Local {
        /// SOPS runner used to decrypt the bundles.
        sops: &'a dyn SopsRunner,
        /// Local SOPS bundle file paths.
        bundles: &'a [PathBuf],
    },
}

impl fmt::Debug for RunTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Broker {
                policy_path,
                broker_path,
                profiles_csv,
            } => f
                .debug_struct("Broker")
                .field("policy_path", policy_path)
                .field("broker_path", broker_path)
                .field("profiles_csv", profiles_csv)
                .finish(),
            Self::Local { bundles, .. } => f
                .debug_struct("Local")
                .field("bundles", bundles)
                .finish_non_exhaustive(),
        }
    }
}

/// Executes `command` with secrets injected from `target`.
///
/// # Errors
///
/// Returns [`SealError`] if target validation, decryption, or process execution fails.
pub fn execute(target: RunTarget<'_>, command: &[String]) -> Result<i32, SealError> {
    match target {
        RunTarget::Broker {
            policy_path,
            broker_path,
            profiles_csv,
        } => run_via_broker(policy_path, broker_path, profiles_csv, command),
        RunTarget::Local { sops, bundles } => run_local(sops, bundles, command),
    }
}

/// Delegates secret injection to the host root-gated broker (`sudo -n`) after
/// pre-validating profile names and company boundaries against `policy.json`.
///
/// Reserved environment prefixes (`SOPS_*`, `AGE_*`, `INFISICAL_*`, `SEAL_*`)
/// are defensively removed before invoking `sudo`.
///
/// # Errors
///
/// Returns [`SealError`] if profile validation fails or `exec` fails.
pub fn run_via_broker(
    policy_path: &Path,
    broker_path: &Path,
    profiles_csv: &str,
    command: &[String],
) -> Result<i32, SealError> {
    if command.is_empty() {
        return Err(SealError::MissingRunCommand);
    }
    let policy = BrokerPolicy::load(policy_path)?;
    let _validated = policy.validate_profile_selection(profiles_csv, policy_path)?;

    let mut cmd = Command::new("/usr/bin/sudo");
    for (key, _) in env::vars_os() {
        let key_str = key.to_string_lossy();
        if is_reserved_env_name(&key_str) {
            cmd.env_remove(&key);
        }
    }
    cmd.arg("-n")
        .arg(broker_path)
        .arg(profiles_csv)
        .arg("--")
        .args(command);

    exec_or_spawn(cmd, "/usr/bin/sudo")
}

/// Decrypts local SOPS bundles in memory, strips reserved prefixes from the
/// inherited environment, injects validated secrets, and runs `command`.
///
/// # Errors
///
/// Returns [`SealError`] if decryption, validation, or process execution fails.
pub fn run_local(
    sops: &dyn SopsRunner,
    bundles: &[PathBuf],
    command: &[String],
) -> Result<i32, SealError> {
    let Some((program, args)) = command.split_first() else {
        return Err(SealError::MissingRunCommand);
    };

    let secrets = merge_local_bundles(sops, bundles)?;

    let mut cmd = Command::new(program);
    cmd.args(args).env_clear();

    for (key, value) in env::vars_os() {
        let key_str = key.to_string_lossy();
        if !is_reserved_env_name(&key_str) {
            cmd.env(&key, &value);
        }
    }
    for (key, value) in &secrets {
        cmd.env(key.as_str(), value.expose());
    }

    exec_or_spawn(cmd, program)
}

fn exec_or_spawn(mut cmd: Command, label: &str) -> Result<i32, SealError> {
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
        let status = cmd.status().map_err(|source| SealError::Io {
            context: format!("running {label}"),
            source,
        })?;
        Ok(status.code().unwrap_or(1))
    }
}
