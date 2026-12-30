//! Child process execution with scoped secret injection.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::SealError;
use crate::model::is_reserved_env_name;
use crate::ops::merge_local_bundles;
use crate::policy::BrokerPolicy;
use crate::sops::SopsRunner;

/// Delegates secret injection to the host root-gated broker (`sudo -n`) after
/// pre-validating profile names and company boundaries against `policy.json`.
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
    cmd.arg("-n")
        .arg(broker_path)
        .arg(profiles_csv)
        .arg("--")
        .args(command);

    let label = broker_path.display().to_string();
    exec_or_spawn(cmd, &label)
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
    age_key_file: Option<&Path>,
    command: &[String],
) -> Result<i32, SealError> {
    let Some((program, args)) = command.split_first() else {
        return Err(SealError::MissingRunCommand);
    };

    let secrets = merge_local_bundles(sops, bundles, age_key_file)?;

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
