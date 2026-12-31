//! Child process execution with scoped secret injection.

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::AgeKeyResolver;
use crate::error::SealError;
use crate::model::{SecretName, is_reserved_env_name};
use crate::ops::{filter_secrets, merge_local_bundles};
use crate::policy::{BrokerPolicy, parse_profile_list};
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
        /// Age key resolver for explicit or `.seal.toml` `op://` keys.
        keys: &'a AgeKeyResolver<'a>,
        /// Optional repository root used to match `.seal.toml` `[[keys]]` rules.
        repo_root: Option<&'a Path>,
        /// Local SOPS bundle file paths.
        bundles: &'a [PathBuf],
        /// Optional allowlist of keys to inject (empty injects all keys).
        only: &'a [SecretName],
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
            Self::Local {
                repo_root,
                bundles,
                only,
                ..
            } => f
                .debug_struct("Local")
                .field("repo_root", repo_root)
                .field("bundles", bundles)
                .field("only", only)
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
        RunTarget::Local {
            sops,
            keys,
            repo_root,
            bundles,
            only,
        } => run_local(sops, keys, repo_root, bundles, only, command),
    }
}

/// Delegates secret injection to the host root-gated broker (`sudo -n`) after
/// pre-validating profile names and company boundaries against `policy.json`.
///
/// Reserved environment prefixes (`SOPS_*`, `AGE_*`, `INFISICAL_*`, `SEAL_*`,
/// `OP_*`) are defensively removed before invoking `sudo`.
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
    let _syntax_ok = parse_profile_list(profiles_csv)?;
    let policy = BrokerPolicy::load(policy_path)?;
    let _validated = policy.validate_profile_selection(profiles_csv, policy_path)?;

    let cmd = build_broker_command(broker_path, profiles_csv, command, env::vars_os());
    exec_or_spawn(cmd, "/usr/bin/sudo")
}

fn build_broker_command<I>(
    broker_path: &Path,
    profiles_csv: &str,
    command: &[String],
    ambient_vars: I,
) -> Command
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut cmd = Command::new("/usr/bin/sudo");
    for (key, _) in ambient_vars {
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
    cmd
}

/// Decrypts local SOPS bundles in memory, optionally filters to `only`, strips
/// reserved prefixes from the inherited environment, injects validated secrets,
/// and runs `command`.
///
/// # Errors
///
/// Returns [`SealError`] if decryption, validation, key filtering, or process
/// execution fails.
pub fn run_local(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: Option<&Path>,
    bundles: &[PathBuf],
    only: &[SecretName],
    command: &[String],
) -> Result<i32, SealError> {
    let Some((program, args)) = command.split_first() else {
        return Err(SealError::MissingRunCommand);
    };

    let merged = merge_local_bundles(sops, keys, repo_root, bundles)?;
    let source_hint = match bundles {
        [single] => single.clone(),
        [] => PathBuf::from("<bundles>"),
        many => PathBuf::from(format!(
            "[{}]",
            many.iter()
                .map(|b| b.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    };
    let secrets = filter_secrets(merged, only, &source_hint)?;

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

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::path::Path;

    use super::build_broker_command;

    #[test]
    fn broker_command_strips_reserved_and_op_env_vars() {
        let ambient = [
            ("PATH", "/usr/bin"),
            ("SOPS_AGE_KEY", "secret-sops"),
            ("AGE_SECRET", "secret-age"),
            ("INFISICAL_TOKEN", "secret-infisical"),
            ("SEAL_AGE_KEY_OP_REF", "op://v/i/f"),
            ("OP_SERVICE_ACCOUNT_TOKEN", "ops_secret"),
            ("OP_CONNECT_TOKEN", "connect_secret"),
            ("OP_SESSION_my", "session_secret"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));

        let cmd = build_broker_command(
            Path::new("/usr/local/sbin/sops-workspace-run"),
            "demo",
            &["/usr/bin/env".to_owned()],
            ambient,
        );

        let removed: Vec<&OsStr> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.is_none().then_some(k))
            .collect();

        for expected in [
            "SOPS_AGE_KEY",
            "AGE_SECRET",
            "INFISICAL_TOKEN",
            "SEAL_AGE_KEY_OP_REF",
            "OP_SERVICE_ACCOUNT_TOKEN",
            "OP_CONNECT_TOKEN",
            "OP_SESSION_my",
        ] {
            assert!(
                removed.contains(&OsStr::new(expected)),
                "expected broker command to remove {expected}, got: {removed:?}"
            );
        }
        assert!(!removed.contains(&OsStr::new("PATH")));
    }
}
