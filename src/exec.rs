//! Child process execution with scoped secret injection.

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::broker::{DEFAULT_BROKER_SEAL_BIN, broker_config_allows_write};
use crate::config::AgeKeyResolver;
use crate::error::SealError;
use crate::model::{SecretName, is_reserved_env_name};
use crate::ops::{filter_secrets, merge_local_bundles};
use crate::policy::{BrokerPolicy, parse_profile_list};
use crate::sops::SopsRunner;

/// Execution mode for `seal run`.
#[derive(Clone, Copy)]
pub enum RunTarget<'a> {
    /// Delegate decryption and privilege separation to `seal broker run` via `sudo -n`.
    SealBroker {
        /// Path to the root-owned `seal` binary (e.g. `/usr/local/bin/seal`).
        seal_binary: &'a Path,
        /// Comma-separated broker profile names.
        profiles_csv: &'a str,
        /// Optional allowlist of keys to pass via `--only`.
        only: &'a [SecretName],
    },
    /// Delegate decryption and privilege separation to the legacy host root broker.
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
            Self::SealBroker {
                seal_binary,
                profiles_csv,
                only,
            } => f
                .debug_struct("SealBroker")
                .field("seal_binary", seal_binary)
                .field("profiles_csv", profiles_csv)
                .field("only", only)
                .finish(),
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
        RunTarget::SealBroker {
            seal_binary,
            profiles_csv,
            only,
        } => run_via_seal_broker(seal_binary, profiles_csv, only, command),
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

/// Returns `true` when `seal run <PROFILE>` should delegate to `sudo -n <seal> broker run`.
///
/// Triggers when `broker_config_path` (default `/etc/seal/broker.toml`) exists
/// as a regular non-symlink file and the current process is unprivileged
/// (`!is_root`).
#[must_use]
pub fn should_delegate_to_seal_broker(broker_config_path: &Path, is_root: bool) -> bool {
    if is_root {
        return false;
    }
    std::fs::symlink_metadata(broker_config_path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

/// Selects the `seal` executable path for `sudo -n <seal> broker run`: prefers
/// `default_seal_bin` (`/usr/local/bin/seal`) when present as a regular file,
/// otherwise falls back to `current_exe`, and finally `default_seal_bin`.
#[must_use]
pub fn resolve_seal_broker_binary(current_exe: Option<&Path>, default_seal_bin: &Path) -> PathBuf {
    if std::fs::symlink_metadata(default_seal_bin)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
    {
        return default_seal_bin.to_path_buf();
    }
    if let Some(exe) = current_exe {
        return exe.to_path_buf();
    }
    PathBuf::from(DEFAULT_BROKER_SEAL_BIN)
}

/// Returns `true` when `seal set`, `seal unset`, or `seal deliver` should
/// transparently delegate to `sudo -n <seal> broker set|unset|deliver`.
///
/// Triggers ONLY when:
/// - the current process is unprivileged (`!is_root`),
/// - no explicit local key override flag was supplied (`!has_explicit_local_key`),
/// - no ambient `SOPS_AGE_KEY*` or `SEAL_AGE_KEY*` env var is set, and
/// - `broker_config_path` exists and declares `[bundles] enabled = true` and `allow_write = true`.
#[must_use]
pub fn should_delegate_write_to_seal_broker<I>(
    broker_config_path: &Path,
    is_root: bool,
    has_explicit_local_key: bool,
    ambient_vars: I,
) -> bool
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    if is_root || has_explicit_local_key {
        return false;
    }
    let has_ambient_key = ambient_vars.into_iter().any(|(k, v)| {
        !v.is_empty()
            && matches!(
                k.to_string_lossy().as_ref(),
                "SOPS_AGE_KEY"
                    | "SOPS_AGE_KEY_FILE"
                    | "SOPS_AGE_KEY_CMD"
                    | "SEAL_AGE_KEY_FILE"
                    | "SEAL_AGE_KEY_OP_REF"
            )
    });
    if has_ambient_key {
        return false;
    }
    broker_config_allows_write(broker_config_path)
}

/// Delegates a write subcommand (`set`, `unset`, or `deliver`) to
/// `sudo -n <seal_binary> broker <args...>`, stripping all reserved secret-tool
/// env vars and optionally piping `stdin_bytes` (never passing secret values in
/// `argv`).
///
/// # Errors
///
/// Returns [`SealError::Io`] if spawning or writing stdin fails.
pub fn delegate_broker_write(
    seal_binary: &Path,
    broker_args: &[OsString],
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
) -> Result<i32, SealError> {
    let mut cmd = build_broker_write_command(seal_binary, broker_args, cwd, env::vars_os());
    cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|source| SealError::Io {
        context: "spawning /usr/bin/sudo for seal broker write".to_owned(),
        source,
    })?;

    if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(bytes);
        drop(stdin);
    }

    let status = child.wait().map_err(|source| SealError::Io {
        context: "waiting on /usr/bin/sudo for seal broker write".to_owned(),
        source,
    })?;
    Ok(status.code().unwrap_or(1))
}

fn build_broker_write_command<I>(
    seal_binary: &Path,
    broker_args: &[OsString],
    cwd: Option<&Path>,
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
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.arg("-n")
        .arg(seal_binary)
        .arg("broker")
        .args(broker_args);
    cmd
}

/// Delegates secret injection to `sudo -n <seal_binary> broker run <PROFILES> [--only K1,K2] -- <CMD...>`.
///
/// Reserved environment prefixes (`SOPS_*`, `AGE_*`, `INFISICAL_*`, `SEAL_*`,
/// `OP_*`) are defensively removed before invoking `sudo`.
///
/// # Errors
///
/// Returns [`SealError`] if profile syntax validation fails or `exec` fails.
pub fn run_via_seal_broker(
    seal_binary: &Path,
    profiles_csv: &str,
    only: &[SecretName],
    command: &[String],
) -> Result<i32, SealError> {
    if command.is_empty() {
        return Err(SealError::MissingRunCommand);
    }
    let _syntax_ok = parse_profile_list(profiles_csv)?;

    let cmd = build_seal_broker_command(seal_binary, profiles_csv, only, command, env::vars_os());
    exec_or_spawn(cmd, "/usr/bin/sudo")
}

fn build_seal_broker_command<I>(
    seal_binary: &Path,
    profiles_csv: &str,
    only: &[SecretName],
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
        .arg(seal_binary)
        .arg("broker")
        .arg("run")
        .arg(profiles_csv);
    if !only.is_empty() {
        let joined = only
            .iter()
            .map(SecretName::as_str)
            .collect::<Vec<_>>()
            .join(",");
        cmd.arg("--only").arg(joined);
    }
    cmd.arg("--").args(command);
    cmd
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
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::{
        build_broker_command, build_broker_write_command, build_seal_broker_command,
        resolve_seal_broker_binary, should_delegate_to_seal_broker,
        should_delegate_write_to_seal_broker,
    };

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

    #[test]
    fn seal_broker_command_invokes_sudo_broker_run_and_strips_reserved_vars() {
        let ambient = [
            ("PATH", "/usr/bin"),
            ("SOPS_AGE_KEY", "secret-sops"),
            ("AGE_SECRET", "secret-age"),
            ("INFISICAL_TOKEN", "secret-infisical"),
            ("SEAL_AGE_KEY_OP_REF", "op://v/i/f"),
            ("OP_SERVICE_ACCOUNT_TOKEN", "ops_secret"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));

        let only = [crate::model::SecretName::parse("API_KEY").unwrap()];
        let cmd = build_seal_broker_command(
            Path::new("/usr/local/bin/seal"),
            "prod,deploy",
            &only,
            &["/usr/bin/just".to_owned(), "apply".to_owned()],
            ambient,
        );

        assert_eq!(cmd.get_program(), OsStr::new("/usr/bin/sudo"));
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("-n"),
                OsStr::new("/usr/local/bin/seal"),
                OsStr::new("broker"),
                OsStr::new("run"),
                OsStr::new("prod,deploy"),
                OsStr::new("--only"),
                OsStr::new("API_KEY"),
                OsStr::new("--"),
                OsStr::new("/usr/bin/just"),
                OsStr::new("apply"),
            ]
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
        ] {
            assert!(removed.contains(&OsStr::new(expected)));
        }
        assert!(!removed.contains(&OsStr::new("PATH")));
    }

    #[test]
    fn seal_broker_delegation_checks_config_existence_and_non_root() {
        let dir = TempDir::new().unwrap();
        let cfg = dir.path().join("broker.toml");
        assert!(!should_delegate_to_seal_broker(&cfg, false));

        fs::write(&cfg, "schema_version = 1\n").unwrap();
        assert!(should_delegate_to_seal_broker(&cfg, false));
        assert!(!should_delegate_to_seal_broker(&cfg, true));

        let fake_default = dir.path().join("usr-local-bin-seal");
        let fake_self = dir.path().join("self-seal");
        assert_eq!(
            resolve_seal_broker_binary(Some(&fake_self), &fake_default),
            fake_self
        );
        fs::write(&fake_default, "#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_seal_broker_binary(Some(&fake_self), &fake_default),
            fake_default
        );
    }

    #[test]
    fn write_delegation_respects_allow_write_local_overrides_and_strips_reserved_env() {
        let dir = TempDir::new().unwrap();
        let readonly_cfg = dir.path().join("ro-broker.toml");
        fs::write(
            &readonly_cfg,
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[bundles]\nenabled = false\nallow_write = false\n",
        )
        .unwrap();
        assert!(!should_delegate_write_to_seal_broker(
            &readonly_cfg,
            false,
            false,
            Vec::<(OsString, OsString)>::new()
        ));

        let writable_cfg = dir.path().join("rw-broker.toml");
        fs::write(
            &writable_cfg,
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[bundles]\nenabled = true\nallow_write = true\nallowed_roots = [\"/srv/repo\"]\nallowed_commands = [{ kind = \"exact_binary\", path = \"/usr/bin/just\" }]\n",
        )
        .unwrap();
        assert!(should_delegate_write_to_seal_broker(
            &writable_cfg,
            false,
            false,
            Vec::<(OsString, OsString)>::new()
        ));
        assert!(!should_delegate_write_to_seal_broker(
            &writable_cfg,
            true,
            false,
            Vec::<(OsString, OsString)>::new()
        ));
        assert!(!should_delegate_write_to_seal_broker(
            &writable_cfg,
            false,
            true,
            Vec::<(OsString, OsString)>::new()
        ));
        assert!(!should_delegate_write_to_seal_broker(
            &writable_cfg,
            false,
            false,
            vec![(
                OsString::from("SOPS_AGE_KEY_FILE"),
                OsString::from("/tmp/k")
            )]
        ));

        let cmd = build_broker_write_command(
            Path::new("/usr/local/bin/seal"),
            &[
                OsString::from("set"),
                OsString::from("/srv/repo/a.sops.json"),
                OsString::from("API_KEY"),
            ],
            None,
            vec![
                (
                    OsString::from("OP_SERVICE_ACCOUNT_TOKEN"),
                    OsString::from("tok"),
                ),
                (OsString::from("SOPS_AGE_KEY"), OsString::from("key")),
                (OsString::from("PATH"), OsString::from("/usr/bin")),
            ],
        );
        let removed: Vec<&OsStr> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.is_none().then_some(k))
            .collect();
        assert!(removed.contains(&OsStr::new("OP_SERVICE_ACCOUNT_TOKEN")));
        assert!(removed.contains(&OsStr::new("SOPS_AGE_KEY")));
        assert!(!removed.contains(&OsStr::new("PATH")));
    }
}
