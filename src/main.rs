//! CLI entrypoint for `seal`.

mod cli;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches};
use clap_complete::generate;
use zeroize::Zeroizing;

use cli::{BrokerAction, BrokerInitCliArgs, Cli, Commands, InitArgs, InitModeArg, RepoInitCliArgs};
use seal::broker::privilege::current_process_is_root;
use seal::broker::{
    BrokerInitOptions, BrokerInitOutcome, DEFAULT_BROKER_CONFIG_PATH, DEFAULT_BROKER_SEAL_BIN,
    DEFAULT_BROKER_SUDOERS_PATH, broker_deliver_from_reader, broker_set_key, broker_unset_key,
    check_broker, exec_bundles, init_broker, list_broker, run_profiles,
};
use seal::config::{
    AgeKeyResolver, AgeKeySources, AmbientKeyAvailability, SealConfig, UserConfig,
    expand_age_key_file_path, resolve_user_config_path,
};
use seal::error::SealError;
use seal::exec::{
    RunTarget, delegate_broker_write, execute, resolve_seal_broker_binary,
    should_delegate_to_seal_broker, should_delegate_write_to_seal_broker,
};
use seal::model::{
    AgeRecipient, BundleFormat, InitOutcome, OpItemSegment, OpReference, SecretName, SecretValue,
    UnsetMode, UpdateStatus, UserConfigMode, VersionTag, WriteOutcome,
};
use seal::onepassword::{OpRunner, ProcessOp};
use seal::ops::{
    DoctorEnv, ExplicitAgeKeyFlag, InitOptions, VerifyOptions, deliver_from_reader, diff_keys,
    doctor, import_from_op, init_user_config, inspect_keys, keygen_to_op, list_bundles,
    list_profiles, prepare_set_target, rekey_bundles, set_secret_prepared, unset_secret,
    verify_bundles_with_options,
};
use seal::policy::{DEFAULT_BROKER_PATH, DEFAULT_POLICY_PATH, resolve_bundle_input};
use seal::repo_init::{
    DEFAULT_REPO_ENVS, DEFAULT_VAULT_OPS, DEFAULT_VAULT_TIER0, EnvSlug, RepoInitOptions,
    RepoInitOutcome, default_seal_version, init_repo, parse_envs_csv, validate_repo_vault,
};
use seal::sops::{ProcessSops, SopsRunner};
use seal::update::{CurlFetcher, UpdateOptions, update_binary};

fn broker_init_flags_set(flags: &BrokerInitCliArgs) -> bool {
    flags.user.is_some()
        || flags.host_key_file.is_some()
        || flags.op_token_file.is_some()
        || !flags.repo_roots.is_empty()
        || flags.no_sudoers
        || flags.seal_bin != Path::new(DEFAULT_BROKER_SEAL_BIN)
        || flags.config != Path::new(DEFAULT_BROKER_CONFIG_PATH)
        || flags.sudoers != Path::new(DEFAULT_BROKER_SUDOERS_PATH)
}

fn repo_init_flags_set(flags: &RepoInitCliArgs) -> bool {
    flags.envs.is_some()
        || flags.recovery_key.is_some()
        || flags.tier0_se_key.is_some()
        || flags.ops_key.is_some()
        || flags.vault_tier0.is_some()
        || flags.vault_ops.is_some()
        || flags.seal_version.is_some()
        || flags.no_ci
}

#[derive(Clone, Copy)]
struct VerifyCmdArgs<'a> {
    strict: bool,
    secrets_dir: &'a Path,
    require_recipients: &'a [String],
    paths: &'a [PathBuf],
}

#[derive(Clone, Copy)]
struct RunCmdArgs<'a> {
    target: Option<&'a str>,
    bundles: &'a [PathBuf],
    only: &'a [SecretName],
    command: &'a [String],
}

#[derive(Clone, Copy)]
struct SetCmdArgs<'a> {
    bundle: &'a Path,
    key: &'a SecretName,
    value_file: Option<&'a Path>,
    stdin: bool,
    raw: bool,
}

#[derive(Clone, Copy)]
struct UnsetCmdArgs<'a> {
    bundle: &'a Path,
    key: &'a SecretName,
    if_exists: bool,
}

#[derive(Clone, Copy)]
struct ImportOpCmdArgs<'a> {
    bundle: &'a Path,
    key: &'a SecretName,
    reference: &'a OpReference,
}

enum Invocation {
    Skill,
    Command(Box<Cli>, Box<Commands>),
}

fn parse_cli() -> Invocation {
    let mut raw_args = env::args_os();
    if raw_args.next().is_some()
        && raw_args.next().is_some_and(|arg| arg == "--skill")
        && raw_args.next().is_none()
    {
        return Invocation::Skill;
    }

    let mut cmd = Cli::command();
    let matches = cmd.clone().get_matches();
    let mut cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => err.exit(),
    };
    if cli.skill {
        let has_other_cli_arg = cmd.get_arguments().any(|arg| {
            let name = arg.get_id().as_str();
            name != "skill" && matches.value_source(name) == Some(ValueSource::CommandLine)
        });
        if has_other_cli_arg || matches.subcommand_name().is_some() {
            cmd.error(
                ErrorKind::ArgumentConflict,
                "the argument '--skill' cannot be used with any other arguments or subcommands",
            )
            .exit();
        }
        return Invocation::Skill;
    }
    let Some(command) = cli.command.take() else {
        cmd.error(
            ErrorKind::MissingSubcommand,
            "a subcommand is required (or pass --skill)",
        )
        .exit();
    };
    Invocation::Command(Box::new(cli), Box::new(command))
}

fn main() -> ExitCode {
    let invocation = parse_cli();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let result = match invocation {
        Invocation::Skill => stdout
            .write_all(seal::SKILL_MD.as_bytes())
            .map(|()| ExitCode::SUCCESS)
            .map_err(|source| SealError::Io {
                context: "writing embedded SKILL.md to stdout".to_owned(),
                source,
            }),
        Invocation::Command(cli, command) => dispatch(&cli, &command, &mut stdout, &mut stderr),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(stderr, "seal: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(
    cli: &Cli,
    command: &Commands,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let sops = ProcessSops::new(cli.sops_bin.clone());
    let op = ProcessOp::new(cli.op_bin.clone());

    match command {
        Commands::Init(args) => cmd_init(cli, &sops, &op, args, out, err_out),
        Commands::Broker { config, action } => cmd_broker(cli, config, action, out),
        Commands::List { bundles } => cmd_list(cli, *bundles, out),
        Commands::Keys { target } => cmd_keys(cli, target, out),
        Commands::Diff { left, right } => cmd_diff(cli, left, right, out),
        Commands::Set {
            bundle,
            key,
            value_file,
            stdin,
            raw,
        } => {
            let args = SetCmdArgs {
                bundle,
                key,
                value_file: value_file.as_deref(),
                stdin: *stdin,
                raw: *raw,
            };
            cmd_set(cli, &sops, &op, args, out, err_out)
        }
        Commands::Unset {
            bundle,
            key,
            if_exists,
        } => {
            let args = UnsetCmdArgs {
                bundle,
                key,
                if_exists: *if_exists,
            };
            cmd_unset(cli, &sops, &op, args, out, err_out)
        }
        Commands::ImportOp {
            bundle,
            key,
            reference,
        } => {
            let args = ImportOpCmdArgs {
                bundle,
                key,
                reference,
            };
            cmd_import_op(cli, &sops, &op, args, out, err_out)
        }
        Commands::Deliver => cmd_deliver(cli, &sops, &op, out),
        Commands::Rekey { paths } => cmd_rekey(cli, &sops, &op, paths, out, err_out),
        Commands::Verify {
            strict,
            secrets_dir,
            require_recipients,
            paths,
        } => {
            let args = VerifyCmdArgs {
                strict: *strict,
                secrets_dir,
                require_recipients,
                paths,
            };
            cmd_verify(cli, args, out)
        }
        Commands::Keygen { op_vault, op_title } => cmd_keygen(cli, &op, op_vault, op_title, out),
        Commands::Check => cmd_check(cli, &sops, &op, out),
        Commands::Run {
            target,
            bundles,
            only,
            command,
        } => {
            let args = RunCmdArgs {
                target: target.as_deref(),
                bundles,
                only,
                command,
            };
            cmd_run(cli, &sops, &op, args, err_out)
        }
        Commands::Update { check, version } => cmd_update(cli, *check, version.as_ref(), out),
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            generate(*shell, &mut cmd, "seal", out);
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn validate_explicit_key_flags(cli: &Cli) -> Result<(), SealError> {
    if cli.age_key_file.is_some() && cli.age_key_op_ref.is_some() {
        return Err(SealError::Config {
            context: "resolving age key flags".to_owned(),
            reason: "--age-key-file and --age-key-op-ref cannot be used together".to_owned(),
        });
    }
    Ok(())
}

fn build_key_resolver<'a>(
    cli: &Cli,
    op: &'a ProcessOp,
    user_config_override: Option<UserConfig>,
) -> Result<AgeKeyResolver<'a>, SealError> {
    validate_explicit_key_flags(cli)?;
    let has_explicit = cli.age_key_file.is_some() || cli.age_key_op_ref.is_some();
    let seal_config = if has_explicit {
        None
    } else {
        SealConfig::load_optional(&cli.repo)?
    };
    let user_config = if has_explicit {
        None
    } else if let Some(cfg) = user_config_override {
        Some(cfg)
    } else if let Some(path) = resolve_user_config_path(cli.user_config.as_deref()) {
        UserConfig::load_optional(&path)?
    } else {
        None
    };

    Ok(AgeKeyResolver::new(
        op,
        AgeKeySources {
            explicit_file: cli.age_key_file.clone(),
            explicit_op_ref: cli.age_key_op_ref.clone(),
            seal_config,
            user_config,
            ambient: AmbientKeyAvailability::detect(),
        },
    ))
}

fn with_key_resolver<T, F>(
    cli: &Cli,
    sops: &dyn SopsRunner,
    op: &ProcessOp,
    allow_init_prompt: bool,
    err_out: &mut impl Write,
    mut run: F,
) -> Result<T, SealError>
where
    F: FnMut(&AgeKeyResolver<'_>) -> Result<T, SealError>,
{
    let keys = build_key_resolver(cli, op, None)?;
    match run(&keys) {
        Ok(value) => Ok(value),
        Err(SealError::NotInitialized) if allow_init_prompt => {
            let user_cfg = prompt_and_run_first_run_init(cli, sops, op, err_out)?;
            let keys = build_key_resolver(cli, op, Some(user_cfg))?;
            run(&keys)
        }
        Err(err) => Err(err),
    }
}

fn can_prompt_init(cli: &Cli) -> bool {
    !cli.json && io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn prompt_and_run_first_run_init(
    cli: &Cli,
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    err_out: &mut impl Write,
) -> Result<UserConfig, SealError> {
    let mut stdin = io::stdin().lock();
    if !prompt_confirm_init(&mut stdin, err_out)? {
        return Err(SealError::NotInitialized);
    }

    let config_path = require_user_config_path(cli.user_config.as_deref())?;
    let (config, outcome) = run_init_wizard(&mut stdin, err_out, sops, op, &config_path, false)?;
    write_init_summary(err_out, &outcome)?;
    Ok(config)
}

fn prompt_confirm_init(
    reader: &mut impl BufRead,
    err_out: &mut impl Write,
) -> Result<bool, SealError> {
    write!(
        err_out,
        "seal is not initialized on this machine. Run 'seal init' now? [Y/n] "
    )
    .map_err(|source| SealError::Io {
        context: "writing first-run init prompt to stderr".to_owned(),
        source,
    })?;
    err_out.flush().map_err(|source| SealError::Io {
        context: "flushing first-run init prompt".to_owned(),
        source,
    })?;

    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|source| SealError::Io {
            context: "reading first-run init confirmation".to_owned(),
            source,
        })?;
    if read == 0 {
        return Ok(false);
    }
    let answer = line.trim().to_ascii_lowercase();
    Ok(answer.is_empty() || matches!(answer.as_str(), "y" | "yes"))
}

fn require_user_config_path(explicit: Option<&Path>) -> Result<PathBuf, SealError> {
    resolve_user_config_path(explicit).ok_or_else(|| SealError::Config {
        context: "resolving user config path".to_owned(),
        reason: "HOME and XDG_CONFIG_HOME are unset; pass --user-config <path>".to_owned(),
    })
}

fn cmd_init(
    cli: &Cli,
    sops: &ProcessSops,
    op: &dyn OpRunner,
    args: &InitArgs,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    if args.mode == Some(InitModeArg::Broker) {
        return cmd_init_broker(cli, args, out);
    }
    if args.mode == Some(InitModeArg::Repo) {
        return cmd_init_repo(cli, args, out);
    }

    reject_non_user_init_flags(args)?;

    let config_path = require_user_config_path(cli.user_config.as_deref())?;

    let outcome = if let Some(mode_arg) = args.mode {
        let user_mode = UserConfigMode::try_from(mode_arg).map_err(|()| SealError::Config {
            context: "validating `seal init` flags".to_owned(),
            reason: "invalid user config mode".to_owned(),
        })?;
        let config = build_noninteractive_user_config(
            user_mode,
            args.op_ref.as_ref(),
            args.key_file.as_deref(),
        )?;
        let options = InitOptions {
            force: args.force,
            op_available: user_mode == UserConfigMode::Op && op.version().is_ok(),
            op_service_account_token_set: is_op_service_account_set(),
        };
        init_user_config(&config_path, &config, options)?
    } else {
        if args.op_ref.is_some() || args.key_file.is_some() {
            return Err(SealError::Config {
                context: "validating `seal init` flags".to_owned(),
                reason: "--mode <op|file|ambient|broker|repo> is required when passing --op-ref or --key-file"
                    .to_owned(),
            });
        }
        if !can_prompt_init(cli) {
            return Err(SealError::Config {
                context: "running `seal init`".to_owned(),
                reason:
                    "--mode <op|file|ambient|broker|repo> is required in non-interactive or --json mode"
                        .to_owned(),
            });
        }
        let mut stdin = io::stdin().lock();
        let (_, outcome) =
            run_init_wizard(&mut stdin, err_out, sops, op, &config_path, args.force)?;
        outcome
    };

    if cli.json {
        write_json(out, &outcome)?;
    } else {
        write_init_summary(out, &outcome)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn reject_non_user_init_flags(args: &InitArgs) -> Result<(), SealError> {
    if broker_init_flags_set(&args.broker) {
        return Err(SealError::Config {
            context: "validating `seal init` flags".to_owned(),
            reason: "--user, --seal-bin, --host-key-file, --op-token-file, --repo-root, --config, --sudoers, and --no-sudoers are only valid with --mode broker".to_owned(),
        });
    }
    if repo_init_flags_set(&args.repo) {
        return Err(SealError::Config {
            context: "validating `seal init` flags".to_owned(),
            reason: "--envs, --recovery-key, --tier0-se-key, --ops-key, --vault-tier0, --vault-ops, --seal-version, and --no-ci are only valid with --mode repo".to_owned(),
        });
    }
    if args.dry_run {
        return Err(SealError::Config {
            context: "validating `seal init` flags".to_owned(),
            reason: "--dry-run is only valid with --mode broker or --mode repo".to_owned(),
        });
    }
    Ok(())
}

fn cmd_init_broker(
    cli: &Cli,
    args: &InitArgs,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    if args.key_file.is_some() {
        return Err(SealError::Config {
            context: "validating `seal init --mode broker` flags".to_owned(),
            reason: "--key-file is for `--mode file`; use --host-key-file with `--mode broker`"
                .to_owned(),
        });
    }
    if repo_init_flags_set(&args.repo) {
        return Err(SealError::Config {
            context: "validating `seal init --mode broker` flags".to_owned(),
            reason: "--envs, --recovery-key, --tier0-se-key, --ops-key, --vault-tier0, --vault-ops, --seal-version, and --no-ci are only valid with --mode repo".to_owned(),
        });
    }
    let Some(target_user) = args.broker.user.as_deref() else {
        return Err(SealError::Config {
            context: "validating `seal init --mode broker` flags".to_owned(),
            reason: "--user <USER> is required with --mode broker".to_owned(),
        });
    };

    let sops_bin = resolve_broker_tool_path(
        &cli.sops_bin,
        "sops",
        &["/usr/local/bin/sops", "/usr/bin/sops"],
    );
    let op_bin = if cli.op_bin.is_absolute() {
        Some(cli.op_bin.clone())
    } else if args.broker.op_token_file.is_some() || args.op_ref.is_some() {
        Some(resolve_broker_tool_path(
            &cli.op_bin,
            "op",
            &["/usr/local/bin/op", "/usr/bin/op"],
        ))
    } else {
        None
    };

    let options = BrokerInitOptions {
        target_user: target_user.to_owned(),
        seal_bin: args.broker.seal_bin.clone(),
        sops_bin,
        op_bin,
        host_key_file: args.broker.host_key_file.clone(),
        op_token_file: args.broker.op_token_file.clone(),
        op_ref: args.op_ref.clone(),
        repo_roots: args.broker.repo_roots.clone(),
        config_path: args.broker.config.clone(),
        sudoers_path: args.broker.sudoers.clone(),
        no_sudoers: args.broker.no_sudoers,
        force: args.force,
        dry_run: args.dry_run,
    };

    let outcome = init_broker(&options)?;
    if cli.json {
        write_json(out, &outcome)?;
    } else {
        write_broker_init_summary(out, &outcome)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_init_repo(cli: &Cli, args: &InitArgs, out: &mut impl Write) -> Result<ExitCode, SealError> {
    if args.op_ref.is_some() || args.key_file.is_some() || broker_init_flags_set(&args.broker) {
        return Err(SealError::Config {
            context: "validating `seal init --mode repo` flags".to_owned(),
            reason: "--op-ref, --key-file, and broker-only flags cannot be used with --mode repo"
                .to_owned(),
        });
    }

    let envs = match args.repo.envs.as_deref() {
        Some(raw) => parse_envs_csv(raw)?,
        None => DEFAULT_REPO_ENVS
            .iter()
            .map(|slug| EnvSlug::parse(slug))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let recovery_key = args
        .repo
        .recovery_key
        .as_deref()
        .map(AgeRecipient::parse)
        .transpose()?;
    let tier0_se_key = args
        .repo
        .tier0_se_key
        .as_deref()
        .map(AgeRecipient::parse)
        .transpose()?;
    let ops_key = args
        .repo
        .ops_key
        .as_deref()
        .map(AgeRecipient::parse)
        .transpose()?;
    let vault_tier0 = validate_repo_vault(
        args.repo
            .vault_tier0
            .as_deref()
            .unwrap_or(DEFAULT_VAULT_TIER0),
    )?;
    let vault_ops =
        validate_repo_vault(args.repo.vault_ops.as_deref().unwrap_or(DEFAULT_VAULT_OPS))?;
    let seal_version = args
        .repo
        .seal_version
        .clone()
        .unwrap_or_else(default_seal_version);

    let options = RepoInitOptions {
        repo_root: cli.repo.clone(),
        envs,
        recovery_key,
        tier0_se_key,
        ops_key,
        vault_tier0,
        vault_ops,
        seal_version,
        no_ci: args.repo.no_ci,
        force: args.force,
        dry_run: args.dry_run,
    };

    let outcome = init_repo(&options)?;
    if cli.json {
        write_json(out, &outcome)?;
    } else {
        write_repo_init_summary(out, &outcome)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn write_repo_init_summary(
    out: &mut impl Write,
    outcome: &RepoInitOutcome,
) -> Result<(), SealError> {
    let verb = if outcome.dry_run {
        "dry-run"
    } else {
        "initialized"
    };
    write_line(
        out,
        &format!(
            "{verb}\t{}\t(mode=repo, envs={}, seal={})",
            outcome.repo_root.display(),
            outcome.envs.join(","),
            outcome.seal_version
        ),
    )?;
    for file in &outcome.files {
        let action = if outcome.dry_run { "plan" } else { "write" };
        write_line(out, &format!("  {action}\t{}", file.path))?;
    }
    if outcome.dry_run {
        for file in &outcome.files {
            if let Some(ref content) = file.content
                && !content.is_empty()
            {
                write_line(out, &format!("--- {} ---", file.path))?;
                write_line(out, content.trim_end())?;
            }
        }
    }
    for step in &outcome.next_steps {
        write_line(out, &format!("next\t{step}"))?;
    }
    Ok(())
}

fn resolve_broker_tool_path(configured: &Path, default_name: &str, candidates: &[&str]) -> PathBuf {
    if configured.is_absolute() {
        return configured.to_path_buf();
    }
    if configured == Path::new(default_name) {
        for candidate in candidates {
            let p = Path::new(candidate);
            if p.is_file() {
                return p.to_path_buf();
            }
        }
        return PathBuf::from(candidates[0]);
    }
    configured.to_path_buf()
}

fn write_broker_init_summary(
    out: &mut impl Write,
    outcome: &BrokerInitOutcome,
) -> Result<(), SealError> {
    let verb = if outcome.dry_run {
        "dry-run"
    } else {
        "initialized"
    };
    write_line(
        out,
        &format!(
            "{verb}\t{}\t(mode=broker, user={})",
            outcome.config_path.display(),
            outcome.target_user
        ),
    )?;
    write_line(
        out,
        &format!("profiles_dir\t{}", outcome.profiles_dir.display()),
    )?;
    if let Some(ref sudoers) = outcome.sudoers_path {
        write_line(out, &format!("sudoers\t{}", sudoers.display()))?;
    }
    if let Some(ref preview) = outcome.config_preview {
        write_line(out, "--- broker.toml ---")?;
        write_line(out, preview.trim_end())?;
    }
    if let Some(ref preview) = outcome.sudoers_preview {
        write_line(out, "--- sudoers ---")?;
        write_line(out, preview.trim_end())?;
    }
    for step in &outcome.next_steps {
        write_line(out, &format!("next\t{step}"))?;
    }
    Ok(())
}

fn cmd_broker(
    cli: &Cli,
    config_path: &Path,
    action: &BrokerAction,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    match action {
        BrokerAction::Check => cmd_broker_check(cli.json, config_path, out),
        BrokerAction::List => cmd_broker_list(cli.json, config_path, out),
        BrokerAction::Run {
            profiles,
            only,
            command,
        } => {
            let code = run_profiles(config_path, profiles, only, command)?;
            Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        BrokerAction::Exec { bundles, command } => {
            let code = exec_bundles(config_path, bundles, command)?;
            Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        BrokerAction::Set { bundle, key, raw } => {
            let value = read_broker_stdin_secret(*raw)?;
            let outcome = broker_set_key(config_path, bundle, key, &value)?;
            emit_write_outcome(cli.json, &outcome, out)
        }
        BrokerAction::Unset {
            bundle,
            key,
            if_exists,
        } => {
            let mode = if *if_exists {
                UnsetMode::IfExists
            } else {
                UnsetMode::RequirePresent
            };
            let outcome = broker_unset_key(config_path, bundle, key, mode)?;
            if cli.json {
                write_json(out, &outcome)?;
            } else {
                let label = if outcome.removed { "removed" } else { "absent" };
                write_line(out, &format!("{} {}: {label}", outcome.bundle, outcome.key))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        BrokerAction::Deliver => {
            let stdin = io::stdin().lock();
            let outcomes = broker_deliver_from_reader(config_path, &cli.repo, stdin)?;
            if cli.json {
                write_json(out, &outcomes)?;
            } else {
                for entry in outcomes {
                    write_line(
                        out,
                        &format!("{} {}: {}", entry.bundle, entry.key, entry.status),
                    )?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_broker_check(
    as_json: bool,
    config_path: &Path,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let report = check_broker(config_path)?;
    if as_json {
        write_json(out, &report)?;
    } else {
        let status = if report.ok { "ok" } else { "FAIL" };
        write_line(
            out,
            &format!(
                "{status}\t{}\t(schema={}, user={}, profiles={}, bundles={})",
                report.config_path.display(),
                report.schema_version,
                report.target_user,
                report.profiles_checked,
                report.bundles_mode.as_str()
            ),
        )?;
        for err in &report.errors {
            write_line(out, &format!("  - {err}"))?;
        }
    }
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_broker_list(
    as_json: bool,
    config_path: &Path,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let report = list_broker(config_path)?;
    if as_json {
        write_json(out, &report)?;
    } else {
        for p in &report.profiles {
            let company = p.company.as_deref().unwrap_or("-");
            write_line(
                out,
                &format!(
                    "{}\t{}\t{}\t({} rules)",
                    p.name, company, p.target_user, p.allowed_commands
                ),
            )?;
        }
        if report.bundles_mode.is_enabled() {
            let roots: Vec<String> = report
                .bundles_allowed_roots
                .iter()
                .map(|r| r.display().to_string())
                .collect();
            write_line(
                out,
                &format!(
                    "bundles-exec\t{}\t{}",
                    report.bundles_mode.as_str(),
                    roots.join(",")
                ),
            )?;
        } else {
            write_line(out, "bundles-exec\tdisabled")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn read_broker_stdin_secret(raw: bool) -> Result<SecretValue, SealError> {
    let mut buf = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_to_string(&mut buf)
        .map_err(|source| SealError::Io {
            context: "reading secret value from stdin".to_owned(),
            source,
        })?;
    if !raw {
        while buf.ends_with(['\n', '\r']) {
            buf.pop();
        }
    }
    let owned = std::mem::take(&mut *buf);
    SecretValue::try_new(owned)
}

fn broker_write_delegate_binary(cli: &Cli) -> Option<PathBuf> {
    let has_explicit_local_key =
        cli.age_key_file.is_some() || cli.age_key_op_ref.is_some() || cli.user_config.is_some();
    should_delegate_write_to_seal_broker(
        Path::new(DEFAULT_BROKER_CONFIG_PATH),
        current_process_is_root(),
        has_explicit_local_key,
        env::vars_os(),
    )
    .then(|| {
        resolve_seal_broker_binary(
            env::current_exe().ok().as_deref(),
            Path::new(DEFAULT_BROKER_SEAL_BIN),
        )
    })
}

fn resolve_abs_write_bundle(repo: &Path, bundle: &Path) -> Result<PathBuf, SealError> {
    let candidate = if bundle.is_absolute() {
        bundle.to_path_buf()
    } else {
        repo.join(bundle)
    };
    std::path::absolute(&candidate).map_err(|source| SealError::Io {
        context: format!("resolving bundle path {}", candidate.display()),
        source,
    })
}

fn build_noninteractive_user_config(
    mode: UserConfigMode,
    op_ref: Option<&OpReference>,
    key_file: Option<&Path>,
) -> Result<UserConfig, SealError> {
    match mode {
        UserConfigMode::Op => {
            if key_file.is_some() {
                return Err(SealError::Config {
                    context: "validating `seal init` flags".to_owned(),
                    reason: "--key-file is only valid with --mode file".to_owned(),
                });
            }
            Ok(UserConfig::Op {
                op_ref: op_ref.cloned(),
            })
        }
        UserConfigMode::File => {
            if op_ref.is_some() {
                return Err(SealError::Config {
                    context: "validating `seal init` flags".to_owned(),
                    reason: "--op-ref is only valid with --mode op".to_owned(),
                });
            }
            let Some(raw_path) = key_file else {
                return Err(SealError::Config {
                    context: "validating `seal init` flags".to_owned(),
                    reason: "--key-file <path> is required with --mode file".to_owned(),
                });
            };
            let Some(raw_str) = raw_path.to_str() else {
                return Err(SealError::Config {
                    context: "validating `seal init` flags".to_owned(),
                    reason: "--key-file path must be valid UTF-8".to_owned(),
                });
            };
            let expanded = expand_age_key_file_path(raw_str)?;
            Ok(UserConfig::File {
                age_key_file: expanded,
            })
        }
        UserConfigMode::Ambient => {
            if op_ref.is_some() {
                return Err(SealError::Config {
                    context: "validating `seal init` flags".to_owned(),
                    reason: "--op-ref is only valid with --mode op".to_owned(),
                });
            }
            if key_file.is_some() {
                return Err(SealError::Config {
                    context: "validating `seal init` flags".to_owned(),
                    reason: "--key-file is only valid with --mode file".to_owned(),
                });
            }
            Ok(UserConfig::Ambient)
        }
    }
}

fn preflight_init_target(
    reader: &mut impl BufRead,
    err_out: &mut impl Write,
    config_path: &Path,
    force: bool,
) -> Result<bool, SealError> {
    match fs::symlink_metadata(config_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed {
                    path: config_path.to_path_buf(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(SealError::NotARegularFile {
                    path: config_path.to_path_buf(),
                });
            }
            if force {
                return Ok(true);
            }
            let prompt = format!(
                "User config already exists at {}. Overwrite? [y/N] ",
                config_path.display()
            );
            let reply = prompt_line(reader, err_out, &prompt)?;
            if matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                Ok(true)
            } else {
                Err(SealError::ConfigAlreadyExists {
                    path: config_path.to_path_buf(),
                })
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(force),
        Err(source) => Err(SealError::Io {
            context: format!("inspecting {}", config_path.display()),
            source,
        }),
    }
}

fn run_init_wizard(
    reader: &mut impl BufRead,
    err_out: &mut impl Write,
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    config_path: &Path,
    force: bool,
) -> Result<(UserConfig, InitOutcome), SealError> {
    let allow_overwrite = preflight_init_target(reader, err_out, config_path, force)?;

    let sops_ver = sops.version().ok();
    let op_ver = op.version().ok();
    let sops_label = sops_ver.as_deref().unwrap_or("missing");
    let op_label = op_ver.as_deref().unwrap_or("missing");
    write_err_line(
        err_out,
        &format!("Detected tools: sops ({sops_label}), op ({op_label})"),
    )?;

    let mode = loop {
        let raw = prompt_line(
            reader,
            err_out,
            "Choose age key mode [1=op (default), 2=file, 3=ambient]: ",
        )?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "1" | "op" => break UserConfigMode::Op,
            "2" | "file" => break UserConfigMode::File,
            "3" | "ambient" => break UserConfigMode::Ambient,
            _ => write_err_line(err_out, "Invalid choice; enter 1/op, 2/file, or 3/ambient.")?,
        }
    };

    let config = match mode {
        UserConfigMode::Op => loop {
            let raw = prompt_line(
                reader,
                err_out,
                "Default 1Password op:// reference (optional, press Enter to use repo .seal.toml): ",
            )?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                break UserConfig::Op { op_ref: None };
            }
            match OpReference::parse(trimmed) {
                Ok(parsed) => {
                    break UserConfig::Op {
                        op_ref: Some(parsed),
                    };
                }
                Err(err) => write_err_line(err_out, &format!("Invalid reference: {err}"))?,
            }
        },
        UserConfigMode::File => loop {
            let raw = prompt_line(
                reader,
                err_out,
                "Path to age private key file (e.g. ~/.config/sops/age/keys.txt): ",
            )?;
            match expand_age_key_file_path(&raw) {
                Ok(expanded) => {
                    break UserConfig::File {
                        age_key_file: expanded,
                    };
                }
                Err(err) => write_err_line(err_out, &format!("Invalid path: {err}"))?,
            }
        },
        UserConfigMode::Ambient => UserConfig::Ambient,
    };

    let options = InitOptions {
        force: allow_overwrite,
        op_available: op_ver.is_some(),
        op_service_account_token_set: is_op_service_account_set(),
    };
    let outcome = init_user_config(config_path, &config, options)?;
    Ok((config, outcome))
}

fn prompt_line(
    reader: &mut impl BufRead,
    err_out: &mut impl Write,
    prompt: &str,
) -> Result<String, SealError> {
    write!(err_out, "{prompt}").map_err(|source| SealError::Io {
        context: "writing prompt to stderr".to_owned(),
        source,
    })?;
    err_out.flush().map_err(|source| SealError::Io {
        context: "flushing stderr prompt".to_owned(),
        source,
    })?;
    let mut line = String::new();
    let bytes = reader
        .read_line(&mut line)
        .map_err(|source| SealError::Io {
            context: "reading interactive response".to_owned(),
            source,
        })?;
    if bytes == 0 {
        return Err(SealError::Config {
            context: "reading interactive input".to_owned(),
            reason: "unexpected EOF while prompting".to_owned(),
        });
    }
    Ok(line)
}

fn write_init_summary(out: &mut impl Write, outcome: &InitOutcome) -> Result<(), SealError> {
    write_line(
        out,
        &format!(
            "initialized\t{}\t(mode={})",
            outcome.path.display(),
            outcome.mode
        ),
    )?;
    if let Some(op_ref) = &outcome.op_ref {
        write_line(out, &format!("op_ref\t{op_ref}"))?;
    }
    if let Some(age_key_file) = &outcome.age_key_file {
        write_line(out, &format!("age_key_file\t{}", age_key_file.display()))?;
    }
    for step in &outcome.next_steps {
        write_line(out, &format!("next\t{step}"))?;
    }
    Ok(())
}

fn is_op_service_account_set() -> bool {
    env::var_os("OP_SERVICE_ACCOUNT_TOKEN").is_some_and(|value| !value.is_empty())
}

fn cmd_set(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    args: SetCmdArgs<'_>,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    if let Some(seal_bin) = broker_write_delegate_binary(cli) {
        let abs_bundle = resolve_abs_write_bundle(&cli.repo, args.bundle)?;
        let value = read_secret_input(
            args.value_file,
            args.stdin,
            args.raw,
            args.key.as_str(),
            err_out,
        )?;
        let mut broker_args = vec![
            OsString::from("set"),
            abs_bundle.into_os_string(),
            OsString::from(args.key.as_str()),
            OsString::from("--raw"),
        ];
        if cli.json {
            broker_args.push(OsString::from("--json"));
        }
        let code = delegate_broker_write(
            &seal_bin,
            &broker_args,
            None,
            Some(value.expose().as_bytes()),
        )?;
        return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
    }

    // Never read an interactive init prompt from stdin when `--stdin` is active,
    // even inside a PTY, so secret payload bytes are never consumed as prompt input.
    let allow_prompt = can_prompt_init(cli) && !args.stdin;
    let target = with_key_resolver(cli, sops, op, allow_prompt, err_out, |keys| {
        prepare_set_target(sops, keys, &cli.repo, args.bundle)
    })?;
    let value = read_secret_input(
        args.value_file,
        args.stdin,
        args.raw,
        args.key.as_str(),
        err_out,
    )?;
    let outcome = set_secret_prepared(sops, target, args.key, &value)?;
    emit_write_outcome(cli.json, &outcome, out)
}

fn cmd_unset(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    args: UnsetCmdArgs<'_>,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    if let Some(seal_bin) = broker_write_delegate_binary(cli) {
        let abs_bundle = resolve_abs_write_bundle(&cli.repo, args.bundle)?;
        let mut broker_args = vec![
            OsString::from("unset"),
            abs_bundle.into_os_string(),
            OsString::from(args.key.as_str()),
        ];
        if args.if_exists {
            broker_args.push(OsString::from("--if-exists"));
        }
        if cli.json {
            broker_args.push(OsString::from("--json"));
        }
        let code = delegate_broker_write(&seal_bin, &broker_args, None, None)?;
        return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
    }

    let mode = if args.if_exists {
        UnsetMode::IfExists
    } else {
        UnsetMode::RequirePresent
    };
    let outcome = with_key_resolver(cli, sops, op, can_prompt_init(cli), err_out, |keys| {
        unset_secret(sops, keys, &cli.repo, args.bundle, args.key, mode)
    })?;
    if cli.json {
        write_json(out, &outcome)?;
    } else {
        let label = if outcome.removed { "removed" } else { "absent" };
        write_line(out, &format!("{} {}: {label}", outcome.bundle, outcome.key))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_import_op(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    args: ImportOpCmdArgs<'_>,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let outcome = with_key_resolver(cli, sops, op, can_prompt_init(cli), err_out, |keys| {
        import_from_op(
            sops,
            op,
            keys,
            &cli.repo,
            args.bundle,
            args.key,
            args.reference,
        )
    })?;
    emit_write_outcome(cli.json, &outcome, out)
}

fn cmd_deliver(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    if let Some(seal_bin) = broker_write_delegate_binary(cli) {
        let mut payload = Zeroizing::new(Vec::new());
        io::stdin()
            .lock()
            .read_to_end(&mut payload)
            .map_err(|source| SealError::Io {
                context: "reading deliveries payload from stdin".to_owned(),
                source,
            })?;
        let canon_repo = fs::canonicalize(&cli.repo).map_err(|source| SealError::Io {
            context: format!("resolving repository root {}", cli.repo.display()),
            source,
        })?;
        let mut broker_args = vec![OsString::from("deliver")];
        if cli.json {
            broker_args.push(OsString::from("--json"));
        }
        let code =
            delegate_broker_write(&seal_bin, &broker_args, Some(&canon_repo), Some(&payload))?;
        return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
    }

    // `deliver` always reads secret JSON from stdin and therefore never reads
    // interactive prompts from stdin.
    let keys = build_key_resolver(cli, op, None)?;
    let stdin = io::stdin().lock();
    let outcomes = deliver_from_reader(sops, &keys, &cli.repo, stdin)?;
    if cli.json {
        write_json(out, &outcomes)?;
    } else {
        for entry in outcomes {
            write_line(
                out,
                &format!("{} {}: {}", entry.bundle, entry.key, entry.status),
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn emit_write_outcome(
    as_json: bool,
    outcome: &WriteOutcome,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    if as_json {
        write_json(out, outcome)?;
    } else {
        write_line(
            out,
            &format!("{} {}: {}", outcome.bundle, outcome.key, outcome.status),
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_keys(cli: &Cli, target: &str, out: &mut impl Write) -> Result<ExitCode, SealError> {
    let result = inspect_keys(target, &cli.repo, &cli.policy)?;
    if cli.json {
        write_json(out, &result)?;
    } else {
        for key in result.keys {
            write_line(out, &key)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_list(cli: &Cli, bundles: bool, out: &mut impl Write) -> Result<ExitCode, SealError> {
    if bundles {
        let items = list_bundles(&cli.repo)?;
        if cli.json {
            write_json(out, &items)?;
        } else {
            write_line(out, "PATH\tFORMAT\tKEYS\tRECIPIENTS")?;
            for item in items {
                write_line(
                    out,
                    &format!(
                        "{}\t{}\t{}\t{}",
                        item.path,
                        item.format.sops_type(),
                        item.key_count,
                        item.recipient_count
                    ),
                )?;
            }
        }
    } else {
        let profiles = list_profiles(&cli.policy)?;
        if cli.json {
            write_json(out, &profiles)?;
        } else {
            write_line(out, "PROFILE\tCOMPANY\tSOURCE")?;
            for item in profiles {
                write_line(
                    out,
                    &format!("{}\t{}\t{}", item.profile, item.company, item.source),
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_diff(
    cli: &Cli,
    left: &str,
    right: &str,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let diff = diff_keys(left, right, &cli.repo, &cli.policy)?;
    if cli.json {
        write_json(out, &diff)?;
    } else if diff.in_sync {
        write_line(
            out,
            &format!("ok\t{} == {} (keys in sync)", diff.left, diff.right),
        )?;
    } else {
        if !diff.only_in_left.is_empty() {
            write_line(out, &format!("only in {}:", diff.left))?;
            for key in &diff.only_in_left {
                write_line(out, &format!("  - {key}"))?;
            }
        }
        if !diff.only_in_right.is_empty() {
            write_line(out, &format!("only in {}:", diff.right))?;
            for key in &diff.only_in_right {
                write_line(out, &format!("  + {key}"))?;
            }
        }
    }
    Ok(if diff.in_sync {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_rekey(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    paths: &[PathBuf],
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let outcomes = with_key_resolver(cli, sops, op, can_prompt_init(cli), err_out, |keys| {
        rekey_bundles(sops, keys, &cli.repo, paths)
    })?;
    if cli.json {
        write_json(out, &outcomes)?;
    } else {
        for item in &outcomes {
            write_line(
                out,
                &format!(
                    "{}\t{}\t({} recipients)",
                    item.status, item.bundle, item.recipient_count
                ),
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_keygen(
    cli: &Cli,
    op: &ProcessOp,
    op_vault: &OpItemSegment,
    op_title: &OpItemSegment,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let outcome = keygen_to_op(op, op_vault, op_title)?;
    if cli.json {
        write_json(out, &outcome)?;
    } else {
        write_line(out, &format!("public_key\t{}", outcome.public_key))?;
        write_line(out, &format!("op_ref\t{}", outcome.op_ref))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify(
    cli: &Cli,
    args: VerifyCmdArgs<'_>,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let require_recipients = args
        .require_recipients
        .iter()
        .map(|raw| AgeRecipient::parse(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let options = VerifyOptions {
        strict: args.strict,
        secrets_dir: args.secrets_dir.to_path_buf(),
        require_recipients,
    };
    let report = verify_bundles_with_options(&cli.repo, args.paths, &options)?;
    if cli.json {
        write_json(out, &report)?;
    } else {
        write_verify_summary(out, &report)?;
    }
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn write_verify_summary(
    out: &mut impl Write,
    report: &seal::model::VerifyReport,
) -> Result<(), SealError> {
    for check in &report.bundles {
        if check.ok {
            write_line(
                out,
                &format!(
                    "ok\t{}\t({} keys, {} recipients)",
                    check.path, check.key_count, check.recipient_count
                ),
            )?;
        } else {
            write_line(out, &format!("FAIL\t{}", check.path))?;
            for err in &check.errors {
                write_line(out, &format!("  - {err}"))?;
            }
        }
    }
    for parity in &report.parity {
        let label = parity.bundles.join(", ");
        if parity.ok {
            write_line(out, &format!("ok\tparity [{label}]"))?;
        } else {
            write_line(out, &format!("FAIL\tparity [{label}]"))?;
            for err in &parity.errors {
                write_line(out, &format!("  - {err}"))?;
            }
        }
    }
    if !report.config_errors.is_empty() {
        write_line(out, "FAIL\t.sops.yaml")?;
        for err in &report.config_errors {
            write_line(out, &format!("  - {err}"))?;
        }
    }
    for stray in &report.stray_files {
        write_line(
            out,
            &format!("FAIL\tstray\t{}\t({})", stray.path, stray.reason),
        )?;
    }
    for missing in &report.missing_required_recipients {
        write_line(
            out,
            &format!(
                "FAIL\trequired-recipient\t{} {}\t(missing: [{}])",
                missing.scope,
                missing.target,
                missing.missing.join(", ")
            ),
        )?;
    }

    let parity_failed = report.parity.iter().filter(|p| !p.ok).count();
    let mut summary = if report.parity.is_empty() {
        format!(
            "verified {} bundle(s), {} failed",
            report.checked, report.failed
        )
    } else {
        format!(
            "verified {} bundle(s) ({} failed), {} parity group(s) ({} failed)",
            report.checked,
            report.failed,
            report.parity.len(),
            parity_failed
        )
    };
    if !report.stray_files.is_empty() {
        use std::fmt::Write as _;
        let _ = write!(summary, ", {} stray file(s)", report.stray_files.len());
    }
    if !report.missing_required_recipients.is_empty() {
        use std::fmt::Write as _;
        let _ = write!(
            summary,
            ", {} missing required recipient finding(s)",
            report.missing_required_recipients.len()
        );
    }
    if !report.config_errors.is_empty() {
        use std::fmt::Write as _;
        let _ = write!(summary, ", {} config error(s)", report.config_errors.len());
    }
    write_line(out, &summary)
}

fn cmd_check(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    validate_explicit_key_flags(cli)?;
    let explicit_flag = if cli.age_key_file.is_some() {
        ExplicitAgeKeyFlag::File
    } else if cli.age_key_op_ref.is_some() {
        ExplicitAgeKeyFlag::OpRef
    } else {
        ExplicitAgeKeyFlag::None
    };
    let doctor_env = DoctorEnv::from_process(explicit_flag, cli.user_config.as_deref());
    let report = doctor(sops, op, &cli.repo, &cli.policy, &doctor_env);
    if cli.json {
        write_json(out, &report)?;
    } else {
        for tool in &report.tools {
            let state = if tool.available { "ok" } else { "missing" };
            let ver = tool.version.as_deref().unwrap_or("-");
            write_line(out, &format!("{}\t{state}\t{ver}", tool.name))?;
        }
        write_line(out, &format!("age-key-source\t{}", report.age_key_source))?;
        let sa_state = if report.op_service_account_token_set {
            "set"
        } else {
            "unset"
        };
        write_line(out, &format!("op-service-account\t{sa_state}"))?;
        let user_cfg_detail = if !report.user_config.present {
            "not initialized".to_owned()
        } else if let Some(mode) = report.user_config.mode {
            format!("ok\t{mode}")
        } else {
            format!(
                "error\t{}",
                report.user_config.error.as_deref().unwrap_or("invalid")
            )
        };
        write_line(out, &format!("user-config\t{user_cfg_detail}"))?;
        let cfg_detail = if report.sops_config.ok {
            format!("ok\t{} rule(s)", report.sops_config.creation_rules)
        } else {
            format!(
                "error\t{}",
                report.sops_config.error.as_deref().unwrap_or("unavailable")
            )
        };
        write_line(out, &format!(".sops.yaml\t{cfg_detail}"))?;
        let seal_cfg_detail = if !report.seal_config.present {
            "absent".to_owned()
        } else if report.seal_config.ok {
            format!(
                "ok\t{} key rule(s), {} parity group(s)",
                report.seal_config.key_rules, report.seal_config.parity_groups
            )
        } else {
            format!(
                "error\t{}",
                report.seal_config.error.as_deref().unwrap_or("invalid")
            )
        };
        write_line(out, &format!(".seal.toml\t{seal_cfg_detail}"))?;
        let policy_detail = if report.broker_policy.ok {
            format!("ok\t{} profile(s)", report.broker_policy.profiles)
        } else {
            format!(
                "unavailable\t{}",
                report
                    .broker_policy
                    .error
                    .as_deref()
                    .unwrap_or("not configured")
            )
        };
        write_line(out, &format!("broker-policy\t{policy_detail}"))?;
    }
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn is_positional_bundle_target(target: &str) -> bool {
    BundleFormat::from_path(Path::new(target)).is_ok() || target.contains(['/', '\\', '.'])
}

fn cmd_run(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    args: RunCmdArgs<'_>,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let code = if let Some(target) = args.target
        && !is_positional_bundle_target(target)
    {
        let use_legacy_override = cli.policy != Path::new(DEFAULT_POLICY_PATH)
            || cli.broker != Path::new(DEFAULT_BROKER_PATH);
        let broker_cfg = Path::new(DEFAULT_BROKER_CONFIG_PATH);
        let is_root = current_process_is_root();
        let has_seal_broker_cfg = !use_legacy_override
            && fs::symlink_metadata(broker_cfg)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());

        if has_seal_broker_cfg && is_root {
            run_profiles(broker_cfg, target, args.only, args.command)?
        } else if !use_legacy_override && should_delegate_to_seal_broker(broker_cfg, is_root) {
            let seal_bin = resolve_seal_broker_binary(
                env::current_exe().ok().as_deref(),
                Path::new(DEFAULT_BROKER_SEAL_BIN),
            );
            execute(
                RunTarget::SealBroker {
                    seal_binary: &seal_bin,
                    profiles_csv: target,
                    only: args.only,
                },
                args.command,
            )?
        } else {
            if !args.only.is_empty() {
                return Err(SealError::Config {
                    context: "validating `seal run` flags".to_owned(),
                    reason:
                        "--only is only supported for local bundle paths or seal broker profiles"
                            .to_owned(),
                });
            }
            execute(
                RunTarget::Broker {
                    policy_path: &cli.policy,
                    broker_path: &cli.broker,
                    profiles_csv: target,
                },
                args.command,
            )?
        }
    } else {
        let resolved_bundles: Vec<PathBuf> = if let Some(target) = args.target {
            vec![resolve_bundle_input(Path::new(target), &cli.repo)?]
        } else {
            args.bundles
                .iter()
                .map(|bundle| resolve_bundle_input(bundle, &cli.repo))
                .collect::<Result<Vec<_>, _>>()?
        };
        with_key_resolver(cli, sops, op, can_prompt_init(cli), err_out, |keys| {
            execute(
                RunTarget::Local {
                    sops,
                    keys,
                    repo_root: Some(&cli.repo),
                    bundles: &resolved_bundles,
                    only: args.only,
                },
                args.command,
            )
        })?
    };

    let exit = u8::try_from(code).unwrap_or(1);
    Ok(ExitCode::from(exit))
}

fn cmd_update(
    cli: &Cli,
    check: bool,
    version: Option<&VersionTag>,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let install_path = env::current_exe().map_err(|source| SealError::Io {
        context: "resolving current seal executable path".to_owned(),
        source,
    })?;
    let current_version = VersionTag::parse(env!("CARGO_PKG_VERSION"))?;
    let fetcher = CurlFetcher::new();
    let options = UpdateOptions {
        current_version,
        requested_version: version.cloned(),
        check_only: check,
        install_path,
    };
    let outcome = update_binary(&fetcher, &options)?;

    if cli.json {
        write_json(out, &outcome)?;
    } else {
        match outcome.status {
            UpdateStatus::UpToDate => {
                write_line(
                    out,
                    &format!(
                        "{}\t{}\t({})",
                        outcome.status,
                        outcome.current_version,
                        outcome.install_path.display()
                    ),
                )?;
            }
            UpdateStatus::UpdateAvailable => {
                write_line(
                    out,
                    &format!(
                        "{}\t{} -> {}\t({})",
                        outcome.status,
                        outcome.current_version,
                        outcome.target_version,
                        outcome.target
                    ),
                )?;
            }
            UpdateStatus::Updated => {
                write_line(
                    out,
                    &format!(
                        "{}\t{} -> {}\t({})\t{}",
                        outcome.status,
                        outcome.current_version,
                        outcome.target_version,
                        outcome.target,
                        outcome.install_path.display()
                    ),
                )?;
            }
        }
        if let (Some(manager), Some(upgrade_cmd)) = (outcome.managed_by, &outcome.upgrade_command) {
            write_line(
                out,
                &format!("managed-by\t{manager}\t(upgrade with: {upgrade_cmd})"),
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn read_secret_input(
    value_file: Option<&Path>,
    force_stdin: bool,
    raw: bool,
    key_name: &str,
    err_out: &mut impl Write,
) -> Result<SecretValue, SealError> {
    let mut text = if let Some(path) = value_file {
        Zeroizing::new(fs::read_to_string(path).map_err(|source| SealError::Io {
            context: format!("reading secret file {}", path.display()),
            source,
        })?)
    } else if force_stdin || !io::stdin().is_terminal() {
        let mut buf = Zeroizing::new(String::new());
        io::stdin()
            .lock()
            .read_to_string(&mut buf)
            .map_err(|source| SealError::Io {
                context: "reading secret value from stdin".to_owned(),
                source,
            })?;
        buf
    } else {
        write!(err_out, "Enter secret value for {key_name}: ").map_err(|source| SealError::Io {
            context: "writing secret prompt to stderr".to_owned(),
            source,
        })?;
        err_out.flush().map_err(|source| SealError::Io {
            context: "flushing stderr prompt".to_owned(),
            source,
        })?;
        Zeroizing::new(rpassword::read_password().map_err(|source| SealError::Io {
            context: "reading secret from TTY".to_owned(),
            source,
        })?)
    };

    if !raw {
        while text.ends_with(['\n', '\r']) {
            text.pop();
        }
    }
    let owned = std::mem::take(&mut *text);
    SecretValue::try_new(owned)
}

fn write_line(out: &mut impl Write, line: &str) -> Result<(), SealError> {
    writeln!(out, "{line}").map_err(|source| SealError::Io {
        context: "writing stdout".to_owned(),
        source,
    })
}

fn write_err_line(err_out: &mut impl Write, line: &str) -> Result<(), SealError> {
    writeln!(err_out, "{line}").map_err(|source| SealError::Io {
        context: "writing stderr".to_owned(),
        source,
    })
}

fn write_json(out: &mut impl Write, value: &impl serde::Serialize) -> Result<(), SealError> {
    let serialized = serde_json::to_string_pretty(value).map_err(|err| SealError::Json {
        context: "serializing JSON output".to_owned(),
        reason: format!("serialization failed ({:?})", err.classify()),
    })?;
    write_line(out, &serialized)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;

    use clap::CommandFactory;
    use seal::config::{ResolvedAgeKey, UserConfig};
    use seal::error::SealError;
    use seal::model::{
        BundleFormat, OpItemSegment, OpReference, SecretName, SecretValue, UserConfigMode,
    };
    use seal::onepassword::OpRunner;
    use seal::sops::SopsRunner;
    use tempfile::TempDir;

    use super::{Cli, prompt_confirm_init, run_init_wizard};

    struct StubSops;
    impl SopsRunner for StubSops {
        fn decrypt_map(
            &self,
            _: &Path,
            _: BundleFormat,
            _: &ResolvedAgeKey,
        ) -> Result<BTreeMap<String, SecretValue>, SealError> {
            Ok(BTreeMap::new())
        }
        fn encrypt_new(
            &self,
            _: &Path,
            _: &str,
            _: BundleFormat,
            _: &BTreeMap<SecretName, SecretValue>,
        ) -> Result<String, SealError> {
            Ok(String::new())
        }
        fn set_key(
            &self,
            _: &Path,
            _: &str,
            _: BundleFormat,
            _: &SecretName,
            _: &SecretValue,
            _: &ResolvedAgeKey,
        ) -> Result<(), SealError> {
            Ok(())
        }
        fn unset_key(
            &self,
            _: &Path,
            _: &str,
            _: &SecretName,
            _: &ResolvedAgeKey,
        ) -> Result<(), SealError> {
            Ok(())
        }
        fn update_keys(&self, _: &Path, _: &str, _: &ResolvedAgeKey) -> Result<(), SealError> {
            Ok(())
        }
        fn version(&self) -> Result<String, SealError> {
            Ok("sops 3.13.3".to_owned())
        }
    }

    struct StubOp;
    impl OpRunner for StubOp {
        fn read_secret(&self, _: &OpReference) -> Result<SecretValue, SealError> {
            SecretValue::try_new("stub".to_owned())
        }
        fn create_age_key_item(
            &self,
            _: &OpItemSegment,
            _: &OpItemSegment,
            _: &str,
            _: &SecretValue,
        ) -> Result<OpReference, SealError> {
            OpReference::parse("op://v/i/f")
        }
        fn version(&self) -> Result<String, SealError> {
            Ok("2.30.0".to_owned())
        }
    }

    #[test]
    fn clap_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn prompt_confirm_init_defaults_yes_and_respects_decline() {
        let mut err_buf = Vec::new();
        assert!(prompt_confirm_init(&mut Cursor::new("\n"), &mut err_buf).unwrap());
        assert_eq!(
            String::from_utf8(err_buf).unwrap(),
            "seal is not initialized on this machine. Run 'seal init' now? [Y/n] "
        );

        assert!(prompt_confirm_init(&mut Cursor::new("y\n"), &mut Vec::new()).unwrap());
        assert!(prompt_confirm_init(&mut Cursor::new("YES\n"), &mut Vec::new()).unwrap());
        assert!(!prompt_confirm_init(&mut Cursor::new("n\n"), &mut Vec::new()).unwrap());
        assert!(!prompt_confirm_init(&mut Cursor::new(""), &mut Vec::new()).unwrap());
    }

    #[test]
    fn interactive_init_wizard_writes_config_and_handles_overwrite_confirmation() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("seal/config.toml");

        // 1. Default mode (`op`) with optional op_ref, after one invalid mode retry.
        let mut err_buf = Vec::new();
        let (cfg, outcome) = run_init_wizard(
            &mut Cursor::new("invalid\n\nop://Platform/dev-age-key/private key\n"),
            &mut err_buf,
            &StubSops,
            &StubOp,
            &cfg_path,
            false,
        )
        .unwrap();
        assert_eq!(cfg.mode(), UserConfigMode::Op);
        assert_eq!(outcome.mode, UserConfigMode::Op);
        assert!(String::from_utf8(err_buf).unwrap().contains("sops 3.13.3"));
        assert_eq!(UserConfig::load_optional(&cfg_path).unwrap(), Some(cfg));

        // 2. Existing config refuses overwrite when user answers 'n'.
        let declined = run_init_wizard(
            &mut Cursor::new("n\n"),
            &mut Vec::new(),
            &StubSops,
            &StubOp,
            &cfg_path,
            false,
        );
        assert!(matches!(
            declined,
            Err(SealError::ConfigAlreadyExists { .. })
        ));

        // 3. Existing config overwrites cleanly to `file` mode when user confirms 'y'.
        let key_path = dir.path().join("age.key");
        let input = format!("y\n2\n{}\n", key_path.display());
        let (cfg2, outcome2) = run_init_wizard(
            &mut Cursor::new(input),
            &mut Vec::new(),
            &StubSops,
            &StubOp,
            &cfg_path,
            false,
        )
        .unwrap();
        assert_eq!(
            cfg2,
            UserConfig::File {
                age_key_file: key_path
            }
        );
        assert_eq!(outcome2.mode, UserConfigMode::File);
        assert_eq!(UserConfig::load_optional(&cfg_path).unwrap(), Some(cfg2));
    }

    #[cfg(unix)]
    #[test]
    fn interactive_init_wizard_rejects_symlink_and_directory_before_prompting() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target.toml");
        fs::write(&target, "mode = \"ambient\"\n").unwrap();
        let link = dir.path().join("link.toml");
        symlink(&target, &link).unwrap();

        let mut err_buf = Vec::new();
        let sym_err = run_init_wizard(
            &mut Cursor::new(""),
            &mut err_buf,
            &StubSops,
            &StubOp,
            &link,
            true,
        );
        assert!(matches!(sym_err, Err(SealError::SymlinkDisallowed { .. })));
        assert!(err_buf.is_empty(), "must fail before writing any prompt");

        let sub_dir = dir.path().join("a-directory");
        fs::create_dir(&sub_dir).unwrap();
        let mut err_buf2 = Vec::new();
        let dir_err = run_init_wizard(
            &mut Cursor::new(""),
            &mut err_buf2,
            &StubSops,
            &StubOp,
            &sub_dir,
            false,
        );
        assert!(matches!(dir_err, Err(SealError::NotARegularFile { .. })));
        assert!(err_buf2.is_empty(), "must fail before writing any prompt");
    }
}
