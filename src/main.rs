//! CLI entrypoint for `seal`.

mod cli;

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser};
use clap_complete::generate;
use zeroize::Zeroizing;

use cli::{Cli, Commands};
use seal::error::SealError;
use seal::exec::{RunTarget, execute};
use seal::model::{SecretValue, UnsetMode, WriteOutcome};
use seal::onepassword::ProcessOp;
use seal::ops::{
    deliver_from_reader, doctor, import_from_op, inspect_keys, list_bundles, list_profiles,
    prepare_set_target, set_secret_prepared, unset_secret, verify_bundles,
};
use seal::policy::resolve_bundle_input;
use seal::sops::ProcessSops;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    match dispatch(&cli, &mut stdout, &mut stderr) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(stderr, "seal: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(
    cli: &Cli,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let sops = ProcessSops::new(cli.sops_bin.clone(), cli.age_key_file.clone());
    let op = ProcessOp::new(cli.op_bin.clone());

    match &cli.command {
        Commands::List { bundles } => cmd_list(cli, *bundles, out),
        Commands::Keys { target } => {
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
        Commands::Set {
            bundle,
            key,
            value_file,
            stdin,
            raw,
        } => {
            let target = prepare_set_target(&cli.repo, bundle)?;
            let value =
                read_secret_input(value_file.as_deref(), *stdin, *raw, key.as_str(), err_out)?;
            let outcome = set_secret_prepared(&sops, &target, key, &value)?;
            emit_write_outcome(cli.json, &outcome, out)
        }
        Commands::Unset {
            bundle,
            key,
            if_exists,
        } => {
            let mode = if *if_exists {
                UnsetMode::IfExists
            } else {
                UnsetMode::RequirePresent
            };
            let outcome = unset_secret(&sops, &cli.repo, bundle, key, mode)?;
            if cli.json {
                write_json(out, &outcome)?;
            } else {
                let label = if outcome.removed { "removed" } else { "absent" };
                write_line(out, &format!("{} {}: {label}", outcome.bundle, outcome.key))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::ImportOp {
            bundle,
            key,
            reference,
        } => {
            let outcome = import_from_op(&sops, &op, &cli.repo, bundle, key, reference)?;
            emit_write_outcome(cli.json, &outcome, out)
        }
        Commands::Deliver => {
            let stdin = io::stdin().lock();
            let outcomes = deliver_from_reader(&sops, &cli.repo, stdin)?;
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
        Commands::Verify { paths } => cmd_verify(cli, paths, out),
        Commands::Check => cmd_check(cli, &sops, &op, out),
        Commands::Run {
            profiles,
            bundles,
            command,
        } => cmd_run(cli, &sops, profiles.as_deref(), bundles, command),
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            generate(*shell, &mut cmd, "seal", out);
            Ok(ExitCode::SUCCESS)
        }
    }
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

fn cmd_verify(cli: &Cli, paths: &[PathBuf], out: &mut impl Write) -> Result<ExitCode, SealError> {
    let report = verify_bundles(&cli.repo, paths)?;
    if cli.json {
        write_json(out, &report)?;
    } else {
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
        write_line(
            out,
            &format!(
                "verified {} bundle(s), {} failed",
                report.checked, report.failed
            ),
        )?;
    }
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn cmd_check(
    cli: &Cli,
    sops: &ProcessSops,
    op: &ProcessOp,
    out: &mut impl Write,
) -> Result<ExitCode, SealError> {
    let report = doctor(sops, op, &cli.repo, &cli.policy);
    if cli.json {
        write_json(out, &report)?;
    } else {
        for tool in &report.tools {
            let state = if tool.available { "ok" } else { "missing" };
            let ver = tool.version.as_deref().unwrap_or("-");
            write_line(out, &format!("{}\t{state}\t{ver}", tool.name))?;
        }
        let cfg_detail = if report.sops_config_ok {
            format!("ok\t{} rule(s)", report.creation_rules)
        } else {
            format!(
                "error\t{}",
                report.sops_config_error.as_deref().unwrap_or("unavailable")
            )
        };
        write_line(out, &format!(".sops.yaml\t{cfg_detail}"))?;
        let policy_detail = if report.broker_policy_ok {
            format!("ok\t{} profile(s)", report.broker_profiles)
        } else {
            format!(
                "unavailable\t{}",
                report
                    .broker_policy_error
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

fn cmd_run(
    cli: &Cli,
    sops: &ProcessSops,
    profiles: Option<&str>,
    bundles: &[PathBuf],
    command: &[String],
) -> Result<ExitCode, SealError> {
    let resolved_bundles: Vec<PathBuf> = bundles
        .iter()
        .map(|bundle| resolve_bundle_input(bundle, &cli.repo))
        .collect::<Result<Vec<_>, _>>()?;

    let target = if let Some(profiles_csv) = profiles {
        RunTarget::Broker {
            policy_path: &cli.policy,
            broker_path: &cli.broker,
            profiles_csv,
        }
    } else {
        RunTarget::Local {
            sops,
            bundles: &resolved_bundles,
        }
    };

    let code = execute(target, command)?;
    let exit = u8::try_from(code).unwrap_or(1);
    Ok(ExitCode::from(exit))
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

fn write_json(out: &mut impl Write, value: &impl serde::Serialize) -> Result<(), SealError> {
    let serialized = serde_json::to_string_pretty(value).map_err(|err| SealError::Json {
        context: "serializing JSON output".to_owned(),
        reason: format!("serialization failed ({:?})", err.classify()),
    })?;
    write_line(out, &serialized)
}
