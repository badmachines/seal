//! Pre-decryption command policy engine for `seal broker`.
//!
//! Every command MUST pass all policy invariants (hard denylist, bounded
//! `/usr/bin/env` peeling, filesystem ownership/permission/temp-dir/symlink
//! checks, and declarative rule matching — with strict multi-profile
//! intersection) BEFORE any SOPS bundle is decrypted.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::SealError;

use super::config::{
    CommandRule, InterpreterSpec, MiseSubcommandRule, PolicyConfig, is_dangerous_env_name,
    is_forbidden_interpreter_flag, is_hard_denied_basename, is_valid_env_ident,
    is_valid_pinned_mise_package, path_basename,
};
use super::privilege::BrokerHost;

/// Standard safe binary search directories used when a caller passes a bare
/// command name (without `/`) such as `just` or `env`.
const SAFE_COMMAND_SEARCH_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

/// Canonicalized, policy-approved command execution plan ready for `execve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecPlan {
    /// Canonicalized absolute path to the executable binary or direct script.
    pub program: PathBuf,
    /// Validated arguments (with canonicalized script/directory paths where applicable).
    pub args: Vec<String>,
    /// Safe environment variable overrides peeled from bounded `/usr/bin/env` wrappers.
    pub passthrough_env: Vec<(String, String)>,
}

/// Validates `command` against a single rule set (e.g. one profile or `[bundles]`)
/// and returns a canonicalized [`ExecPlan`].
///
/// # Errors
///
/// Returns [`SealError::BrokerDenied`] if the command violates any security
/// invariant or fails to match an allowlisted [`CommandRule`].
pub fn evaluate_command(
    command: &[String],
    rules: &[CommandRule],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<ExecPlan, SealError> {
    let peeled = peel_env_wrappers(command, policy, target_uid, host)?;
    let plan = match_rules_for_peeled(&peeled, rules, policy, target_uid, host)?;
    Ok(ExecPlan {
        program: plan.program,
        args: plan.args,
        passthrough_env: peeled.passthrough_env,
    })
}

/// Validates `command` against the **strict intersection** of multiple rule sets
/// (never union!). Every rule set in `rule_sets` MUST independently permit the
/// command.
///
/// # Errors
///
/// Returns [`SealError::BrokerDenied`] if `rule_sets` is empty or ANY rule set
/// rejects the command.
pub fn evaluate_command_intersection(
    command: &[String],
    rule_sets: &[&[CommandRule]],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<ExecPlan, SealError> {
    if rule_sets.is_empty() {
        return Err(denied("no command policy rules are configured"));
    }
    let peeled = peel_env_wrappers(command, policy, target_uid, host)?;

    let mut approved: Option<PeeledMatch> = None;
    for rules in rule_sets {
        let matched = match_rules_for_peeled(&peeled, rules, policy, target_uid, host)?;
        if let Some(ref first) = approved {
            if first != &matched {
                return Err(denied(
                    "command resolved differently across requested profile policies",
                ));
            }
        } else {
            approved = Some(matched);
        }
    }

    let final_match = approved.ok_or_else(|| denied("no command policy rules matched"))?;
    Ok(ExecPlan {
        program: final_match.program,
        args: final_match.args,
        passthrough_env: peeled.passthrough_env,
    })
}

struct PeeledCommand {
    raw_program: String,
    args: Vec<String>,
    passthrough_env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeeledMatch {
    program: PathBuf,
    args: Vec<String>,
}

fn peel_env_wrappers(
    command: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<PeeledCommand, SealError> {
    let Some((first, rest)) = command.split_first() else {
        return Err(SealError::MissingRunCommand);
    };

    let mut current_prog = first.as_str();
    let mut current_args = rest;
    let mut passthrough_env: Vec<(String, String)> = Vec::new();
    let mut depth = 0_usize;

    loop {
        if current_prog.is_empty() || current_prog.contains('\0') {
            return Err(denied("command executable name is empty or contains NUL"));
        }

        let is_env_cmd = is_env_invocation(current_prog, policy, target_uid, host)?;
        if !is_env_cmd {
            return Ok(PeeledCommand {
                raw_program: current_prog.to_owned(),
                args: current_args.to_vec(),
                passthrough_env,
            });
        }

        if depth >= policy.max_env_peel_depth {
            return Err(denied(format!(
                "/usr/bin/env peeling depth exceeded maximum ({})",
                policy.max_env_peel_depth
            )));
        }
        depth += 1;

        let mut idx = 0_usize;
        while idx < current_args.len() {
            let token = current_args[idx].as_str();
            if token == "--" {
                idx += 1;
                break;
            }
            if token.starts_with('-') {
                return Err(denied(format!(
                    "flag {token:?} is forbidden on /usr/bin/env wrapper"
                )));
            }
            if let Some((var_name, var_value)) = token.split_once('=') {
                validate_passthrough_env_assignment(var_name, var_value, policy)?;
                passthrough_env.push((var_name.to_owned(), var_value.to_owned()));
                idx += 1;
            } else {
                break;
            }
        }

        let Some((next_prog, next_rest)) = current_args[idx..].split_first() else {
            return Err(denied(
                "bare /usr/bin/env without a target command is forbidden",
            ));
        };
        current_prog = next_prog.as_str();
        current_args = next_rest;
    }
}

fn is_env_invocation(
    raw_program: &str,
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<bool, SealError> {
    let raw_base = path_basename(Path::new(raw_program)).unwrap_or_default();
    if raw_base == "env" {
        let resolved = resolve_executable_path(raw_program, host)?;
        let canonical = validate_safe_executable(&resolved, policy, target_uid, host)?;
        if path_basename(&canonical) != Some("env") {
            return Err(denied(format!(
                "env wrapper {} resolved to unexpected binary {}",
                raw_program,
                canonical.display()
            )));
        }
        return Ok(true);
    }

    // Catch symlinks or alternate names pointing to `env`.
    if let Ok(resolved) = resolve_executable_path(raw_program, host)
        && let Ok(canonical) = fs::canonicalize(&resolved)
        && path_basename(&canonical) == Some("env")
    {
        let _ = validate_safe_executable(&resolved, policy, target_uid, host)?;
        return Ok(true);
    }

    Ok(false)
}

fn validate_passthrough_env_assignment(
    name: &str,
    value: &str,
    policy: &PolicyConfig,
) -> Result<(), SealError> {
    if !is_valid_env_ident(name) {
        return Err(denied(format!(
            "invalid environment variable name {name:?} in /usr/bin/env wrapper"
        )));
    }
    if value.contains('\0') {
        return Err(denied(format!(
            "environment variable {name:?} in /usr/bin/env wrapper contains NUL byte"
        )));
    }
    if is_dangerous_env_name(name) {
        return Err(denied(format!(
            "environment variable {name:?} is forbidden in /usr/bin/env wrapper"
        )));
    }
    let allowed_exact = policy
        .safe_env_passthrough_exact
        .iter()
        .any(|allowed| allowed == name);
    let allowed_prefix = policy
        .safe_env_passthrough_prefixes
        .iter()
        .any(|prefix| name.starts_with(prefix));
    if !allowed_exact && !allowed_prefix {
        return Err(denied(format!(
            "environment variable {name:?} is not in safe_env_passthrough allowlist"
        )));
    }
    Ok(())
}

fn match_rules_for_peeled(
    peeled: &PeeledCommand,
    rules: &[CommandRule],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<PeeledMatch, SealError> {
    let raw_base = path_basename(Path::new(&peeled.raw_program)).ok_or_else(|| {
        denied(format!(
            "invalid command executable {:?}",
            peeled.raw_program
        ))
    })?;

    // Check raw basename immediately against hard denylist and extra denied basenames.
    // (`node` is checked inside individual rule matchers so RepoScript can explicitly allow it.)
    if is_hard_denied_basename(raw_base)
        || raw_base == "env"
        || policy
            .extra_denied_basenames
            .iter()
            .any(|denied_name| denied_name == raw_base)
    {
        return Err(denied(format!(
            "command {raw_base:?} is hard-denied by broker policy"
        )));
    }

    let resolved_path = resolve_executable_path(&peeled.raw_program, host)?;
    let canonical_prog = validate_safe_executable(&resolved_path, policy, target_uid, host)?;
    let canon_base = path_basename(&canonical_prog).unwrap_or_default();

    if canon_base == "env"
        || policy
            .extra_denied_basenames
            .iter()
            .any(|denied_name| denied_name == canon_base)
    {
        return Err(denied(format!(
            "resolved executable {canon_base:?} is denied by broker policy"
        )));
    }

    let mut last_reason: Option<String> = None;

    for rule in rules {
        match try_match_rule(
            rule,
            &peeled.raw_program,
            raw_base,
            &resolved_path,
            &canonical_prog,
            canon_base,
            &peeled.args,
            policy,
            target_uid,
            host,
        ) {
            RuleMatch::Matched(plan) => return Ok(plan),
            RuleMatch::NotApplicable => {}
            RuleMatch::Rejected(reason) => last_reason = Some(reason),
        }
    }

    if raw_base == "node" || canon_base == "node" {
        return Err(denied(last_reason.unwrap_or_else(|| {
            "command \"node\" is denied unless matched by an allowlisted repo_script rule"
                .to_owned()
        })));
    }

    Err(denied(last_reason.unwrap_or_else(|| {
        format!(
            "command {} is not permitted by any configured allowlist rule",
            canonical_prog.display()
        )
    })))
}

enum RuleMatch {
    Matched(PeeledMatch),
    NotApplicable,
    Rejected(String),
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal rule evaluator threads pre-resolved command metadata to avoid re-statting per rule"
)]
fn try_match_rule(
    rule: &CommandRule,
    raw_program: &str,
    raw_base: &str,
    resolved_path: &Path,
    canonical_prog: &Path,
    canon_base: &str,
    args: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> RuleMatch {
    match rule {
        CommandRule::ExactBinary {
            path,
            allowed_args,
            allowed_arg_prefixes,
            forbidden_flags,
            require_cwd_in_roots,
        } => match_exact_binary(
            path,
            allowed_args.as_deref(),
            allowed_arg_prefixes,
            forbidden_flags,
            require_cwd_in_roots,
            canonical_prog,
            canon_base,
            args,
            host,
        ),
        CommandRule::RepoScript {
            interpreters,
            allow_direct,
            roots,
            allowed_script_prefixes,
        } => match_repo_script(
            interpreters,
            *allow_direct,
            roots,
            allowed_script_prefixes,
            raw_program,
            raw_base,
            resolved_path,
            canonical_prog,
            canon_base,
            args,
            policy,
            target_uid,
            host,
        ),
        CommandRule::MiseExec {
            mise_binary,
            allowed_packages,
            subcommands,
        } => match_mise_exec(
            mise_binary,
            allowed_packages,
            subcommands,
            canonical_prog,
            canon_base,
            args,
            policy,
            target_uid,
            host,
        ),
        CommandRule::UvRun {
            uv_binary,
            roots,
            allowed_directories,
            allowed_python_names,
            allowed_python_flags,
        } => match_uv_run(
            uv_binary,
            roots,
            allowed_directories,
            allowed_python_names,
            allowed_python_flags,
            canonical_prog,
            canon_base,
            args,
            policy,
            target_uid,
            host,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "matches ExactBinary fields directly without allocating an intermediate wrapper"
)]
fn match_exact_binary(
    rule_path: &Path,
    allowed_args: Option<&[String]>,
    allowed_arg_prefixes: &[String],
    forbidden_flags: &[String],
    require_cwd_in_roots: &[PathBuf],
    canonical_prog: &Path,
    canon_base: &str,
    args: &[String],
    host: &dyn BrokerHost,
) -> RuleMatch {
    if is_hard_denied_basename(canon_base) || canon_base == "node" {
        return RuleMatch::Rejected(format!("resolved executable {canon_base:?} is hard-denied"));
    }
    let Ok(canon_rule) = fs::canonicalize(rule_path) else {
        return RuleMatch::NotApplicable;
    };
    if canon_rule != canonical_prog {
        return RuleMatch::NotApplicable;
    }

    if let Err(reason) =
        validate_args_constraints(args, allowed_args, allowed_arg_prefixes, forbidden_flags)
    {
        return RuleMatch::Rejected(reason);
    }

    if !require_cwd_in_roots.is_empty() {
        let cwd = match host.current_dir().and_then(|d| {
            fs::canonicalize(&d).map_err(|source| SealError::Io {
                context: format!("canonicalizing cwd {}", d.display()),
                source,
            })
        }) {
            Ok(d) => d,
            Err(err) => return RuleMatch::Rejected(format!("could not verify cwd: {err}")),
        };
        if !path_in_any_root(&cwd, require_cwd_in_roots, true) {
            return RuleMatch::Rejected(format!(
                "working directory {} is outside allowed roots",
                cwd.display()
            ));
        }
    }

    RuleMatch::Matched(PeeledMatch {
        program: canonical_prog.to_path_buf(),
        args: args.to_vec(),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal RepoScript matcher checks interpreter and direct script execution"
)]
fn match_repo_script(
    interpreters: &[InterpreterSpec],
    allow_direct: bool,
    roots: &[PathBuf],
    allowed_script_prefixes: &[String],
    raw_program: &str,
    raw_base: &str,
    resolved_path: &Path,
    canonical_prog: &Path,
    canon_base: &str,
    args: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> RuleMatch {
    let effective_roots = if roots.is_empty() {
        &policy.allowed_repo_roots
    } else {
        roots
    };

    // Branch 1: Allowlisted interpreter + validated repo script.
    for spec in interpreters {
        let Ok(canon_spec) = fs::canonicalize(&spec.path) else {
            continue;
        };
        if canon_spec != canonical_prog {
            continue;
        }
        // Only allow OS `/usr/bin/sh -> dash` when the user invoked `sh` and
        // the rule explicitly configured `sh`.
        if is_hard_denied_basename(canon_base)
            && !(raw_base == "sh" && path_basename(&spec.path) == Some("sh"))
        {
            return RuleMatch::Rejected(format!(
                "interpreter {raw_program} resolved to hard-denied binary {canon_base:?}"
            ));
        }

        let (validated_flags, script_idx) = match parse_interpreter_flags(
            args,
            &spec.allowed_flags,
            &spec.path.display().to_string(),
        ) {
            Ok(parsed) => parsed,
            Err(reason) => return RuleMatch::Rejected(reason),
        };

        let Some(raw_script) = args.get(script_idx) else {
            return RuleMatch::Rejected(format!(
                "interpreter {} requires a repository script path (interactive mode is forbidden)",
                spec.path.display()
            ));
        };
        if raw_script == "-" || raw_script.is_empty() {
            return RuleMatch::Rejected(
                "stdin script execution ('-') is strictly forbidden".to_owned(),
            );
        }

        let canonical_script = match validate_repo_script_path(
            Path::new(raw_script),
            effective_roots,
            allowed_script_prefixes,
            policy,
            target_uid,
            host,
            false,
        ) {
            Ok(path) => path,
            Err(reason) => return RuleMatch::Rejected(reason),
        };

        let mut final_args = validated_flags;
        final_args.push(canonical_script.to_string_lossy().into_owned());
        final_args.extend(args[script_idx + 1..].iter().cloned());

        return RuleMatch::Matched(PeeledMatch {
            program: canonical_prog.to_path_buf(),
            args: final_args,
        });
    }

    // Branch 2: Direct executable repository script.
    if allow_direct {
        if is_hard_denied_basename(canon_base) || canon_base == "node" {
            return RuleMatch::NotApplicable;
        }
        if !raw_program.contains('/') {
            return RuleMatch::NotApplicable;
        }
        match validate_repo_script_path(
            resolved_path,
            effective_roots,
            allowed_script_prefixes,
            policy,
            target_uid,
            host,
            true,
        ) {
            Ok(canonical_script) => {
                return RuleMatch::Matched(PeeledMatch {
                    program: canonical_script,
                    args: args.to_vec(),
                });
            }
            Err(reason) => {
                // Only surface rejection if the path is at least inside one of the roots.
                if path_in_any_root(canonical_prog, effective_roots, false) {
                    return RuleMatch::Rejected(reason);
                }
            }
        }
    }

    RuleMatch::NotApplicable
}

#[expect(
    clippy::too_many_arguments,
    reason = "matches MiseExec fields directly for inner subcommand validation"
)]
fn match_mise_exec(
    mise_binary: &Path,
    allowed_packages: &[String],
    subcommands: &[MiseSubcommandRule],
    canonical_prog: &Path,
    canon_base: &str,
    args: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> RuleMatch {
    if is_hard_denied_basename(canon_base) || canon_base == "node" {
        return RuleMatch::NotApplicable;
    }
    let Ok(canon_mise) = fs::canonicalize(mise_binary) else {
        return RuleMatch::NotApplicable;
    };
    if canon_mise != canonical_prog {
        return RuleMatch::NotApplicable;
    }

    let Some(first) = args.first() else {
        return RuleMatch::Rejected("mise requires `exec [pkg...] -- <subcmd>`".to_owned());
    };
    if first != "exec" {
        return RuleMatch::Rejected(format!("only `mise exec` is allowed, not `mise {first}`"));
    }

    let Some(sep_pos) = args[1..].iter().position(|arg| arg == "--") else {
        return RuleMatch::Rejected(
            "mise exec requires an explicit `--` separator before the subcommand".to_owned(),
        );
    };
    let pkg_args = &args[1..=sep_pos];
    let sub_slice = &args[sep_pos + 2..];

    for pkg in pkg_args {
        if !is_valid_pinned_mise_package(pkg) {
            return RuleMatch::Rejected(format!(
                "invalid mise exec package spec {pkg:?} (expected pinned tool@version without flags)"
            ));
        }
        if !allowed_packages.iter().any(|allowed| allowed == pkg) {
            return RuleMatch::Rejected(format!("mise package {pkg:?} is not in allowed_packages"));
        }
    }

    let Some((subcmd, subargs)) = sub_slice.split_first() else {
        return RuleMatch::Rejected("mise exec requires a subcommand after `--`".to_owned());
    };
    if subcmd.contains('/') || is_hard_denied_basename(subcmd) || subcmd == "env" {
        return RuleMatch::Rejected(format!(
            "mise exec subcommand {subcmd:?} is denied by policy"
        ));
    }

    let mut last_reason: Option<String> = None;
    for sub_rule in subcommands {
        match match_mise_subcommand(sub_rule, subcmd, subargs, policy, target_uid, host) {
            Ok(Some(validated_subargs)) => {
                let mut rebuilt = Vec::with_capacity(args.len());
                rebuilt.push("exec".to_owned());
                rebuilt.extend(pkg_args.iter().cloned());
                rebuilt.push("--".to_owned());
                rebuilt.push(subcmd.clone());
                rebuilt.extend(validated_subargs);
                return RuleMatch::Matched(PeeledMatch {
                    program: canonical_prog.to_path_buf(),
                    args: rebuilt,
                });
            }
            Ok(None) => {}
            Err(reason) => last_reason = Some(reason),
        }
    }

    RuleMatch::Rejected(
        last_reason
            .unwrap_or_else(|| format!("mise exec subcommand {subcmd:?} is not allowlisted")),
    )
}

fn match_mise_subcommand(
    rule: &MiseSubcommandRule,
    subcmd: &str,
    subargs: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<Option<Vec<String>>, String> {
    match rule {
        MiseSubcommandRule::ExactTool {
            name,
            allowed_args,
            allowed_arg_prefixes,
            forbidden_flags,
        } => {
            if subcmd != name {
                return Ok(None);
            }
            validate_args_constraints(
                subargs,
                allowed_args.as_deref(),
                allowed_arg_prefixes,
                forbidden_flags,
            )?;
            Ok(Some(subargs.to_vec()))
        }
        MiseSubcommandRule::RepoScriptTool {
            name,
            allowed_flags,
            roots,
        } => {
            if subcmd != name {
                return Ok(None);
            }
            let effective_roots = if roots.is_empty() {
                &policy.allowed_repo_roots
            } else {
                roots
            };

            let (validated_flags, idx) =
                parse_interpreter_flags(subargs, allowed_flags, &format!("mise tool {name:?}"))?;

            let Some(raw_script) = subargs.get(idx) else {
                return Err(format!(
                    "mise tool {name:?} requires a repository script path"
                ));
            };
            if raw_script == "-" || raw_script.is_empty() {
                return Err("stdin script execution ('-') is strictly forbidden".to_owned());
            }

            let canonical_script = validate_repo_script_path(
                Path::new(raw_script),
                effective_roots,
                &[],
                policy,
                target_uid,
                host,
                false,
            )?;

            let mut rebuilt = validated_flags;
            rebuilt.push(canonical_script.to_string_lossy().into_owned());
            rebuilt.extend(subargs[idx + 1..].iter().cloned());
            Ok(Some(rebuilt))
        }
        MiseSubcommandRule::McpRemote {
            name,
            allowed_hosts,
            allowed_headers,
        } => {
            if subcmd != name {
                return Ok(None);
            }
            validate_mcp_remote_args(subargs, allowed_hosts, allowed_headers)?;
            Ok(Some(subargs.to_vec()))
        }
    }
}

fn validate_mcp_remote_args(
    args: &[String],
    allowed_hosts: &[String],
    allowed_headers: &[String],
) -> Result<(), String> {
    let Some((raw_url, rest)) = args.split_first() else {
        return Err("mcp-remote requires an https:// endpoint URL".to_owned());
    };
    let host = extract_https_host(raw_url)?;
    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err(format!("mcp-remote host {host:?} is not in allowed_hosts"));
    }

    let mut idx = 0_usize;
    while idx < rest.len() {
        let token = rest[idx].as_str();
        let header_spec = if token == "--header" {
            let Some(val) = rest.get(idx + 1) else {
                return Err("mcp-remote --header requires a value".to_owned());
            };
            idx += 2;
            val.as_str()
        } else if let Some(val) = token.strip_prefix("--header=") {
            idx += 1;
            val
        } else {
            return Err(format!("mcp-remote argument {token:?} is not permitted"));
        };

        let Some((header_name, _header_val)) = header_spec.split_once(':') else {
            return Err("mcp-remote --header must be formatted as \"Name: value\"".to_owned());
        };
        let trimmed_name = header_name.trim();
        if trimmed_name.is_empty()
            || !allowed_headers
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(trimmed_name))
        {
            return Err(format!(
                "mcp-remote header {trimmed_name:?} is not in allowed_headers"
            ));
        }
    }

    Ok(())
}

fn extract_https_host(url: &str) -> Result<String, String> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("mcp-remote URL must not contain whitespace or control characters".to_owned());
    }
    let Some(after_scheme) = url.strip_prefix("https://") else {
        return Err("mcp-remote URL must use the https:// scheme".to_owned());
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err("mcp-remote URL authority is invalid or contains userinfo".to_owned());
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) => {
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return Err("mcp-remote URL contains an invalid port".to_owned());
            }
            h
        }
        None => authority,
    };
    if host.is_empty() || host.contains('[') || host.contains(']') {
        return Err("mcp-remote URL must use a valid DNS hostname".to_owned());
    }
    Ok(host.to_ascii_lowercase())
}

#[expect(
    clippy::too_many_arguments,
    reason = "matches UvRun fields directly for uv run validation"
)]
fn match_uv_run(
    uv_binary: &Path,
    roots: &[PathBuf],
    allowed_directories: &[PathBuf],
    allowed_python_names: &[String],
    allowed_python_flags: &[String],
    canonical_prog: &Path,
    canon_base: &str,
    args: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> RuleMatch {
    if is_hard_denied_basename(canon_base) || canon_base == "node" {
        return RuleMatch::NotApplicable;
    }
    let Ok(canon_uv) = fs::canonicalize(uv_binary) else {
        return RuleMatch::NotApplicable;
    };
    if canon_uv != canonical_prog {
        return RuleMatch::NotApplicable;
    }

    let Some(first) = args.first() else {
        return RuleMatch::Rejected("uv requires `run --frozen ...`".to_owned());
    };
    if first != "run" {
        return RuleMatch::Rejected(format!("only `uv run` is allowed, not `uv {first}`"));
    }

    let effective_roots = if roots.is_empty() {
        &policy.allowed_repo_roots
    } else {
        roots
    };
    let effective_dirs = if allowed_directories.is_empty() {
        effective_roots
    } else {
        allowed_directories
    };

    let (mut rebuilt, py_idx) = match parse_uv_run_options(&args[1..], effective_dirs, policy, host)
    {
        Ok(parsed) => parsed,
        Err(reason) => return RuleMatch::Rejected(reason),
    };
    let idx = 1 + py_idx;

    let Some(py_cmd) = args.get(idx) else {
        return RuleMatch::Rejected(
            "`uv run` requires a python command and script path".to_owned(),
        );
    };
    if !allowed_python_names.iter().any(|allowed| allowed == py_cmd) {
        return RuleMatch::Rejected(format!(
            "`uv run` target {py_cmd:?} is not in allowed_python_names"
        ));
    }
    rebuilt.push(py_cmd.clone());

    let (py_flags, rel_script_idx) =
        match parse_interpreter_flags(&args[idx + 1..], allowed_python_flags, "`uv run python`") {
            Ok(parsed) => parsed,
            Err(reason) => return RuleMatch::Rejected(reason),
        };
    rebuilt.extend(py_flags);

    let script_idx = idx + 1 + rel_script_idx;
    let Some(raw_script) = args.get(script_idx) else {
        return RuleMatch::Rejected(
            "`uv run python` requires a repository script path (interactive mode is forbidden)"
                .to_owned(),
        );
    };
    if raw_script == "-" || raw_script.is_empty() {
        return RuleMatch::Rejected(
            "stdin script execution ('-') is strictly forbidden".to_owned(),
        );
    }

    let canonical_script = match validate_repo_script_path(
        Path::new(raw_script),
        effective_roots,
        &[],
        policy,
        target_uid,
        host,
        false,
    ) {
        Ok(path) => path,
        Err(reason) => return RuleMatch::Rejected(reason),
    };

    rebuilt.push(canonical_script.to_string_lossy().into_owned());
    rebuilt.extend(args[script_idx + 1..].iter().cloned());

    RuleMatch::Matched(PeeledMatch {
        program: canonical_prog.to_path_buf(),
        args: rebuilt,
    })
}

fn parse_interpreter_flags(
    args: &[String],
    allowed_flags: &[String],
    label: &str,
) -> Result<(Vec<String>, usize), String> {
    let mut validated_flags = Vec::new();
    let mut idx = 0_usize;
    while idx < args.len() {
        let token = args[idx].as_str();
        if token == "--" {
            idx += 1;
            break;
        }
        if token == "-" {
            return Err(format!(
                "stdin script execution ('-') is strictly forbidden on {label}"
            ));
        }
        if token.starts_with('-') {
            if is_forbidden_interpreter_flag(token) {
                return Err(format!("flag {token:?} is strictly forbidden on {label}"));
            }
            if !allowed_flags.iter().any(|allowed| allowed == token) {
                return Err(format!("flag {token:?} is not allowlisted for {label}"));
            }
            validated_flags.push(token.to_owned());
            idx += 1;
        } else {
            break;
        }
    }
    Ok((validated_flags, idx))
}

fn parse_uv_run_options(
    args: &[String],
    effective_dirs: &[PathBuf],
    policy: &PolicyConfig,
    host: &dyn BrokerHost,
) -> Result<(Vec<String>, usize), String> {
    let mut rebuilt = vec!["run".to_owned()];
    let mut saw_frozen = false;
    let mut saw_directory = false;
    let mut idx = 0_usize;

    while idx < args.len() {
        let token = args[idx].as_str();
        if token == "--frozen" {
            saw_frozen = true;
            rebuilt.push(token.to_owned());
            idx += 1;
        } else if matches!(token, "--no-sync" | "--offline" | "--quiet" | "-q") {
            rebuilt.push(token.to_owned());
            idx += 1;
        } else if token == "--directory" {
            let Some(raw_dir) = args.get(idx + 1) else {
                return Err("uv run --directory requires a path".to_owned());
            };
            let canon_dir =
                validate_allowed_directory(Path::new(raw_dir), effective_dirs, policy, host)?;
            saw_directory = true;
            rebuilt.push("--directory".to_owned());
            rebuilt.push(canon_dir.to_string_lossy().into_owned());
            idx += 2;
        } else if let Some(raw_dir) = token.strip_prefix("--directory=") {
            let canon_dir =
                validate_allowed_directory(Path::new(raw_dir), effective_dirs, policy, host)?;
            saw_directory = true;
            rebuilt.push("--directory".to_owned());
            rebuilt.push(canon_dir.to_string_lossy().into_owned());
            idx += 1;
        } else if token == "--" {
            idx += 1;
            break;
        } else if token.starts_with('-') {
            return Err(format!("flag {token:?} is not permitted on `uv run`"));
        } else {
            break;
        }
    }

    if !saw_frozen {
        return Err("`uv run` requires `--frozen`".to_owned());
    }

    // When `--directory` was omitted, validate `host.current_dir()` against
    // `effective_dirs` and inject `--directory <canon_cwd>` explicitly so `uv`
    // can never load an untrusted `pyproject.toml`/`.venv` from an attacker CWD.
    if !saw_directory {
        let cwd = host
            .current_dir()
            .map_err(|err| format!("could not resolve working directory for `uv run`: {err}"))?;
        let canon_cwd = validate_allowed_directory(&cwd, effective_dirs, policy, host)?;
        rebuilt.push("--directory".to_owned());
        rebuilt.push(canon_cwd.to_string_lossy().into_owned());
    }
    if idx > 0 && args.get(idx - 1).is_some_and(|tok| tok == "--") {
        rebuilt.push("--".to_owned());
    }
    Ok((rebuilt, idx))
}

fn validate_args_constraints(
    args: &[String],
    allowed_args: Option<&[String]>,
    allowed_arg_prefixes: &[String],
    forbidden_flags: &[String],
) -> Result<(), String> {
    let has_allowlist = allowed_args.is_some() || !allowed_arg_prefixes.is_empty();
    let mut after_double_dash = false;
    for arg in args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            if has_allowlist {
                let ok_exact = allowed_args.is_some_and(|list| list.iter().any(|a| a == "--"));
                let ok_prefix = allowed_arg_prefixes.iter().any(|p| "--".starts_with(p));
                if !ok_exact && !ok_prefix {
                    return Err("argument \"--\" is not in allowed_args".to_owned());
                }
            }
            continue;
        }
        if !after_double_dash && matches_forbidden_flag(arg, forbidden_flags) {
            return Err(format!("flag {arg:?} is forbidden by broker policy"));
        }

        if has_allowlist {
            let ok_exact = allowed_args.is_some_and(|list| list.iter().any(|a| a == arg));
            let ok_prefix = allowed_arg_prefixes
                .iter()
                .any(|prefix| arg.starts_with(prefix));
            if !ok_exact && !ok_prefix {
                return Err(format!("argument {arg:?} is not in allowed_args"));
            }
        }
    }
    Ok(())
}

fn matches_forbidden_flag(arg: &str, forbidden_flags: &[String]) -> bool {
    for flag in forbidden_flags {
        if arg == flag || arg.starts_with(&format!("{flag}=")) {
            return true;
        }
        // Handle single-character short flags like `-f` appearing as `-fVALUE` or
        // combined short clusters like `-ef`.
        if let Some(short) = flag.strip_prefix('-')
            && !short.starts_with('-')
            && short.chars().count() == 1
            && let Some(target_ch) = short.chars().next()
            && let Some(arg_short) = arg.strip_prefix('-')
            && !arg_short.starts_with('-')
            && !arg_short.is_empty()
        {
            let before_eq = arg_short.split('=').next().unwrap_or(arg_short);
            if before_eq.chars().any(|ch| ch == target_ch) {
                return true;
            }
        }
    }
    false
}

fn resolve_executable_path(raw_program: &str, host: &dyn BrokerHost) -> Result<PathBuf, SealError> {
    let candidate = Path::new(raw_program);
    if raw_program.contains('/') {
        if candidate.is_absolute() {
            return Ok(candidate.to_path_buf());
        }
        let cwd = host.current_dir()?;
        return Ok(cwd.join(candidate));
    }

    for dir in SAFE_COMMAND_SEARCH_DIRS {
        let joined = Path::new(dir).join(raw_program);
        if joined.exists() {
            return Ok(joined);
        }
    }

    Err(denied(format!(
        "executable {raw_program:?} not found in standard safe PATH"
    )))
}

fn validate_safe_executable(
    path: &Path,
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
) -> Result<PathBuf, SealError> {
    let canonical = fs::canonicalize(path).map_err(|err| {
        denied(format!(
            "cannot resolve executable {}: {err}",
            path.display()
        ))
    })?;

    reject_if_in_temp(&canonical, policy)?;

    let info = host.lstat_security(&canonical).map_err(|err| match err {
        SealError::BrokerUnsupportedPlatform => SealError::BrokerUnsupportedPlatform,
        other => denied(format!(
            "cannot inspect executable {}: {other}",
            canonical.display()
        )),
    })?;

    if !info.is_file {
        return Err(denied(format!(
            "executable {} is not a regular file",
            canonical.display()
        )));
    }
    if info.uid != host.root_uid() && info.uid != target_uid {
        return Err(denied(format!(
            "executable {} has untrusted owner uid {}",
            canonical.display(),
            info.uid
        )));
    }
    if info.is_group_or_world_writable() {
        return Err(denied(format!(
            "executable {} must not be group- or world-writable (mode {:04o})",
            canonical.display(),
            info.mode & 0o777
        )));
    }
    if !info.is_executable() {
        return Err(denied(format!(
            "executable {} is not executable",
            canonical.display()
        )));
    }
    let parent = canonical.parent().ok_or_else(|| {
        denied(format!(
            "executable {} has no parent directory",
            canonical.display()
        ))
    })?;
    let parent_info = host.lstat_security(parent).map_err(|err| {
        denied(format!(
            "cannot inspect executable parent directory {}: {err}",
            parent.display()
        ))
    })?;
    if parent_info.is_group_or_world_writable() {
        return Err(denied(format!(
            "executable parent directory {} must not be group- or world-writable (mode {:04o})",
            parent.display(),
            parent_info.mode & 0o777
        )));
    }
    if info.uid == host.root_uid() {
        host.verify_root_ancestors(&canonical, "executable")
            .map_err(denied)?;
    }
    Ok(canonical)
}

fn validate_allowed_directory(
    raw_dir: &Path,
    allowed_dirs: &[PathBuf],
    policy: &PolicyConfig,
    host: &dyn BrokerHost,
) -> Result<PathBuf, String> {
    let abs_dir = if raw_dir.is_absolute() {
        raw_dir.to_path_buf()
    } else {
        host.current_dir()
            .map_err(|err| format!("cannot resolve working directory: {err}"))?
            .join(raw_dir)
    };
    let canonical = fs::canonicalize(&abs_dir)
        .map_err(|err| format!("cannot resolve directory {}: {err}", raw_dir.display()))?;
    if !canonical.is_dir() {
        return Err(format!("{} is not a directory", canonical.display()));
    }
    if is_in_temp_prefix(&canonical, policy) {
        return Err(format!(
            "directory {} resides in a forbidden temporary directory",
            canonical.display()
        ));
    }
    let matched_root = find_matching_root(&canonical, allowed_dirs, true).ok_or_else(|| {
        format!(
            "directory {} is outside allowlisted roots",
            canonical.display()
        )
    })?;
    ensure_no_intra_root_symlink(&abs_dir, &matched_root, &canonical, host)?;
    Ok(canonical)
}

/// Validates a repository script path:
/// - Rejects symlinks (both leaf and any component inside the approved root).
/// - Requires regular file inside one of `roots` (and optional `allowed_script_prefixes`).
/// - Rejects temporary directories (`policy.forbidden_temp_prefixes`).
/// - Verifies owned by `root` or `target_uid` and NOT group- or world-writable.
fn validate_repo_script_path(
    raw_script: &Path,
    roots: &[PathBuf],
    allowed_script_prefixes: &[String],
    policy: &PolicyConfig,
    target_uid: u32,
    host: &dyn BrokerHost,
    require_executable: bool,
) -> Result<PathBuf, String> {
    let abs_script = if raw_script.is_absolute() {
        raw_script.to_path_buf()
    } else {
        let cwd = host
            .current_dir()
            .map_err(|err| format!("cannot resolve working directory: {err}"))?;
        cwd.join(raw_script)
    };

    // First check leaf lstat immediately to reject a direct symlink.
    let leaf_info = host
        .lstat_security(&abs_script)
        .map_err(|err| format!("script {} is unavailable: {err}", raw_script.display()))?;
    if leaf_info.is_symlink {
        return Err(format!(
            "symlinks are disallowed for repository scripts: {}",
            raw_script.display()
        ));
    }
    if !leaf_info.is_file {
        return Err(format!(
            "repository script must be a regular file: {}",
            raw_script.display()
        ));
    }

    let canonical_script = fs::canonicalize(&abs_script)
        .map_err(|err| format!("cannot canonicalize script {}: {err}", raw_script.display()))?;

    if is_in_temp_prefix(&canonical_script, policy) {
        return Err(format!(
            "repository script {} resides in a forbidden temporary directory",
            canonical_script.display()
        ));
    }

    let matched_root = find_matching_root(&canonical_script, roots, false).ok_or_else(|| {
        format!(
            "repository script {} is outside allowlisted roots",
            canonical_script.display()
        )
    })?;

    // Walk every component beneath the canonical root on the caller's path to
    // ensure no intermediate directory symlink or `..` traversal occurred.
    ensure_no_intra_root_symlink(&abs_script, &matched_root, &canonical_script, host)?;

    let rel_str = canonical_script
        .strip_prefix(&matched_root)
        .ok()
        .map(|rel| {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default();

    if !allowed_script_prefixes.is_empty()
        && !allowed_script_prefixes
            .iter()
            .any(|prefix| rel_str.starts_with(prefix))
    {
        return Err(format!(
            "repository script {rel_str:?} does not match allowed_script_prefixes"
        ));
    }

    let canon_info = host.lstat_security(&canonical_script).map_err(|err| {
        format!(
            "cannot inspect script {}: {err}",
            canonical_script.display()
        )
    })?;
    if canon_info.is_symlink || !canon_info.is_file {
        return Err(format!(
            "repository script must be a regular non-symlink file: {}",
            canonical_script.display()
        ));
    }
    if canon_info.uid != host.root_uid() && canon_info.uid != target_uid {
        return Err(format!(
            "repository script {} has untrusted owner uid {}",
            canonical_script.display(),
            canon_info.uid
        ));
    }
    if canon_info.is_group_or_world_writable() {
        return Err(format!(
            "repository script {} must not be group- or world-writable (mode {:04o})",
            canonical_script.display(),
            canon_info.mode & 0o777
        ));
    }
    if require_executable && !canon_info.is_executable() {
        return Err(format!(
            "direct repository script {} is not executable",
            canonical_script.display()
        ));
    }

    Ok(canonical_script)
}

/// Ensures no path component beneath `canon_root` in `abs_path` is a symlink
/// or `..` traversal, and verifies the walked path equals `expected_canon`.
pub(crate) fn ensure_no_intra_root_symlink(
    abs_path: &Path,
    canon_root: &Path,
    expected_canon: &Path,
    host: &dyn BrokerHost,
) -> Result<(), String> {
    // Reject any `..` component in the raw input before lexical normalization
    // so `link/../target` can never hide a symlink traversal.
    if abs_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "path {} contains disallowed parent traversal ('..')",
            abs_path.display()
        ));
    }

    let ancestors: Vec<&Path> = abs_path.ancestors().collect();
    let mut matched_prefix: Option<&Path> = None;

    for ancestor in ancestors.into_iter().rev() {
        match fs::canonicalize(ancestor) {
            Ok(canon) if canon == canon_root => {
                matched_prefix = Some(ancestor);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Ok(_) | Err(_) => {}
        }
    }

    let Some(prefix) = matched_prefix else {
        return Err(format!(
            "path {} traversed a symlink outside root {}",
            abs_path.display(),
            canon_root.display()
        ));
    };

    let rel = abs_path.strip_prefix(prefix).map_err(|err| {
        format!(
            "path {} escaped root {} ({err})",
            abs_path.display(),
            canon_root.display()
        )
    })?;

    let mut cursor = canon_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cursor.push(part);
                let info = host
                    .lstat_security(&cursor)
                    .map_err(|err| format!("cannot inspect {}: {err}", cursor.display()))?;
                if info.is_symlink {
                    return Err(format!("symlinks are disallowed: {}", cursor.display()));
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(format!(
                    "path {} contains disallowed traversal components",
                    abs_path.display()
                ));
            }
        }
    }
    if cursor != expected_canon {
        return Err(format!(
            "path {} resolved inconsistently ({} != {})",
            abs_path.display(),
            cursor.display(),
            expected_canon.display()
        ));
    }
    Ok(())
}

pub(crate) fn find_matching_root(
    canonical_target: &Path,
    roots: &[PathBuf],
    allow_equal: bool,
) -> Option<PathBuf> {
    for root in roots {
        let Ok(canon_root) = fs::canonicalize(root) else {
            continue;
        };
        if canonical_target.starts_with(&canon_root)
            && (allow_equal || canonical_target != canon_root)
        {
            return Some(canon_root);
        }
    }
    None
}

fn path_in_any_root(canonical_target: &Path, roots: &[PathBuf], allow_equal: bool) -> bool {
    find_matching_root(canonical_target, roots, allow_equal).is_some()
}

pub(crate) fn reject_if_in_temp(canonical: &Path, policy: &PolicyConfig) -> Result<(), SealError> {
    if is_in_temp_prefix(canonical, policy) {
        return Err(denied(format!(
            "path {} resides in a forbidden temporary directory",
            canonical.display()
        )));
    }
    Ok(())
}

fn is_in_temp_prefix(canonical: &Path, policy: &PolicyConfig) -> bool {
    for prefix in &policy.forbidden_temp_prefixes {
        if canonical.starts_with(prefix) {
            return true;
        }
        if let Ok(canon_prefix) = fs::canonicalize(prefix)
            && canonical.starts_with(&canon_prefix)
        {
            return true;
        }
    }
    false
}

fn denied(reason: impl Into<String>) -> SealError {
    SealError::BrokerDenied {
        reason: reason.into(),
    }
}
