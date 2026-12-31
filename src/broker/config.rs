//! Strongly-typed TOML configuration schema and security validation for
//! `seal broker` (`/etc/seal/broker.toml`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::Deserialize;

use crate::error::SealError;
use crate::model::{
    BundleFormat, OpReference, ProfileName, SESSION_EXACT_NAMES, SESSION_PREFIXES, SecretName,
    is_reserved_env_name, is_session_env_name,
};

use super::privilege::{BrokerHost, FileSecurityInfo};

/// Supported `schema_version` for `/etc/seal/broker.toml`.
pub const BROKER_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted `/usr/bin/env` peeling depth to keep recursion strictly bounded.
pub const MAX_ALLOWED_ENV_PEEL_DEPTH: usize = 8;

/// Default `/usr/bin/env` peeling depth.
pub const DEFAULT_ENV_PEEL_DEPTH: usize = 2;

/// Default forbidden temporary directory prefixes for executables and scripts.
pub const DEFAULT_FORBIDDEN_TEMP_PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

/// Default safe environment variable names allowed through `/usr/bin/env`.
pub const DEFAULT_SAFE_ENV_PASSTHROUGH_EXACT: &[&str] = &["TF_IN_AUTOMATION", "NO_COLOR", "CI"];

/// Default safe environment variable prefixes allowed through `/usr/bin/env`.
///
/// Intentionally excludes `TF_CLI_ARGS_` (which can inject `-plugin-dir` or
/// `-out` flags bypassing `ExactBinary` constraints).
pub const DEFAULT_SAFE_ENV_PASSTHROUGH_PREFIXES: &[&str] = &["TF_VAR_"];

/// Defense-in-depth hard-denied command basenames.
///
/// Note: `node` is denied everywhere except when explicitly allowlisted as a
/// `repo_script` interpreter or `mise_exec` `repo_script_tool` running a
/// validated repository script. `env` is only permitted as a bounded prefix
/// peeled to an allowlisted non-denied target command.
pub const HARD_DENIED_BASENAMES: &[&str] = &[
    "printenv", "dash", "zsh", "fish", "csh", "tcsh", "ksh", "ash", "cat", "head", "tail", "jq",
    "awk", "gawk", "mawk", "sed", "grep", "egrep", "fgrep", "rg", "base64", "base32", "strings",
    "xxd", "od", "hexdump", "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
    "rsync", "tee", "dd", "cp", "mv", "ln", "chmod", "chown", "perl", "php", "lua",
];

/// Additional dangerous environment prefixes rejected by the broker in both
/// decrypted bundles and `/usr/bin/env` passthrough.
pub const BROKER_EXTRA_DANGEROUS_PREFIXES: &[&str] = &[
    "PYTHON", "RUBY", "PERL5", "PERL", "SUDO_", "JUST_", "UV_", "MISE_", "TF_CLI_", "ANSIBLE_",
    "GIT_", "NODE_", "BUN_", "DENO_", "CARGO_", "RUSTC_",
];

/// Additional exact environment variable names rejected by the broker (matched
/// case-insensitively for proxy variables and exact for loader/shell/TLS overrides).
pub const BROKER_EXTRA_DANGEROUS_EXACT: &[&str] = &[
    "GCONV_PATH",
    "HOSTALIASES",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "VIRTUAL_ENV",
    "PROMPT_COMMAND",
    "CDPATH",
    "GLOBIGNORE",
    "PERLLIB",
    "TMPDIR",
    "SSH_AUTH_SOCK",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Long flags strictly forbidden on script interpreters and `uv run python`.
const FORBIDDEN_INTERPRETER_LONG_FLAGS: &[&str] = &[
    "--eval",
    "--print",
    "--command",
    "--interactive",
    "--require",
    "--import",
    "--loader",
    "--module",
];

/// Single-character short flags strictly forbidden on script interpreters and
/// `uv run python` (covers `-c`, `-e`, `-E`, `-r`, `-m`, `-i`, `-s`, `-p`).
const FORBIDDEN_INTERPRETER_SHORT_CHARS: &[char] = &['c', 'e', 'E', 'r', 'm', 'i', 's', 'p'];

/// Validated broker configuration parsed from `/etc/seal/broker.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    /// Configuration schema version (must be [`BROKER_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Host runtime, binary paths, key sources, and privilege settings.
    pub runtime: RuntimeConfig,
    /// Global command policy defaults and safety boundaries.
    pub policy: PolicyConfig,
    /// Declared named secret profiles keyed by validated profile name.
    pub profiles: BTreeMap<String, ProfileConfig>,
    /// Optional repository-bundle `exec` mode configuration.
    pub bundles: BundlesConfig,
}

/// Host runtime settings in `[runtime]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Default unprivileged user dropped to before `execve` (never `root`).
    pub target_user: String,
    /// Expected home directory of `target_user`.
    pub target_home: PathBuf,
    /// Absolute path to the `sops` executable.
    pub sops_binary: PathBuf,
    /// Optional absolute path to the 1Password `op` executable.
    pub op_binary: Option<PathBuf>,
    /// Optional absolute path to a root-only `0400` 1Password Service Account token file.
    pub op_token_file: Option<PathBuf>,
    /// Optional default 1Password `op://` reference for the `age` private key.
    pub op_ref: Option<OpReference>,
    /// Optional default host `age` private key file path.
    pub host_key_file: Option<PathBuf>,
    /// Whether to set Linux `PR_SET_NO_NEW_PRIVS=1` before `execve` (defaults to `true`).
    pub no_new_privs: bool,
    /// Optional child `PATH` override (defaults to a clean standard path).
    pub default_path: Option<String>,
    /// Optional child `SHELL` override (defaults to `/bin/sh`).
    pub default_shell: Option<PathBuf>,
}

/// Global command policy settings in `[policy]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Maximum nested `/usr/bin/env` wrappers to peel (defaults to `2`).
    pub max_env_peel_depth: usize,
    /// Exact environment variable names allowed through `/usr/bin/env`.
    pub safe_env_passthrough_exact: Vec<String>,
    /// Environment variable prefixes allowed through `/usr/bin/env`.
    pub safe_env_passthrough_prefixes: Vec<String>,
    /// Temporary directory prefixes from which binaries and scripts are always rejected.
    pub forbidden_temp_prefixes: Vec<PathBuf>,
    /// Additional command basenames denied on top of [`HARD_DENIED_BASENAMES`].
    pub extra_denied_basenames: Vec<String>,
    /// Global default allowed repository roots for script rules.
    pub allowed_repo_roots: Vec<PathBuf>,
}

/// Configuration for a single named broker profile under `[profiles.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileConfig {
    /// Absolute path to the encrypted `.sops.{json,yaml,yml}` bundle.
    pub bundle: PathBuf,
    /// Optional tenant/company boundary (mixed companies are rejected).
    pub company: Option<String>,
    /// Optional per-profile `target_user` override (defaults to `runtime.target_user`).
    pub target_user: Option<String>,
    /// Optional list of callers authorized to run this profile
    /// (defaults to `[runtime.target_user, "root"]`).
    pub allowed_callers: Option<Vec<String>>,
    /// Optional allowlist of secret key names this profile may expose.
    pub allowed_keys: Option<Vec<SecretName>>,
    /// Optional per-profile `age` private key file override.
    pub host_key_file: Option<PathBuf>,
    /// Optional per-profile 1Password `op://` reference override.
    pub op_ref: Option<OpReference>,
    /// Non-empty declarative command allowlist for this profile.
    pub allowed_commands: Vec<CommandRule>,
}

/// Configuration for direct bundle execution (`seal broker exec`) and optional
/// brokered writes (`seal broker set|unset|deliver`) under `[bundles]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlesConfig {
    /// Whether `seal broker exec` is enabled (defaults to `false`, fail-closed).
    pub enabled: bool,
    /// Whether `seal broker set`, `unset`, and `deliver` are enabled
    /// (defaults to `false`, opt-in for controller hosts only).
    pub allow_write: bool,
    /// Canonicalizable root directories containing permitted SOPS bundles.
    pub allowed_roots: Vec<PathBuf>,
    /// Optional regex patterns denying specific bundle paths as defense-in-depth.
    ///
    /// Note: SOPS MAC does not bind file paths, so cryptographic key separation
    /// (encrypting Tier-0 bundles to a separate `age` key not configured under
    /// `[bundles]`) is the primary enforcement boundary.
    pub denied_path_patterns: Vec<String>,
    /// Optional list of callers authorized for `seal broker exec`
    /// (defaults to `[runtime.target_user, "root"]`).
    pub allowed_callers: Option<Vec<String>>,
    /// Optional `age` private key file override for `exec` mode.
    pub host_key_file: Option<PathBuf>,
    /// Optional 1Password `op://` reference override for `exec` mode.
    pub op_ref: Option<OpReference>,
    /// Declarative command allowlist for `seal broker exec`.
    pub allowed_commands: Vec<CommandRule>,
}

/// Declarative, strongly-typed command allowlist rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandRule {
    /// Allows an exact canonicalized binary path with constrained flags/args.
    ExactBinary {
        /// Absolute path to the permitted executable.
        path: PathBuf,
        /// Optional exact argument allowlist. When `Some` (or when
        /// `allowed_arg_prefixes` is non-empty), every argument must match
        /// either `allowed_args` or `allowed_arg_prefixes`.
        #[serde(default)]
        allowed_args: Option<Vec<String>>,
        /// Optional permitted argument prefixes (e.g. `"127.0.0.1:"`).
        #[serde(default)]
        allowed_arg_prefixes: Vec<String>,
        /// Flags strictly forbidden before `--` (e.g. `"-f"`, `"--justfile"`, `"--evaluate"`).
        #[serde(default)]
        forbidden_flags: Vec<String>,
        /// Optional directories that the current working directory must reside inside.
        #[serde(default)]
        require_cwd_in_roots: Vec<PathBuf>,
    },

    /// Allows running a regular non-symlink script under approved repository roots,
    /// either via an allowlisted interpreter or directly as an executable script.
    RepoScript {
        /// Allowlisted interpreters and their permitted safe flags.
        #[serde(default)]
        interpreters: Vec<InterpreterSpec>,
        /// Whether direct execution of an executable script under `roots` is allowed.
        #[serde(default)]
        allow_direct: bool,
        /// Approved repository roots (falls back to `policy.allowed_repo_roots` if empty).
        #[serde(default)]
        roots: Vec<PathBuf>,
        /// Optional root-relative script path prefixes (e.g. `"scripts/"`).
        #[serde(default)]
        allowed_script_prefixes: Vec<String>,
    },

    /// Allows `mise exec [pinned_pkg...] -- <subcmd>` where `<subcmd>` must match
    /// one of the structured [`MiseSubcommandRule`] entries (never arbitrary commands).
    MiseExec {
        /// Absolute path to the `mise` binary.
        mise_binary: PathBuf,
        /// Optional allowlist of pinned `tool@version` package specs before `--`.
        #[serde(default)]
        allowed_packages: Vec<String>,
        /// Non-empty list of permitted inner subcommands after `--`.
        subcommands: Vec<MiseSubcommandRule>,
    },

    /// Allows `uv run --frozen [--directory <allowed-root>] python <repo_script>`,
    /// strictly forbidding `-c`, `-m`, `-`, and ad-hoc dependency flags.
    UvRun {
        /// Absolute path to the `uv` binary.
        uv_binary: PathBuf,
        /// Approved repository roots for the Python script (falls back to
        /// `policy.allowed_repo_roots` if empty).
        #[serde(default)]
        roots: Vec<PathBuf>,
        /// Optional directories allowed for `--directory` (defaults to effective `roots`).
        #[serde(default)]
        allowed_directories: Vec<PathBuf>,
        /// Allowed Python command names (defaults to `["python", "python3"]`).
        #[serde(default = "default_uv_python_names")]
        allowed_python_names: Vec<String>,
        /// Optional safe Python flags before the script path (e.g. `["-I", "-u"]`).
        #[serde(default)]
        allowed_python_flags: Vec<String>,
    },
}

/// Allowlisted script interpreter specification inside [`CommandRule::RepoScript`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterSpec {
    /// Absolute path to the interpreter binary (e.g. `/usr/bin/python3`).
    pub path: PathBuf,
    /// Optional safe flags allowed before the script path (e.g. `["-I", "-u"]`).
    #[serde(default)]
    pub allowed_flags: Vec<String>,
}

/// Permitted inner command executed via `mise exec [pkgs...] -- <subcmd>`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MiseSubcommandRule {
    /// Allows a specific mise-managed tool (e.g. `wrangler`) with constrained args/flags.
    ExactTool {
        /// Exact tool name after `--` (must not contain `/`).
        name: String,
        /// Optional exact argument allowlist.
        #[serde(default)]
        allowed_args: Option<Vec<String>>,
        /// Optional permitted argument prefixes.
        #[serde(default)]
        allowed_arg_prefixes: Vec<String>,
        /// Forbidden flags before `--`.
        #[serde(default)]
        forbidden_flags: Vec<String>,
    },

    /// Allows a mise-managed script runtime (e.g. `bun`) executing a validated repo script.
    RepoScriptTool {
        /// Exact runtime name after `--` (must not contain `/`).
        name: String,
        /// Optional safe flags allowed before the script path.
        #[serde(default)]
        allowed_flags: Vec<String>,
        /// Approved repository roots (falls back to `policy.allowed_repo_roots` if empty).
        #[serde(default)]
        roots: Vec<PathBuf>,
    },

    /// Allows `mcp-remote https://<allowed-host>/...` with allowlisted `--header` names.
    McpRemote {
        /// Tool name (defaults to `"mcp-remote"`).
        #[serde(default = "default_mcp_remote_name")]
        name: String,
        /// Non-empty list of permitted lowercase HTTPS hostnames.
        allowed_hosts: Vec<String>,
        /// Permitted HTTP header names for `--header <Name: ...>`.
        #[serde(default)]
        allowed_headers: Vec<String>,
    },
}

/// Resolved decryption key source for a profile or `bundles` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerKeySource {
    /// Host `age` private key file path.
    HostKeyFile(PathBuf),
    /// 1Password CLI + Service Account token file + `op://` reference.
    OnePassword {
        /// Absolute path to the `op` binary.
        op_binary: PathBuf,
        /// Absolute path to the root-only `op` Service Account token file.
        op_token_file: PathBuf,
        /// Validated `op://` secret reference for the `age` private key.
        op_ref: OpReference,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBrokerConfig {
    schema_version: u32,
    runtime: RawRuntimeConfig,
    #[serde(default)]
    policy: RawPolicyConfig,
    #[serde(default)]
    profiles: BTreeMap<String, RawProfileConfig>,
    #[serde(default)]
    bundles: RawBundlesConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuntimeConfig {
    target_user: String,
    target_home: PathBuf,
    sops_binary: PathBuf,
    #[serde(default)]
    op_binary: Option<PathBuf>,
    #[serde(default)]
    op_token_file: Option<PathBuf>,
    #[serde(default)]
    op_ref: Option<String>,
    #[serde(default)]
    host_key_file: Option<PathBuf>,
    #[serde(default = "default_true")]
    no_new_privs: bool,
    #[serde(default)]
    default_path: Option<String>,
    #[serde(default)]
    default_shell: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyConfig {
    #[serde(default = "default_env_peel_depth")]
    max_env_peel_depth: usize,
    #[serde(default = "default_safe_env_exact")]
    safe_env_passthrough_exact: Vec<String>,
    #[serde(default = "default_safe_env_prefixes")]
    safe_env_passthrough_prefixes: Vec<String>,
    #[serde(default = "default_forbidden_temp_prefixes")]
    forbidden_temp_prefixes: Vec<PathBuf>,
    #[serde(default)]
    extra_denied_basenames: Vec<String>,
    #[serde(default)]
    allowed_repo_roots: Vec<PathBuf>,
}

impl Default for RawPolicyConfig {
    fn default() -> Self {
        Self {
            max_env_peel_depth: default_env_peel_depth(),
            safe_env_passthrough_exact: default_safe_env_exact(),
            safe_env_passthrough_prefixes: default_safe_env_prefixes(),
            forbidden_temp_prefixes: default_forbidden_temp_prefixes(),
            extra_denied_basenames: Vec::new(),
            allowed_repo_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfileConfig {
    bundle: PathBuf,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    target_user: Option<String>,
    #[serde(default)]
    allowed_callers: Option<Vec<String>>,
    #[serde(default)]
    allowed_keys: Option<Vec<String>>,
    #[serde(default)]
    host_key_file: Option<PathBuf>,
    #[serde(default)]
    op_ref: Option<String>,
    #[serde(default)]
    allowed_commands: Vec<CommandRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBundlesConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    allow_write: bool,
    #[serde(default)]
    allowed_roots: Vec<PathBuf>,
    #[serde(default)]
    denied_path_patterns: Vec<String>,
    #[serde(default)]
    allowed_callers: Option<Vec<String>>,
    #[serde(default)]
    host_key_file: Option<PathBuf>,
    #[serde(default)]
    op_ref: Option<String>,
    #[serde(default)]
    allowed_commands: Vec<CommandRule>,
}

const fn default_true() -> bool {
    true
}

const fn default_env_peel_depth() -> usize {
    DEFAULT_ENV_PEEL_DEPTH
}

fn default_safe_env_exact() -> Vec<String> {
    DEFAULT_SAFE_ENV_PASSTHROUGH_EXACT
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_safe_env_prefixes() -> Vec<String> {
    DEFAULT_SAFE_ENV_PASSTHROUGH_PREFIXES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_forbidden_temp_prefixes() -> Vec<PathBuf> {
    DEFAULT_FORBIDDEN_TEMP_PREFIXES
        .iter()
        .map(PathBuf::from)
        .collect()
}

fn default_uv_python_names() -> Vec<String> {
    vec!["python".to_owned(), "python3".to_owned()]
}

fn default_mcp_remote_name() -> String {
    "mcp-remote".to_owned()
}

impl BrokerConfig {
    /// Verifies config file permissions/ownership via `host`, reads, parses,
    /// and validates a broker TOML file without decrypting any secrets.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerConfig`], [`SealError::Io`], or
    /// [`SealError::BrokerUnsupportedPlatform`].
    pub fn load(path: &Path, host: &dyn BrokerHost) -> Result<Self, SealError> {
        verify_root_config_file(path, host)?;
        let content = fs::read_to_string(path).map_err(|source| SealError::Io {
            context: format!("reading broker config {}", path.display()),
            source,
        })?;
        Self::parse(&content, path)
    }

    /// Parses and validates broker TOML text against schema v1 invariants.
    ///
    /// Parse errors report only structural line/column information and never
    /// echo raw file lines.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerConfig`] when syntax or schema validation fails.
    pub fn parse(content: &str, source_path: &Path) -> Result<Self, SealError> {
        let raw: RawBrokerConfig = toml::from_str(content).map_err(|err| {
            let reason = match err.span() {
                Some(span) => {
                    let (line, col) = line_col_from_offset(content, span.start);
                    format!(
                        "invalid TOML (line {line}, column {col}): {}",
                        err.message()
                    )
                }
                None => format!("invalid TOML: {}", err.message()),
            };
            SealError::BrokerConfig {
                path: source_path.to_path_buf(),
                reason,
            }
        })?;

        if raw.schema_version != BROKER_SCHEMA_VERSION {
            return Err(config_err(
                source_path,
                format!(
                    "unsupported schema_version {} (expected {BROKER_SCHEMA_VERSION})",
                    raw.schema_version
                ),
            ));
        }

        let runtime = validate_runtime(raw.runtime, source_path)?;
        let policy = validate_policy(raw.policy, source_path)?;

        let mut profiles = BTreeMap::new();
        for (name, raw_profile) in raw.profiles {
            ProfileName::parse(&name).map_err(|err| config_err(source_path, err.to_string()))?;
            let validated = validate_profile(&name, raw_profile, &policy, source_path)?;
            profiles.insert(name, validated);
        }

        let bundles = validate_bundles(raw.bundles, &policy, source_path)?;

        Ok(Self {
            schema_version: raw.schema_version,
            runtime,
            policy,
            profiles,
            bundles,
        })
    }

    /// Resolves the effective decryption key source for a profile.
    ///
    /// Profile-level `host_key_file` or `op_ref` takes precedence over `[runtime]`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerConfig`] if no complete key source is configured.
    pub fn resolve_profile_key_source(
        &self,
        profile_name: &str,
        profile: &ProfileConfig,
        config_path: &Path,
    ) -> Result<BrokerKeySource, SealError> {
        resolve_key_source(
            profile.host_key_file.as_deref(),
            profile.op_ref.as_ref(),
            &self.runtime,
            config_path,
            &format!("profile {profile_name:?}"),
        )
    }

    /// Resolves the effective decryption key source for `[bundles]` (`seal broker exec`).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerConfig`] if no complete key source is configured.
    pub fn resolve_bundles_key_source(
        &self,
        config_path: &Path,
    ) -> Result<BrokerKeySource, SealError> {
        resolve_key_source(
            self.bundles.host_key_file.as_deref(),
            self.bundles.op_ref.as_ref(),
            &self.runtime,
            config_path,
            "[bundles]",
        )
    }

    /// Returns the effective target username for a profile (falling back to
    /// `runtime.target_user`).
    #[must_use]
    pub fn effective_profile_target_user<'a>(&'a self, profile: &'a ProfileConfig) -> &'a str {
        profile
            .target_user
            .as_deref()
            .unwrap_or(self.runtime.target_user.as_str())
    }
}

/// Verifies that `path` exists, is a regular non-symlink file, is owned by
/// `host.root_uid()`, and is neither group- nor world-writable.
///
/// # Errors
///
/// Returns [`SealError::BrokerConfig`] or [`SealError::BrokerUnsupportedPlatform`].
pub fn verify_root_config_file(
    path: &Path,
    host: &dyn BrokerHost,
) -> Result<FileSecurityInfo, SealError> {
    let info = host.lstat_security(path).map_err(|err| match err {
        SealError::BrokerUnsupportedPlatform => SealError::BrokerUnsupportedPlatform,
        other => config_err(path, format!("cannot inspect config file: {other}")),
    })?;
    if info.is_symlink {
        return Err(config_err(
            path,
            "broker config must be a regular file, not a symlink",
        ));
    }
    if !info.is_file {
        return Err(config_err(path, "broker config must be a regular file"));
    }
    if info.uid != host.root_uid() {
        return Err(config_err(
            path,
            format!(
                "broker config must be owned by root (uid {}), found uid {}",
                host.root_uid(),
                info.uid
            ),
        ));
    }
    if info.is_group_or_world_writable() {
        return Err(config_err(
            path,
            format!(
                "broker config must not be group- or world-writable (mode {:04o})",
                info.mode & 0o777
            ),
        ));
    }
    host.verify_root_ancestors(path, "broker config")
        .map_err(|reason| config_err(path, reason))?;
    Ok(info)
}

/// Returns `true` if `basename` is on the immutable hard denylist.
#[must_use]
pub fn is_hard_denied_basename(basename: &str) -> bool {
    HARD_DENIED_BASENAMES.contains(&basename)
}

/// Returns `true` if an environment variable name is reserved, session-owned,
/// or otherwise dangerous for broker secret injection or `env` passthrough.
#[must_use]
pub fn is_dangerous_env_name(name: &str) -> bool {
    is_reserved_env_name(name)
        || is_session_env_name(name)
        || BROKER_EXTRA_DANGEROUS_EXACT.contains(&name)
        || BROKER_EXTRA_DANGEROUS_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Returns `true` if a configured `safe_env_passthrough_prefixes` entry could
/// match any dangerous, reserved, or session-owned environment variable.
#[must_use]
pub fn is_dangerous_env_prefix(prefix: &str) -> bool {
    if is_dangerous_env_name(prefix) {
        return true;
    }
    let all_dangerous_prefixes = crate::model::RESERVED_PREFIXES
        .iter()
        .chain(SESSION_PREFIXES.iter())
        .chain(BROKER_EXTRA_DANGEROUS_PREFIXES.iter());
    for dangerous in all_dangerous_prefixes {
        if prefix.starts_with(dangerous) || dangerous.starts_with(prefix) {
            return true;
        }
    }
    for exact in SESSION_EXACT_NAMES
        .iter()
        .chain(BROKER_EXTRA_DANGEROUS_EXACT.iter())
    {
        if exact.starts_with(prefix) || prefix.starts_with(exact) {
            return true;
        }
    }
    false
}

/// Returns `true` if `flag` is a strictly forbidden script-interpreter option
/// (`-c`, `-e`, `-E`, `-r`, `-m`, `--eval`, `-i`, `-s`, `-p`, `--print`,
/// `--command`, `--interactive`, `-`, or a short-flag cluster containing one).
#[must_use]
pub fn is_forbidden_interpreter_flag(flag: &str) -> bool {
    if flag == "-" {
        return true;
    }
    if FORBIDDEN_INTERPRETER_LONG_FLAGS
        .iter()
        .any(|f| flag == *f || flag.starts_with(&format!("{f}=")))
    {
        return true;
    }
    if let Some(short) = flag.strip_prefix('-')
        && !short.starts_with('-')
        && !short.is_empty()
    {
        // Covers `-c`, `-e`, `-m`, `-e=...`, `-Ic`, `-cprint(...)`, etc.
        let before_eq = short.split('=').next().unwrap_or(short);
        if before_eq
            .chars()
            .any(|ch| FORBIDDEN_INTERPRETER_SHORT_CHARS.contains(&ch))
        {
            return true;
        }
    }
    false
}

/// Validates a Unix username syntax (without checking `root` exclusion).
pub(crate) fn is_valid_username(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn validate_runtime(raw: RawRuntimeConfig, source_path: &Path) -> Result<RuntimeConfig, SealError> {
    if !is_valid_username(&raw.target_user) {
        return Err(config_err(
            source_path,
            format!("invalid runtime.target_user {:?}", raw.target_user),
        ));
    }
    if raw.target_user == "root" {
        return Err(config_err(
            source_path,
            "runtime.target_user must not be \"root\"",
        ));
    }
    require_absolute_path(&raw.target_home, "runtime.target_home", source_path)?;
    require_absolute_path(&raw.sops_binary, "runtime.sops_binary", source_path)?;
    if let Some(ref op_bin) = raw.op_binary {
        require_absolute_path(op_bin, "runtime.op_binary", source_path)?;
    }
    if let Some(ref token_file) = raw.op_token_file {
        require_absolute_path(token_file, "runtime.op_token_file", source_path)?;
    }
    if let Some(ref key_file) = raw.host_key_file {
        require_absolute_path(key_file, "runtime.host_key_file", source_path)?;
    }
    if let Some(ref shell) = raw.default_shell {
        require_absolute_path(shell, "runtime.default_shell", source_path)?;
    }
    if let Some(ref path_val) = raw.default_path
        && (path_val.is_empty() || path_val.contains('\0'))
    {
        return Err(config_err(
            source_path,
            "runtime.default_path must be non-empty and contain no NUL bytes",
        ));
    }
    let op_ref = raw
        .op_ref
        .map(|s| {
            OpReference::parse(&s)
                .map_err(|err| config_err(source_path, format!("invalid runtime.op_ref: {err}")))
        })
        .transpose()?;

    Ok(RuntimeConfig {
        target_user: raw.target_user,
        target_home: raw.target_home,
        sops_binary: raw.sops_binary,
        op_binary: raw.op_binary,
        op_token_file: raw.op_token_file,
        op_ref,
        host_key_file: raw.host_key_file,
        no_new_privs: raw.no_new_privs,
        default_path: raw.default_path,
        default_shell: raw.default_shell,
    })
}

fn validate_policy(raw: RawPolicyConfig, source_path: &Path) -> Result<PolicyConfig, SealError> {
    if raw.max_env_peel_depth > MAX_ALLOWED_ENV_PEEL_DEPTH {
        return Err(config_err(
            source_path,
            format!(
                "policy.max_env_peel_depth {} exceeds maximum {MAX_ALLOWED_ENV_PEEL_DEPTH}",
                raw.max_env_peel_depth
            ),
        ));
    }
    for name in &raw.safe_env_passthrough_exact {
        if !is_valid_env_ident(name) {
            return Err(config_err(
                source_path,
                format!("invalid env name {name:?} in policy.safe_env_passthrough_exact"),
            ));
        }
        if is_dangerous_env_name(name) {
            return Err(config_err(
                source_path,
                format!(
                    "dangerous env name {name:?} is forbidden in policy.safe_env_passthrough_exact"
                ),
            ));
        }
    }
    for prefix in &raw.safe_env_passthrough_prefixes {
        if !is_valid_env_ident(prefix) {
            return Err(config_err(
                source_path,
                format!("invalid env prefix {prefix:?} in policy.safe_env_passthrough_prefixes"),
            ));
        }
        if is_dangerous_env_prefix(prefix) {
            return Err(config_err(
                source_path,
                format!(
                    "dangerous env prefix {prefix:?} is forbidden in policy.safe_env_passthrough_prefixes"
                ),
            ));
        }
    }
    for temp_prefix in &raw.forbidden_temp_prefixes {
        require_absolute_path(temp_prefix, "policy.forbidden_temp_prefixes", source_path)?;
    }
    for root in &raw.allowed_repo_roots {
        require_absolute_path(root, "policy.allowed_repo_roots", source_path)?;
    }
    for basename in &raw.extra_denied_basenames {
        if basename.is_empty() || basename.contains('/') || basename.contains('\0') {
            return Err(config_err(
                source_path,
                format!("invalid basename {basename:?} in policy.extra_denied_basenames"),
            ));
        }
    }

    Ok(PolicyConfig {
        max_env_peel_depth: raw.max_env_peel_depth,
        safe_env_passthrough_exact: raw.safe_env_passthrough_exact,
        safe_env_passthrough_prefixes: raw.safe_env_passthrough_prefixes,
        forbidden_temp_prefixes: raw.forbidden_temp_prefixes,
        extra_denied_basenames: raw.extra_denied_basenames,
        allowed_repo_roots: raw.allowed_repo_roots,
    })
}

fn validate_profile(
    name: &str,
    raw: RawProfileConfig,
    policy: &PolicyConfig,
    source_path: &Path,
) -> Result<ProfileConfig, SealError> {
    let ctx = format!("profiles.{name}");
    require_absolute_path(&raw.bundle, &format!("{ctx}.bundle"), source_path)?;
    BundleFormat::from_path(&raw.bundle)
        .map_err(|err| config_err(source_path, format!("{ctx}.bundle: {err}")))?;

    if let Some(ref company) = raw.company
        && (company.trim().is_empty() || company.chars().any(char::is_control))
    {
        return Err(config_err(
            source_path,
            format!("{ctx}.company must be non-empty without control characters"),
        ));
    }

    if let Some(ref target_user) = raw.target_user {
        if !is_valid_username(target_user) {
            return Err(config_err(
                source_path,
                format!("invalid {ctx}.target_user {target_user:?}"),
            ));
        }
        if target_user == "root" {
            return Err(config_err(
                source_path,
                format!("{ctx}.target_user must not be \"root\""),
            ));
        }
    }

    if let Some(ref callers) = raw.allowed_callers {
        validate_callers_list(callers, &format!("{ctx}.allowed_callers"), source_path)?;
    }

    let allowed_keys = match raw.allowed_keys {
        Some(raw_keys) => {
            if raw_keys.is_empty() {
                return Err(config_err(
                    source_path,
                    format!("{ctx}.allowed_keys must not be empty when specified"),
                ));
            }
            let mut seen = BTreeSet::new();
            let mut parsed = Vec::with_capacity(raw_keys.len());
            for key in raw_keys {
                let secret_name = SecretName::parse(&key).map_err(|err| {
                    config_err(
                        source_path,
                        format!("invalid key {key:?} in {ctx}.allowed_keys: {err}"),
                    )
                })?;
                if is_dangerous_env_name(secret_name.as_str()) {
                    return Err(config_err(
                        source_path,
                        format!("dangerous key {key:?} in {ctx}.allowed_keys"),
                    ));
                }
                if !seen.insert(secret_name.as_str().to_owned()) {
                    return Err(config_err(
                        source_path,
                        format!("duplicate key {key:?} in {ctx}.allowed_keys"),
                    ));
                }
                parsed.push(secret_name);
            }
            Some(parsed)
        }
        None => None,
    };

    if let Some(ref key_file) = raw.host_key_file {
        require_absolute_path(key_file, &format!("{ctx}.host_key_file"), source_path)?;
    }
    let op_ref = raw
        .op_ref
        .map(|s| {
            OpReference::parse(&s)
                .map_err(|err| config_err(source_path, format!("invalid {ctx}.op_ref: {err}")))
        })
        .transpose()?;

    if raw.allowed_commands.is_empty() {
        return Err(config_err(
            source_path,
            format!("{ctx}.allowed_commands must contain at least one rule"),
        ));
    }
    validate_command_rules(&raw.allowed_commands, policy, &ctx, source_path)?;

    Ok(ProfileConfig {
        bundle: raw.bundle,
        company: raw.company,
        target_user: raw.target_user,
        allowed_callers: raw.allowed_callers,
        allowed_keys,
        host_key_file: raw.host_key_file,
        op_ref,
        allowed_commands: raw.allowed_commands,
    })
}

fn validate_bundles(
    raw: RawBundlesConfig,
    policy: &PolicyConfig,
    source_path: &Path,
) -> Result<BundlesConfig, SealError> {
    for root in &raw.allowed_roots {
        require_absolute_path(root, "bundles.allowed_roots", source_path)?;
    }
    for pattern in &raw.denied_path_patterns {
        Regex::new(pattern).map_err(|err| {
            config_err(
                source_path,
                format!("invalid regex {pattern:?} in bundles.denied_path_patterns: {err}"),
            )
        })?;
    }
    if let Some(ref callers) = raw.allowed_callers {
        validate_callers_list(callers, "bundles.allowed_callers", source_path)?;
    }
    if let Some(ref key_file) = raw.host_key_file {
        require_absolute_path(key_file, "bundles.host_key_file", source_path)?;
    }
    let op_ref = raw
        .op_ref
        .map(|s| {
            OpReference::parse(&s)
                .map_err(|err| config_err(source_path, format!("invalid bundles.op_ref: {err}")))
        })
        .transpose()?;

    if raw.allow_write && !raw.enabled {
        return Err(config_err(
            source_path,
            "bundles.allow_write = true requires bundles.enabled = true",
        ));
    }
    if raw.enabled {
        if raw.allowed_roots.is_empty() {
            return Err(config_err(
                source_path,
                "bundles.allowed_roots must not be empty when bundles.enabled = true",
            ));
        }
        if raw.allowed_commands.is_empty() {
            return Err(config_err(
                source_path,
                "bundles.allowed_commands must contain at least one rule when bundles.enabled = true",
            ));
        }
    }
    if !raw.allowed_commands.is_empty() {
        validate_command_rules(&raw.allowed_commands, policy, "bundles", source_path)?;
    }

    Ok(BundlesConfig {
        enabled: raw.enabled,
        allow_write: raw.allow_write,
        allowed_roots: raw.allowed_roots,
        denied_path_patterns: raw.denied_path_patterns,
        allowed_callers: raw.allowed_callers,
        host_key_file: raw.host_key_file,
        op_ref,
        allowed_commands: raw.allowed_commands,
    })
}

fn validate_callers_list(
    callers: &[String],
    field: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    if callers.is_empty() {
        return Err(config_err(
            source_path,
            format!("{field} must not be empty when specified"),
        ));
    }
    let mut seen = BTreeSet::new();
    for caller in callers {
        if !is_valid_username(caller) {
            return Err(config_err(
                source_path,
                format!("invalid username {caller:?} in {field}"),
            ));
        }
        if !seen.insert(caller.as_str()) {
            return Err(config_err(
                source_path,
                format!("duplicate caller {caller:?} in {field}"),
            ));
        }
    }
    Ok(())
}

fn validate_command_rules(
    rules: &[CommandRule],
    policy: &PolicyConfig,
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    for (idx, rule) in rules.iter().enumerate() {
        if rules[..idx].contains(rule) {
            return Err(config_err(
                source_path,
                format!("duplicate command rule at {ctx}.allowed_commands[{idx}]"),
            ));
        }
        validate_single_rule(
            rule,
            policy,
            &format!("{ctx}.allowed_commands[{idx}]"),
            source_path,
        )?;
    }
    Ok(())
}

fn validate_single_rule(
    rule: &CommandRule,
    policy: &PolicyConfig,
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    match rule {
        CommandRule::ExactBinary {
            path,
            forbidden_flags,
            require_cwd_in_roots,
            ..
        } => validate_exact_binary_rule(
            path,
            forbidden_flags,
            require_cwd_in_roots,
            ctx,
            source_path,
        ),
        CommandRule::RepoScript {
            interpreters,
            allow_direct,
            roots,
            allowed_script_prefixes,
        } => validate_repo_script_rule(
            interpreters,
            *allow_direct,
            roots,
            allowed_script_prefixes,
            policy,
            ctx,
            source_path,
        ),
        CommandRule::MiseExec {
            mise_binary,
            allowed_packages,
            subcommands,
        } => validate_mise_exec_rule(
            mise_binary,
            allowed_packages,
            subcommands,
            policy,
            ctx,
            source_path,
        ),
        CommandRule::UvRun {
            uv_binary,
            roots,
            allowed_directories,
            allowed_python_names,
            allowed_python_flags,
        } => validate_uv_run_rule(
            uv_binary,
            roots,
            allowed_directories,
            allowed_python_names,
            allowed_python_flags,
            policy,
            ctx,
            source_path,
        ),
    }
}

fn validate_exact_binary_rule(
    path: &Path,
    forbidden_flags: &[String],
    require_cwd_in_roots: &[PathBuf],
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    require_absolute_path(path, &format!("{ctx}.path"), source_path)?;
    let basename = path_basename(path).ok_or_else(|| {
        config_err(
            source_path,
            format!("{ctx}.path must have a valid filename"),
        )
    })?;
    if is_hard_denied_basename(basename) || basename == "env" || basename == "node" {
        return Err(config_err(
            source_path,
            format!("{ctx}.path targets hard-denied binary {basename:?}"),
        ));
    }
    for flag in forbidden_flags {
        if !flag.starts_with('-') || flag == "-" || flag == "--" {
            return Err(config_err(
                source_path,
                format!("{ctx}.forbidden_flags contains invalid flag {flag:?}"),
            ));
        }
    }
    for root in require_cwd_in_roots {
        require_absolute_path(root, &format!("{ctx}.require_cwd_in_roots"), source_path)?;
    }
    Ok(())
}

fn validate_repo_script_rule(
    interpreters: &[InterpreterSpec],
    allow_direct: bool,
    roots: &[PathBuf],
    allowed_script_prefixes: &[String],
    policy: &PolicyConfig,
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    if interpreters.is_empty() && !allow_direct {
        return Err(config_err(
            source_path,
            format!("{ctx} must specify at least one interpreter or set allow_direct = true"),
        ));
    }
    let effective_roots = if roots.is_empty() {
        &policy.allowed_repo_roots
    } else {
        roots
    };
    if effective_roots.is_empty() {
        return Err(config_err(
            source_path,
            format!("{ctx} requires non-empty roots (or policy.allowed_repo_roots)"),
        ));
    }
    for root in roots {
        require_absolute_path(root, &format!("{ctx}.roots"), source_path)?;
    }
    for prefix in allowed_script_prefixes {
        if prefix.is_empty()
            || prefix.starts_with('/')
            || prefix.contains("..")
            || prefix.contains('\0')
        {
            return Err(config_err(
                source_path,
                format!("{ctx}.allowed_script_prefixes contains invalid prefix {prefix:?}"),
            ));
        }
    }
    let mut seen_interpreters = BTreeSet::new();
    for interp in interpreters {
        require_absolute_path(
            &interp.path,
            &format!("{ctx}.interpreters.path"),
            source_path,
        )?;
        if !seen_interpreters.insert(interp.path.as_path()) {
            return Err(config_err(
                source_path,
                format!(
                    "duplicate interpreter {} in {ctx}.interpreters",
                    interp.path.display()
                ),
            ));
        }
        let basename = path_basename(&interp.path).ok_or_else(|| {
            config_err(
                source_path,
                format!("{ctx}.interpreters.path must have a valid filename"),
            )
        })?;
        if is_hard_denied_basename(basename) || basename == "env" {
            return Err(config_err(
                source_path,
                format!("{ctx}.interpreters targets hard-denied binary {basename:?}"),
            ));
        }
        for flag in &interp.allowed_flags {
            if !flag.starts_with('-') || flag == "--" || is_forbidden_interpreter_flag(flag) {
                return Err(config_err(
                    source_path,
                    format!(
                        "{ctx}.interpreters contains forbidden or invalid allowed_flag {flag:?}"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_mise_exec_rule(
    mise_binary: &Path,
    allowed_packages: &[String],
    subcommands: &[MiseSubcommandRule],
    policy: &PolicyConfig,
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    require_absolute_path(mise_binary, &format!("{ctx}.mise_binary"), source_path)?;
    for pkg in allowed_packages {
        if !is_valid_pinned_mise_package(pkg) {
            return Err(config_err(
                source_path,
                format!(
                    "{ctx}.allowed_packages contains invalid pinned package spec {pkg:?} (expected tool@version)"
                ),
            ));
        }
    }
    if subcommands.is_empty() {
        return Err(config_err(
            source_path,
            format!("{ctx}.subcommands must not be empty (bare mise exec is forbidden)"),
        ));
    }
    for (sub_idx, sub) in subcommands.iter().enumerate() {
        if subcommands[..sub_idx].contains(sub) {
            return Err(config_err(
                source_path,
                format!("duplicate subcommand rule at {ctx}.subcommands[{sub_idx}]"),
            ));
        }
        validate_mise_subcommand(
            sub,
            policy,
            &format!("{ctx}.subcommands[{sub_idx}]"),
            source_path,
        )?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "validates all fields of CommandRule::UvRun without an intermediate struct"
)]
fn validate_uv_run_rule(
    uv_binary: &Path,
    roots: &[PathBuf],
    allowed_directories: &[PathBuf],
    allowed_python_names: &[String],
    allowed_python_flags: &[String],
    policy: &PolicyConfig,
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    require_absolute_path(uv_binary, &format!("{ctx}.uv_binary"), source_path)?;
    let effective_roots = if roots.is_empty() {
        &policy.allowed_repo_roots
    } else {
        roots
    };
    if effective_roots.is_empty() {
        return Err(config_err(
            source_path,
            format!("{ctx} requires non-empty roots (or policy.allowed_repo_roots)"),
        ));
    }
    for root in roots {
        require_absolute_path(root, &format!("{ctx}.roots"), source_path)?;
    }
    for dir in allowed_directories {
        require_absolute_path(dir, &format!("{ctx}.allowed_directories"), source_path)?;
    }
    if allowed_python_names.is_empty() {
        return Err(config_err(
            source_path,
            format!("{ctx}.allowed_python_names must not be empty"),
        ));
    }
    for name in allowed_python_names {
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(config_err(
                source_path,
                format!("{ctx}.allowed_python_names contains invalid entry {name:?}"),
            ));
        }
    }
    for flag in allowed_python_flags {
        if !flag.starts_with('-') || flag == "--" || is_forbidden_interpreter_flag(flag) {
            return Err(config_err(
                source_path,
                format!("{ctx}.allowed_python_flags contains forbidden or invalid flag {flag:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_mise_subcommand(
    sub: &MiseSubcommandRule,
    policy: &PolicyConfig,
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    match sub {
        MiseSubcommandRule::ExactTool {
            name,
            forbidden_flags,
            ..
        } => {
            validate_bare_tool_name(name, ctx, source_path)?;
            if is_hard_denied_basename(name) || name == "env" || name == "node" {
                return Err(config_err(
                    source_path,
                    format!("{ctx}.name targets hard-denied tool {name:?}"),
                ));
            }
            for flag in forbidden_flags {
                if !flag.starts_with('-') || flag == "-" || flag == "--" {
                    return Err(config_err(
                        source_path,
                        format!("{ctx}.forbidden_flags contains invalid flag {flag:?}"),
                    ));
                }
            }
        }
        MiseSubcommandRule::RepoScriptTool {
            name,
            allowed_flags,
            roots,
        } => {
            validate_bare_tool_name(name, ctx, source_path)?;
            if is_hard_denied_basename(name) || name == "env" {
                return Err(config_err(
                    source_path,
                    format!("{ctx}.name targets hard-denied tool {name:?}"),
                ));
            }
            for flag in allowed_flags {
                if !flag.starts_with('-') || flag == "--" || is_forbidden_interpreter_flag(flag) {
                    return Err(config_err(
                        source_path,
                        format!("{ctx}.allowed_flags contains forbidden or invalid flag {flag:?}"),
                    ));
                }
            }
            let effective_roots = if roots.is_empty() {
                &policy.allowed_repo_roots
            } else {
                roots
            };
            if effective_roots.is_empty() {
                return Err(config_err(
                    source_path,
                    format!("{ctx} requires non-empty roots (or policy.allowed_repo_roots)"),
                ));
            }
            for root in roots {
                require_absolute_path(root, &format!("{ctx}.roots"), source_path)?;
            }
        }
        MiseSubcommandRule::McpRemote {
            name,
            allowed_hosts,
            allowed_headers,
        } => {
            validate_mcp_remote_subcommand(name, allowed_hosts, allowed_headers, ctx, source_path)?;
        }
    }
    Ok(())
}

fn validate_bare_tool_name(name: &str, ctx: &str, source_path: &Path) -> Result<(), SealError> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(config_err(
            source_path,
            format!("{ctx}.name must be a bare tool name without '/'"),
        ));
    }
    Ok(())
}

fn validate_mcp_remote_subcommand(
    name: &str,
    allowed_hosts: &[String],
    allowed_headers: &[String],
    ctx: &str,
    source_path: &Path,
) -> Result<(), SealError> {
    validate_bare_tool_name(name, ctx, source_path)?;
    if allowed_hosts.is_empty() {
        return Err(config_err(
            source_path,
            format!("{ctx}.allowed_hosts must not be empty"),
        ));
    }
    for host in allowed_hosts {
        if host.is_empty()
            || host.contains('/')
            || host.contains(':')
            || host.contains('@')
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(config_err(
                source_path,
                format!("{ctx}.allowed_hosts contains invalid hostname {host:?}"),
            ));
        }
    }
    for header in allowed_headers {
        if header.is_empty()
            || header.contains(':')
            || header.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(config_err(
                source_path,
                format!("{ctx}.allowed_headers contains invalid HTTP header name {header:?}"),
            ));
        }
    }
    Ok(())
}

fn resolve_key_source(
    override_host_key: Option<&Path>,
    override_op_ref: Option<&OpReference>,
    runtime: &RuntimeConfig,
    config_path: &Path,
    ctx: &str,
) -> Result<BrokerKeySource, SealError> {
    if override_host_key.is_some() && override_op_ref.is_some() {
        return Err(config_err(
            config_path,
            format!("{ctx} cannot configure both host_key_file and op_ref"),
        ));
    }
    if let Some(key_file) = override_host_key {
        return Ok(BrokerKeySource::HostKeyFile(key_file.to_path_buf()));
    }
    if let Some(op_ref) = override_op_ref {
        return build_op_key_source(runtime, op_ref, config_path, ctx);
    }
    if let Some(ref key_file) = runtime.host_key_file {
        return Ok(BrokerKeySource::HostKeyFile(key_file.clone()));
    }
    if let Some(ref op_ref) = runtime.op_ref {
        return build_op_key_source(runtime, op_ref, config_path, ctx);
    }
    Err(config_err(
        config_path,
        format!(
            "{ctx} has no key source configured (set host_key_file or op_binary + op_token_file + op_ref)"
        ),
    ))
}

fn build_op_key_source(
    runtime: &RuntimeConfig,
    op_ref: &OpReference,
    config_path: &Path,
    ctx: &str,
) -> Result<BrokerKeySource, SealError> {
    let Some(ref op_binary) = runtime.op_binary else {
        return Err(config_err(
            config_path,
            format!("{ctx} uses op_ref but runtime.op_binary is not configured"),
        ));
    };
    let Some(ref op_token_file) = runtime.op_token_file else {
        return Err(config_err(
            config_path,
            format!("{ctx} uses op_ref but runtime.op_token_file is not configured"),
        ));
    };
    Ok(BrokerKeySource::OnePassword {
        op_binary: op_binary.clone(),
        op_token_file: op_token_file.clone(),
        op_ref: op_ref.clone(),
    })
}

/// Validates a pinned `mise` package spec (`tool@version`, e.g. `node@22.14.0`
/// or `npm:mcp-remote@0.1.0`).
pub(crate) fn is_valid_pinned_mise_package(spec: &str) -> bool {
    if spec.is_empty()
        || spec.starts_with('-')
        || spec.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((tool, version)) = spec.rsplit_once('@') else {
        return false;
    };
    !tool.is_empty() && !version.is_empty() && !tool.contains('/') && !version.contains('/')
}

pub(crate) fn is_valid_env_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(crate) fn path_basename(path: &Path) -> Option<&str> {
    path.file_name().and_then(|s| s.to_str())
}

fn require_absolute_path(path: &Path, field: &str, source_path: &Path) -> Result<(), SealError> {
    if !path.is_absolute() {
        return Err(config_err(
            source_path,
            format!("{field} must be an absolute path (got {})", path.display()),
        ));
    }
    if path.to_string_lossy().contains('\0') {
        return Err(config_err(
            source_path,
            format!("{field} must not contain NUL bytes"),
        ));
    }
    Ok(())
}

fn config_err(path: &Path, reason: impl Into<String>) -> SealError {
    SealError::BrokerConfig {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn line_col_from_offset(text: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(text.len());
    let prefix = &text[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = prefix
        .rsplit('\n')
        .next()
        .map_or(1, |s| s.chars().count() + 1);
    (line, col)
}
