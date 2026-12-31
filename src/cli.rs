//! Command-line interface definitions (`clap` v4).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use seal::broker::{
    DEFAULT_BROKER_CONFIG_PATH, DEFAULT_BROKER_SEAL_BIN, DEFAULT_BROKER_SUDOERS_PATH,
};
use seal::model::{OpItemSegment, OpReference, SecretName, UserConfigMode, VersionTag};
use seal::ops::DEFAULT_SECRETS_DIR;
use seal::policy::{DEFAULT_BROKER_PATH, DEFAULT_POLICY_PATH};

/// CLI value-enum wrapper for `seal init --mode` (keeps `libseal` free of `clap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitModeArg {
    /// Resolve `age` keys via 1Password (`op`) and `.seal.toml`.
    Op,
    /// Use an explicit local `age` private key file.
    File,
    /// Delegate to ambient `SOPS_AGE_KEY*` env vars or default SOPS `keys.txt`.
    Ambient,
    /// Bootstrap root-owned `/etc/seal/broker.toml` and `visudo`-verified sudoers drop-in.
    Broker,
    /// Bootstrap a repository with `.sops.yaml`, `.seal.toml`, `mise.toml`, CI workflow, and `secrets/.gitkeep`.
    Repo,
}

impl TryFrom<InitModeArg> for UserConfigMode {
    type Error = ();

    fn try_from(value: InitModeArg) -> Result<Self, Self::Error> {
        match value {
            InitModeArg::Op => Ok(Self::Op),
            InitModeArg::File => Ok(Self::File),
            InitModeArg::Ambient => Ok(Self::Ambient),
            InitModeArg::Broker | InitModeArg::Repo => Err(()),
        }
    }
}

/// Agent-safe CLI for SOPS + age secrets, 1Password sealing, and scoped runtime injection.
#[derive(Debug, Parser)]
#[command(
    name = "seal",
    version,
    about,
    long_about = None,
    propagate_version = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Print the embedded Agent Skill (SKILL.md) to stdout and exit.
    #[arg(long)]
    pub skill: bool,

    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Path to the SOPS repository root containing `.sops.yaml`.
    #[arg(long, global = true, env = "SEAL_REPO", default_value = ".")]
    pub repo: PathBuf,

    /// Path to the host `sops-access` broker policy file.
    #[arg(
        long,
        global = true,
        env = "SEAL_POLICY",
        default_value = DEFAULT_POLICY_PATH
    )]
    pub policy: PathBuf,

    /// Path to the root-owned broker executable invoked by `seal run`.
    #[arg(
        long,
        global = true,
        env = "SEAL_BROKER",
        default_value = DEFAULT_BROKER_PATH
    )]
    pub broker: PathBuf,

    /// Path to the `sops` executable.
    #[arg(long, global = true, env = "SEAL_SOPS_BIN", default_value = "sops")]
    pub sops_bin: PathBuf,

    /// Path to the 1Password CLI (`op`) executable.
    #[arg(long, global = true, env = "SEAL_OP_BIN", default_value = "op")]
    pub op_bin: PathBuf,

    /// Optional explicit `age` private key file (overrides `SOPS_AGE_KEY_FILE`).
    #[arg(long, global = true, env = "SEAL_AGE_KEY_FILE")]
    pub age_key_file: Option<PathBuf>,

    /// Optional explicit 1Password `op://` reference for the `age` private key.
    #[arg(long, global = true, env = "SEAL_AGE_KEY_OP_REF")]
    pub age_key_op_ref: Option<OpReference>,

    /// Path to user-level `seal` config file (overrides `~/.config/seal/config.toml`).
    #[arg(long = "user-config", global = true, env = "SEAL_CONFIG")]
    pub user_config: Option<PathBuf>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// CLI arguments for `seal init --mode broker`.
#[derive(Debug, Args)]
pub struct BrokerInitCliArgs {
    /// Target non-root user dropped to by `seal broker` (required with `--mode broker`).
    #[arg(long = "user", value_name = "USER")]
    pub user: Option<String>,

    /// Path to the root-owned `seal` binary referenced in sudoers (`--mode broker`).
    #[arg(
        long = "seal-bin",
        value_name = "PATH",
        default_value = DEFAULT_BROKER_SEAL_BIN
    )]
    pub seal_bin: PathBuf,

    /// Optional host `age` private key file path written into `broker.toml` (`--mode broker`).
    #[arg(long = "host-key-file", value_name = "PATH")]
    pub host_key_file: Option<PathBuf>,

    /// Optional 1Password Service Account token file path written into `broker.toml` (`--mode broker`).
    #[arg(long = "op-token-file", value_name = "PATH")]
    pub op_token_file: Option<PathBuf>,

    /// Repository root added to `[policy].allowed_repo_roots` (`--mode broker`, repeatable).
    #[arg(long = "repo-root", value_name = "PATH")]
    pub repo_roots: Vec<PathBuf>,

    /// Target path for `broker.toml` (`--mode broker`).
    #[arg(
        long = "config",
        value_name = "PATH",
        default_value = DEFAULT_BROKER_CONFIG_PATH
    )]
    pub config: PathBuf,

    /// Target path for the managed sudoers drop-in (`--mode broker`).
    #[arg(
        long = "sudoers",
        value_name = "PATH",
        default_value = DEFAULT_BROKER_SUDOERS_PATH
    )]
    pub sudoers: PathBuf,

    /// Skip writing `/etc/sudoers.d/90-seal-broker` (`--mode broker`).
    #[arg(long = "no-sudoers")]
    pub no_sudoers: bool,
}

/// CLI arguments for `seal init --mode repo`.
#[derive(Debug, Args)]
pub struct RepoInitCliArgs {
    /// Comma-separated environment slugs to configure (`--mode repo`, default: `staging,prod`).
    #[arg(long = "envs", value_name = "CSV")]
    pub envs: Option<String>,

    /// Public Tier-0 master recovery `age` recipient (`--mode repo`).
    #[arg(long = "recovery-key", value_name = "PUBKEY")]
    pub recovery_key: Option<String>,

    /// Optional hardware Secure Enclave `age` recipient added to Tier-0 rules (`--mode repo`).
    #[arg(long = "tier0-se-key", value_name = "PUBKEY")]
    pub tier0_se_key: Option<String>,

    /// Public Ops `age` recipient (`--mode repo`).
    #[arg(long = "ops-key", value_name = "PUBKEY")]
    pub ops_key: Option<String>,

    /// 1Password Tier-0 vault name or ID written into `.seal.toml` (`--mode repo`, default: `<VAULT_TIER0>`).
    #[arg(long = "vault-tier0", value_name = "NAME_OR_ID")]
    pub vault_tier0: Option<String>,

    /// 1Password Ops vault name or ID written into `.seal.toml` (`--mode repo`, default: `<VAULT_OPS>`).
    #[arg(long = "vault-ops", value_name = "NAME_OR_ID")]
    pub vault_ops: Option<String>,

    /// Pinned `seal` release tag written into `mise.toml` and CI workflow (`--mode repo`).
    #[arg(long = "seal-version", value_name = "TAG")]
    pub seal_version: Option<VersionTag>,

    /// Skip writing `.github/workflows/sops-verify.yml` (`--mode repo`).
    #[arg(long = "no-ci")]
    pub no_ci: bool,
}

/// Combined CLI arguments for `seal init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Initialization mode (`op`, `file`, `ambient`, `broker`, or `repo`). Omit on a TTY for interactive user setup.
    #[arg(long, value_enum)]
    pub mode: Option<InitModeArg>,

    /// Optional default 1Password `op://` reference (valid with `--mode op` or `--mode broker`).
    #[arg(long = "op-ref", value_name = "OP_REF")]
    pub op_ref: Option<OpReference>,

    /// Path to local `age` private key file (required with `--mode file`).
    #[arg(long = "key-file", value_name = "PATH")]
    pub key_file: Option<PathBuf>,

    /// Host broker bootstrap options (`--mode broker`).
    #[command(flatten)]
    pub broker: BrokerInitCliArgs,

    /// Repository scaffold options (`--mode repo`).
    #[command(flatten)]
    pub repo: RepoInitCliArgs,

    /// Overwrite existing target file(s) without failing or prompting.
    #[arg(long)]
    pub force: bool,

    /// Validate inputs and render planned files without touching the filesystem (`--mode broker` or `--mode repo`).
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

/// Supported `seal` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize user preferences, bootstrap host `seal broker` (`--mode broker`), or scaffold a repository (`--mode repo`).
    Init(Box<InitArgs>),

    /// Root-gated secret broker for command-allowlisted SOPS decryption and privilege separation.
    Broker {
        /// Path to the root-owned broker TOML configuration (locked to default under `sudo`).
        #[arg(
            long = "config",
            global = true,
            value_name = "PATH",
            default_value = DEFAULT_BROKER_CONFIG_PATH
        )]
        config: PathBuf,

        /// Broker action to perform.
        #[command(subcommand)]
        action: BrokerAction,
    },

    /// List broker profiles (from host policy) or SOPS bundles (in a repository).
    List {
        /// List SOPS bundles under `--repo` instead of host broker profiles.
        #[arg(long)]
        bundles: bool,
    },

    /// Print secret key names only (never values, zero decryption) for a bundle or profile.
    Keys {
        /// Bundle file path (resolved against `--repo` first) or host broker profile name.
        target: String,
    },

    /// Compare secret key names between two bundles or profiles without decrypting.
    Diff {
        /// Left bundle file path or host broker profile name.
        left: String,

        /// Right bundle file path or host broker profile name.
        right: String,
    },

    /// Encrypt and write a secret key from stdin, a file, or an interactive hidden prompt.
    Set {
        /// Bundle path (relative to `--repo` or absolute inside `--repo`).
        bundle: PathBuf,

        /// Secret variable name (`[A-Za-z_][A-Za-z0-9_]*`).
        key: SecretName,

        /// Read secret value from a file instead of stdin/TTY prompt.
        #[arg(long, conflicts_with = "stdin")]
        value_file: Option<PathBuf>,

        /// Read secret value from stdin (default when stdin is not a TTY).
        #[arg(long)]
        stdin: bool,

        /// Preserve trailing newline(s) from stdin or `--value-file`.
        #[arg(long)]
        raw: bool,
    },

    /// Remove a secret key from an existing SOPS bundle.
    Unset {
        /// Bundle path (relative to `--repo` or absolute inside `--repo`).
        bundle: PathBuf,

        /// Secret variable name to remove.
        key: SecretName,

        /// Succeed without error when the key is already absent.
        #[arg(long)]
        if_exists: bool,
    },

    /// Pipe a secret directly from 1Password (`op read`) into a SOPS bundle.
    ImportOp {
        /// Bundle path (relative to `--repo` or absolute inside `--repo`).
        bundle: PathBuf,

        /// Secret variable name to write.
        key: SecretName,

        /// 1Password secret reference (`op://<vault>/<item>/<field>`).
        reference: OpReference,
    },

    /// Deliver `{ "bundle": { "KEY": "value" } }` JSON from stdin into SOPS bundles.
    Deliver,

    /// Re-encrypt SOPS bundle data keys when recipients drift from `.sops.yaml`.
    Rekey {
        /// Optional explicit bundle paths (rekeys all drifted bundles under `--repo` when omitted).
        paths: Vec<PathBuf>,
    },

    /// Verify SOPS bundle structure, encryption, MAC, recipients, and parity without decrypting.
    Verify {
        /// Enforce 100% encrypted nested leaves, strict `sops.mac`, and stray-file/symlink scanning under `--secrets-dir`.
        #[arg(long)]
        strict: bool,

        /// Repository-relative directory scanned for stray non-SOPS files and symlinks when `--strict` is set.
        #[arg(
            long = "secrets-dir",
            value_name = "PATH",
            default_value = DEFAULT_SECRETS_DIR
        )]
        secrets_dir: PathBuf,

        /// Public `age` recipient required on every `.sops.yaml` creation rule and verified bundle (repeatable).
        #[arg(long = "require-recipient", value_name = "PUBKEY")]
        require_recipients: Vec<String>,

        /// Optional explicit bundle paths (verifies all bundles and `.seal.toml` parity when omitted).
        paths: Vec<PathBuf>,
    },

    /// Generate a new `age` keypair in zeroized RAM and store it directly in 1Password.
    Keygen {
        /// 1Password vault name or ID.
        #[arg(long = "op-vault", value_name = "VAULT")]
        op_vault: OpItemSegment,

        /// 1Password item title.
        #[arg(long = "op-title", value_name = "TITLE")]
        op_title: OpItemSegment,
    },

    /// Check local tooling (`sops`, `age`, `op`), active key source, `.sops.yaml`, `.seal.toml`, and broker policy.
    Check,

    /// Execute a command with scoped secrets injected into its environment.
    Run {
        /// Bundle file path (resolved against `--repo` first) or comma-separated host broker profile names.
        #[arg(
            value_name = "TARGET",
            required_unless_present = "bundles",
            conflicts_with = "bundles"
        )]
        target: Option<String>,

        /// Decrypt local SOPS bundle(s) directly (relative paths resolve against `--repo` first).
        #[arg(long = "bundle", value_name = "PATH")]
        bundles: Vec<PathBuf>,

        /// Restrict injected secrets to a comma-separated allowlist of keys (local bundle mode only).
        #[arg(long = "only", value_name = "KEYS", value_delimiter = ',')]
        only: Vec<SecretName>,

        /// Command and arguments to execute after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Check for or install a checksum-verified `seal` release update.
    #[command(disable_version_flag = true)]
    Update {
        /// Check for available updates without downloading or modifying the binary.
        #[arg(long)]
        check: bool,

        /// Target release version tag (e.g. `v0.6.0` or `0.6.0`; defaults to latest).
        #[arg(long = "version", value_name = "TAG")]
        version: Option<VersionTag>,
    },

    /// Generate shell completion script for bash, zsh, fish, or powershell.
    Completions {
        /// Target shell.
        shell: Shell,
    },
}

/// Subcommands under `seal broker`.
#[derive(Debug, Subcommand)]
pub enum BrokerAction {
    /// Validate `/etc/seal/broker.toml` permissions, schema, binaries, and rules (zero decryption).
    Check,

    /// List configured broker profiles and `exec` mode allowed roots (zero decryption).
    List,

    /// Run a policy-allowlisted command with secrets decrypted from named profile(s).
    Run {
        /// Comma-separated broker profile names (strict intersection of allowed commands).
        #[arg(value_name = "PROFILES")]
        profiles: String,

        /// Restrict injected secrets to a comma-separated allowlist of keys.
        #[arg(long = "only", value_name = "KEYS", value_delimiter = ',')]
        only: Vec<SecretName>,

        /// Command and arguments to execute after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Run a policy-allowlisted command with secrets decrypted from repo bundle path(s).
    Exec {
        /// Comma-separated SOPS bundle paths inside `[bundles].allowed_roots`.
        #[arg(value_name = "BUNDLES")]
        bundles: String,

        /// Command and arguments to execute after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Encrypt and write a secret key from stdin into a bundle inside `[bundles].allowed_roots` (requires `allow_write = true`).
    Set {
        /// Target bundle path inside `[bundles].allowed_roots`.
        bundle: PathBuf,

        /// Secret variable name (`[A-Za-z_][A-Za-z0-9_]*`).
        key: SecretName,

        /// Preserve trailing newline(s) from stdin.
        #[arg(long)]
        raw: bool,
    },

    /// Remove a secret key from an existing bundle inside `[bundles].allowed_roots` (requires `allow_write = true`).
    Unset {
        /// Target bundle path inside `[bundles].allowed_roots`.
        bundle: PathBuf,

        /// Secret variable name to remove.
        key: SecretName,

        /// Succeed without error when the key is already absent.
        #[arg(long)]
        if_exists: bool,
    },

    /// Deliver `{ "bundle": { "KEY": "value" } }` JSON from stdin into bundles inside `[bundles].allowed_roots` (requires `allow_write = true`).
    Deliver,
}
