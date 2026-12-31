//! Command-line interface definitions (`clap` v4).

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use seal::model::{OpItemSegment, OpReference, SecretName, UserConfigMode, VersionTag};
use seal::policy::{DEFAULT_BROKER_PATH, DEFAULT_POLICY_PATH};

/// CLI value-enum wrapper for [`UserConfigMode`] (keeps `libseal` free of `clap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitModeArg {
    /// Resolve `age` keys via 1Password (`op`) and `.seal.toml`.
    Op,
    /// Use an explicit local `age` private key file.
    File,
    /// Delegate to ambient `SOPS_AGE_KEY*` env vars or default SOPS `keys.txt`.
    Ambient,
}

impl From<InitModeArg> for UserConfigMode {
    fn from(value: InitModeArg) -> Self {
        match value {
            InitModeArg::Op => Self::Op,
            InitModeArg::File => Self::File,
            InitModeArg::Ambient => Self::Ambient,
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

/// Supported `seal` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize user-level `seal` preferences in `~/.config/seal/config.toml`.
    Init {
        /// Key resolution mode (`op`, `file`, or `ambient`). Omit on a TTY for interactive setup.
        #[arg(long, value_enum)]
        mode: Option<InitModeArg>,

        /// Optional default 1Password `op://` reference (only valid with `--mode op`).
        #[arg(long = "op-ref", value_name = "OP_REF")]
        op_ref: Option<OpReference>,

        /// Path to local `age` private key file (required with `--mode file`).
        #[arg(long = "key-file", value_name = "PATH")]
        key_file: Option<PathBuf>,

        /// Overwrite an existing user config without prompting.
        #[arg(long)]
        force: bool,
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
