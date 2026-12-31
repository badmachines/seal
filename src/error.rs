//! Error types for `seal`.
//!
//! Error messages intentionally never include raw secret values.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

use crate::model::PackageManager;

/// Errors returned by `seal` operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SealError {
    /// A secret variable name does not match `[A-Za-z_][A-Za-z0-9_]*`.
    #[error("invalid secret name {name:?}: expected [A-Za-z_][A-Za-z0-9_]*")]
    InvalidSecretName {
        /// The offending variable name.
        name: String,
    },

    /// A secret variable uses a reserved tool prefix (`SOPS_`, `AGE_`, `INFISICAL_`, `SEAL_`, `OP_`).
    #[error(
        "reserved secret name {name:?}: prefixes SOPS_, AGE_, INFISICAL_, SEAL_, and OP_ are forbidden"
    )]
    ReservedSecretName {
        /// The offending variable name.
        name: String,
    },

    /// A secret variable collides with a session-owned environment variable.
    #[error("session-owned environment variable {name:?} cannot be injected by a secret bundle")]
    SessionSecretName {
        /// The offending variable name.
        name: String,
    },

    /// A broker profile name is malformed.
    #[error("invalid profile name {name:?}: expected lowercase [a-z0-9][a-z0-9-]*")]
    InvalidProfileName {
        /// The offending profile name.
        name: String,
    },

    /// The same broker profile appeared more than once in a profile list.
    #[error("duplicate profile {profile:?} in profile list")]
    DuplicateProfile {
        /// Duplicated profile name.
        profile: String,
    },

    /// A 1Password secret reference does not start with `op://vault/item/field`.
    #[error("invalid 1Password reference {reference:?}: expected op://<vault>/<item>/<field>")]
    InvalidOpRef {
        /// The offending reference string.
        reference: String,
    },

    /// Secret value was empty.
    #[error("secret value must not be empty")]
    EmptySecretValue,

    /// Secret value contained a NUL byte.
    #[error("secret value must not contain NUL bytes")]
    SecretContainsNull,

    /// Secret bytes were not valid UTF-8.
    #[error("{context}: payload is not valid UTF-8")]
    InvalidUtf8 {
        /// Human-readable operation context.
        context: String,
    },

    /// Two profiles or bundles attempted to inject the same environment variable.
    #[error("duplicate secret key {key:?} defined in both {first:?} and {second:?}")]
    DuplicateKeyAcrossSources {
        /// Colliding key name.
        key: String,
        /// First source defining the key.
        first: String,
        /// Second source defining the key.
        second: String,
    },

    /// A requested profile was not declared in the host broker policy.
    #[error("profile {profile:?} is not declared in {policy_path}")]
    ProfileNotFound {
        /// Missing profile name.
        profile: String,
        /// Path to the policy file that was consulted.
        policy_path: PathBuf,
    },

    /// Multiple profiles were requested that belong to different companies.
    #[error(
        "profiles {first:?} ({first_company}) and {second:?} ({second_company}) belong to different companies"
    )]
    MixedCompanies {
        /// First profile name.
        first: String,
        /// First profile's company.
        first_company: String,
        /// Conflicting profile name.
        second: String,
        /// Conflicting profile's company.
        second_company: String,
    },

    /// A bundle path did not match any `creation_rules` entry in `.sops.yaml`.
    #[error("no creation_rule in .sops.yaml matches {path}")]
    NoMatchingCreationRule {
        /// Repo-relative bundle path.
        path: PathBuf,
    },

    /// A matching `creation_rule` declared zero `age` recipients.
    #[error("creation_rule matching {path} declares zero age recipients")]
    EmptyAgeRecipients {
        /// Repo-relative bundle path.
        path: PathBuf,
    },

    /// A bundle file does not exist.
    #[error("bundle not found: {path}")]
    BundleNotFound {
        /// Missing file path.
        path: PathBuf,
    },

    /// A profile's bundle was absent from both the repo source and deployed directory.
    #[error("bundle for profile {profile:?} not found at {repo_path} or {deployed_path}")]
    ProfileBundleNotFound {
        /// Profile name.
        profile: String,
        /// Candidate path inside `--repo`.
        repo_path: PathBuf,
        /// Candidate path in the broker's deployed profiles directory.
        deployed_path: PathBuf,
    },

    /// A target path exists but is not a regular file (e.g. a directory).
    #[error("expected a regular file at {path}")]
    NotARegularFile {
        /// Offending path.
        path: PathBuf,
    },

    /// A symlink was encountered where a regular file or non-symlink path is required.
    #[error("symlinks are disallowed: {path}")]
    SymlinkDisallowed {
        /// Offending symlink path.
        path: PathBuf,
    },

    /// A bundle path does not end with `.sops.json`, `.sops.yaml`, or `.sops.yml`.
    #[error(
        "unsupported bundle extension for {path}: expected .sops.json, .sops.yaml, or .sops.yml"
    )]
    UnsupportedBundleFormat {
        /// Unsupported path.
        path: PathBuf,
    },

    /// A SOPS bundle failed structural parsing.
    #[error("malformed SOPS bundle {path}: {reason}")]
    MalformedBundle {
        /// Bundle path.
        path: PathBuf,
        /// Sanitized failure details (never raw secret lines).
        reason: String,
    },

    /// A `deliver` JSON payload was invalid.
    #[error("invalid deliveries payload: {reason}")]
    InvalidDeliveries {
        /// Validation failure description.
        reason: String,
    },

    /// A secret key was not found when attempting to unset it.
    #[error("secret key {key:?} not found in {path}")]
    KeyNotFound {
        /// Missing key name.
        key: String,
        /// Bundle path.
        path: PathBuf,
    },

    /// The host broker policy file does not exist or cannot be read.
    #[error("host broker policy is unavailable at {path}: {source}")]
    PolicyUnavailable {
        /// Expected policy file path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// A command invocation failed.
    #[error("{program} failed (exit {}): {stderr}", status.map_or_else(|| "signal".to_owned(), |c| c.to_string()))]
    ExternalCommandFailed {
        /// Program name.
        program: String,
        /// Exit code if terminated normally.
        status: Option<i32>,
        /// Sanitized stderr excerpt.
        stderr: String,
    },

    /// A repository path escaped the repository root.
    #[error("path {path} must reside inside repository root {repo_root}")]
    PathOutsideRepo {
        /// Offending path.
        path: PathBuf,
        /// Repository root path.
        repo_root: PathBuf,
    },

    /// Missing required command arguments for `seal run`.
    #[error("a command is required after `--`")]
    MissingRunCommand,

    /// An I/O operation failed.
    #[error("{context}: {source}")]
    Io {
        /// Human-readable operation context.
        context: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// JSON serialization or deserialization failed.
    #[error("{context}: {reason}")]
    Json {
        /// Human-readable operation context.
        context: String,
        /// Sanitized failure details (never raw secret values).
        reason: String,
    },

    /// YAML deserialization failed.
    #[error("{context}: {reason}")]
    Yaml {
        /// Human-readable operation context.
        context: String,
        /// Sanitized failure details (never raw YAML snippets).
        reason: String,
    },

    /// A `path_regex` in `.sops.yaml` failed to compile.
    #[error("invalid path_regex {pattern:?} in .sops.yaml: {reason}")]
    Regex {
        /// Pattern string.
        pattern: String,
        /// Regex compilation error description.
        reason: String,
    },

    /// An `age` recipient in `.sops.yaml` failed cryptographic validation.
    #[error("invalid age recipient {recipient:?} in .sops.yaml: {reason}")]
    InvalidAgeRecipient {
        /// The offending recipient string (redacted if a private key was supplied).
        recipient: String,
        /// Validation failure description.
        reason: String,
    },

    /// Optional `.seal.toml` configuration failed to parse or validate.
    #[error("{context}: {reason}")]
    Config {
        /// Human-readable operation context.
        context: String,
        /// Sanitized failure details (never raw file snippets).
        reason: String,
    },

    /// A 1Password vault or item title argument was invalid.
    #[error("invalid 1Password {field}: {reason}")]
    InvalidOpItemTarget {
        /// Parameter name (`vault` or `title`).
        field: String,
        /// Validation failure description.
        reason: String,
    },

    /// No `age` key source is configured (CLI flag, `.seal.toml`, user config, or ambient SOPS key).
    #[error(
        "seal is not initialized: run `seal init`, pass --age-key-file/--age-key-op-ref, configure .seal.toml, or set SOPS_AGE_KEY*"
    )]
    NotInitialized,

    /// User configuration file already exists and `--force` was not supplied.
    #[error("user config already exists at {path}; pass --force to overwrite")]
    ConfigAlreadyExists {
        /// Existing user configuration file path.
        path: PathBuf,
    },

    /// A release version tag failed strict semver validation.
    #[error("invalid version tag {tag:?}: {reason}")]
    InvalidVersionTag {
        /// Offending version tag.
        tag: String,
        /// Validation failure description.
        reason: String,
    },

    /// The installed binary is managed by an external package manager.
    #[error("seal binary at {path} is managed by {manager}; upgrade with: {upgrade_command}")]
    ManagedInstall {
        /// Package manager owning the installation.
        manager: PackageManager,
        /// Installed executable path.
        path: PathBuf,
        /// Exact package-manager upgrade command.
        upgrade_command: String,
    },

    /// No prebuilt `seal` release binary is published for this OS/architecture.
    #[error("unsupported platform {os}/{arch} for prebuilt seal releases")]
    UnsupportedPlatform {
        /// Operating system name.
        os: String,
        /// CPU architecture name.
        arch: String,
    },

    /// Downloaded release archive failed SHA-256 verification.
    #[error("SHA-256 checksum mismatch for {archive}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// Archive filename.
        archive: String,
        /// Expected SHA-256 hex digest from `SHA256SUMS.txt`.
        expected: String,
        /// Computed SHA-256 hex digest of the downloaded file.
        actual: String,
    },

    /// A self-update step failed verification or release resolution.
    #[error("{context}: {reason}")]
    UpdateFailed {
        /// Human-readable operation context.
        context: String,
        /// Failure details.
        reason: String,
    },

    /// A broker configuration file failed security, syntax, or schema validation.
    #[error("broker config {path}: {reason}")]
    BrokerConfig {
        /// Path to the broker configuration file.
        path: PathBuf,
        /// Sanitized validation failure description.
        reason: String,
    },

    /// The broker denied a caller, command, bundle, or configuration override.
    #[error("broker denied: {reason}")]
    BrokerDenied {
        /// Human-readable denial reason (never contains secret values).
        reason: String,
    },

    /// A broker operation requires root privileges.
    #[error("{context} requires root privileges (re-run with sudo)")]
    BrokerNotRoot {
        /// Operation requiring root.
        context: String,
    },

    /// Privilege separation, user resolution, or kernel hardening failed.
    #[error("broker privilege error ({context}): {reason}")]
    BrokerPrivilege {
        /// Operation context.
        context: String,
        /// Sanitized failure details.
        reason: String,
    },

    /// `seal broker` privilege separation is only supported on Unix platforms.
    #[error("seal broker is only supported on Unix platforms")]
    BrokerUnsupportedPlatform,
}
