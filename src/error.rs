//! Error types for `seal`.
//!
//! Error messages intentionally never include raw secret values.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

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

    /// A secret variable uses a reserved tool prefix (`SOPS_`, `AGE_`, `INFISICAL_`).
    #[error("reserved secret name {name:?}: prefixes SOPS_, AGE_, and INFISICAL_ are forbidden")]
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

    /// A bundle file does not exist.
    #[error("bundle not found: {path}")]
    BundleNotFound {
        /// Missing file path.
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
        /// Failure details.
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

    /// One or more bundles failed `seal verify`.
    #[error("verification failed for {failures} bundle(s)")]
    VerificationFailed {
        /// Count of failing bundles.
        failures: usize,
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
    #[error("{context}: {source}")]
    Json {
        /// Human-readable operation context.
        context: String,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// YAML deserialization failed.
    #[error("{context}: {source}")]
    Yaml {
        /// Human-readable operation context.
        context: String,
        /// Underlying YAML error.
        #[source]
        source: Box<serde_saphyr::Error>,
    },

    /// A `path_regex` in `.sops.yaml` failed to compile.
    #[error("invalid path_regex {pattern:?} in .sops.yaml: {source}")]
    Regex {
        /// Pattern string.
        pattern: String,
        /// Underlying regex error.
        #[source]
        source: regex::Error,
    },
}
