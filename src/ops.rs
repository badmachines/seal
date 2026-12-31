//! Core secret operations for `seal` with injected `sops` and `op` runners.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::age_keys::{
    generate_x25519_keypair, redact_recipient_for_error, validate_age_recipient,
};
use crate::atomic_fs::{AtomicWritePermissions, write_file_atomic};
use crate::config::{
    AgeKeyResolver, ResolvedAgeKey, SealConfig, UserConfig, default_sops_age_key_file,
    resolve_user_config_path,
};
use crate::error::SealError;
use crate::model::{
    AgeRecipient, BrokerPolicyStatus, BundleCheck, BundleDiff, BundleFormat, BundleKeys,
    BundleSummary, DeserializedSecret, DoctorReport, InitOutcome, KeygenOutcome,
    MissingRecipientFinding, OpItemSegment, OpReference, ParityCheck, ProfileEntry, ProfileName,
    RekeyOutcome, RekeyStatus, SealConfigStatus, SecretName, SecretValue, SopsConfigStatus,
    StrayFileFinding, ToolStatus, UnsetMode, UnsetOutcome, UserConfigStatus, VerifyReport,
    WriteOutcome, WriteStatus,
};
use crate::onepassword::OpRunner;
use crate::policy::{
    BrokerPolicy, RepoBundlePath, RepoRoot, SopsConfig, require_regular_bundle_file,
    resolve_bundle_input,
};
use crate::sops::{SopsRunner, inspect_bundle_metadata};

struct BundleDelivery {
    abs: PathBuf,
    format: BundleFormat,
    entries: BTreeMap<SecretName, SecretValue>,
}

struct PlannedRekey {
    rel: String,
    recipient_count: usize,
    needs_update: bool,
    age_key: Option<ResolvedAgeKey>,
}

/// Lists host broker profiles from `policy_path`.
///
/// # Errors
///
/// Returns [`SealError::PolicyUnavailable`] or [`SealError::Json`].
pub fn list_profiles(policy_path: &Path) -> Result<Vec<ProfileEntry>, SealError> {
    let policy = BrokerPolicy::load(policy_path)?;
    Ok(policy
        .profiles
        .into_iter()
        .map(|(profile, meta)| ProfileEntry {
            profile,
            company: meta.company,
            source: meta.source,
        })
        .collect())
}

/// Discovers and summarizes all SOPS bundles under `repo_root`.
///
/// # Errors
///
/// Returns [`SealError`] if directory traversal or bundle inspection fails.
pub fn list_bundles(repo_root: &Path) -> Result<Vec<BundleSummary>, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let discovered = repo.discover_bundles()?;
    let mut summaries = Vec::with_capacity(discovered.len());
    for entry in discovered {
        let format = BundleFormat::from_path(&entry.abs)?;
        let meta = inspect_bundle_metadata(&entry.abs)?;
        summaries.push(BundleSummary {
            path: entry.rel,
            format,
            key_count: meta.keys.len(),
            recipient_count: meta.age_recipients.len(),
        });
    }
    Ok(summaries)
}

/// Lists secret key names (never values, zero decryption) for either a bundle
/// file path or a declared broker profile name.
///
/// Relative paths resolve against `repo_root` first (then CWD if absent from
/// `repo_root`). Only valid [`ProfileName`] tokens without path separators or
/// `.sops.*` extensions fall through to host broker policy lookup.
///
/// # Errors
///
/// Returns [`SealError`] if the target cannot be resolved or parsed.
pub fn inspect_keys(
    target: &str,
    repo_root: &Path,
    policy_path: &Path,
) -> Result<BundleKeys, SealError> {
    let candidate = Path::new(target);
    let looks_like_profile = ProfileName::parse(target).is_ok();

    let resolved = if looks_like_profile {
        resolve_profile_bundle_path(target, repo_root, policy_path)?
    } else {
        resolve_bundle_input(candidate, repo_root)?
    };

    let meta = inspect_bundle_metadata(&resolved)?;
    Ok(BundleKeys {
        target: target.to_owned(),
        path: resolved,
        keys: meta.keys,
    })
}

/// Compares secret key names between two bundles or broker profiles without
/// decrypting either file.
///
/// # Errors
///
/// Returns [`SealError`] if either target cannot be resolved or parsed.
pub fn diff_keys(
    left: &str,
    right: &str,
    repo_root: &Path,
    policy_path: &Path,
) -> Result<BundleDiff, SealError> {
    let left_keys = inspect_keys(left, repo_root, policy_path)?;
    let right_keys = inspect_keys(right, repo_root, policy_path)?;

    let left_set: BTreeSet<&str> = left_keys.keys.iter().map(String::as_str).collect();
    let right_set: BTreeSet<&str> = right_keys.keys.iter().map(String::as_str).collect();

    let only_in_left: Vec<String> = left_set
        .difference(&right_set)
        .map(|k| (*k).to_owned())
        .collect();
    let only_in_right: Vec<String> = right_set
        .difference(&left_set)
        .map(|k| (*k).to_owned())
        .collect();
    let in_sync = only_in_left.is_empty() && only_in_right.is_empty();

    Ok(BundleDiff {
        left: left_keys.target,
        left_path: left_keys.path,
        right: right_keys.target,
        right_path: right_keys.path,
        in_sync,
        only_in_left,
        only_in_right,
    })
}

fn resolve_profile_bundle_path(
    profile: &str,
    repo_root: &Path,
    policy_path: &Path,
) -> Result<PathBuf, SealError> {
    let policy = BrokerPolicy::load(policy_path)?;
    let Some(entry) = policy.profiles.get(profile) else {
        return Err(SealError::ProfileNotFound {
            profile: profile.to_owned(),
            policy_path: policy_path.to_path_buf(),
        });
    };

    let repo_candidate = match RepoRoot::open(repo_root) {
        Ok(repo) => {
            let resolved = repo.resolve_bundle_path(Path::new(&entry.source))?;
            if fs::symlink_metadata(&resolved.abs).is_ok() {
                return Ok(resolved.abs);
            }
            resolved.abs
        }
        Err(_) => repo_root.join(&entry.source),
    };

    let deployed = policy
        .runtime
        .profiles_directory
        .join(format!("{profile}.sops.json"));
    if fs::symlink_metadata(&deployed).is_ok() {
        return Ok(deployed);
    }

    Err(SealError::ProfileBundleNotFound {
        profile: profile.to_owned(),
        repo_path: repo_candidate,
        deployed_path: deployed,
    })
}

fn resolve_repo_targets(
    repo: &RepoRoot,
    explicit_paths: &[PathBuf],
) -> Result<Vec<RepoBundlePath>, SealError> {
    if explicit_paths.is_empty() {
        repo.discover_bundles()
    } else {
        let mut resolved = Vec::with_capacity(explicit_paths.len());
        for path in explicit_paths {
            resolved.push(repo.resolve_bundle_path(path)?);
        }
        Ok(resolved)
    }
}

/// Whether a prepared `set` target already exists on disk or will be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetTargetState {
    /// Target bundle already exists as a regular file.
    Existing,
    /// Target bundle does not exist yet and matched a `.sops.yaml` creation rule.
    New,
}

enum PreparedSetKind {
    Existing {
        age_key: ResolvedAgeKey,
        current: BTreeMap<String, SecretValue>,
    },
    New,
}

/// Validated target metadata produced by [`prepare_set_target`] and consumed
/// by [`set_secret_prepared`] to fail fast on path, `.sops.yaml`, key-resolution,
/// or decryption errors before prompting or fetching from 1Password, without
/// decrypting existing bundles more than once.
pub struct PreparedSetTarget {
    repo: RepoRoot,
    bundle: RepoBundlePath,
    format: BundleFormat,
    kind: PreparedSetKind,
}

impl PreparedSetTarget {
    /// Returns the normalized repository-relative bundle path.
    #[must_use]
    pub fn relative_path(&self) -> &str {
        &self.bundle.rel
    }

    /// Returns whether the target bundle already exists or will be newly created.
    #[must_use]
    pub const fn state(&self) -> SetTargetState {
        match self.kind {
            PreparedSetKind::Existing { .. } => SetTargetState::Existing,
            PreparedSetKind::New => SetTargetState::New,
        }
    }
}

impl fmt::Debug for PreparedSetTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("PreparedSetTarget");
        s.field("bundle", &self.bundle.rel)
            .field("format", &self.format)
            .field("state", &self.state());
        if let PreparedSetKind::Existing { current, .. } = &self.kind {
            s.field("preloaded_keys", &current.len());
        }
        s.finish_non_exhaustive()
    }
}

/// Pre-validates the target bundle path, extension, and either decrypts an
/// existing bundle once upfront or validates the `.sops.yaml` creation rule for
/// a new bundle before reading or prompting for a secret value.
///
/// New bundles require no `age` private key and never invoke `keys` or `sops`
/// during preparation. Existing bundles resolve the `age` key and decrypt once
/// here so missing or invalid keys fail immediately before prompting or calling
/// 1Password.
///
/// # Errors
///
/// Returns [`SealError`] if the path escapes `repo_root`, is a symlink or
/// directory, has an unsupported extension, lacks a matching non-empty `age`
/// creation rule in `.sops.yaml` (for new bundles), or fails key resolution or
/// SOPS decryption (for existing bundles).
pub fn prepare_set_target(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: &Path,
    bundle: &Path,
) -> Result<PreparedSetTarget, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let resolved = repo.resolve_bundle_path(bundle)?;
    let format = BundleFormat::from_path(&resolved.abs)?;

    let kind = match fs::symlink_metadata(&resolved.abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed { path: resolved.abs });
            }
            if !meta.file_type().is_file() {
                return Err(SealError::NotARegularFile { path: resolved.abs });
            }
            let age_key = keys.resolve(Some(&resolved.rel))?;
            let current = sops.decrypt_map(&resolved.abs, format, &age_key)?;
            PreparedSetKind::Existing { age_key, current }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let config = SopsConfig::load(repo.as_path())?;
            let Some(recipients) = config.expected_recipients(&resolved.rel) else {
                return Err(SealError::NoMatchingCreationRule {
                    path: PathBuf::from(&resolved.rel),
                });
            };
            if recipients.is_empty() {
                return Err(SealError::EmptyAgeRecipients {
                    path: PathBuf::from(&resolved.rel),
                });
            }
            PreparedSetKind::New
        }
        Err(source) => {
            return Err(SealError::Io {
                context: format!("inspecting {}", resolved.abs.display()),
                source,
            });
        }
    };

    Ok(PreparedSetTarget {
        repo,
        bundle: resolved,
        format,
        kind,
    })
}

/// Writes or updates a single key in a SOPS bundle.
///
/// New bundles are written atomically via a temporary file in the same parent
/// directory and renamed into place. Existing bundles are decrypted once and
/// left byte-identical when the value already matches.
///
/// # Errors
///
/// Returns [`SealError`] on validation, `.sops.yaml`, filesystem, or `sops` failure.
pub fn set_secret(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    value: &SecretValue,
) -> Result<WriteOutcome, SealError> {
    let target = prepare_set_target(sops, keys, repo_root, bundle)?;
    set_secret_prepared(sops, target, key, value)
}

/// Writes or updates a single key using an already-validated [`PreparedSetTarget`].
///
/// Consumes `target` so preloaded secret values and inline `age` keys are
/// scrubbed on return and stale snapshots cannot be reused.
///
/// # Errors
///
/// Returns [`SealError`] on filesystem or `sops` failure.
pub fn set_secret_prepared(
    sops: &dyn SopsRunner,
    target: PreparedSetTarget,
    key: &SecretName,
    value: &SecretValue,
) -> Result<WriteOutcome, SealError> {
    let PreparedSetTarget {
        repo,
        bundle,
        format,
        kind,
    } = target;

    match kind {
        PreparedSetKind::New => {
            let mut entries = BTreeMap::new();
            entries.insert(key.clone(), value.clone());
            let encrypted = sops.encrypt_new(repo.as_path(), &bundle.rel, format, &entries)?;
            write_file_atomic(
                &bundle.abs,
                encrypted.as_bytes(),
                AtomicWritePermissions::Default,
            )?;
            Ok(WriteOutcome {
                bundle: bundle.rel,
                key: key.to_string(),
                status: WriteStatus::Created,
            })
        }
        PreparedSetKind::Existing { age_key, current } => {
            let unchanged = current
                .get(key.as_str())
                .is_some_and(|existing| existing == value);
            drop(current);
            if unchanged {
                return Ok(WriteOutcome {
                    bundle: bundle.rel,
                    key: key.to_string(),
                    status: WriteStatus::Unchanged,
                });
            }

            sops.set_key(repo.as_path(), &bundle.rel, format, key, value, &age_key)?;
            Ok(WriteOutcome {
                bundle: bundle.rel,
                key: key.to_string(),
                status: WriteStatus::Written,
            })
        }
    }
}

/// Removes a key from an existing SOPS bundle.
///
/// # Errors
///
/// Returns [`SealError::KeyNotFound`] if the key is absent under
/// [`UnsetMode::RequirePresent`].
pub fn unset_secret(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    mode: UnsetMode,
) -> Result<UnsetOutcome, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let resolved = repo.resolve_bundle_path(bundle)?;
    let meta = inspect_bundle_metadata(&resolved.abs)?;
    let present = meta
        .keys
        .binary_search_by(|k| k.as_str().cmp(key.as_str()))
        .is_ok();

    if !present {
        return match mode {
            UnsetMode::IfExists => Ok(UnsetOutcome {
                bundle: resolved.rel,
                key: key.to_string(),
                removed: false,
            }),
            UnsetMode::RequirePresent => Err(SealError::KeyNotFound {
                key: key.to_string(),
                path: resolved.abs,
            }),
        };
    }

    let age_key = keys.resolve(Some(&resolved.rel))?;
    sops.unset_key(repo.as_path(), &resolved.rel, key, &age_key)?;
    Ok(UnsetOutcome {
        bundle: resolved.rel,
        key: key.to_string(),
        removed: true,
    })
}

/// Reads a secret from 1Password (`op read`) and seals it into a SOPS bundle.
///
/// # Errors
///
/// Returns [`SealError`] if target validation, `op read`, or SOPS encryption fails.
pub fn import_from_op(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    reference: &OpReference,
) -> Result<WriteOutcome, SealError> {
    let target = prepare_set_target(sops, keys, repo_root, bundle)?;
    let secret = op.read_secret(reference)?;
    set_secret_prepared(sops, target, key, &secret)
}

/// Reads a JSON deliveries document `{ "bundle": { "KEY": "value" } }` from
/// `reader` and updates only keys whose decrypted value changed.
///
/// Rejects duplicate normalized bundle paths, escaping paths, symlinks, and
/// invalid or empty keys/values.
///
/// # Errors
///
/// Returns [`SealError::InvalidDeliveries`] on schema violations or any SOPS error.
pub fn deliver_from_reader<R: Read>(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: &Path,
    mut reader: R,
) -> Result<Vec<WriteOutcome>, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let mut raw = Zeroizing::new(String::new());
    reader
        .read_to_string(&mut raw)
        .map_err(|source| SealError::Io {
            context: "reading deliveries JSON from stdin".to_owned(),
            source,
        })?;

    let parsed: BTreeMap<String, BTreeMap<String, DeserializedSecret>> =
        serde_json::from_str(&raw).map_err(|err| SealError::InvalidDeliveries {
            reason: format!(
                "expected JSON object mapping bundle paths to string key/value objects (line {}, column {})",
                err.line(),
                err.column()
            ),
        })?;
    drop(raw);

    if parsed.is_empty() {
        return Err(SealError::InvalidDeliveries {
            reason: "deliveries object must not be empty".to_owned(),
        });
    }

    let mut plan: BTreeMap<String, BundleDelivery> = BTreeMap::new();

    for (bundle_str, kv_obj) in parsed {
        let resolved = repo.resolve_bundle_path(Path::new(&bundle_str))?;
        let format = BundleFormat::from_path(&resolved.abs)?;
        require_regular_bundle_file(&resolved.abs)?;
        if plan.contains_key(&resolved.rel) {
            return Err(SealError::InvalidDeliveries {
                reason: format!(
                    "duplicate bundle path {:?} in deliveries payload",
                    resolved.rel
                ),
            });
        }
        if kv_obj.is_empty() {
            return Err(SealError::InvalidDeliveries {
                reason: format!("{}: delivers zero keys", resolved.rel),
            });
        }

        let mut entries = BTreeMap::new();
        for (key_str, raw_secret) in kv_obj {
            let key = SecretName::parse(&key_str)?;
            let secret = raw_secret.into_secret_value()?;
            entries.insert(key, secret);
        }
        plan.insert(
            resolved.rel,
            BundleDelivery {
                abs: resolved.abs,
                format,
                entries,
            },
        );
    }

    // Pre-resolve every bundle's age key before decrypting or mutating any bundle
    // so a NotInitialized or key-fetch error on a later bundle never leaves
    // earlier bundles partially mutated.
    let mut resolved_keys: Vec<(String, BundleDelivery, ResolvedAgeKey)> =
        Vec::with_capacity(plan.len());
    for (rel_path, delivery) in plan {
        let age_key = keys.resolve(Some(&rel_path))?;
        resolved_keys.push((rel_path, delivery, age_key));
    }

    let mut outcomes = Vec::new();
    for (rel_path, delivery, age_key) in resolved_keys {
        let existing = sops.decrypt_map(&delivery.abs, delivery.format, &age_key)?;
        for (key, value) in delivery.entries {
            if existing
                .get(key.as_str())
                .is_some_and(|held| held == &value)
            {
                outcomes.push(WriteOutcome {
                    bundle: rel_path.clone(),
                    key: key.to_string(),
                    status: WriteStatus::Unchanged,
                });
            } else {
                sops.set_key(
                    repo.as_path(),
                    &rel_path,
                    delivery.format,
                    &key,
                    &value,
                    &age_key,
                )?;
                outcomes.push(WriteOutcome {
                    bundle: rel_path.clone(),
                    key: key.to_string(),
                    status: WriteStatus::Written,
                });
            }
        }
    }

    Ok(outcomes)
}

/// Rekeys SOPS bundles whose `age` recipients have drifted from `.sops.yaml`.
///
/// Deduplicates targets, validates every creation rule and bundle metadata
/// upfront before mutating any file, and leaves bundles whose recipients
/// already match `.sops.yaml` byte-identical.
///
/// # Errors
///
/// Returns [`SealError`] if `.sops.yaml` cannot be loaded, a bundle lacks a
/// valid creation rule, metadata inspection fails, or `sops updatekeys` fails.
pub fn rekey_bundles(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: &Path,
    explicit_paths: &[PathBuf],
) -> Result<Vec<RekeyOutcome>, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let config = SopsConfig::load(repo.as_path())?;
    let raw_targets = resolve_repo_targets(&repo, explicit_paths)?;

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut plan: Vec<PlannedRekey> = Vec::with_capacity(raw_targets.len());

    // Planning pass: validate all targets and inspect metadata before mutating any bundle.
    for target in raw_targets {
        if !seen.insert(target.rel.clone()) {
            continue;
        }
        let Some(expected) = config.expected_recipients(&target.rel) else {
            return Err(SealError::NoMatchingCreationRule {
                path: PathBuf::from(&target.rel),
            });
        };
        if expected.is_empty() {
            return Err(SealError::EmptyAgeRecipients {
                path: PathBuf::from(&target.rel),
            });
        }

        let meta = inspect_bundle_metadata(&target.abs)?;
        plan.push(PlannedRekey {
            rel: target.rel,
            recipient_count: expected.len(),
            needs_update: meta.age_recipients != expected,
            age_key: None,
        });
    }

    // Key-resolution pass: resolve every needed age key before mutating any bundle
    // so a missing key or NotInitialized error leaves all bundles untouched.
    for item in &mut plan {
        if item.needs_update {
            item.age_key = Some(keys.resolve(Some(&item.rel))?);
        }
    }

    let mut outcomes = Vec::with_capacity(plan.len());
    for item in plan {
        let Some(age_key) = item.age_key else {
            outcomes.push(RekeyOutcome {
                bundle: item.rel,
                status: RekeyStatus::Unchanged,
                recipient_count: item.recipient_count,
            });
            continue;
        };

        sops.update_keys(repo.as_path(), &item.rel, &age_key)?;
        outcomes.push(RekeyOutcome {
            bundle: item.rel,
            status: RekeyStatus::Rekeyed,
            recipient_count: item.recipient_count,
        });
    }

    Ok(outcomes)
}

/// Generates a fresh X25519 `age` keypair in zeroized memory and stores it
/// directly in 1Password without touching disk.
///
/// # Errors
///
/// Returns [`SealError`] if OS randomness or 1Password item creation fails.
pub fn keygen_to_op(
    op: &dyn OpRunner,
    vault: &OpItemSegment,
    title: &OpItemSegment,
) -> Result<KeygenOutcome, SealError> {
    let (public_key, private_key) = generate_x25519_keypair()?;
    let op_ref = op.create_age_key_item(vault, title, &public_key, &private_key)?;
    drop(private_key);

    Ok(KeygenOutcome { public_key, op_ref })
}

/// Default repository-relative directory scanned for stray files and symlinks
/// when `seal verify --strict` is enabled.
pub const DEFAULT_SECRETS_DIR: &str = "secrets";

/// Regular non-bundle filenames permitted inside `--secrets-dir` under `--strict`.
pub const ALLOWED_NON_BUNDLE_NAMES: &[&str] = &["README.md", "AGENTS.md", ".gitkeep"];

/// Options controlling [`verify_bundles_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Enable strict AES-256-GCM nested-leaf checks, strict `sops.mac` format,
    /// non-empty `.sops.yaml` creation rules, and stray-file/symlink scanning
    /// under `secrets_dir`.
    pub strict: bool,
    /// Repository-relative directory scanned for stray files and symlinks when
    /// `strict` is enabled (defaults to `"secrets"`).
    pub secrets_dir: PathBuf,
    /// Public `age` recipients required on every `.sops.yaml` creation rule and
    /// every verified bundle.
    pub require_recipients: Vec<AgeRecipient>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            strict: false,
            secrets_dir: PathBuf::from(DEFAULT_SECRETS_DIR),
            require_recipients: Vec::new(),
        }
    }
}

/// Verifies SOPS bundles against `.sops.yaml` creation rules, secret-name
/// invariants, and (for repo-wide runs) `.seal.toml` parity groups without
/// decrypting any values.
///
/// # Errors
///
/// Returns [`SealError`] if `repo_root`, `.sops.yaml`, or `.seal.toml` cannot
/// be loaded or directory traversal fails.
pub fn verify_bundles(
    repo_root: &Path,
    explicit_paths: &[PathBuf],
) -> Result<VerifyReport, SealError> {
    verify_bundles_with_options(repo_root, explicit_paths, &VerifyOptions::default())
}

/// Verifies SOPS bundles with configurable strictness, `--secrets-dir` hygiene
/// scanning, and mandatory `--require-recipient` enforcement.
///
/// # Errors
///
/// Returns [`SealError`] if `repo_root`, `.sops.yaml`, or `.seal.toml` cannot
/// be loaded, `--secrets-dir` escapes `repo_root`, or filesystem traversal fails.
pub fn verify_bundles_with_options(
    repo_root: &Path,
    explicit_paths: &[PathBuf],
    options: &VerifyOptions,
) -> Result<VerifyReport, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let config = SopsConfig::load(repo.as_path())?;
    let seal_config = if explicit_paths.is_empty() {
        SealConfig::load_optional(repo.as_path())?
    } else {
        None
    };

    let required_set: BTreeSet<&str> = options
        .require_recipients
        .iter()
        .map(AgeRecipient::as_str)
        .collect();

    let mut config_errors = Vec::new();
    let mut missing_required_recipients = Vec::new();
    verify_sops_config_rules(
        &config,
        options.strict,
        &required_set,
        &mut config_errors,
        &mut missing_required_recipients,
    );

    let (stray_files, strict_discovered_bundles) = if options.strict {
        let scan = scan_secrets_dir(&repo, &options.secrets_dir)?;
        (scan.stray_files, scan.bundles)
    } else {
        (Vec::new(), Vec::new())
    };

    let mut targets = resolve_repo_targets(&repo, explicit_paths)?;
    if explicit_paths.is_empty() && !strict_discovered_bundles.is_empty() {
        let mut by_rel: BTreeMap<String, RepoBundlePath> = targets
            .into_iter()
            .map(|item| (item.rel.clone(), item))
            .collect();
        for item in strict_discovered_bundles {
            by_rel.entry(item.rel.clone()).or_insert(item);
        }
        targets = by_rel.into_values().collect();
    }

    let mut checks = Vec::with_capacity(targets.len());
    let mut inspected_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut failed = 0_usize;

    for target in targets {
        let check = verify_single_bundle(
            &target,
            &config,
            options.strict,
            &required_set,
            &mut inspected_keys,
            &mut missing_required_recipients,
        );
        if !check.ok {
            failed += 1;
        }
        checks.push(check);
    }

    let parity = match seal_config {
        Some(cfg) => verify_parity_groups(&repo, cfg.parity_groups(), &inspected_keys),
        None => Vec::new(),
    };
    let parity_failed = parity.iter().filter(|p| !p.ok).count();

    let ok = failed == 0
        && parity_failed == 0
        && config_errors.is_empty()
        && stray_files.is_empty()
        && missing_required_recipients.is_empty();

    Ok(VerifyReport {
        ok,
        strict: options.strict,
        checked: checks.len(),
        failed,
        bundles: checks,
        parity,
        config_errors,
        stray_files,
        missing_required_recipients,
    })
}

fn verify_sops_config_rules(
    config: &SopsConfig,
    strict: bool,
    required_set: &BTreeSet<&str>,
    config_errors: &mut Vec<String>,
    missing_required_recipients: &mut Vec<MissingRecipientFinding>,
) {
    if config.rule_count() == 0 {
        if strict {
            config_errors.push(".sops.yaml must declare at least one creation_rule".to_owned());
        }
        if !required_set.is_empty() {
            missing_required_recipients.push(MissingRecipientFinding {
                scope: "creation_rule".to_owned(),
                target: ".sops.yaml".to_owned(),
                missing: required_set.iter().map(|r| (*r).to_owned()).collect(),
            });
        }
        return;
    }

    for rule in config.rules() {
        if strict && rule.age_recipients.is_empty() {
            config_errors.push(format!(
                ".sops.yaml rule {:?}: declares zero valid age recipients",
                rule.path_regex
            ));
        }
        if !required_set.is_empty() {
            let present: BTreeSet<&str> = rule.age_recipients.iter().map(String::as_str).collect();
            let missing: Vec<String> = required_set
                .difference(&present)
                .map(|r| (*r).to_owned())
                .collect();
            if !missing.is_empty() {
                missing_required_recipients.push(MissingRecipientFinding {
                    scope: "creation_rule".to_owned(),
                    target: rule.path_regex.to_owned(),
                    missing,
                });
            }
        }
    }
}

fn verify_single_bundle(
    target: &RepoBundlePath,
    config: &SopsConfig,
    strict: bool,
    required_set: &BTreeSet<&str>,
    inspected_keys: &mut BTreeMap<String, BTreeSet<String>>,
    missing_required_recipients: &mut Vec<MissingRecipientFinding>,
) -> BundleCheck {
    let mut errors = Vec::new();
    let mut unencrypted_leaves = Vec::new();

    let (key_count, recipient_count) = match inspect_bundle_metadata(&target.abs) {
        Ok(meta) => {
            if meta.keys.is_empty() {
                errors.push("bundle contains zero secret keys".to_owned());
            }
            for key in &meta.keys {
                if let Err(err) = SecretName::parse(key) {
                    errors.push(err.to_string());
                }
            }
            if strict {
                unencrypted_leaves = meta.strict_unencrypted_leaves;
                for leaf in &unencrypted_leaves {
                    errors.push(format!("leaf {leaf:?} is not SOPS AES256_GCM encrypted"));
                }
                if !meta.keys.is_empty()
                    && meta.strict_encrypted_leaf_count == 0
                    && unencrypted_leaves.is_empty()
                {
                    errors.push("bundle contains zero encrypted leaf values".to_owned());
                }
                if !meta.has_strict_mac {
                    errors.push(
                        "missing or invalid sops.mac (expected SOPS AES256_GCM envelope)"
                            .to_owned(),
                    );
                }
                errors.extend(meta.age_metadata_errors);
            } else {
                unencrypted_leaves = meta.unencrypted_keys;
                for leaf in &unencrypted_leaves {
                    errors.push(format!("key {leaf:?} is not SOPS-encrypted"));
                }
                if !meta.has_valid_mac {
                    errors.push("missing or unencrypted sops.mac".to_owned());
                }
            }

            match config.expected_recipients(&target.rel) {
                Some([]) => {
                    errors.push(
                        "matching creation_rule in .sops.yaml declares zero age recipients"
                            .to_owned(),
                    );
                }
                Some(expected) => {
                    if meta.age_recipients != expected {
                        errors.push(format_recipient_drift(expected, &meta.age_recipients));
                    }
                }
                None => {
                    errors.push("matched no creation_rule in .sops.yaml".to_owned());
                }
            }

            if !required_set.is_empty() {
                let present: BTreeSet<&str> =
                    meta.age_recipients.iter().map(String::as_str).collect();
                let missing: Vec<String> = required_set
                    .difference(&present)
                    .map(|r| (*r).to_owned())
                    .collect();
                if !missing.is_empty() {
                    errors.push(format!(
                        "missing required age recipient(s): [{}]",
                        missing.join(", ")
                    ));
                    missing_required_recipients.push(MissingRecipientFinding {
                        scope: "bundle".to_owned(),
                        target: target.rel.clone(),
                        missing,
                    });
                }
            }

            let count = meta.keys.len();
            let rc = meta.age_recipients.len();
            inspected_keys.insert(target.rel.clone(), meta.keys.into_iter().collect());
            (count, rc)
        }
        Err(err) => {
            errors.push(err.to_string());
            (0, 0)
        }
    };

    let ok = errors.is_empty();
    BundleCheck {
        path: target.rel.clone(),
        ok,
        key_count,
        recipient_count,
        errors,
        unencrypted_leaves,
    }
}

struct SecretsDirScan {
    stray_files: Vec<StrayFileFinding>,
    bundles: Vec<RepoBundlePath>,
}

fn scan_secrets_dir(repo: &RepoRoot, secrets_dir: &Path) -> Result<SecretsDirScan, SealError> {
    let rel_dir = repo.normalize_rel_path(secrets_dir)?;
    let mut segments = Vec::new();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(part) => segments.push(part.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => {
                return Err(SealError::PathOutsideRepo {
                    path: secrets_dir.to_path_buf(),
                    repo_root: repo.as_path().to_path_buf(),
                });
            }
        }
    }
    if segments.is_empty() {
        return Err(SealError::Config {
            context: "validating --secrets-dir".to_owned(),
            reason: "--secrets-dir must point to a subdirectory inside --repo".to_owned(),
        });
    }

    let mut cursor = repo.as_path().to_path_buf();
    let mut rel_parts = Vec::with_capacity(segments.len());
    for segment in &segments {
        cursor.push(segment);
        rel_parts.push(segment.as_str());
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(SecretsDirScan {
                        stray_files: vec![StrayFileFinding {
                            path: rel_parts.join("/"),
                            reason: "symlinks are disallowed under secrets dir".to_owned(),
                        }],
                        bundles: Vec::new(),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Ok(SecretsDirScan {
                        stray_files: vec![StrayFileFinding {
                            path: rel_parts.join("/"),
                            reason: "secrets path is not a directory".to_owned(),
                        }],
                        bundles: Vec::new(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(SecretsDirScan {
                    stray_files: Vec::new(),
                    bundles: Vec::new(),
                });
            }
            Err(source) => {
                return Err(SealError::Io {
                    context: format!("inspecting {}", cursor.display()),
                    source,
                });
            }
        }
    }

    let mut findings = Vec::new();
    let mut bundles = Vec::new();
    let root_rel = segments.join("/");
    walk_secrets_dir_strict(&cursor, &root_rel, &mut findings, &mut bundles)?;
    findings.sort_by(|a, b| a.path.cmp(&b.path));
    bundles.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(SecretsDirScan {
        stray_files: findings,
        bundles,
    })
}

fn walk_secrets_dir_strict(
    dir: &Path,
    dir_rel: &str,
    findings: &mut Vec<StrayFileFinding>,
    bundles: &mut Vec<RepoBundlePath>,
) -> Result<(), SealError> {
    let entries = fs::read_dir(dir).map_err(|source| SealError::Io {
        context: format!("reading directory {}", dir.display()),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| SealError::Io {
            context: format!("reading entry in {}", dir.display()),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| SealError::Io {
            context: format!("inspecting {}", path.display()),
            source,
        })?;
        let name_owned = entry.file_name().to_string_lossy().into_owned();
        let rel = format!("{dir_rel}/{name_owned}");

        if file_type.is_symlink() {
            findings.push(StrayFileFinding {
                path: rel,
                reason: "symlinks are disallowed under secrets dir".to_owned(),
            });
        } else if file_type.is_dir() {
            if name_owned == ".git" {
                findings.push(StrayFileFinding {
                    path: rel,
                    reason: "nested .git directory is disallowed under secrets dir".to_owned(),
                });
            } else {
                walk_secrets_dir_strict(&path, &rel, findings, bundles)?;
            }
        } else if !file_type.is_file() {
            findings.push(StrayFileFinding {
                path: rel,
                reason: "non-regular file under secrets dir".to_owned(),
            });
        } else if BundleFormat::from_path(&path).is_ok() {
            bundles.push(RepoBundlePath { abs: path, rel });
        } else if !ALLOWED_NON_BUNDLE_NAMES.contains(&name_owned.as_str()) {
            findings.push(StrayFileFinding {
                path: rel,
                reason: "unencrypted or non-SOPS file under secrets dir".to_owned(),
            });
        }
    }
    Ok(())
}

fn verify_parity_groups(
    repo: &RepoRoot,
    groups: &[Vec<String>],
    inspected_keys: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<ParityCheck> {
    let mut results = Vec::with_capacity(groups.len());

    for group in groups {
        let mut errors = Vec::new();
        let mut seen_rels: BTreeSet<String> = BTreeSet::new();
        let mut member_sets: Vec<(String, BTreeSet<String>)> = Vec::with_capacity(group.len());

        for entry in group {
            match repo.resolve_bundle_path(Path::new(entry)) {
                Ok(resolved) => {
                    if !seen_rels.insert(resolved.rel.clone()) {
                        errors.push(format!(
                            "duplicate normalized bundle path {:?} in parity group",
                            resolved.rel
                        ));
                        continue;
                    }
                    if let Some(keys) = inspected_keys.get(&resolved.rel) {
                        member_sets.push((resolved.rel, keys.clone()));
                    } else {
                        match inspect_bundle_metadata(&resolved.abs) {
                            Ok(meta) => {
                                member_sets.push((resolved.rel, meta.keys.into_iter().collect()));
                            }
                            Err(err) => {
                                errors.push(format!("{}: {err}", resolved.rel));
                            }
                        }
                    }
                }
                Err(err) => {
                    errors.push(format!("{entry}: {err}"));
                }
            }
        }

        let mut union: BTreeSet<&str> = BTreeSet::new();
        for (_, keys) in &member_sets {
            for key in keys {
                union.insert(key.as_str());
            }
        }

        for (rel, keys) in &member_sets {
            let missing: Vec<&str> = union
                .iter()
                .copied()
                .filter(|k| !keys.contains(*k))
                .collect();
            if !missing.is_empty() {
                errors.push(format!("{rel}: missing keys [{}]", missing.join(", ")));
            }
        }

        results.push(ParityCheck {
            bundles: group.clone(),
            ok: errors.is_empty(),
            errors,
        });
    }

    results
}

fn format_recipient_drift(expected: &[String], actual: &[String]) -> String {
    let expected_set: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    let actual_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    let missing: Vec<&str> = expected_set.difference(&actual_set).copied().collect();
    let unexpected: Vec<String> = actual_set
        .difference(&expected_set)
        .map(|recipient| {
            if validate_age_recipient(recipient).is_ok() {
                (*recipient).to_owned()
            } else {
                redact_recipient_for_error(recipient)
            }
        })
        .collect();

    let mut parts = Vec::new();
    if !missing.is_empty() {
        parts.push(format!("missing: [{}]", missing.join(", ")));
    }
    if !unexpected.is_empty() {
        parts.push(format!("unexpected: [{}]", unexpected.join(", ")));
    }
    format!("age recipient drift ({})", parts.join("; "))
}

/// Explicit CLI/env `age` key flag configured on the invocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExplicitAgeKeyFlag {
    /// Neither `--age-key-file` nor `--age-key-op-ref` was specified.
    #[default]
    None,
    /// `--age-key-file` / `SEAL_AGE_KEY_FILE` was specified.
    File,
    /// `--age-key-op-ref` / `SEAL_AGE_KEY_OP_REF` was specified.
    OpRef,
}

/// Highest-precedence ambient `SOPS_AGE_KEY*` environment variable detected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AmbientSopsKeyEnv {
    /// No `SOPS_AGE_KEY*` environment variable is set.
    #[default]
    None,
    /// `SOPS_AGE_KEY_CMD` is set.
    Cmd,
    /// `SOPS_AGE_KEY` is set.
    Key,
    /// `SOPS_AGE_KEY_FILE` is set.
    File,
}

/// Ambient environment signals inspected by [`doctor`] without exposing secret values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorEnv {
    /// Explicit CLI/env `age` key flag configured for the invocation.
    pub explicit_flag: ExplicitAgeKeyFlag,
    /// Highest-precedence ambient `SOPS_AGE_KEY*` environment variable set.
    pub ambient_sops_key: AmbientSopsKeyEnv,
    /// Whether SOPS's default `keys.txt` file exists on disk.
    pub default_sops_key_file_exists: bool,
    /// Resolved user-level `~/.config/seal/config.toml` path to inspect.
    pub user_config_path: Option<PathBuf>,
    /// `OP_SERVICE_ACCOUNT_TOKEN` is set and non-empty.
    pub op_service_account_token_set: bool,
}

impl DoctorEnv {
    /// Inspects presence (never values) of relevant environment variables in
    /// the current process alongside explicit CLI key flags and user config path.
    #[must_use]
    pub fn from_process(
        explicit_flag: ExplicitAgeKeyFlag,
        user_config_override: Option<&Path>,
    ) -> Self {
        let ambient_sops_key = if is_non_empty_env("SOPS_AGE_KEY_CMD") {
            AmbientSopsKeyEnv::Cmd
        } else if is_non_empty_env("SOPS_AGE_KEY") {
            AmbientSopsKeyEnv::Key
        } else if is_non_empty_env("SOPS_AGE_KEY_FILE") {
            AmbientSopsKeyEnv::File
        } else {
            AmbientSopsKeyEnv::None
        };

        Self {
            explicit_flag,
            ambient_sops_key,
            default_sops_key_file_exists: default_sops_age_key_file()
                .is_some_and(|path| path.is_file()),
            user_config_path: resolve_user_config_path(user_config_override),
            op_service_account_token_set: is_non_empty_env("OP_SERVICE_ACCOUNT_TOKEN"),
        }
    }
}

/// Options controlling [`init_user_config`] overwrite behavior and next-step hints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InitOptions {
    /// Overwrite an existing user config file when `true`.
    pub force: bool,
    /// Whether the 1Password CLI (`op`) is available on this host.
    pub op_available: bool,
    /// Whether `OP_SERVICE_ACCOUNT_TOKEN` is set in the environment.
    pub op_service_account_token_set: bool,
}

/// Writes non-secret user preferences (`~/.config/seal/config.toml`) atomically
/// and computes actionable next steps for the selected mode.
///
/// # Errors
///
/// Returns [`SealError`] if writing the user config fails or an existing config
/// would be overwritten without `options.force`.
pub fn init_user_config(
    config_path: &Path,
    config: &UserConfig,
    options: InitOptions,
) -> Result<InitOutcome, SealError> {
    config.write_atomic(config_path, options.force)?;

    let mut next_steps = Vec::new();
    match config {
        UserConfig::Op { op_ref } => {
            if !options.op_available {
                next_steps.push(
                    "Install the 1Password CLI (`op`) and authenticate (`eval $(op signin)` or set `OP_SERVICE_ACCOUNT_TOKEN`).".to_owned(),
                );
            } else if !options.op_service_account_token_set {
                next_steps.push(
                    "Authenticate 1Password CLI with `eval $(op signin)` or set `OP_SERVICE_ACCOUNT_TOKEN`.".to_owned(),
                );
            }
            if op_ref.is_none() {
                next_steps.push(
                    "Configure `[[keys]]` rules in repository `.seal.toml`, or pass `--age-key-op-ref`."
                        .to_owned(),
                );
            }
        }
        UserConfig::File { age_key_file } => {
            if !age_key_file.is_file() {
                next_steps.push(format!(
                    "Key file {} does not exist yet; create or place your age key there (e.g. `age-keygen -o {}`).",
                    age_key_file.display(),
                    age_key_file.display()
                ));
            }
        }
        UserConfig::Ambient => {
            next_steps.push(
                "Ensure `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD`, or your default SOPS `keys.txt` is available when decrypting.".to_owned(),
            );
        }
    }

    Ok(InitOutcome {
        path: config_path.to_path_buf(),
        mode: config.mode(),
        op_ref: config.op_ref().cloned(),
        age_key_file: config.age_key_file().map(Path::to_path_buf),
        next_steps,
    })
}

fn is_non_empty_env(name: &str) -> bool {
    env::var_os(name).is_some_and(|value| !value.is_empty())
}

/// Checks local tooling (`sops`, `age`, `op`), active `age` key source,
/// `.sops.yaml`, `.seal.toml`, and broker policy.
#[must_use]
pub fn doctor(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    repo_root: &Path,
    policy_path: &Path,
    doctor_env: &DoctorEnv,
) -> DoctorReport {
    doctor_with_age_probe(sops, op, repo_root, policy_path, doctor_env, || {
        probe_binary_version("age")
    })
}

/// Checks local tooling with an injectable `age` probe and environment snapshot
/// for deterministic tests.
#[must_use]
pub fn doctor_with_age_probe<F>(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    repo_root: &Path,
    policy_path: &Path,
    doctor_env: &DoctorEnv,
    probe_age: F,
) -> DoctorReport
where
    F: FnOnce() -> Option<String>,
{
    let sops_ver = sops.version().ok();
    let age_ver = probe_age();
    let op_ver = op.version().ok();

    let sops_ok = sops_ver.is_some();
    let tools = vec![
        ToolStatus {
            name: "sops".to_owned(),
            available: sops_ok,
            version: sops_ver,
        },
        ToolStatus {
            name: "age".to_owned(),
            available: age_ver.is_some(),
            version: age_ver,
        },
        ToolStatus {
            name: "op".to_owned(),
            available: op_ver.is_some(),
            version: op_ver,
        },
    ];

    let sops_config = match SopsConfig::load(repo_root) {
        Ok(cfg) => SopsConfigStatus {
            ok: true,
            creation_rules: cfg.rule_count(),
            error: None,
        },
        Err(err) => SopsConfigStatus {
            ok: false,
            creation_rules: 0,
            error: Some(err.to_string()),
        },
    };

    let seal_config = match SealConfig::load_optional(repo_root) {
        Ok(Some(cfg)) => SealConfigStatus {
            present: true,
            ok: true,
            key_rules: cfg.key_rule_count(),
            parity_groups: cfg.parity_group_count(),
            error: None,
        },
        Ok(None) => SealConfigStatus {
            present: false,
            ok: true,
            key_rules: 0,
            parity_groups: 0,
            error: None,
        },
        Err(err) => SealConfigStatus {
            present: true,
            ok: false,
            key_rules: 0,
            parity_groups: 0,
            error: Some(err.to_string()),
        },
    };

    let user_config = inspect_user_config_status(doctor_env.user_config_path.as_deref());
    let age_key_source = resolve_age_key_source_label(doctor_env, &seal_config, &user_config);

    let broker_policy = match BrokerPolicy::load(policy_path) {
        Ok(policy) => BrokerPolicyStatus {
            ok: true,
            profiles: policy.profiles.len(),
            error: None,
        },
        Err(err) => BrokerPolicyStatus {
            ok: false,
            profiles: 0,
            error: Some(err.to_string()),
        },
    };

    DoctorReport {
        ok: sops_ok,
        tools,
        age_key_source,
        op_service_account_token_set: doctor_env.op_service_account_token_set,
        user_config,
        sops_config,
        seal_config,
        broker_policy,
    }
}

fn inspect_user_config_status(path: Option<&Path>) -> UserConfigStatus {
    let Some(path) = path else {
        return UserConfigStatus {
            present: false,
            ok: true,
            path: None,
            mode: None,
            error: None,
        };
    };

    match UserConfig::load_optional(path) {
        Ok(Some(cfg)) => UserConfigStatus {
            present: true,
            ok: true,
            path: Some(path.to_path_buf()),
            mode: Some(cfg.mode()),
            error: None,
        },
        Ok(None) => UserConfigStatus {
            present: false,
            ok: true,
            path: Some(path.to_path_buf()),
            mode: None,
            error: None,
        },
        Err(err) => UserConfigStatus {
            present: true,
            ok: false,
            path: Some(path.to_path_buf()),
            mode: None,
            error: Some(err.to_string()),
        },
    }
}

fn resolve_age_key_source_label(
    doctor_env: &DoctorEnv,
    seal_config: &SealConfigStatus,
    user_config: &UserConfigStatus,
) -> String {
    match doctor_env.explicit_flag {
        ExplicitAgeKeyFlag::File => return "--age-key-file".to_owned(),
        ExplicitAgeKeyFlag::OpRef => return "--age-key-op-ref".to_owned(),
        ExplicitAgeKeyFlag::None => {}
    }
    if seal_config.present && seal_config.ok && seal_config.key_rules > 0 {
        return ".seal.toml".to_owned();
    }
    if user_config.present
        && user_config.ok
        && let Some(mode) = user_config.mode
    {
        return format!("user-config:{mode}");
    }
    match doctor_env.ambient_sops_key {
        AmbientSopsKeyEnv::Cmd => "env:SOPS_AGE_KEY_CMD".to_owned(),
        AmbientSopsKeyEnv::Key => "env:SOPS_AGE_KEY".to_owned(),
        AmbientSopsKeyEnv::File => "env:SOPS_AGE_KEY_FILE".to_owned(),
        AmbientSopsKeyEnv::None => {
            if doctor_env.default_sops_key_file_exists {
                "default-key-file".to_owned()
            } else {
                "unconfigured".to_owned()
            }
        }
    }
}

/// Decrypts one or more local bundles into a validated, collision-free secret
/// map suitable for injecting into a child process environment.
///
/// Relative bundle paths are anchored to the current working directory via
/// [`std::path::absolute`] before matching against `repo_root`'s `.seal.toml`
/// rules, so relative `--repo` values match accurately and out-of-repo CWD
/// bundles cannot spoof repository key rules.
///
/// # Errors
///
/// Returns [`SealError`] on decryption failure, reserved/session variable names,
/// or duplicate keys across bundles.
pub fn merge_local_bundles(
    sops: &dyn SopsRunner,
    keys: &AgeKeyResolver<'_>,
    repo_root: Option<&Path>,
    bundles: &[PathBuf],
) -> Result<BTreeMap<SecretName, SecretValue>, SealError> {
    let opened_repo = repo_root.and_then(|root| RepoRoot::open(root).ok());
    let mut merged: BTreeMap<SecretName, SecretValue> = BTreeMap::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();

    for bundle in bundles {
        let format = BundleFormat::from_path(bundle)?;
        require_regular_bundle_file(bundle)?;
        let abs_bundle = std::path::absolute(bundle).map_err(|source| SealError::Io {
            context: format!("resolving bundle path {}", bundle.display()),
            source,
        })?;
        let rel_path = opened_repo
            .as_ref()
            .and_then(|repo| repo.resolve_bundle_path(&abs_bundle).ok())
            .map(|resolved| resolved.rel);
        let age_key = keys.resolve(rel_path.as_deref())?;
        let source_label = bundle.display().to_string();
        let decrypted = sops.decrypt_map(bundle, format, &age_key)?;
        for (raw_key, value) in decrypted {
            let key = SecretName::parse(&raw_key)?;
            if let Some(first) = owner.get(key.as_str()) {
                return Err(SealError::DuplicateKeyAcrossSources {
                    key: key.to_string(),
                    first: first.clone(),
                    second: source_label,
                });
            }
            owner.insert(key.as_str().to_owned(), source_label.clone());
            merged.insert(key, value);
        }
    }

    Ok(merged)
}

/// Filters a merged secret map strictly to `only`, failing fast with
/// [`SealError::KeyNotFound`] if any requested key is absent.
///
/// When `only` is empty, returns `secrets` unchanged. Excluded secrets are
/// immediately dropped and scrubbed via [`ZeroizeOnDrop`](zeroize::ZeroizeOnDrop).
///
/// # Errors
///
/// Returns [`SealError::KeyNotFound`] when a requested key is not present.
pub fn filter_secrets(
    mut secrets: BTreeMap<SecretName, SecretValue>,
    only: &[SecretName],
    source_hint: &Path,
) -> Result<BTreeMap<SecretName, SecretValue>, SealError> {
    if only.is_empty() {
        return Ok(secrets);
    }

    for key in only {
        if !secrets.contains_key(key) {
            return Err(SealError::KeyNotFound {
                key: key.to_string(),
                path: source_hint.to_path_buf(),
            });
        }
    }

    let mut filtered = BTreeMap::new();
    for key in only {
        if let Some((k, v)) = secrets.remove_entry(key) {
            filtered.insert(k, v);
        }
    }
    drop(secrets);
    Ok(filtered)
}

fn probe_binary_version(program: &str) -> Option<String> {
    let output = Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next().unwrap_or_default().trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_owned())
    }
}
