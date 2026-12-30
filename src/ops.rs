//! Core secret operations for `seal` with injected `sops` and `op` runners.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use crate::error::SealError;
use crate::model::{
    BundleCheck, BundleFormat, BundleKeys, BundleSummary, DeserializedSecret, DoctorReport,
    OpReference, ProfileEntry, ProfileName, SecretName, SecretValue, ToolStatus, UnsetMode,
    UnsetOutcome, VerifyReport, WriteOutcome, WriteStatus,
};
use crate::onepassword::OpRunner;
use crate::policy::{
    BrokerPolicy, RepoBundlePath, RepoRoot, SopsConfig, require_regular_bundle_file,
    resolve_bundle_input,
};
use crate::sops::{SopsRunner, inspect_bundle_metadata};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Whether a prepared `set` target already exists on disk or will be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetTargetState {
    /// Target bundle already exists as a regular file.
    Existing,
    /// Target bundle does not exist yet and matched a `.sops.yaml` creation rule.
    New,
}

/// Validated target metadata produced by [`prepare_set_target`] and consumed
/// by [`set_secret_prepared`] to avoid repeating filesystem and `.sops.yaml`
/// validation after prompting or fetching from 1Password.
#[derive(Debug, Clone)]
pub struct PreparedSetTarget {
    repo: RepoRoot,
    bundle: RepoBundlePath,
    format: BundleFormat,
    state: SetTargetState,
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
        self.state
    }
}

/// Pre-validates the target bundle path, extension, and (for new bundles)
/// `.sops.yaml` creation rule before reading or prompting for a secret value.
///
/// # Errors
///
/// Returns [`SealError`] if the path escapes `repo_root`, is a symlink or
/// directory, has an unsupported extension, or lacks a matching non-empty
/// `age` creation rule in `.sops.yaml`.
pub fn prepare_set_target(repo_root: &Path, bundle: &Path) -> Result<PreparedSetTarget, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let resolved = repo.resolve_bundle_path(bundle)?;
    let format = BundleFormat::from_path(&resolved.abs)?;

    let state = match fs::symlink_metadata(&resolved.abs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed { path: resolved.abs });
            }
            if !meta.file_type().is_file() {
                return Err(SealError::NotARegularFile { path: resolved.abs });
            }
            SetTargetState::Existing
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
            SetTargetState::New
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
        state,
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
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    value: &SecretValue,
) -> Result<WriteOutcome, SealError> {
    let target = prepare_set_target(repo_root, bundle)?;
    set_secret_prepared(sops, &target, key, value)
}

/// Writes or updates a single key using an already-validated [`PreparedSetTarget`].
///
/// # Errors
///
/// Returns [`SealError`] on filesystem or `sops` failure.
pub fn set_secret_prepared(
    sops: &dyn SopsRunner,
    target: &PreparedSetTarget,
    key: &SecretName,
    value: &SecretValue,
) -> Result<WriteOutcome, SealError> {
    if target.state == SetTargetState::New {
        let mut entries = BTreeMap::new();
        entries.insert(key.clone(), value.clone());
        let encrypted = sops.encrypt_new(
            target.repo.as_path(),
            &target.bundle.rel,
            target.format,
            &entries,
        )?;
        write_file_atomic(&target.bundle.abs, encrypted.as_bytes())?;
        return Ok(WriteOutcome {
            bundle: target.bundle.rel.clone(),
            key: key.to_string(),
            status: WriteStatus::Created,
        });
    }

    let current = sops.decrypt_map(&target.bundle.abs, target.format)?;
    if current
        .get(key.as_str())
        .is_some_and(|existing| existing == value)
    {
        return Ok(WriteOutcome {
            bundle: target.bundle.rel.clone(),
            key: key.to_string(),
            status: WriteStatus::Unchanged,
        });
    }

    sops.set_key(
        target.repo.as_path(),
        &target.bundle.rel,
        target.format,
        key,
        value,
    )?;
    Ok(WriteOutcome {
        bundle: target.bundle.rel.clone(),
        key: key.to_string(),
        status: WriteStatus::Written,
    })
}

/// Removes a key from an existing SOPS bundle.
///
/// # Errors
///
/// Returns [`SealError::KeyNotFound`] if the key is absent under
/// [`UnsetMode::RequirePresent`].
pub fn unset_secret(
    sops: &dyn SopsRunner,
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

    sops.unset_key(repo.as_path(), &resolved.rel, key)?;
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
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    reference: &OpReference,
) -> Result<WriteOutcome, SealError> {
    let target = prepare_set_target(repo_root, bundle)?;
    let secret = op.read_secret(reference)?;
    set_secret_prepared(sops, &target, key, &secret)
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

    let mut plan: BTreeMap<String, (PathBuf, BundleFormat, BTreeMap<SecretName, SecretValue>)> =
        BTreeMap::new();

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

        let mut kv_map = BTreeMap::new();
        for (key_str, raw_secret) in kv_obj {
            let key = SecretName::parse(&key_str)?;
            let secret = raw_secret.into_secret_value()?;
            kv_map.insert(key, secret);
        }
        plan.insert(resolved.rel, (resolved.abs, format, kv_map));
    }

    let mut outcomes = Vec::new();
    for (rel_path, (abs_path, format, kv_map)) in plan {
        let existing = sops.decrypt_map(&abs_path, format)?;
        for (key, value) in kv_map {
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
                sops.set_key(repo.as_path(), &rel_path, format, &key, &value)?;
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

/// Verifies SOPS bundles against `.sops.yaml` creation rules and secret-name
/// invariants without decrypting.
///
/// # Errors
///
/// Returns [`SealError`] if `repo_root` or `.sops.yaml` cannot be loaded or
/// directory traversal fails.
pub fn verify_bundles(
    repo_root: &Path,
    explicit_paths: &[PathBuf],
) -> Result<VerifyReport, SealError> {
    let repo = RepoRoot::open(repo_root)?;
    let config = SopsConfig::load(repo.as_path())?;
    let targets: Vec<RepoBundlePath> = if explicit_paths.is_empty() {
        repo.discover_bundles()?
    } else {
        let mut resolved = Vec::with_capacity(explicit_paths.len());
        for path in explicit_paths {
            resolved.push(repo.resolve_bundle_path(path)?);
        }
        resolved
    };

    let mut checks = Vec::with_capacity(targets.len());
    let mut failed = 0_usize;

    for target in targets {
        let mut errors = Vec::new();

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
                for key in &meta.unencrypted_keys {
                    errors.push(format!("key {key:?} is not SOPS-encrypted"));
                }
                if !meta.has_valid_mac {
                    errors.push("missing or unencrypted sops.mac".to_owned());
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
                (meta.keys.len(), meta.age_recipients.len())
            }
            Err(err) => {
                errors.push(err.to_string());
                (0, 0)
            }
        };

        let ok = errors.is_empty();
        if !ok {
            failed += 1;
        }
        checks.push(BundleCheck {
            path: target.rel,
            ok,
            key_count,
            recipient_count,
            errors,
        });
    }

    Ok(VerifyReport {
        ok: failed == 0,
        checked: checks.len(),
        failed,
        bundles: checks,
    })
}

fn format_recipient_drift(expected: &[String], actual: &[String]) -> String {
    let expected_set: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    let actual_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    let missing: Vec<&str> = expected_set.difference(&actual_set).copied().collect();
    let unexpected: Vec<&str> = actual_set.difference(&expected_set).copied().collect();

    let mut parts = Vec::new();
    if !missing.is_empty() {
        parts.push(format!("missing: [{}]", missing.join(", ")));
    }
    if !unexpected.is_empty() {
        parts.push(format!("unexpected: [{}]", unexpected.join(", ")));
    }
    format!("age recipient drift ({})", parts.join("; "))
}

/// Checks local tooling (`sops`, `age`, `op`), `.sops.yaml`, and broker policy.
#[must_use]
pub fn doctor(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    repo_root: &Path,
    policy_path: &Path,
) -> DoctorReport {
    doctor_with_age_probe(sops, op, repo_root, policy_path, || {
        probe_binary_version("age")
    })
}

/// Checks local tooling with an injectable `age` probe for deterministic tests.
#[must_use]
pub fn doctor_with_age_probe<F>(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    repo_root: &Path,
    policy_path: &Path,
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

    let (sops_config_ok, creation_rules, sops_config_error) = match SopsConfig::load(repo_root) {
        Ok(cfg) => (true, cfg.rule_count(), None),
        Err(err) => (false, 0, Some(err.to_string())),
    };

    let (broker_policy_ok, broker_profiles, broker_policy_error) =
        match BrokerPolicy::load(policy_path) {
            Ok(policy) => (true, policy.profiles.len(), None),
            Err(err) => (false, 0, Some(err.to_string())),
        };

    DoctorReport {
        ok: sops_ok,
        tools,
        sops_config_ok,
        creation_rules,
        sops_config_error,
        broker_policy_ok,
        broker_profiles,
        broker_policy_error,
    }
}

/// Decrypts one or more local bundles into a validated, collision-free secret
/// map suitable for injecting into a child process environment.
///
/// # Errors
///
/// Returns [`SealError`] on decryption failure, reserved/session variable names,
/// or duplicate keys across bundles.
pub fn merge_local_bundles(
    sops: &dyn SopsRunner,
    bundles: &[PathBuf],
) -> Result<BTreeMap<SecretName, SecretValue>, SealError> {
    let mut merged: BTreeMap<SecretName, SecretValue> = BTreeMap::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();

    for bundle in bundles {
        let format = BundleFormat::from_path(bundle)?;
        require_regular_bundle_file(bundle)?;
        let source_label = bundle.display().to_string();
        let decrypted = sops.decrypt_map(bundle, format)?;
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

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn persist(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), SealError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| SealError::Io {
        context: format!("creating parent directory {}", parent.display()),
        source,
    })?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".seal-tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|source| SealError::Io {
            context: format!("creating temporary bundle {}", tmp_path.display()),
            source,
        })?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    file.write_all(bytes).map_err(|source| SealError::Io {
        context: format!("writing temporary bundle {}", tmp_path.display()),
        source,
    })?;
    file.sync_all().map_err(|source| SealError::Io {
        context: format!("syncing temporary bundle {}", tmp_path.display()),
        source,
    })?;
    drop(file);

    fs::rename(&tmp_path, target).map_err(|source| SealError::Io {
        context: format!("renaming {} to {}", tmp_path.display(), target.display()),
        source,
    })?;
    guard.persist();
    Ok(())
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
