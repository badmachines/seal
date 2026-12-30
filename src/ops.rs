//! Core sans-IO and mockable operations for `seal`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value as JsonValue;

use crate::error::SealError;
use crate::model::{
    BundleCheck, BundleFormat, BundleKeys, BundleSummary, DeliverEntry, DoctorReport, OpReference,
    ProfileEntry, SecretName, SecretValue, SetOutcome, ToolStatus, UnsetOutcome, VerifyReport,
    WriteStatus,
};
use crate::onepassword::OpRunner;
use crate::policy::{BrokerPolicy, SopsConfig, discover_bundles, repo_relative_path};
use crate::sops::{SopsRunner, inspect_bundle_metadata};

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
    let paths = discover_bundles(repo_root)?;
    let mut summaries = Vec::with_capacity(paths.len());
    for path in paths {
        let (_, rel) = repo_relative_path(repo_root, &path)?;
        let format = BundleFormat::from_path(&path)?;
        let meta = inspect_bundle_metadata(&path)?;
        summaries.push(BundleSummary {
            path: rel,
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
/// # Errors
///
/// Returns [`SealError`] if the target cannot be resolved or parsed.
pub fn inspect_keys(
    target: &str,
    repo_root: &Path,
    policy_path: &Path,
) -> Result<BundleKeys, SealError> {
    let candidate = Path::new(target);
    let resolved = if candidate.is_file() {
        candidate.to_path_buf()
    } else if repo_root.join(candidate).is_file() {
        repo_root.join(candidate)
    } else {
        resolve_profile_bundle_path(target, repo_root, policy_path)?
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

    let repo_candidate = repo_root.join(&entry.source);
    if repo_candidate.is_file() {
        return Ok(repo_candidate);
    }

    let deployed = policy
        .runtime
        .profiles_directory
        .join(format!("{profile}.sops.json"));
    if deployed.is_file() {
        return Ok(deployed);
    }

    Err(SealError::BundleNotFound {
        path: repo_candidate,
    })
}

/// Writes or updates a single key in a SOPS bundle.
///
/// When the bundle does not exist yet, it is created only if `.sops.yaml` has a
/// matching creation rule. When the bundle already exists, the current value is
/// checked and unchanged keys leave the bundle byte-identical.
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
) -> Result<SetOutcome, SealError> {
    let (abs_path, rel_path) = repo_relative_path(repo_root, bundle)?;
    let format = BundleFormat::from_path(&abs_path)?;

    if !abs_path.exists() {
        let config = SopsConfig::load(repo_root)?;
        if config.expected_recipients(&rel_path).is_none() {
            return Err(SealError::NoMatchingCreationRule {
                path: PathBuf::from(&rel_path),
            });
        }
        let mut entries = BTreeMap::new();
        entries.insert(key.as_str().to_owned(), value.clone());
        let encrypted = sops.encrypt_new(repo_root, &rel_path, format, &entries)?;
        if let Some(parent) = abs_path.parent() {
            fs::create_dir_all(parent).map_err(|source| SealError::Io {
                context: format!("creating parent directory {}", parent.display()),
                source,
            })?;
        }
        fs::write(&abs_path, encrypted).map_err(|source| SealError::Io {
            context: format!("writing encrypted bundle {}", abs_path.display()),
            source,
        })?;
        return Ok(SetOutcome {
            bundle: rel_path,
            key: key.to_string(),
            status: WriteStatus::Created,
        });
    }

    let current = sops.decrypt_map(&abs_path, format, None)?;
    if current
        .get(key.as_str())
        .is_some_and(|existing| existing == value)
    {
        return Ok(SetOutcome {
            bundle: rel_path,
            key: key.to_string(),
            status: WriteStatus::Unchanged,
        });
    }

    sops.set_key(repo_root, &rel_path, key, value)?;
    Ok(SetOutcome {
        bundle: rel_path,
        key: key.to_string(),
        status: WriteStatus::Written,
    })
}

/// Removes a key from an existing SOPS bundle.
///
/// # Errors
///
/// Returns [`SealError::KeyNotFound`] if the key is absent and `if_exists` is `false`.
pub fn unset_secret(
    sops: &dyn SopsRunner,
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    if_exists: bool,
) -> Result<UnsetOutcome, SealError> {
    let (abs_path, rel_path) = repo_relative_path(repo_root, bundle)?;
    let meta = inspect_bundle_metadata(&abs_path)?;
    let present = meta.keys.binary_search(&key.to_string()).is_ok();

    if !present {
        if if_exists {
            return Ok(UnsetOutcome {
                bundle: rel_path,
                key: key.to_string(),
                removed: false,
            });
        }
        return Err(SealError::KeyNotFound {
            key: key.to_string(),
            path: abs_path,
        });
    }

    sops.unset_key(repo_root, &rel_path, key)?;
    Ok(UnsetOutcome {
        bundle: rel_path,
        key: key.to_string(),
        removed: true,
    })
}

/// Reads a secret from 1Password (`op read`) and seals it into a SOPS bundle.
///
/// # Errors
///
/// Returns [`SealError`] if `op read` or SOPS encryption fails.
pub fn import_from_op(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    repo_root: &Path,
    bundle: &Path,
    key: &SecretName,
    reference: &OpReference,
) -> Result<SetOutcome, SealError> {
    let secret = op.read_secret(reference)?;
    set_secret(sops, repo_root, bundle, key, &secret)
}

/// Reads a JSON deliveries document `{ "bundle": { "KEY": "value" } }` from
/// `reader` and updates only keys whose decrypted value changed.
///
/// # Errors
///
/// Returns [`SealError::InvalidDeliveries`] on schema violations or any SOPS error.
pub fn deliver_from_reader<R: Read>(
    sops: &dyn SopsRunner,
    repo_root: &Path,
    mut reader: R,
) -> Result<Vec<DeliverEntry>, SealError> {
    let mut raw = String::new();
    reader
        .read_to_string(&mut raw)
        .map_err(|source| SealError::Io {
            context: "reading deliveries JSON from stdin".to_owned(),
            source,
        })?;

    let doc: JsonValue =
        serde_json::from_str(&raw).map_err(|err| SealError::InvalidDeliveries {
            reason: format!(
                "input is not valid JSON (line {}, column {})",
                err.line(),
                err.column()
            ),
        })?;

    let Some(bundles_obj) = doc.as_object() else {
        return Err(SealError::InvalidDeliveries {
            reason: "top-level deliveries value must be a JSON object".to_owned(),
        });
    };
    if bundles_obj.is_empty() {
        return Err(SealError::InvalidDeliveries {
            reason: "deliveries object must not be empty".to_owned(),
        });
    }

    let mut plan: BTreeMap<String, (PathBuf, BundleFormat, BTreeMap<SecretName, SecretValue>)> =
        BTreeMap::new();

    for (bundle_str, values_val) in bundles_obj {
        let (abs_path, rel_path) = repo_relative_path(repo_root, Path::new(bundle_str))?;
        let format = BundleFormat::from_path(&abs_path)?;
        if !abs_path.is_file() {
            return Err(SealError::BundleNotFound { path: abs_path });
        }
        let Some(kv_obj) = values_val.as_object() else {
            return Err(SealError::InvalidDeliveries {
                reason: format!("{rel_path}: values must be a JSON object"),
            });
        };
        if kv_obj.is_empty() {
            return Err(SealError::InvalidDeliveries {
                reason: format!("{rel_path}: delivers zero keys"),
            });
        }

        let mut kv_map = BTreeMap::new();
        for (key_str, val_json) in kv_obj {
            let key = SecretName::parse(key_str)?;
            let Some(val_str) = val_json.as_str() else {
                return Err(SealError::InvalidDeliveries {
                    reason: format!("{rel_path} {key}: value must be a non-empty string"),
                });
            };
            let secret = SecretValue::new(val_str.to_owned())?;
            kv_map.insert(key, secret);
        }
        plan.insert(rel_path, (abs_path, format, kv_map));
    }

    let mut outcomes = Vec::new();
    for (rel_path, (abs_path, format, kv_map)) in plan {
        let existing = sops.decrypt_map(&abs_path, format, None)?;
        for (key, value) in kv_map {
            if existing
                .get(key.as_str())
                .is_some_and(|held| held == &value)
            {
                outcomes.push(DeliverEntry {
                    bundle: rel_path.clone(),
                    key: key.to_string(),
                    status: WriteStatus::Unchanged,
                });
            } else {
                sops.set_key(repo_root, &rel_path, &key, &value)?;
                outcomes.push(DeliverEntry {
                    bundle: rel_path.clone(),
                    key: key.to_string(),
                    status: WriteStatus::Written,
                });
            }
        }
    }

    Ok(outcomes)
}

/// Verifies SOPS bundles against `.sops.yaml` creation rules without decrypting.
///
/// # Errors
///
/// Returns [`SealError`] if `.sops.yaml` cannot be loaded or directory traversal fails.
pub fn verify_bundles(
    repo_root: &Path,
    explicit_paths: &[PathBuf],
) -> Result<VerifyReport, SealError> {
    let config = SopsConfig::load(repo_root)?;
    let targets = if explicit_paths.is_empty() {
        discover_bundles(repo_root)?
    } else {
        explicit_paths.to_vec()
    };

    let mut checks = Vec::with_capacity(targets.len());
    let mut failed = 0_usize;

    for target in targets {
        let (abs_path, rel_path) = repo_relative_path(repo_root, &target)?;
        let mut errors = Vec::new();

        let (key_count, recipient_count) = match inspect_bundle_metadata(&abs_path) {
            Ok(meta) => {
                if meta.keys.is_empty() {
                    errors.push("bundle contains zero secret keys".to_owned());
                }
                for key in &meta.unencrypted_keys {
                    errors.push(format!("key {key:?} is not SOPS-encrypted"));
                }
                if !meta.has_valid_mac {
                    errors.push("missing or unencrypted sops.mac".to_owned());
                }
                match config.expected_recipients(&rel_path) {
                    Some(expected) => {
                        if meta.age_recipients != expected {
                            errors.push(format!(
                                "age recipient drift: expected {} recipient(s), found {}",
                                expected.len(),
                                meta.age_recipients.len()
                            ));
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
            path: rel_path,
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

/// Checks local tooling (`sops`, `age`, `op`), `.sops.yaml`, and broker policy.
#[must_use]
pub fn doctor(
    sops: &dyn SopsRunner,
    op: &dyn OpRunner,
    repo_root: &Path,
    policy_path: &Path,
) -> DoctorReport {
    let sops_ver = sops.version().ok();
    let age_ver = probe_binary_version("age");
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

    let (sops_config_ok, creation_rules) = match SopsConfig::load(repo_root) {
        Ok(cfg) => (true, cfg.rule_count()),
        Err(_) => (false, 0),
    };

    let (broker_policy_ok, broker_profiles) = match BrokerPolicy::load(policy_path) {
        Ok(policy) => (true, policy.profiles.len()),
        Err(_) => (false, 0),
    };

    DoctorReport {
        ok: sops_ok,
        tools,
        sops_config_ok,
        creation_rules,
        broker_policy_ok,
        broker_profiles,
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
    age_key_file: Option<&Path>,
) -> Result<BTreeMap<SecretName, SecretValue>, SealError> {
    let mut merged: BTreeMap<SecretName, SecretValue> = BTreeMap::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();

    for bundle in bundles {
        let format = BundleFormat::from_path(bundle)?;
        if !bundle.is_file() {
            return Err(SealError::BundleNotFound {
                path: bundle.clone(),
            });
        }
        let source_label = bundle.display().to_string();
        let decrypted = sops.decrypt_map(bundle, format, age_key_file)?;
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
