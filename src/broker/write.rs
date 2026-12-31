//! Root-gated bundle write operations (`seal broker set`, `unset`, `deliver`).
//!
//! Opt-in via `[bundles] enabled = true` and `allow_write = true` (default
//! `false`). All secret values travel exclusively over stdin/RAM in `Zeroizing`
//! buffers, are never passed in `argv` or echoed to stdout/stderr, and commit
//! via component-wise `openat(..., O_NOFOLLOW)`, CSPRNG temp files, fd-based
//! `fchown`/`fchmod`, and `renameat` on the pinned parent directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use regex::Regex;
use serde_json::Value as JsonValue;
use zeroize::Zeroizing;

use crate::atomic_fs::{create_private_dir, normalize_parent_dir};
use crate::error::SealError;
use crate::model::{
    BundleFormat, DeserializedSecret, SecretName, SecretValue, UnsetMode, UnsetOutcome,
    WriteOutcome, WriteStatus,
};
use crate::policy::SopsConfig;
use crate::process::run_secret_command;
use crate::sops::inspect_bundle_metadata;

use super::config::{BrokerConfig, BrokerKeySource};
use super::policy::{ensure_no_intra_root_symlink, find_matching_root, reject_if_in_temp};
use super::privilege::{BrokerHost, PasswdEntry, RealHost, random_hex_suffix};
use super::{
    authorize_caller, decrypt_bundle_isolated, enforce_sudo_config_lock, fetch_op_age_key_isolated,
    resolve_caller_username, resolve_non_root_target, set_unix_mode, validate_broker_secret_name,
    validate_exec_bundle_path, verify_key_source_security, verify_root_executable,
};

/// Returns `true` when `config_path` exists as a regular non-symlink file and
/// declares `[bundles] enabled = true` and `allow_write = true` (zero decryption).
#[must_use]
pub fn broker_config_allows_write(config_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(config_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(content) = fs::read_to_string(config_path) else {
        return false;
    };
    BrokerConfig::parse(&content, config_path)
        .is_ok_and(|cfg| cfg.bundles.enabled && cfg.bundles.allow_write)
}

/// Encrypts and writes a single secret key into `bundle_path` using the
/// root-only broker key source (reading `value` from RAM, never `argv`).
///
/// # Errors
///
/// Returns [`SealError`] on authorization, path containment, decryption,
/// encryption, or atomic write failures.
pub fn broker_set_key(
    config_path: &Path,
    bundle_path: &Path,
    key: &SecretName,
    value: &SecretValue,
) -> Result<WriteOutcome, SealError> {
    broker_set_key_with_host(config_path, bundle_path, key, value, &RealHost::new())
}

/// Host-injectable version of [`broker_set_key`] for unprivileged testing.
///
/// # Errors
///
/// Returns [`SealError`] on authorization, path containment, or SOPS failures.
pub fn broker_set_key_with_host(
    config_path: &Path,
    bundle_path: &Path,
    key: &SecretName,
    value: &SecretValue,
    host: &dyn BrokerHost,
) -> Result<WriteOutcome, SealError> {
    let ctx = prepare_write_context(config_path, "seal broker set", host)?;
    let validated_key = validate_broker_secret_name(key.as_str())?;
    let target_bundle = resolve_writable_bundle(bundle_path, &ctx, host)?;
    let mut op_key_cache = BTreeMap::new();

    let entries = BTreeMap::from([(validated_key.clone(), value.clone())]);
    let outcomes =
        write_entries_to_bundle(&ctx, &target_bundle, &entries, &mut op_key_cache, host)?;
    op_key_cache.clear();

    outcomes
        .into_iter()
        .next()
        .ok_or_else(|| SealError::BrokerDenied {
            reason: "no write outcome produced".to_owned(),
        })
}

/// Removes a secret key from an existing `target_user`-owned SOPS bundle using
/// the root-only broker key source, preserving ownership and file permissions.
///
/// # Errors
///
/// Returns [`SealError`] on authorization, path containment, missing key, or SOPS failure.
pub fn broker_unset_key(
    config_path: &Path,
    bundle_path: &Path,
    key: &SecretName,
    mode: UnsetMode,
) -> Result<UnsetOutcome, SealError> {
    broker_unset_key_with_host(config_path, bundle_path, key, mode, &RealHost::new())
}

/// Host-injectable version of [`broker_unset_key`] for unprivileged testing.
///
/// # Errors
///
/// Returns [`SealError`] on authorization, path containment, missing key, or SOPS failure.
pub fn broker_unset_key_with_host(
    config_path: &Path,
    bundle_path: &Path,
    key: &SecretName,
    mode: UnsetMode,
    host: &dyn BrokerHost,
) -> Result<UnsetOutcome, SealError> {
    let ctx = prepare_write_context(config_path, "seal broker unset", host)?;
    let validated_key = validate_broker_secret_name(key.as_str())?;
    let (canon, matched_root) = validate_exec_bundle_path(
        bundle_path,
        &ctx.config.bundles.allowed_roots,
        &ctx.denied_patterns,
        &ctx.config.policy,
        ctx.target.uid,
        host,
    )?;
    let info = host.lstat_security(&canon)?;
    require_target_owned_for_write(&canon, info.uid, &ctx.target)?;
    let file_mode = info.mode & 0o777;
    let rel_path = canon
        .strip_prefix(&matched_root)
        .map_err(|err| SealError::BrokerDenied {
            reason: format!("computing relative bundle path failed: {err}"),
        })?
        .to_path_buf();

    let meta = inspect_bundle_metadata(&canon)?;
    let present = meta.keys.iter().any(|k| k == validated_key.as_str());
    if !present {
        return match mode {
            UnsetMode::IfExists => Ok(UnsetOutcome {
                bundle: canon.display().to_string(),
                key: validated_key.as_str().to_owned(),
                removed: false,
            }),
            UnsetMode::RequirePresent => Err(SealError::KeyNotFound {
                key: validated_key.as_str().to_owned(),
                path: canon,
            }),
        };
    }

    let mut op_key_cache = BTreeMap::new();
    let updated_ciphertext =
        run_sops_unset_on_temp_copy(&ctx, &canon, &validated_key, &mut op_key_cache)?;
    op_key_cache.clear();

    host.write_pinned_atomic(
        &matched_root,
        &rel_path,
        &updated_ciphertext,
        file_mode,
        ctx.target.uid,
        ctx.target.gid,
    )?;

    Ok(UnsetOutcome {
        bundle: canon.display().to_string(),
        key: validated_key.as_str().to_owned(),
        removed: true,
    })
}

/// Reads a `{ "<bundle>": { "<KEY>": "<value>" } }` JSON deliveries payload
/// from `reader`, validates EVERY bundle path (rejecting duplicates) and secret
/// name/value BEFORE mutating disk, and writes each bundle atomically via the
/// root-only key source.
///
/// # Errors
///
/// Returns [`SealError`] on authorization, JSON validation, path containment, or SOPS failure.
pub fn broker_deliver_from_reader<R: Read>(
    config_path: &Path,
    base_dir: &Path,
    reader: R,
) -> Result<Vec<WriteOutcome>, SealError> {
    broker_deliver_from_reader_with_host(config_path, base_dir, reader, &RealHost::new())
}

/// Host-injectable version of [`broker_deliver_from_reader`] for unprivileged testing.
///
/// # Errors
///
/// Returns [`SealError`] on authorization, JSON validation, path containment, or SOPS failure.
pub fn broker_deliver_from_reader_with_host<R: Read>(
    config_path: &Path,
    base_dir: &Path,
    mut reader: R,
    host: &dyn BrokerHost,
) -> Result<Vec<WriteOutcome>, SealError> {
    let ctx = prepare_write_context(config_path, "seal broker deliver", host)?;

    let mut raw_json = Zeroizing::new(String::new());
    reader
        .read_to_string(&mut raw_json)
        .map_err(|source| SealError::Io {
            context: "reading deliveries JSON from stdin".to_owned(),
            source,
        })?;

    let raw_map: BTreeMap<String, BTreeMap<String, DeserializedSecret>> =
        serde_json::from_str(&raw_json).map_err(|err| SealError::InvalidDeliveries {
            reason: format!(
                "expected JSON object mapping bundle paths to key/value string maps (line {}, column {})",
                err.line(),
                err.column()
            ),
        })?;
    drop(raw_json);

    if raw_map.is_empty() {
        return Err(SealError::InvalidDeliveries {
            reason: "deliveries payload must contain at least one bundle".to_owned(),
        });
    }

    let abs_base = if base_dir.is_absolute() {
        base_dir.to_path_buf()
    } else {
        host.current_dir()?.join(base_dir)
    };

    // Validate EVERY bundle path (rejecting canonical aliases/duplicates) and
    // EVERY key/value before decrypting or writing anything.
    let mut planned = Vec::with_capacity(raw_map.len());
    let mut seen_targets = BTreeSet::new();
    for (raw_bundle, raw_entries) in raw_map {
        if raw_entries.is_empty() {
            return Err(SealError::InvalidDeliveries {
                reason: format!("bundle {raw_bundle:?} must contain at least one key"),
            });
        }
        let candidate = {
            let p = Path::new(&raw_bundle);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                abs_base.join(p)
            }
        };
        let target_bundle = resolve_writable_bundle(&candidate, &ctx, host)?;
        if !seen_targets.insert(target_bundle.abs_path.clone()) {
            return Err(SealError::InvalidDeliveries {
                reason: format!(
                    "duplicate bundle target {} in deliveries payload",
                    target_bundle.abs_path.display()
                ),
            });
        }
        let mut entries = BTreeMap::new();
        for (raw_key, raw_val) in raw_entries {
            let key = validate_broker_secret_name(&raw_key)?;
            let val = raw_val.into_secret_value()?;
            entries.insert(key, val);
        }
        planned.push((target_bundle, entries));
    }

    let mut op_key_cache = BTreeMap::new();
    let mut outcomes = Vec::new();
    for (target_bundle, entries) in planned {
        let batch_outcomes =
            write_entries_to_bundle(&ctx, &target_bundle, &entries, &mut op_key_cache, host)?;
        outcomes.extend(batch_outcomes);
    }
    op_key_cache.clear();
    Ok(outcomes)
}

struct WriteContext {
    config: BrokerConfig,
    target: PasswdEntry,
    key_source: BrokerKeySource,
    denied_patterns: Vec<Regex>,
}

struct WritableBundle {
    abs_path: PathBuf,
    matched_root: PathBuf,
    rel_path: PathBuf,
    format: BundleFormat,
    exists: bool,
    mode: u32,
    repo_root: Option<PathBuf>,
    repo_rel: Option<String>,
}

impl WritableBundle {
    fn display_path(&self) -> String {
        self.abs_path.display().to_string()
    }
}

fn require_target_owned_for_write(
    path: &Path,
    owner_uid: u32,
    target: &PasswdEntry,
) -> Result<(), SealError> {
    if owner_uid != target.uid {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "refusing to overwrite bundle {} owned by uid {owner_uid} (must be owned by target_user {:?}, uid {})",
                path.display(),
                target.name,
                target.uid
            ),
        });
    }
    Ok(())
}

fn prepare_write_context(
    config_path: &Path,
    op_name: &str,
    host: &dyn BrokerHost,
) -> Result<WriteContext, SealError> {
    enforce_sudo_config_lock(config_path, host)?;
    if host.geteuid() != 0 {
        return Err(SealError::BrokerNotRoot {
            context: op_name.to_owned(),
        });
    }
    host.harden_process()?;

    let config = BrokerConfig::load(config_path, host)?;
    if !config.bundles.enabled || !config.bundles.allow_write {
        return Err(SealError::BrokerDenied {
            reason: "broker write mode is disabled ([bundles].enabled and [bundles].allow_write must both be true)".to_owned(),
        });
    }

    let caller = resolve_caller_username(host)?;
    authorize_caller(
        &caller,
        config.bundles.allowed_callers.as_deref(),
        &config.runtime.target_user,
        op_name,
    )?;
    let target = resolve_non_root_target(&config.runtime.target_user, host)?;

    verify_root_executable(&config.runtime.sops_binary, "runtime.sops_binary", host)
        .map_err(|reason| SealError::BrokerDenied { reason })?;
    let key_source = config.resolve_bundles_key_source(config_path)?;
    verify_key_source_security(&key_source, host)?;

    let denied_patterns = config
        .bundles
        .denied_path_patterns
        .iter()
        .map(|p| {
            Regex::new(p).map_err(|err| SealError::BrokerConfig {
                path: config_path.to_path_buf(),
                reason: format!("invalid bundles.denied_path_patterns regex {p:?}: {err}"),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(WriteContext {
        config,
        target,
        key_source,
        denied_patterns,
    })
}

fn resolve_writable_bundle(
    raw_path: &Path,
    ctx: &WriteContext,
    host: &dyn BrokerHost,
) -> Result<WritableBundle, SealError> {
    let abs_path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        host.current_dir()?.join(raw_path)
    };

    match host.lstat_security(&abs_path) {
        Ok(_) => {
            let (canon, matched_root) = validate_exec_bundle_path(
                &abs_path,
                &ctx.config.bundles.allowed_roots,
                &ctx.denied_patterns,
                &ctx.config.policy,
                ctx.target.uid,
                host,
            )?;
            let info = host.lstat_security(&canon)?;
            require_target_owned_for_write(&canon, info.uid, &ctx.target)?;
            let format = BundleFormat::from_path(&canon)?;
            let rel_path = canon
                .strip_prefix(&matched_root)
                .map_err(|err| SealError::BrokerDenied {
                    reason: format!("computing relative bundle path failed: {err}"),
                })?
                .to_path_buf();
            Ok(WritableBundle {
                abs_path: canon,
                matched_root,
                rel_path,
                format,
                exists: true,
                mode: info.mode & 0o777,
                repo_root: None,
                repo_rel: None,
            })
        }
        Err(SealError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            resolve_new_bundle_target(&abs_path, ctx, host)
        }
        Err(err) => Err(err),
    }
}

fn resolve_new_bundle_target(
    abs_path: &Path,
    ctx: &WriteContext,
    host: &dyn BrokerHost,
) -> Result<WritableBundle, SealError> {
    if abs_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SealError::BrokerDenied {
            reason: format!(
                "new bundle path {} contains disallowed parent traversal ('..')",
                abs_path.display()
            ),
        });
    }
    let format = BundleFormat::from_path(abs_path)?;
    let parent = normalize_parent_dir(abs_path);
    let file_name = abs_path
        .file_name()
        .ok_or_else(|| SealError::BrokerDenied {
            reason: format!("invalid bundle path {}", abs_path.display()),
        })?;

    let canon_parent = fs::canonicalize(parent).map_err(|err| SealError::BrokerDenied {
        reason: format!(
            "parent directory {} for new bundle is unavailable: {err}",
            parent.display()
        ),
    })?;
    if !canon_parent.is_dir() {
        return Err(SealError::BrokerDenied {
            reason: format!("parent {} is not a directory", canon_parent.display()),
        });
    }
    let matched_root = find_matching_root(&canon_parent, &ctx.config.bundles.allowed_roots, true)
        .ok_or_else(|| SealError::BrokerDenied {
        reason: format!(
            "new bundle {} is outside [bundles].allowed_roots",
            abs_path.display()
        ),
    })?;
    ensure_no_intra_root_symlink(parent, &matched_root, &canon_parent, host)
        .map_err(|reason| SealError::BrokerDenied { reason })?;

    let target_abs = canon_parent.join(file_name);
    reject_if_in_temp(&target_abs, &ctx.config.policy)?;

    let target_str = target_abs.to_string_lossy();
    for regex in &ctx.denied_patterns {
        if regex.is_match(&target_str) {
            return Err(SealError::BrokerDenied {
                reason: format!("bundle {} is denied by policy pattern", abs_path.display()),
            });
        }
    }

    let (repo_root, repo_rel) =
        find_enclosing_sops_repo(&canon_parent, &matched_root, file_name, &ctx.target, host)?;
    let rel_path = target_abs
        .strip_prefix(&matched_root)
        .map_err(|err| SealError::BrokerDenied {
            reason: format!("computing relative bundle path failed: {err}"),
        })?
        .to_path_buf();

    Ok(WritableBundle {
        abs_path: target_abs,
        matched_root,
        rel_path,
        format,
        exists: false,
        mode: 0o600,
        repo_root: Some(repo_root),
        repo_rel: Some(repo_rel),
    })
}

fn find_enclosing_sops_repo(
    canon_parent: &Path,
    matched_root: &Path,
    file_name: &std::ffi::OsStr,
    target: &PasswdEntry,
    host: &dyn BrokerHost,
) -> Result<(PathBuf, String), SealError> {
    let mut cursor = Some(canon_parent);
    while let Some(dir) = cursor {
        if !dir.starts_with(matched_root) {
            break;
        }
        let sops_yaml = dir.join(".sops.yaml");
        if let Ok(info) = host.lstat_security(&sops_yaml) {
            if info.is_symlink {
                return Err(SealError::SymlinkDisallowed { path: sops_yaml });
            }
            if !info.is_file {
                return Err(SealError::NotARegularFile { path: sops_yaml });
            }
            if info.uid != target.uid && info.uid != host.root_uid() {
                return Err(SealError::BrokerDenied {
                    reason: format!(
                        "{} has untrusted owner uid {}",
                        sops_yaml.display(),
                        info.uid
                    ),
                });
            }
            if info.is_group_or_world_writable() {
                return Err(SealError::BrokerDenied {
                    reason: format!(
                        "{} must not be group- or world-writable (mode {:04o})",
                        sops_yaml.display(),
                        info.mode & 0o777
                    ),
                });
            }
            validate_plain_age_only_sops_yaml(&sops_yaml)?;

            let rel_path = canon_parent
                .strip_prefix(dir)
                .map_err(|err| SealError::BrokerDenied {
                    reason: format!("computing repo-relative bundle path failed: {err}"),
                })?
                .join(file_name);
            let rel = rel_path
                .components()
                .filter_map(|c| match c {
                    Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            return Ok((dir.to_path_buf(), rel));
        }
        cursor = dir.parent();
    }
    Err(SealError::BrokerDenied {
        reason: format!(
            "creating new bundle in {} requires an enclosing regular .sops.yaml inside {}",
            canon_parent.display(),
            matched_root.display()
        ),
    })
}

/// Pre-validates `.sops.yaml` so broker-created bundles only ever use plain
/// `age` public recipients (no `pgp`, `kms`, `gcp_kms`, `azure_kv`,
/// `hc_vault_transit_uri`, or external `age` plugins).
fn validate_plain_age_only_sops_yaml(path: &Path) -> Result<(), SealError> {
    const ALLOWED_RULE_KEYS: &[&str] = &[
        "path_regex",
        "filename_regex",
        "encrypted_regex",
        "unencrypted_regex",
        "encrypted_suffix",
        "unencrypted_suffix",
        "age",
        "key_groups",
    ];

    let content = fs::read_to_string(path).map_err(|source| SealError::Io {
        context: format!("reading {}", path.display()),
        source,
    })?;
    // First validate cryptographic age recipient syntax via SopsConfig.
    let parsed = SopsConfig::parse(&content)?;
    let _ = parsed.rule_count();

    let doc: JsonValue = serde_saphyr::from_str(&content).map_err(|err| SealError::Yaml {
        context: format!("validating {}", path.display()),
        reason: match err.location() {
            Some(loc) => format!(
                "invalid YAML (line {}, column {})",
                loc.line(),
                loc.column()
            ),
            None => "invalid YAML syntax".to_owned(),
        },
    })?;

    if let Some(rules) = doc.get("creation_rules").and_then(JsonValue::as_array) {
        for rule in rules {
            let Some(map) = rule.as_object() else {
                return Err(SealError::BrokerDenied {
                    reason: format!("{} contains non-object creation_rule", path.display()),
                });
            };
            for key in map.keys() {
                if !ALLOWED_RULE_KEYS.contains(&key.as_str()) {
                    return Err(SealError::BrokerDenied {
                        reason: format!(
                            "{} uses disallowed creation_rule key {key:?} (broker write supports plain age recipients only)",
                            path.display()
                        ),
                    });
                }
            }
            if let Some(age_csv) = map.get("age").and_then(JsonValue::as_str) {
                reject_plugin_age_recipients(age_csv, path)?;
            }
            if let Some(groups) = map.get("key_groups").and_then(JsonValue::as_array) {
                for group in groups {
                    let Some(gmap) = group.as_object() else {
                        return Err(SealError::BrokerDenied {
                            reason: format!("{} contains non-object key_group", path.display()),
                        });
                    };
                    for gkey in gmap.keys() {
                        if gkey != "age" {
                            return Err(SealError::BrokerDenied {
                                reason: format!(
                                    "{} key_group uses disallowed backend {gkey:?} (plain age only)",
                                    path.display()
                                ),
                            });
                        }
                    }
                    if let Some(items) = gmap.get("age").and_then(JsonValue::as_array) {
                        for item in items {
                            if let Some(s) = item.as_str() {
                                reject_plugin_age_recipients(s, path)?;
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn reject_plugin_age_recipients(csv: &str, path: &Path) -> Result<(), SealError> {
    for raw in csv.split(',') {
        let recipient = raw.trim();
        if recipient.is_empty() {
            continue;
        }
        // Standard X25519 recipients start with `age1` (62 chars, single `1` separator),
        // native PQ recipients start with `age1pq1`, and native P-256 tagged recipients
        // (`age-plugin-se --recipient-type=tag`) start with `age1tag1` (67 chars) with
        // zero external plugin execution. External plugin recipients (e.g. `age1se1...`,
        // `age1yubikey1...`) invoke plugin binaries and are rejected.
        let is_plain_x25519 =
            recipient.starts_with("age1") && !recipient[4..].contains('1') && recipient.len() == 62;
        let is_plain_pq = recipient.starts_with("age1pq1")
            && recipient.len() > 7
            && !recipient[7..].contains('1');
        let is_native_tag = recipient.starts_with("age1tag1")
            && recipient.len() == 67
            && !recipient[8..].contains('1');
        if !is_plain_x25519 && !is_plain_pq && !is_native_tag {
            return Err(SealError::BrokerDenied {
                reason: format!(
                    "{} declares non-standard or plugin age recipient (plain age1/age1pq1/age1tag1 only)",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

fn write_entries_to_bundle(
    ctx: &WriteContext,
    bundle: &WritableBundle,
    entries: &BTreeMap<SecretName, SecretValue>,
    op_key_cache: &mut BTreeMap<String, SecretValue>,
    host: &dyn BrokerHost,
) -> Result<Vec<WriteOutcome>, SealError> {
    let display_bundle = bundle.display_path();
    if !bundle.exists {
        let repo_root = bundle
            .repo_root
            .as_deref()
            .ok_or_else(|| SealError::BrokerDenied {
                reason: "missing repository root for new bundle".to_owned(),
            })?;
        let rel = bundle
            .repo_rel
            .as_deref()
            .ok_or_else(|| SealError::BrokerDenied {
                reason: "missing relative path for new bundle".to_owned(),
            })?;
        let encrypted = run_sops_encrypt_new_as_target(
            &ctx.config.runtime.sops_binary,
            repo_root,
            rel,
            bundle.format,
            entries,
            &ctx.target,
            host,
        )?;
        host.write_pinned_atomic(
            &bundle.matched_root,
            &bundle.rel_path,
            encrypted.as_bytes(),
            bundle.mode,
            ctx.target.uid,
            ctx.target.gid,
        )?;
        return Ok(entries
            .keys()
            .map(|key| WriteOutcome {
                bundle: display_bundle.clone(),
                key: key.as_str().to_owned(),
                status: WriteStatus::Created,
            })
            .collect());
    }

    let held = decrypt_bundle_isolated(
        &ctx.config.runtime.sops_binary,
        &bundle.abs_path,
        bundle.format,
        &ctx.key_source,
        op_key_cache,
    )?;

    let mut changed: BTreeMap<SecretName, SecretValue> = BTreeMap::new();
    let mut outcomes = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if held.get(k.as_str()).is_some_and(|existing| existing == v) {
            outcomes.push(WriteOutcome {
                bundle: display_bundle.clone(),
                key: k.as_str().to_owned(),
                status: WriteStatus::Unchanged,
            });
        } else {
            changed.insert(k.clone(), v.clone());
            outcomes.push(WriteOutcome {
                bundle: display_bundle.clone(),
                key: k.as_str().to_owned(),
                status: WriteStatus::Written,
            });
        }
    }
    drop(held);

    if !changed.is_empty() {
        let updated = run_sops_set_on_temp_copy(ctx, bundle, &changed, op_key_cache)?;
        host.write_pinned_atomic(
            &bundle.matched_root,
            &bundle.rel_path,
            &updated,
            bundle.mode,
            ctx.target.uid,
            ctx.target.gid,
        )?;
    }
    Ok(outcomes)
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, SealError> {
        let suffix = random_hex_suffix()?;
        let path = std::env::temp_dir().join(format!("{prefix}-{suffix}"));
        create_private_dir(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn configure_isolated_sops_key(
    cmd: &mut Command,
    key_source: &BrokerKeySource,
    op_key_cache: &mut BTreeMap<String, SecretValue>,
) -> Result<(), SealError> {
    match key_source {
        BrokerKeySource::HostKeyFile(key_file) => {
            cmd.env("SOPS_AGE_KEY_FILE", key_file);
        }
        BrokerKeySource::OnePassword {
            op_binary,
            op_token_file,
            op_ref,
        } => {
            let age_key = if let Some(cached) = op_key_cache.get(op_ref.as_str()) {
                cached.clone()
            } else {
                let fetched = fetch_op_age_key_isolated(op_binary, op_token_file, op_ref)?;
                op_key_cache.insert(op_ref.as_str().to_owned(), fetched.clone());
                fetched
            };
            cmd.env("SOPS_AGE_KEY", age_key.expose());
        }
    }
    Ok(())
}

fn run_sops_set_on_temp_copy(
    ctx: &WriteContext,
    bundle: &WritableBundle,
    entries: &BTreeMap<SecretName, SecretValue>,
    op_key_cache: &mut BTreeMap<String, SecretValue>,
) -> Result<Vec<u8>, SealError> {
    let tmp_dir = TempDirGuard::create("seal-broker-set")?;
    let file_name = bundle
        .abs_path
        .file_name()
        .ok_or_else(|| SealError::BrokerDenied {
            reason: format!("invalid bundle filename {}", bundle.abs_path.display()),
        })?;
    let tmp_bundle = tmp_dir.path.join(file_name);
    let original = fs::read(&bundle.abs_path).map_err(|source| SealError::Io {
        context: format!("reading bundle {}", bundle.abs_path.display()),
        source,
    })?;
    fs::write(&tmp_bundle, original).map_err(|source| SealError::Io {
        context: format!("staging bundle copy {}", tmp_bundle.display()),
        source,
    })?;
    set_unix_mode(&tmp_bundle, 0o600)?;

    let label = ctx.config.runtime.sops_binary.display().to_string();
    for (key, value) in entries {
        let json_val =
            Zeroizing::new(
                serde_json::to_vec(value.expose()).map_err(|err| SealError::Json {
                    context: format!("serializing value for key {key}"),
                    reason: format!("serialization failed ({:?})", err.classify()),
                })?,
            );
        let key_expr = format!("[\"{}\"]", key.as_str());

        let mut cmd = Command::new(&ctx.config.runtime.sops_binary);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/root")
            .arg("--disable-version-check")
            .arg("set")
            .arg("--input-type")
            .arg(bundle.format.sops_type())
            .arg("--output-type")
            .arg(bundle.format.sops_type())
            .arg("--value-stdin")
            .arg("--")
            .arg(&tmp_bundle)
            .arg(&key_expr);
        configure_isolated_sops_key(&mut cmd, &ctx.key_source, op_key_cache)?;

        let _ = run_secret_command(&mut cmd, &label, Some(&json_val))?;
    }

    fs::read(&tmp_bundle).map_err(|source| SealError::Io {
        context: format!("reading updated bundle {}", tmp_bundle.display()),
        source,
    })
}

fn run_sops_unset_on_temp_copy(
    ctx: &WriteContext,
    bundle_path: &Path,
    key: &SecretName,
    op_key_cache: &mut BTreeMap<String, SecretValue>,
) -> Result<Vec<u8>, SealError> {
    let tmp_dir = TempDirGuard::create("seal-broker-unset")?;
    let file_name = bundle_path
        .file_name()
        .ok_or_else(|| SealError::BrokerDenied {
            reason: format!("invalid bundle filename {}", bundle_path.display()),
        })?;
    let tmp_bundle = tmp_dir.path.join(file_name);
    let original = fs::read(bundle_path).map_err(|source| SealError::Io {
        context: format!("reading bundle {}", bundle_path.display()),
        source,
    })?;
    fs::write(&tmp_bundle, original).map_err(|source| SealError::Io {
        context: format!("staging bundle copy {}", tmp_bundle.display()),
        source,
    })?;
    set_unix_mode(&tmp_bundle, 0o600)?;

    let key_expr = format!("[\"{}\"]", key.as_str());
    let mut cmd = Command::new(&ctx.config.runtime.sops_binary);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/root")
        .arg("--disable-version-check")
        .arg("unset")
        .arg("--")
        .arg(&tmp_bundle)
        .arg(&key_expr);
    configure_isolated_sops_key(&mut cmd, &ctx.key_source, op_key_cache)?;

    let label = ctx.config.runtime.sops_binary.display().to_string();
    let _ = run_secret_command(&mut cmd, &label, None)?;

    fs::read(&tmp_bundle).map_err(|source| SealError::Io {
        context: format!("reading updated bundle {}", tmp_bundle.display()),
        source,
    })
}

/// Encrypts a brand-new bundle using ONLY public recipients from `.sops.yaml`,
/// dropping child privileges to `target` so `sops encrypt` NEVER runs as root.
fn run_sops_encrypt_new_as_target(
    sops_binary: &Path,
    repo_root: &Path,
    rel_path: &str,
    format: BundleFormat,
    entries: &BTreeMap<SecretName, SecretValue>,
    target: &PasswdEntry,
    host: &dyn BrokerHost,
) -> Result<String, SealError> {
    let mut plain: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in entries {
        plain.insert(k.as_str(), v.expose());
    }
    let payload = Zeroizing::new(serde_json::to_vec(&plain).map_err(|err| SealError::Json {
        context: "serializing new bundle payload".to_owned(),
        reason: format!("serialization failed ({:?})", err.classify()),
    })?);

    let config_path = repo_root.join(".sops.yaml");
    let mut cmd = Command::new(sops_binary);
    cmd.current_dir(repo_root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &target.home)
        .arg("--disable-version-check")
        .arg("--config")
        .arg(&config_path)
        .arg("encrypt")
        .arg("--input-type")
        .arg("json")
        .arg("--output-type")
        .arg(format.sops_type())
        .arg("--filename-override")
        .arg(rel_path);
    host.configure_child_as_target(&mut cmd, target)?;

    let label = sops_binary.display().to_string();
    let mut encrypted = run_secret_command(&mut cmd, &label, Some(&payload))?;
    String::from_utf8(std::mem::take(&mut *encrypted))
        .ok()
        .ok_or_else(|| SealError::InvalidUtf8 {
            context: "reading encrypted sops output".to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_plugin_age_recipients_allows_native_x25519_pq_and_tag_rejects_plugins() {
        let p = Path::new("/srv/repo/.sops.yaml");
        let x25519 = format!("age1{}", "q".repeat(58));
        let pq = format!("age1pq1{}", "p".repeat(64));
        let tag = format!("age1tag1{}", "z".repeat(59));
        assert_eq!(x25519.len(), 62);
        assert_eq!(tag.len(), 67);

        let csv = format!("{x25519}, {pq}, {tag}");
        reject_plugin_age_recipients(&csv, p).unwrap();

        let se_plugin = format!("age1se1{}", "q".repeat(59));
        let yubikey_plugin = format!("age1yubikey1{}", "q".repeat(54));
        let short_tag = format!("age1tag1{}", "z".repeat(58));
        let nested_tag = format!("age1tag1{}1{}", "z".repeat(30), "z".repeat(28));

        for rejected in [&se_plugin, &yubikey_plugin, &short_tag, &nested_tag] {
            let err = reject_plugin_age_recipients(rejected, p)
                .err()
                .map(|e| e.to_string());
            assert!(
                err.as_deref()
                    .is_some_and(|msg| msg.contains("plain age1/age1pq1/age1tag1 only")),
                "expected rejection for {rejected:?}, got {err:?}"
            );
        }
    }
}
