//! Root-gated bundle write operations (`seal broker set`, `unset`, `deliver`).
//!
//! Opt-in via `[bundles] enabled = true` and `allow_write = true` (default
//! `false`). All secret values travel exclusively over stdin/RAM in `Zeroizing`
//! buffers, are never passed in `argv` or echoed to stdout/stderr, and preserve
//! the unprivileged `target_user` ownership and file mode via atomic rename.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use regex::Regex;
use zeroize::Zeroizing;

use crate::atomic_fs::{create_private_dir, normalize_parent_dir};
use crate::error::SealError;
use crate::model::{
    BundleFormat, DeserializedSecret, SecretName, SecretValue, UnsetMode, UnsetOutcome,
    WriteOutcome, WriteStatus,
};
use crate::process::run_secret_command;
use crate::sops::inspect_bundle_metadata;

use super::config::{BrokerConfig, BrokerKeySource};
use super::policy::{ensure_no_intra_root_symlink, find_matching_root, reject_if_in_temp};
use super::privilege::{BrokerHost, PasswdEntry, RealHost};
use super::{
    authorize_caller, decrypt_bundle_isolated, enforce_sudo_config_lock, fetch_op_age_key_isolated,
    resolve_caller_username, resolve_non_root_target, set_unix_mode, validate_broker_secret_name,
    validate_exec_bundle_path, verify_key_source_security, verify_root_executable,
};

static WRITE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

    let status = write_entries_to_bundle(
        &ctx,
        &target_bundle,
        &BTreeMap::from([(validated_key.clone(), value.clone())]),
        &mut op_key_cache,
        host,
    )?;
    op_key_cache.clear();

    Ok(WriteOutcome {
        bundle: target_bundle.display_path(),
        key: validated_key.as_str().to_owned(),
        status,
    })
}

/// Removes a secret key from an existing SOPS bundle using the root-only broker
/// key source, preserving `target_user` ownership and file permissions.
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
    let canon = validate_exec_bundle_path(
        bundle_path,
        &ctx.config.bundles.allowed_roots,
        &ctx.denied_patterns,
        &ctx.config.policy,
        ctx.target.uid,
        host,
    )?;
    let file_mode = host.lstat_security(&canon)?.mode & 0o777;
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

    write_ciphertext_atomic_as_target(&canon, &updated_ciphertext, file_mode, &ctx.target, host)?;

    Ok(UnsetOutcome {
        bundle: canon.display().to_string(),
        key: validated_key.as_str().to_owned(),
        removed: true,
    })
}

/// Reads a `{ "<bundle>": { "<KEY>": "<value>" } }` JSON deliveries payload
/// from `reader`, validates EVERY bundle path and secret name/value BEFORE
/// mutating disk, and writes each bundle atomically via the root-only key source.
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

    // Validate EVERY bundle path and EVERY key/value before decrypting or writing anything.
    let mut planned = Vec::with_capacity(raw_map.len());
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
        let display_bundle = target_bundle.display_path();
        if target_bundle.exists {
            for (key, val) in &entries {
                let single = BTreeMap::from([(key.clone(), val.clone())]);
                let status = write_entries_to_bundle(
                    &ctx,
                    &target_bundle,
                    &single,
                    &mut op_key_cache,
                    host,
                )?;
                outcomes.push(WriteOutcome {
                    bundle: display_bundle.clone(),
                    key: key.as_str().to_owned(),
                    status,
                });
            }
        } else {
            let status =
                write_entries_to_bundle(&ctx, &target_bundle, &entries, &mut op_key_cache, host)?;
            for key in entries.keys() {
                outcomes.push(WriteOutcome {
                    bundle: display_bundle.clone(),
                    key: key.as_str().to_owned(),
                    status,
                });
            }
        }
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
            let canon = validate_exec_bundle_path(
                &abs_path,
                &ctx.config.bundles.allowed_roots,
                &ctx.denied_patterns,
                &ctx.config.policy,
                ctx.target.uid,
                host,
            )?;
            let format = BundleFormat::from_path(&canon)?;
            let mode = host.lstat_security(&canon)?.mode & 0o777;
            Ok(WritableBundle {
                abs_path: canon,
                format,
                exists: true,
                mode,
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
    let format = BundleFormat::from_path(abs_path)?;
    let parent = normalize_parent_dir(abs_path);
    let file_name = abs_path
        .file_name()
        .ok_or_else(|| SealError::BrokerDenied {
            reason: format!("invalid bundle path {}", abs_path.display()),
        })?;

    // Parent directory must already exist (no implicit arbitrary dir creation)
    // and canonicalize inside `bundles.allowed_roots` without symlinks.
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
    ensure_no_intra_root_symlink(parent, &matched_root, host)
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

    let (repo_root, repo_rel) = find_enclosing_sops_repo(&canon_parent, &matched_root, file_name)?;

    Ok(WritableBundle {
        abs_path: target_abs,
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
) -> Result<(PathBuf, String), SealError> {
    let mut cursor = Some(canon_parent);
    while let Some(dir) = cursor {
        if !dir.starts_with(matched_root) {
            break;
        }
        if dir.join(".sops.yaml").is_file() {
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
            "creating new bundle in {} requires an enclosing .sops.yaml inside {}",
            canon_parent.display(),
            matched_root.display()
        ),
    })
}

fn write_entries_to_bundle(
    ctx: &WriteContext,
    bundle: &WritableBundle,
    entries: &BTreeMap<SecretName, SecretValue>,
    op_key_cache: &mut BTreeMap<String, SecretValue>,
    host: &dyn BrokerHost,
) -> Result<WriteStatus, SealError> {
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
        let encrypted = run_sops_encrypt_new_isolated(
            &ctx.config.runtime.sops_binary,
            repo_root,
            rel,
            bundle.format,
            entries,
        )?;
        write_ciphertext_atomic_as_target(
            &bundle.abs_path,
            encrypted.as_bytes(),
            bundle.mode,
            &ctx.target,
            host,
        )?;
        return Ok(WriteStatus::Created);
    }

    let held = decrypt_bundle_isolated(
        &ctx.config.runtime.sops_binary,
        &bundle.abs_path,
        bundle.format,
        &ctx.key_source,
        op_key_cache,
    )?;
    let all_unchanged = entries
        .iter()
        .all(|(k, v)| held.get(k.as_str()).is_some_and(|existing| existing == v));
    drop(held);
    if all_unchanged {
        return Ok(WriteStatus::Unchanged);
    }

    let updated = run_sops_set_on_temp_copy(ctx, bundle, entries, op_key_cache)?;
    write_ciphertext_atomic_as_target(&bundle.abs_path, &updated, bundle.mode, &ctx.target, host)?;
    Ok(WriteStatus::Written)
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, SealError> {
        let seq = WRITE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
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

fn run_sops_encrypt_new_isolated(
    sops_binary: &Path,
    repo_root: &Path,
    rel_path: &str,
    format: BundleFormat,
    entries: &BTreeMap<SecretName, SecretValue>,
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
        .env("HOME", "/root")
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

    let label = sops_binary.display().to_string();
    let mut encrypted = run_secret_command(&mut cmd, &label, Some(&payload))?;
    String::from_utf8(std::mem::take(&mut *encrypted))
        .ok()
        .ok_or_else(|| SealError::InvalidUtf8 {
            context: "reading encrypted sops output".to_owned(),
        })
}

struct TargetTempFile {
    path: PathBuf,
    persisted: bool,
}

impl Drop for TargetTempFile {
    fn drop(&mut self) {
        if !self.persisted {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_ciphertext_atomic_as_target(
    target_path: &Path,
    bytes: &[u8],
    mode: u32,
    target_user: &PasswdEntry,
    host: &dyn BrokerHost,
) -> Result<(), SealError> {
    if let Ok(info) = host.lstat_security(target_path)
        && info.is_symlink
    {
        return Err(SealError::SymlinkDisallowed {
            path: target_path.to_path_buf(),
        });
    }

    let parent = normalize_parent_dir(target_path);
    let seq = WRITE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".seal-broker-write-{}-{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
    };

    let mut file = opts.open(&tmp_path).map_err(|source| SealError::Io {
        context: format!("creating temp ciphertext file {}", tmp_path.display()),
        source,
    })?;
    let mut guard = TargetTempFile {
        path: tmp_path.clone(),
        persisted: false,
    };

    file.write_all(bytes).map_err(|source| SealError::Io {
        context: format!("writing temp ciphertext file {}", tmp_path.display()),
        source,
    })?;
    file.sync_all().map_err(|source| SealError::Io {
        context: format!("syncing temp ciphertext file {}", tmp_path.display()),
        source,
    })?;
    drop(file);

    host.chown_owner(&tmp_path, target_user.uid, target_user.gid)?;
    set_unix_mode(&tmp_path, mode)?;

    if let Ok(info) = host.lstat_security(target_path)
        && info.is_symlink
    {
        return Err(SealError::SymlinkDisallowed {
            path: target_path.to_path_buf(),
        });
    }

    fs::rename(&tmp_path, target_path).map_err(|source| SealError::Io {
        context: format!(
            "renaming {} to {}",
            tmp_path.display(),
            target_path.display()
        ),
        source,
    })?;
    guard.persisted = true;
    Ok(())
}
