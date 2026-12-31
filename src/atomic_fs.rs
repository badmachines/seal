//! Shared atomic temp-file-and-rename writer with optional private permissions.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::SealError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// File and newly-created-directory permission policy for [`write_file_atomic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomicWritePermissions {
    /// Inherit process umask for newly created parent directories and files.
    Default,
    /// Create missing parent directories with `0o700` on Unix (never modifying
    /// pre-existing parent directories, and rejecting a symlinked parent dir)
    /// and enforce `0o600` on the written file.
    Private,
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

/// Normalizes `target.parent()` so bare relative filenames (`Path::new("file")`)
/// resolve to `Path::new(".")` rather than `Path::new("")`.
pub(crate) fn normalize_parent_dir(target: &Path) -> &Path {
    target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Atomically writes `bytes` to `target` via a same-directory temporary file
/// and `fs::rename`, enforcing [`AtomicWritePermissions`].
///
/// # Errors
///
/// Returns [`SealError::SymlinkDisallowed`] (if `perms` is `Private` and the
/// parent directory itself is a symlink) or [`SealError::Io`].
pub(crate) fn write_file_atomic(
    target: &Path,
    bytes: &[u8],
    perms: AtomicWritePermissions,
) -> Result<(), SealError> {
    let parent = normalize_parent_dir(target);
    ensure_parent_dir(parent, perms)?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".seal-tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    if perms == AtomicWritePermissions::Private {
        configure_private_open_options(&mut opts);
    }

    let mut file = opts.open(&tmp_path).map_err(|source| SealError::Io {
        context: format!("creating temporary file {}", tmp_path.display()),
        source,
    })?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    file.write_all(bytes).map_err(|source| SealError::Io {
        context: format!("writing temporary file {}", tmp_path.display()),
        source,
    })?;
    file.sync_all().map_err(|source| SealError::Io {
        context: format!("syncing temporary file {}", tmp_path.display()),
        source,
    })?;
    drop(file);

    if perms == AtomicWritePermissions::Private {
        enforce_private_file_mode(&tmp_path)?;
    }

    fs::rename(&tmp_path, target).map_err(|source| SealError::Io {
        context: format!("renaming {} to {}", tmp_path.display(), target.display()),
        source,
    })?;
    guard.persist();
    Ok(())
}

/// Inspects `target_exe` before replacement, rejecting symlinks and non-regular
/// files (allowing a not-yet-existing path).
///
/// # Errors
///
/// Returns [`SealError::SymlinkDisallowed`], [`SealError::NotARegularFile`],
/// or [`SealError::Io`].
pub(crate) fn preflight_executable_target(target_exe: &Path) -> Result<(), SealError> {
    match fs::symlink_metadata(target_exe) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed {
                    path: target_exe.to_path_buf(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(SealError::NotARegularFile {
                    path: target_exe.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(SealError::Io {
            context: format!("inspecting executable {}", target_exe.display()),
            source,
        }),
    }
}

/// Creates a single new directory with private `0o700` permissions on Unix.
///
/// # Errors
///
/// Returns [`SealError::Io`] if creation or permission enforcement fails.
pub(crate) fn create_private_dir(path: &Path) -> Result<(), SealError> {
    let mut builder = DirBuilder::new();
    configure_private_dir_builder(&mut builder);
    builder.create(path).map_err(|source| SealError::Io {
        context: format!("creating private directory {}", path.display()),
        source,
    })?;
    enforce_private_dir_mode(path)
}

/// Atomically replaces `target_exe` with `source_bin` via a same-directory
/// temporary file, `0o755` permissions on Unix, `sync_all`, and `fs::rename`.
///
/// Refuses to overwrite a symlink or non-regular file at `target_exe`.
///
/// # Errors
///
/// Returns [`SealError::SymlinkDisallowed`], [`SealError::NotARegularFile`],
/// or [`SealError::Io`].
pub(crate) fn replace_executable_atomic(
    source_bin: &Path,
    target_exe: &Path,
) -> Result<(), SealError> {
    preflight_executable_target(target_exe)?;

    let parent = normalize_parent_dir(target_exe);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".seal-update-tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mut src = fs::File::open(source_bin).map_err(|source| SealError::Io {
        context: format!("opening staged binary {}", source_bin.display()),
        source,
    })?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    configure_executable_open_options(&mut opts);

    let mut dst = opts.open(&tmp_path).map_err(|source| SealError::Io {
        context: format!("creating temporary executable {}", tmp_path.display()),
        source,
    })?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    io::copy(&mut src, &mut dst).map_err(|source| SealError::Io {
        context: format!("copying {} to {}", source_bin.display(), tmp_path.display()),
        source,
    })?;
    dst.sync_all().map_err(|source| SealError::Io {
        context: format!("syncing temporary executable {}", tmp_path.display()),
        source,
    })?;
    drop(dst);

    enforce_executable_file_mode(&tmp_path)?;

    fs::rename(&tmp_path, target_exe).map_err(|source| SealError::Io {
        context: format!(
            "replacing {} with {}",
            target_exe.display(),
            tmp_path.display()
        ),
        source,
    })?;
    guard.persist();
    Ok(())
}

fn ensure_parent_dir(parent: &Path, perms: AtomicWritePermissions) -> Result<(), SealError> {
    match perms {
        AtomicWritePermissions::Default => {
            fs::create_dir_all(parent).map_err(|source| SealError::Io {
                context: format!("creating parent directory {}", parent.display()),
                source,
            })
        }
        AtomicWritePermissions::Private => ensure_private_parent_dir(parent),
    }
}

fn ensure_private_parent_dir(parent: &Path) -> Result<(), SealError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SealError::SymlinkDisallowed {
                    path: parent.to_path_buf(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(SealError::Io {
                    context: format!("inspecting parent directory {}", parent.display()),
                    source: io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "parent is not a directory",
                    ),
                });
            }
            // Never alter permissions on pre-existing directories (e.g. $HOME, ~/.config, .).
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => create_missing_private_dirs(parent),
        Err(source) => Err(SealError::Io {
            context: format!("inspecting parent directory {}", parent.display()),
            source,
        }),
    }
}

fn create_missing_private_dirs(parent: &Path) -> Result<(), SealError> {
    let mut missing = Vec::new();
    let mut cursor = Some(parent);
    while let Some(dir) = cursor {
        if dir.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(dir) {
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(dir.to_path_buf());
                cursor = dir.parent();
            }
            Err(source) => {
                return Err(SealError::Io {
                    context: format!("inspecting parent directory {}", dir.display()),
                    source,
                });
            }
        }
    }

    let mut builder = DirBuilder::new();
    configure_private_dir_builder(&mut builder);

    for dir in missing.into_iter().rev() {
        match builder.create(&dir) {
            Ok(()) => {
                enforce_private_dir_mode(&dir)?;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(SealError::Io {
                    context: format!("creating private directory {}", dir.display()),
                    source,
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn configure_private_dir_builder(builder: &mut DirBuilder) {
    use std::os::unix::fs::DirBuilderExt;
    builder.mode(0o700);
}

#[cfg(not(unix))]
fn configure_private_dir_builder(_builder: &mut DirBuilder) {}

#[cfg(unix)]
fn enforce_private_dir_mode(path: &Path) -> Result<(), SealError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| SealError::Io {
        context: format!("setting 0700 permissions on {}", path.display()),
        source,
    })
}

#[cfg(not(unix))]
fn enforce_private_dir_mode(_path: &Path) -> Result<(), SealError> {
    Ok(())
}

#[cfg(unix)]
fn configure_private_open_options(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
}

#[cfg(not(unix))]
fn configure_private_open_options(_opts: &mut OpenOptions) {}

#[cfg(unix)]
fn enforce_private_file_mode(path: &Path) -> Result<(), SealError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| SealError::Io {
        context: format!("setting 0600 permissions on {}", path.display()),
        source,
    })
}

#[cfg(not(unix))]
fn enforce_private_file_mode(_path: &Path) -> Result<(), SealError> {
    Ok(())
}

#[cfg(unix)]
fn configure_executable_open_options(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o755);
}

#[cfg(not(unix))]
fn configure_executable_open_options(_opts: &mut OpenOptions) {}

#[cfg(unix)]
pub(crate) fn enforce_executable_file_mode(path: &Path) -> Result<(), SealError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|source| SealError::Io {
        context: format!("setting 0755 permissions on {}", path.display()),
        source,
    })
}

#[cfg(not(unix))]
pub(crate) fn enforce_executable_file_mode(_path: &Path) -> Result<(), SealError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::{normalize_parent_dir, replace_executable_atomic};
    use crate::error::SealError;

    #[test]
    fn normalize_parent_dir_maps_bare_filename_to_dot() {
        assert_eq!(normalize_parent_dir(Path::new("seal.toml")), Path::new("."));
        assert_eq!(
            normalize_parent_dir(Path::new("dir/seal.toml")),
            Path::new("dir")
        );
        assert_eq!(
            normalize_parent_dir(Path::new("/tmp/seal.toml")),
            Path::new("/tmp")
        );
    }

    #[cfg(unix)]
    #[test]
    fn replace_executable_atomic_cleans_up_temp_files_on_failure_and_sets_0755() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("seal");
        fs::write(&target, b"old-bin").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();

        // Missing source fails without leaving any temporary files in target's parent.
        let missing_src = dir.path().join("does-not-exist");
        let err = replace_executable_atomic(&missing_src, &target).unwrap_err();
        assert!(matches!(err, SealError::Io { .. }));
        assert_eq!(fs::read(&target).unwrap(), b"old-bin");
        let lingering: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".seal-"))
            .collect();
        assert!(lingering.is_empty());

        // Symlinked target is refused before creating temp files.
        let link = dir.path().join("seal-link");
        symlink(&target, &link).unwrap();
        let src = dir.path().join("new-bin");
        fs::write(&src, b"new-bin").unwrap();
        let sym_err = replace_executable_atomic(&src, &link).unwrap_err();
        assert!(matches!(sym_err, SealError::SymlinkDisallowed { .. }));

        // Rename failure (target parent is read-only or target replaced by dir) leaves no temp files.
        let target_dir = dir.path().join("as-dir");
        fs::create_dir(&target_dir).unwrap();
        let dir_err = replace_executable_atomic(&src, &target_dir).unwrap_err();
        assert!(matches!(dir_err, SealError::NotARegularFile { .. }));

        // Success replaces atomically with 0755 mode and leaves no temp files.
        replace_executable_atomic(&src, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-bin");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let lingering_after: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".seal-"))
            .collect();
        assert!(lingering_after.is_empty());
    }
}
