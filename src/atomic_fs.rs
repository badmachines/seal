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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::normalize_parent_dir;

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
}
