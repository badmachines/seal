//! Unix privilege separation, kernel hardening, user lookup, and file-security
//! inspection for `seal broker`.
//!
//! All `unsafe` FFI calls to `libc` are strictly isolated in this module with
//! explicit `// SAFETY:` justifications. Non-Unix targets compile cleanly and
//! return [`SealError::BrokerUnsupportedPlatform`].

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::SealError;

/// Resolved system user record from the host passwd database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    /// Login username.
    pub name: String,
    /// Numeric user ID.
    pub uid: u32,
    /// Primary numeric group ID.
    pub gid: u32,
    /// Configured home directory path.
    pub home: PathBuf,
}

/// Symlink-safe filesystem security metadata for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSecurityInfo {
    /// Whether the path itself is a symbolic link (`lstat`).
    pub is_symlink: bool,
    /// Whether the path is a regular file.
    pub is_file: bool,
    /// Whether the path is a directory.
    pub is_dir: bool,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Full Unix permission mode bits (mask with `0o777` for rwx bits).
    pub mode: u32,
}

impl FileSecurityInfo {
    /// Returns `true` if group or other write bits (`0o022`) are set.
    #[must_use]
    pub const fn is_group_or_world_writable(self) -> bool {
        (self.mode & 0o022) != 0
    }

    /// Returns `true` if group or other permission bits (`0o077`) are set.
    #[must_use]
    pub const fn is_group_or_world_accessible(self) -> bool {
        (self.mode & 0o077) != 0
    }

    /// Returns `true` if any execute bit (`0o111`) is set.
    #[must_use]
    pub const fn is_executable(self) -> bool {
        (self.mode & 0o111) != 0
    }
}

/// Operating-system boundary for broker privilege checks, passwd lookups,
/// file ownership inspection, and `visudo` validation.
///
/// Production code exclusively uses [`RealHost`]. Tests may inject a mock
/// implementation to exercise privilege, ownership, and `visudo` invariants
/// without requiring root or modifying `/etc`.
pub trait BrokerHost {
    /// Returns the effective user ID of the current process (`0` for root).
    fn geteuid(&self) -> u32;

    /// Returns the UID treated as root for ownership checks (`0` in production).
    fn root_uid(&self) -> u32 {
        0
    }

    /// Returns `true` if the process was launched setuid (`getuid() != geteuid()`).
    fn is_setuid(&self) -> bool {
        false
    }

    /// Returns `SUDO_USER` from the environment if present.
    fn sudo_user(&self) -> Option<String>;

    /// Returns `SUDO_UID` parsed as a UID if present in the environment.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] if `SUDO_UID` is set but malformed.
    fn sudo_uid(&self) -> Result<Option<u32>, SealError>;

    /// Resolves a username via the system passwd database.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn lookup_user(&self, username: &str) -> Result<PasswdEntry, SealError>;

    /// Resolves a numeric UID via the system passwd database.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn lookup_uid(&self, uid: u32) -> Result<PasswdEntry, SealError>;

    /// Returns the current working directory.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] if the working directory cannot be determined.
    fn current_dir(&self) -> Result<PathBuf, SealError>;

    /// Inspects symlink-safe metadata (`lstat`) for `path`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::Io`] or [`SealError::BrokerUnsupportedPlatform`].
    fn lstat_security(&self, path: &Path) -> Result<FileSecurityInfo, SealError>;

    /// Atomically writes `bytes` to `rel_path` beneath canonical `matched_root`
    /// using component-wise `openat(..., O_NOFOLLOW)`, a CSPRNG temp file,
    /// fd-based `fchown(uid, gid)` and `fchmod(mode)` before closing, and
    /// `renameat` on the pinned parent directory descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::SymlinkDisallowed`], [`SealError::BrokerPrivilege`],
    /// [`SealError::Io`], or [`SealError::BrokerUnsupportedPlatform`].
    fn write_pinned_atomic(
        &self,
        matched_root: &Path,
        rel_path: &Path,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(), SealError>;

    /// Configures `cmd` to drop privileges to `target` before `exec` when the
    /// current process is running as real root (used for public-key-only
    /// `sops encrypt` so it never runs as root).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn configure_child_as_target(
        &self,
        cmd: &mut std::process::Command,
        target: &PasswdEntry,
    ) -> Result<(), SealError>;

    /// Sets `uid:gid` ownership on an already-open file descriptor (`fchown`).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn fchown_file(&self, file: &fs::File, uid: u32, gid: u32) -> Result<(), SealError>;

    /// Verifies that every ancestor directory of `path` (up to `/`) is owned by
    /// `root_uid()` and is neither group- nor world-writable.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason if any ancestor directory fails validation.
    fn verify_root_ancestors(&self, path: &Path, label: &str) -> Result<(), String> {
        let mut cursor = path.parent();
        while let Some(dir) = cursor {
            if dir.as_os_str().is_empty() {
                break;
            }
            let info = self.lstat_security(dir).map_err(|err| {
                format!("{label} ancestor {} is unavailable: {err}", dir.display())
            })?;
            if info.uid != self.root_uid() {
                return Err(format!(
                    "{label} ancestor {} must be owned by root (uid {}), found uid {}",
                    dir.display(),
                    self.root_uid(),
                    info.uid
                ));
            }
            if !info.is_symlink && info.is_group_or_world_writable() {
                return Err(format!(
                    "{label} ancestor {} must not be group- or world-writable (mode {:04o})",
                    dir.display(),
                    info.mode & 0o777
                ));
            }
            cursor = dir.parent();
        }
        Ok(())
    }

    /// Sets `uid:gid` ownership on `path` without following symlinks (`lchown`).
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn chown_owner(&self, path: &Path, uid: u32, gid: u32) -> Result<(), SealError>;

    /// Sets `root:root` (`0:0`) ownership on `path` without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn chown_root(&self, path: &Path) -> Result<(), SealError> {
        self.chown_owner(path, 0, 0)
    }

    /// Sets process `umask(0o077)` and Linux `PR_SET_DUMPABLE=0` before decryption.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn harden_process(&self) -> Result<(), SealError>;

    /// Drops supplementary groups, GID, and UID to `target`, verifies `geteuid() != 0`,
    /// re-applies `PR_SET_DUMPABLE=0`, and sets `PR_SET_NO_NEW_PRIVS=1` when enabled.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::BrokerPrivilege`] or [`SealError::BrokerUnsupportedPlatform`].
    fn drop_privileges(&self, target: &PasswdEntry, no_new_privs: bool) -> Result<(), SealError>;

    /// Validates a staged sudoers file with `visudo -cf <staged_path>`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::ExternalCommandFailed`], [`SealError::Io`], or
    /// [`SealError::BrokerUnsupportedPlatform`].
    fn validate_sudoers(&self, staged_path: &Path) -> Result<(), SealError>;
}

/// Production [`BrokerHost`] backed by real Unix syscalls and `visudo`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealHost;

impl RealHost {
    /// Creates a new production host handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// Generates 16 random bytes formatted as 32 lowercase hex characters using the
/// OS CSPRNG (`getrandom`) for unpredictable temporary filenames/directories.
///
/// # Errors
///
/// Returns [`SealError::Io`] if OS randomness fails.
pub(crate) fn random_hex_suffix() -> Result<String, SealError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| SealError::Io {
        context: "generating random temporary filename entropy".to_owned(),
        source: std::io::Error::other(err.to_string()),
    })?;
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Pinned `openat(..., O_NOFOLLOW)` + CSPRNG temp file + `fchown`/`fchmod` +
/// `renameat` helper exposed for tests using a mock `BrokerHost` (with
/// `do_fchown = false` when running unprivileged).
///
/// # Errors
///
/// Returns [`SealError`] on symlink detection or I/O failure.
#[cfg(unix)]
pub fn write_pinned_atomic_unix(
    matched_root: &Path,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    do_fchown: bool,
) -> Result<(), SealError> {
    unix_impl::write_pinned_atomic(matched_root, rel_path, bytes, mode, uid, gid, do_fchown)
}

/// Returns `true` when the current process is running as root (`geteuid() == 0`).
#[must_use]
pub fn current_process_is_root() -> bool {
    #[cfg(unix)]
    {
        unix_impl::current_euid() == 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

impl BrokerHost for RealHost {
    fn geteuid(&self) -> u32 {
        #[cfg(unix)]
        {
            unix_impl::current_euid()
        }
        #[cfg(not(unix))]
        {
            u32::MAX
        }
    }

    fn is_setuid(&self) -> bool {
        #[cfg(unix)]
        {
            unix_impl::is_setuid()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn sudo_user(&self) -> Option<String> {
        env::var_os("SUDO_USER").map(|val| val.to_string_lossy().into_owned())
    }

    fn sudo_uid(&self) -> Result<Option<u32>, SealError> {
        let Some(raw) = env::var_os("SUDO_UID") else {
            return Ok(None);
        };
        let text = raw.to_string_lossy();
        if text.is_empty() {
            return Ok(None);
        }
        let parsed = text
            .parse::<u32>()
            .map_err(|err| SealError::BrokerPrivilege {
                context: "parsing SUDO_UID".to_owned(),
                reason: format!("SUDO_UID is not a valid unsigned integer ({err})"),
            })?;
        Ok(Some(parsed))
    }

    fn lookup_user(&self, username: &str) -> Result<PasswdEntry, SealError> {
        #[cfg(unix)]
        {
            unix_impl::lookup_user(username)
        }
        #[cfg(not(unix))]
        {
            let _ = username;
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn lookup_uid(&self, uid: u32) -> Result<PasswdEntry, SealError> {
        #[cfg(unix)]
        {
            unix_impl::lookup_uid(uid)
        }
        #[cfg(not(unix))]
        {
            let _ = uid;
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn current_dir(&self) -> Result<PathBuf, SealError> {
        env::current_dir().map_err(|source| SealError::Io {
            context: "reading current working directory".to_owned(),
            source,
        })
    }

    fn lstat_security(&self, path: &Path) -> Result<FileSecurityInfo, SealError> {
        #[cfg(unix)]
        {
            unix_impl::lstat_security(path)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn write_pinned_atomic(
        &self,
        matched_root: &Path,
        rel_path: &Path,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::write_pinned_atomic(matched_root, rel_path, bytes, mode, uid, gid, true)
        }
        #[cfg(not(unix))]
        {
            let _ = (matched_root, rel_path, bytes, mode, uid, gid);
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn configure_child_as_target(
        &self,
        cmd: &mut std::process::Command,
        target: &PasswdEntry,
    ) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::configure_child_as_target(cmd, target)
        }
        #[cfg(not(unix))]
        {
            let _ = (cmd, target);
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn fchown_file(&self, file: &fs::File, uid: u32, gid: u32) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::fchown_file(file, uid, gid)
        }
        #[cfg(not(unix))]
        {
            let _ = (file, uid, gid);
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn chown_owner(&self, path: &Path, uid: u32, gid: u32) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::chown_owner(path, uid, gid)
        }
        #[cfg(not(unix))]
        {
            let _ = (path, uid, gid);
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn harden_process(&self) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::harden_process()
        }
        #[cfg(not(unix))]
        {
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn drop_privileges(&self, target: &PasswdEntry, no_new_privs: bool) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::drop_privileges(target, no_new_privs)
        }
        #[cfg(not(unix))]
        {
            let _ = (target, no_new_privs);
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }

    fn validate_sudoers(&self, staged_path: &Path) -> Result<(), SealError> {
        #[cfg(unix)]
        {
            unix_impl::validate_sudoers(staged_path)
        }
        #[cfg(not(unix))]
        {
            let _ = staged_path;
            Err(SealError::BrokerUnsupportedPlatform)
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs;
    use std::io::{self, Write};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::Command;
    use std::ptr;

    use crate::error::SealError;
    use crate::process::run_command;

    use super::{FileSecurityInfo, PasswdEntry, random_hex_suffix};

    const PASSWD_INITIAL_BUF_LEN: usize = 1024;
    const PASSWD_MAX_BUF_LEN: usize = 64 * 1024;

    pub(super) fn current_euid() -> u32 {
        // SAFETY: `geteuid` takes no pointers and always succeeds.
        unsafe { libc::geteuid() }
    }

    pub(super) fn is_setuid() -> bool {
        // SAFETY: `getuid` and `geteuid` take no pointers and always succeed.
        unsafe { libc::getuid() != libc::geteuid() }
    }

    pub(super) fn lstat_security(path: &Path) -> Result<FileSecurityInfo, SealError> {
        let meta = fs::symlink_metadata(path).map_err(|source| SealError::Io {
            context: format!("inspecting {}", path.display()),
            source,
        })?;
        let ft = meta.file_type();
        Ok(FileSecurityInfo {
            is_symlink: ft.is_symlink(),
            is_file: ft.is_file(),
            is_dir: ft.is_dir(),
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode(),
        })
    }

    pub(super) fn lookup_user(username: &str) -> Result<PasswdEntry, SealError> {
        let c_name = CString::new(username).map_err(|err| SealError::BrokerPrivilege {
            context: "looking up user".to_owned(),
            reason: format!(
                "username contains an interior NUL byte at offset {}",
                err.nul_position()
            ),
        })?;
        let mut buf_len = PASSWD_INITIAL_BUF_LEN;
        loop {
            let mut pwd = MaybeUninit::<libc::passwd>::uninit();
            let mut buf = vec![0_u8; buf_len];
            let mut result: *mut libc::passwd = ptr::null_mut();

            // SAFETY: `c_name` is a valid NUL-terminated string, `pwd` and `result`
            // are valid writable pointers, and `buf` has length `buf_len`.
            let rc = unsafe {
                libc::getpwnam_r(
                    c_name.as_ptr(),
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &raw mut result,
                )
            };

            if rc == 0 {
                if result.is_null() {
                    return Err(SealError::BrokerPrivilege {
                        context: format!("looking up user {username:?}"),
                        reason: "user does not exist in passwd database".to_owned(),
                    });
                }
                // SAFETY: `getpwnam_r` returned 0 with non-null `result`, so `pwd`
                // is initialized and its string fields point into `buf` (still alive).
                let entry = unsafe { extract_passwd_entry(&pwd.assume_init()) }?;
                return Ok(entry);
            }
            if rc == libc::ERANGE && buf_len < PASSWD_MAX_BUF_LEN {
                buf_len *= 2;
                continue;
            }
            return Err(SealError::BrokerPrivilege {
                context: format!("looking up user {username:?}"),
                reason: io::Error::from_raw_os_error(rc).to_string(),
            });
        }
    }

    pub(super) fn lookup_uid(uid: u32) -> Result<PasswdEntry, SealError> {
        let mut buf_len = PASSWD_INITIAL_BUF_LEN;
        loop {
            let mut pwd = MaybeUninit::<libc::passwd>::uninit();
            let mut buf = vec![0_u8; buf_len];
            let mut result: *mut libc::passwd = ptr::null_mut();

            // SAFETY: `pwd` and `result` are valid writable pointers and `buf`
            // has length `buf_len`.
            let rc = unsafe {
                libc::getpwuid_r(
                    uid,
                    pwd.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &raw mut result,
                )
            };

            if rc == 0 {
                if result.is_null() {
                    return Err(SealError::BrokerPrivilege {
                        context: format!("looking up uid {uid}"),
                        reason: "UID does not exist in passwd database".to_owned(),
                    });
                }
                // SAFETY: `getpwuid_r` returned 0 with non-null `result`, so `pwd`
                // is initialized and its string fields point into `buf` (still alive).
                let entry = unsafe { extract_passwd_entry(&pwd.assume_init()) }?;
                return Ok(entry);
            }
            if rc == libc::ERANGE && buf_len < PASSWD_MAX_BUF_LEN {
                buf_len *= 2;
                continue;
            }
            return Err(SealError::BrokerPrivilege {
                context: format!("looking up uid {uid}"),
                reason: io::Error::from_raw_os_error(rc).to_string(),
            });
        }
    }

    /// # Safety
    ///
    /// `pwd` must have been populated by a successful `getpwnam_r`/`getpwuid_r`
    /// call whose backing buffer is still alive for the duration of this call.
    unsafe fn extract_passwd_entry(pwd: &libc::passwd) -> Result<PasswdEntry, SealError> {
        if pwd.pw_name.is_null() || pwd.pw_dir.is_null() {
            return Err(SealError::BrokerPrivilege {
                context: "reading passwd entry".to_owned(),
                reason: "passwd entry has null name or home directory".to_owned(),
            });
        }
        // SAFETY: Both pointers were checked non-null and point to NUL-terminated
        // C strings owned by the caller's `getpw*_r` buffer.
        let name_c = unsafe { CStr::from_ptr(pwd.pw_name) };
        // SAFETY: Same lifetime guarantee from `getpw*_r`.
        let home_c = unsafe { CStr::from_ptr(pwd.pw_dir) };

        let name = name_c
            .to_str()
            .map_err(|err| SealError::BrokerPrivilege {
                context: "reading passwd entry".to_owned(),
                reason: format!("username is not valid UTF-8 ({err})"),
            })?
            .to_owned();
        let home = PathBuf::from(OsStr::from_bytes(home_c.to_bytes()));

        Ok(PasswdEntry {
            name,
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            home,
        })
    }

    pub(super) fn fchown_file(file: &fs::File, uid: u32, gid: u32) -> Result<(), SealError> {
        // SAFETY: `file.as_raw_fd()` is a live open file descriptor borrowed from `file`.
        let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        if rc != 0 {
            return Err(SealError::BrokerPrivilege {
                context: format!("fchown {uid}:{gid}"),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    struct PinnedTmpGuard {
        dir_fd: libc::c_int,
        name: CString,
        persisted: bool,
    }

    impl Drop for PinnedTmpGuard {
        fn drop(&mut self) {
            if !self.persisted {
                // SAFETY: `dir_fd` is alive for the lifetime of `PinnedTmpGuard`
                // and `name` is a valid NUL-terminated filename.
                let _ = unsafe { libc::unlinkat(self.dir_fd, self.name.as_ptr(), 0) };
            }
        }
    }

    fn open_pinned_parent_dir(matched_root: &Path, rel_dir: &Path) -> Result<OwnedFd, SealError> {
        let root_c = CString::new(matched_root.as_os_str().as_bytes()).map_err(|err| {
            SealError::BrokerPrivilege {
                context: format!("opening root {}", matched_root.display()),
                reason: format!("NUL byte at offset {}", err.nul_position()),
            }
        })?;
        // SAFETY: `root_c` is NUL-terminated; `O_DIRECTORY | O_CLOEXEC` opens a dir fd.
        let root_fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            return Err(SealError::Io {
                context: format!("opening canonical root {}", matched_root.display()),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: `root_fd >= 0` is a newly opened owned file descriptor.
        let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };

        for comp in rel_dir.components() {
            match comp {
                Component::Normal(part) => {
                    let part_c = CString::new(part.as_bytes()).map_err(|err| {
                        SealError::BrokerPrivilege {
                            context: "traversing pinned directory".to_owned(),
                            reason: format!("NUL byte at offset {}", err.nul_position()),
                        }
                    })?;
                    // SAFETY: `cur_fd` is a valid open directory fd and `part_c` is NUL-terminated.
                    let next_fd = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            part_c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if next_fd < 0 {
                        let os_err = io::Error::last_os_error();
                        if os_err.raw_os_error() == Some(libc::ELOOP)
                            || os_err.raw_os_error() == Some(libc::ENOTDIR)
                        {
                            return Err(SealError::SymlinkDisallowed {
                                path: matched_root.join(rel_dir),
                            });
                        }
                        return Err(SealError::Io {
                            context: format!(
                                "opening pinned directory component {}",
                                part.to_string_lossy()
                            ),
                            source: os_err,
                        });
                    }
                    // SAFETY: `next_fd >= 0` is a newly opened owned file descriptor.
                    cur_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
                }
                Component::CurDir => {}
                _ => {
                    return Err(SealError::BrokerDenied {
                        reason: format!(
                            "disallowed path traversal component in {}",
                            rel_dir.display()
                        ),
                    });
                }
            }
        }
        Ok(cur_fd)
    }

    pub(super) fn write_pinned_atomic(
        matched_root: &Path,
        rel_path: &Path,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        do_fchown: bool,
    ) -> Result<(), SealError> {
        let file_name = rel_path
            .file_name()
            .ok_or_else(|| SealError::BrokerDenied {
                reason: format!("invalid target bundle path {}", rel_path.display()),
            })?;
        let rel_parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
        let dir_fd = open_pinned_parent_dir(matched_root, rel_parent)?;

        let target_c =
            CString::new(file_name.as_bytes()).map_err(|err| SealError::BrokerPrivilege {
                context: "validating target filename".to_owned(),
                reason: format!("NUL byte at offset {}", err.nul_position()),
            })?;
        reject_symlink_in_dir(dir_fd.as_raw_fd(), &target_c, &matched_root.join(rel_path))?;

        let suffix = random_hex_suffix()?;
        let tmp_name = format!(".seal-broker-write-{suffix}");
        let tmp_c = CString::new(tmp_name.as_str()).map_err(|err| SealError::BrokerPrivilege {
            context: "creating temp filename".to_owned(),
            reason: format!("NUL byte at offset {}", err.nul_position()),
        })?;

        let create_mode: libc::c_uint = 0o600;
        // SAFETY: `dir_fd` is a valid pinned directory fd and `tmp_c` is NUL-terminated.
        // `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` guarantees exclusive creation.
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                create_mode,
            )
        };
        if raw_fd < 0 {
            return Err(SealError::Io {
                context: format!("creating pinned temp file {tmp_name}"),
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: `raw_fd >= 0` is a newly created exclusive file descriptor.
        let mut file = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut guard = PinnedTmpGuard {
            dir_fd: dir_fd.as_raw_fd(),
            name: tmp_c,
            persisted: false,
        };

        file.write_all(bytes).map_err(|source| SealError::Io {
            context: format!("writing pinned temp file {tmp_name}"),
            source,
        })?;
        file.sync_all().map_err(|source| SealError::Io {
            context: format!("syncing pinned temp file {tmp_name}"),
            source,
        })?;
        if do_fchown {
            fchown_file(&file, uid, gid)?;
        }
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777))
            .map_err(|source| SealError::Io {
                context: format!("fchmod {:04o} on pinned temp file {tmp_name}", mode & 0o777),
                source,
            })?;
        drop(file);

        reject_symlink_in_dir(dir_fd.as_raw_fd(), &target_c, &matched_root.join(rel_path))?;

        // SAFETY: Both `dir_fd` and C strings are live and valid.
        let rc = unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                guard.name.as_ptr(),
                dir_fd.as_raw_fd(),
                target_c.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(SealError::Io {
                context: format!(
                    "renameat {tmp_name} -> {}",
                    matched_root.join(rel_path).display()
                ),
                source: io::Error::last_os_error(),
            });
        }
        guard.persisted = true;
        Ok(())
    }

    fn reject_symlink_in_dir(
        dir_fd: libc::c_int,
        target_c: &CString,
        display_path: &Path,
    ) -> Result<(), SealError> {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir_fd` is a valid directory fd, `target_c` is NUL-terminated,
        // and `st` is a valid writable pointer.
        let rc = unsafe {
            libc::fstatat(
                dir_fd,
                target_c.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            // SAFETY: `fstatat` succeeded so `st` is initialized.
            let mode = unsafe { st.assume_init().st_mode };
            if (mode & libc::S_IFMT) == libc::S_IFLNK {
                return Err(SealError::SymlinkDisallowed {
                    path: display_path.to_path_buf(),
                });
            }
            if (mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(SealError::NotARegularFile {
                    path: display_path.to_path_buf(),
                });
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(SealError::Io {
                    context: format!("fstatat {}", display_path.display()),
                    source: err,
                });
            }
        }
        Ok(())
    }

    pub(super) fn configure_child_as_target(
        cmd: &mut Command,
        target: &PasswdEntry,
    ) -> Result<(), SealError> {
        if target.uid == 0 {
            return Err(SealError::BrokerPrivilege {
                context: "configuring unprivileged child".to_owned(),
                reason: "refusing to run child as root (uid 0)".to_owned(),
            });
        }
        let target_clone = target.clone();
        // SAFETY: Runs in the forked child right before `exec`. Only performs
        // privilege drop syscalls (`initgroups`, `setgid`, `setuid`, `prctl`)
        // on owned data cloned before `fork`.
        unsafe {
            cmd.pre_exec(move || {
                drop_privileges(&target_clone, true)
                    .map_err(|err| io::Error::other(err.to_string()))
            })
        };
        Ok(())
    }

    pub(super) fn chown_owner(path: &Path, uid: u32, gid: u32) -> Result<(), SealError> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|err| {
            SealError::BrokerPrivilege {
                context: format!("setting ownership {uid}:{gid} on {}", path.display()),
                reason: format!(
                    "path contains an interior NUL byte at offset {}",
                    err.nul_position()
                ),
            }
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated C string; `lchown` does not
        // follow symlinks.
        let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
        if rc != 0 {
            return Err(SealError::BrokerPrivilege {
                context: format!("lchown {uid}:{gid} on {}", path.display()),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn harden_process() -> Result<(), SealError> {
        // SAFETY: `umask` is always safe to call and never fails.
        let _prev = unsafe { libc::umask(0o077) };
        set_non_dumpable()
    }

    #[cfg(target_os = "linux")]
    fn set_non_dumpable() -> Result<(), SealError> {
        let zero: libc::c_ulong = 0;
        // SAFETY: `PR_SET_DUMPABLE` takes integer arguments; Linux/musl variadic
        // `prctl(int, ...)` reads args 2..5 as `unsigned long` (`c_ulong`).
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero) };
        if rc != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "prctl(PR_SET_DUMPABLE, 0)".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn set_non_dumpable() -> Result<(), SealError> {
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn set_no_new_privs() -> Result<(), SealError> {
        let zero: libc::c_ulong = 0;
        let one: libc::c_ulong = 1;
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments; Linux/musl variadic
        // `prctl(int, ...)` reads args 2..5 as `unsigned long` (`c_ulong`).
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) };
        if rc != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "prctl(PR_SET_NO_NEW_PRIVS, 1)".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn set_no_new_privs() -> Result<(), SealError> {
        Ok(())
    }

    fn call_initgroups(c_name: &CString, gid: u32) -> Result<(), SealError> {
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        let rc = {
            let basegid = libc::c_int::try_from(gid).map_err(|err| SealError::BrokerPrivilege {
                context: "initgroups".to_owned(),
                reason: format!("gid {gid} out of c_int range ({err})"),
            })?;
            // SAFETY: `c_name` is a valid NUL-terminated C string.
            unsafe { libc::initgroups(c_name.as_ptr(), basegid) }
        };

        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        let rc = {
            // SAFETY: `c_name` is a valid NUL-terminated C string.
            unsafe { libc::initgroups(c_name.as_ptr(), gid) }
        };

        if rc != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "initgroups".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_no_saved_root(target: &PasswdEntry) -> Result<(), SealError> {
        let mut real_uid: libc::uid_t = 0;
        let mut eff_uid: libc::uid_t = 0;
        let mut saved_uid: libc::uid_t = 0;
        // SAFETY: All three pointers are valid writable locals.
        let rc_u =
            unsafe { libc::getresuid(&raw mut real_uid, &raw mut eff_uid, &raw mut saved_uid) };
        if rc_u != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "getresuid".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        if real_uid != target.uid
            || eff_uid != target.uid
            || saved_uid != target.uid
            || eff_uid == 0
        {
            return Err(SealError::BrokerPrivilege {
                context: "verifying dropped UIDs".to_owned(),
                reason: "process retained unexpected UID privileges".to_owned(),
            });
        }

        let mut real_group: libc::gid_t = 0;
        let mut eff_group: libc::gid_t = 0;
        let mut saved_group: libc::gid_t = 0;
        // SAFETY: All three pointers are valid writable locals.
        let rc_g = unsafe {
            libc::getresgid(
                &raw mut real_group,
                &raw mut eff_group,
                &raw mut saved_group,
            )
        };
        if rc_g != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "getresgid".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }
        if real_group != target.gid || eff_group != target.gid || saved_group != target.gid {
            return Err(SealError::BrokerPrivilege {
                context: "verifying dropped GIDs".to_owned(),
                reason: "process retained unexpected GID privileges".to_owned(),
            });
        }
        Ok(())
    }

    pub(super) fn drop_privileges(
        target: &PasswdEntry,
        no_new_privs: bool,
    ) -> Result<(), SealError> {
        if target.uid == 0 {
            return Err(SealError::BrokerPrivilege {
                context: "dropping privileges".to_owned(),
                reason: "refusing to drop privileges to root (uid 0)".to_owned(),
            });
        }

        let c_name =
            CString::new(target.name.as_str()).map_err(|err| SealError::BrokerPrivilege {
                context: "dropping privileges".to_owned(),
                reason: format!(
                    "target username contains an interior NUL byte at offset {}",
                    err.nul_position()
                ),
            })?;

        call_initgroups(&c_name, target.gid)?;

        // SAFETY: `setgid` takes only a numeric GID.
        if unsafe { libc::setgid(target.gid) } != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "setgid".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }

        // SAFETY: `setuid` takes only a numeric UID.
        if unsafe { libc::setuid(target.uid) } != 0 {
            return Err(SealError::BrokerPrivilege {
                context: "setuid".to_owned(),
                reason: io::Error::last_os_error().to_string(),
            });
        }

        // SAFETY: `getuid`/`geteuid`/`getgid`/`getegid` take no pointers and cannot fail.
        let (real_uid, eff_uid, real_group, eff_group) = unsafe {
            (
                libc::getuid(),
                libc::geteuid(),
                libc::getgid(),
                libc::getegid(),
            )
        };
        if real_uid != target.uid
            || eff_uid != target.uid
            || real_group != target.gid
            || eff_group != target.gid
        {
            return Err(SealError::BrokerPrivilege {
                context: "verifying privilege drop".to_owned(),
                reason: "effective or real UID/GID did not match target user".to_owned(),
            });
        }
        if eff_uid == 0 {
            return Err(SealError::BrokerPrivilege {
                context: "verifying privilege drop".to_owned(),
                reason: "effective UID is still root (0)".to_owned(),
            });
        }

        #[cfg(target_os = "linux")]
        verify_no_saved_root(target)?;

        // Re-apply PR_SET_DUMPABLE=0 because Linux `setuid()` resets dumpable.
        set_non_dumpable()?;

        if no_new_privs {
            set_no_new_privs()?;
        }

        Ok(())
    }

    pub(super) fn validate_sudoers(staged_path: &Path) -> Result<(), SealError> {
        let visudo = ["/usr/sbin/visudo", "/usr/bin/visudo", "/sbin/visudo"]
            .into_iter()
            .find(|candidate| Path::new(candidate).is_file())
            .unwrap_or("visudo");

        let mut cmd = Command::new(visudo);
        cmd.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .arg("-cf")
            .arg(staged_path);
        let _ = run_command(&mut cmd, visudo)?;
        Ok(())
    }
}
