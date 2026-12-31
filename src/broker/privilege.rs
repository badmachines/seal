//! Unix privilege separation, kernel hardening, user lookup, and file-security
//! inspection for `seal broker`.
//!
//! All `unsafe` FFI calls to `libc` are strictly isolated in this module with
//! explicit `// SAFETY:` justifications. Non-Unix targets compile cleanly and
//! return [`SealError::BrokerUnsupportedPlatform`].

use std::env;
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
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr;

    use crate::error::SealError;
    use crate::process::run_command;

    use super::{FileSecurityInfo, PasswdEntry};

    const PASSWD_INITIAL_BUF_LEN: usize = 1024;
    const PASSWD_MAX_BUF_LEN: usize = 64 * 1024;

    pub(super) fn current_euid() -> u32 {
        // SAFETY: `geteuid` takes no pointers and always succeeds.
        unsafe { libc::geteuid() }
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
        // SAFETY: `PR_SET_DUMPABLE` takes integer arguments only.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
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
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments only.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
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
        #[cfg(target_os = "macos")]
        let rc = {
            let basegid = libc::c_int::try_from(gid).map_err(|err| SealError::BrokerPrivilege {
                context: "initgroups".to_owned(),
                reason: format!("gid {gid} out of c_int range ({err})"),
            })?;
            // SAFETY: `c_name` is a valid NUL-terminated C string.
            unsafe { libc::initgroups(c_name.as_ptr(), basegid) }
        };

        #[cfg(not(target_os = "macos"))]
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
