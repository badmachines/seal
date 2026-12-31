//! Checksum-verified, package-manager-aware self-updater for `seal`.
//!
//! Uses `curl` (`--proto =https --proto-redir =https --tlsv1.2`) and `tar` via
//! `std::process::Command` plus pure-Rust `sha2::Sha256` verification so `seal`
//! adds zero HTTP/TLS or C/`-sys` crates.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::atomic_fs::{
    create_private_dir, enforce_executable_file_mode, preflight_executable_target,
    replace_executable_atomic,
};
use crate::error::SealError;
use crate::model::{GITHUB_REPO, PackageManager, UpdateOutcome, UpdateStatus, VersionTag};
use crate::process::{parse_version_line, run_command, run_command_bounded};

/// Upper bound on downloaded `SHA256SUMS.txt` size (1 MiB).
const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;

/// Streaming read chunk size for SHA-256 hashing.
const HASH_BUFFER_SIZE: usize = 16 * 1024;

/// Detects whether `exe_path` resides in a known package-manager install tree.
#[must_use]
pub fn detect_package_manager(exe_path: &Path) -> Option<PackageManager> {
    let raw = exe_path.to_string_lossy();
    let normalized = raw.replace('\\', "/");

    if normalized.contains("/.local/share/mise/") || normalized.contains("/mise/installs/") {
        Some(PackageManager::Mise)
    } else if normalized.contains("/opt/homebrew/")
        || normalized.contains("/usr/local/Cellar/")
        || normalized.contains("/home/linuxbrew/")
        || normalized.contains("/.linuxbrew/")
    {
        Some(PackageManager::Homebrew)
    } else if normalized.contains("/.cargo/bin/") {
        Some(PackageManager::Cargo)
    } else {
        None
    }
}

/// Returns ordered prebuilt release target triples for `(os, arch)`.
///
/// Linux prefers static `musl` archives before falling back to `gnu`.
///
/// # Errors
///
/// Returns [`SealError::UnsupportedPlatform`] for unsupported OS/architecture pairs.
pub fn target_candidates_for(os: &str, arch: &str) -> Result<&'static [&'static str], SealError> {
    match (os, arch) {
        ("linux", "x86_64") => Ok(&["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"]),
        ("linux", "aarch64") => Ok(&["aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu"]),
        ("macos", "aarch64") => Ok(&["aarch64-apple-darwin"]),
        ("macos", "x86_64") => Ok(&["x86_64-apple-darwin"]),
        _ => Err(SealError::UnsupportedPlatform {
            os: os.to_owned(),
            arch: arch.to_owned(),
        }),
    }
}

/// Returns ordered prebuilt release target triples for the compiled host platform.
///
/// # Errors
///
/// Returns [`SealError::UnsupportedPlatform`] when compiled for an unsupported platform.
pub fn current_platform_targets() -> Result<&'static [&'static str], SealError> {
    target_candidates_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// A release archive entry resolved from `SHA256SUMS.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    /// Matched target triple (e.g. `x86_64-unknown-linux-musl`).
    pub target: String,
    /// Archive filename (e.g. `seal-v0.6.0-x86_64-unknown-linux-musl.tar.gz`).
    pub archive_name: String,
    /// Expected lowercase 64-character SHA-256 hex digest.
    pub sha256: String,
}

/// Parses a `SHA256SUMS.txt` manifest into a `filename -> lowercase sha256` map.
///
/// Accepts CRLF line endings and optional leading `*` binary-mode markers.
///
/// # Errors
///
/// Returns [`SealError::UpdateFailed`] if any non-empty line is malformed or
/// contains conflicting digests for the same archive name.
pub fn parse_sha256sums(sums_text: &str) -> Result<BTreeMap<String, String>, SealError> {
    let mut entries = BTreeMap::new();
    for raw_line in sums_text.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let Some(ws_idx) = line.find(char::is_whitespace) else {
            return Err(SealError::UpdateFailed {
                context: "parsing SHA256SUMS.txt".to_owned(),
                reason: "malformed checksum line (missing filename)".to_owned(),
            });
        };
        let digest = &line[..ws_idx];
        let rest = line[ws_idx..].trim_start();
        let name = rest.strip_prefix('*').unwrap_or(rest);

        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SealError::UpdateFailed {
                context: "parsing SHA256SUMS.txt".to_owned(),
                reason: "expected 64-character hexadecimal SHA-256 digest".to_owned(),
            });
        }
        if !is_safe_archive_name(name) {
            return Err(SealError::UpdateFailed {
                context: "parsing SHA256SUMS.txt".to_owned(),
                reason: format!("invalid archive filename {name:?}"),
            });
        }

        let normalized = digest.to_ascii_lowercase();
        if let Some(prev) = entries.insert(name.to_owned(), normalized.clone())
            && prev != normalized
        {
            return Err(SealError::UpdateFailed {
                context: "parsing SHA256SUMS.txt".to_owned(),
                reason: format!("conflicting checksum entries for {name:?}"),
            });
        }
    }
    Ok(entries)
}

/// Selects the first matching release archive for `tag` and `candidates` from `SHA256SUMS.txt`.
///
/// # Errors
///
/// Returns [`SealError::UpdateFailed`] when `sums_text` is invalid or contains
/// no matching platform archive.
pub fn select_release_asset(
    sums_text: &str,
    tag: &VersionTag,
    candidates: &[&str],
) -> Result<ReleaseAsset, SealError> {
    let sums = parse_sha256sums(sums_text)?;

    for &candidate in candidates {
        let archive_name = format!("seal-{tag}-{candidate}.tar.gz");
        if let Some(sha256) = sums.get(&archive_name) {
            return Ok(ReleaseAsset {
                target: candidate.to_owned(),
                archive_name,
                sha256: sha256.clone(),
            });
        }
    }

    Err(SealError::UpdateFailed {
        context: "selecting release asset".to_owned(),
        reason: format!(
            "no matching release archive found in SHA256SUMS.txt for {tag} (tried: {})",
            candidates.join(", ")
        ),
    })
}

/// Computes the lowercase 64-character hex SHA-256 digest of `path`.
///
/// # Errors
///
/// Returns [`SealError::Io`] if opening or reading `path` fails.
pub fn sha256_file(path: &Path) -> Result<String, SealError> {
    let mut file = fs::File::open(path).map_err(|source| SealError::Io {
        context: format!("opening {} for SHA-256 verification", path.display()),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; HASH_BUFFER_SIZE];
    loop {
        let read = file.read(&mut buf).map_err(|source| SealError::Io {
            context: format!("reading {} for SHA-256 verification", path.display()),
            source,
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest = hasher.finalize();
    Ok(encode_hex_lower(&digest))
}

/// Abstraction for fetching `seal` release metadata and archives over HTTPS.
pub trait ReleaseFetcher {
    /// Resolves the latest published release tag (e.g. `v0.6.0`).
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if resolving or validating the latest tag fails.
    fn fetch_latest_tag(&self) -> Result<VersionTag, SealError>;

    /// Fetches `SHA256SUMS.txt` for the given release `tag`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if fetching or decoding `SHA256SUMS.txt` fails.
    fn fetch_checksums(&self, tag: &VersionTag) -> Result<String, SealError>;

    /// Downloads `archive_name` for release `tag` to `dest_path`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if the download fails.
    fn download_archive(
        &self,
        tag: &VersionTag,
        archive_name: &str,
        dest_path: &Path,
    ) -> Result<(), SealError>;
}

/// Production [`ReleaseFetcher`] invoking `curl --proto =https --proto-redir =https --tlsv1.2`.
#[derive(Debug, Clone)]
pub struct CurlFetcher {
    curl_bin: PathBuf,
}

impl CurlFetcher {
    /// Constructs a [`CurlFetcher`] targeting `badmachines/seal` via `curl` on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            curl_bin: PathBuf::from("curl"),
        }
    }

    /// Constructs a [`CurlFetcher`] using an explicit `curl` executable path.
    #[must_use]
    pub fn with_curl_bin(curl_bin: PathBuf) -> Self {
        Self { curl_bin }
    }

    fn program_label(&self) -> String {
        self.curl_bin.display().to_string()
    }
}

impl Default for CurlFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ReleaseFetcher for CurlFetcher {
    fn fetch_latest_tag(&self) -> Result<VersionTag, SealError> {
        let latest_url = format!("https://github.com/{GITHUB_REPO}/releases/latest");
        let mut cmd = Command::new(&self.curl_bin);
        cmd.args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "-fsSLI",
            "--connect-timeout",
            "15",
            "--max-time",
            "60",
            "-o",
            null_device(),
            "-w",
            "%{url_effective}",
            "--",
            &latest_url,
        ]);
        let stdout = run_command(&mut cmd, &self.program_label())?;
        let effective = decode_utf8(stdout, "parsing effective release URL from curl")?;
        let trimmed = effective.trim();
        let expected_prefix = format!("https://github.com/{GITHUB_REPO}/releases/tag/");
        let Some(raw_tag) = trimmed.strip_prefix(&expected_prefix) else {
            return Err(SealError::UpdateFailed {
                context: "resolving latest release tag".to_owned(),
                reason: format!("unexpected redirect URL: {trimmed}"),
            });
        };
        VersionTag::parse(raw_tag)
    }

    fn fetch_checksums(&self, tag: &VersionTag) -> Result<String, SealError> {
        let url =
            format!("https://github.com/{GITHUB_REPO}/releases/download/{tag}/SHA256SUMS.txt");
        let max_filesize = MAX_CHECKSUMS_BYTES.to_string();
        let mut cmd = Command::new(&self.curl_bin);
        cmd.args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "60",
            "--max-filesize",
            &max_filesize,
            "--",
            &url,
        ]);
        let stdout = run_command_bounded(&mut cmd, &self.program_label(), MAX_CHECKSUMS_BYTES)?;
        decode_utf8(stdout, "decoding SHA256SUMS.txt")
    }

    fn download_archive(
        &self,
        tag: &VersionTag,
        archive_name: &str,
        dest_path: &Path,
    ) -> Result<(), SealError> {
        if !is_safe_archive_name(archive_name) {
            return Err(SealError::UpdateFailed {
                context: "downloading release archive".to_owned(),
                reason: format!("invalid archive filename {archive_name:?}"),
            });
        }
        let url =
            format!("https://github.com/{GITHUB_REPO}/releases/download/{tag}/{archive_name}");
        let mut cmd = Command::new(&self.curl_bin);
        cmd.args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-o",
        ])
        .arg(dest_path)
        .arg("--")
        .arg(&url);
        let _ = run_command(&mut cmd, &self.program_label())?;
        Ok(())
    }
}

/// Options controlling [`update_binary`].
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    /// Currently installed `seal` version tag.
    pub current_version: VersionTag,
    /// Optional explicit target version tag; resolves latest release when `None`.
    pub requested_version: Option<VersionTag>,
    /// Check version status without downloading or replacing the executable.
    pub check_only: bool,
    /// Path to the currently installed `seal` executable.
    pub install_path: PathBuf,
}

/// Checks for or installs a checksum-verified `seal` release update.
///
/// When `options.requested_version` is `None`, any resolved release with
/// `target_tag <= current_version` is reported as [`UpdateStatus::UpToDate`] so
/// newer or unreleased builds are never silently downgraded. Passing an explicit
/// `requested_version` allows intentional version pins or rollbacks.
///
/// # Errors
///
/// Returns [`SealError`] on unsupported platforms, managed package-manager
/// installs (unless `check_only` is set), download failures, SHA-256
/// mismatches, unsafe archive entries, symlinked binaries, failed `--version`
/// smoke checks, or atomic replacement I/O errors.
pub fn update_binary(
    fetcher: &dyn ReleaseFetcher,
    options: &UpdateOptions,
) -> Result<UpdateOutcome, SealError> {
    let candidates = current_platform_targets()?;
    let managed = detect_effective_package_manager(&options.install_path);

    let target_tag = match &options.requested_version {
        Some(tag) => tag.clone(),
        None => fetcher.fetch_latest_tag()?,
    };

    let upgrade_command = managed.map(|pm| pm.upgrade_command(&target_tag));

    if !options.check_only
        && let Some(pm) = managed
    {
        return Err(SealError::ManagedInstall {
            manager: pm,
            path: options.install_path.clone(),
            upgrade_command: pm.upgrade_command(&target_tag),
        });
    }

    let is_up_to_date = if options.requested_version.is_some() {
        target_tag == options.current_version
    } else {
        target_tag <= options.current_version
    };

    if is_up_to_date {
        return Ok(UpdateOutcome {
            current_version: options.current_version.clone(),
            target_version: target_tag,
            status: UpdateStatus::UpToDate,
            target: candidates[0].to_owned(),
            install_path: options.install_path.clone(),
            managed_by: managed,
            upgrade_command,
        });
    }

    if options.check_only {
        return Ok(UpdateOutcome {
            current_version: options.current_version.clone(),
            target_version: target_tag,
            status: UpdateStatus::UpdateAvailable,
            target: candidates[0].to_owned(),
            install_path: options.install_path.clone(),
            managed_by: managed,
            upgrade_command,
        });
    }

    preflight_executable_target(&options.install_path)?;

    let sums_text = fetcher.fetch_checksums(&target_tag)?;
    let asset = select_release_asset(&sums_text, &target_tag, candidates)?;

    let work_dir = PrivateTempDir::new()?;
    let archive_path = work_dir.path().join(&asset.archive_name);
    fetcher.download_archive(&target_tag, &asset.archive_name, &archive_path)?;

    let actual_sha256 = sha256_file(&archive_path)?;
    if actual_sha256 != asset.sha256 {
        return Err(SealError::ChecksumMismatch {
            archive: asset.archive_name,
            expected: asset.sha256,
            actual: actual_sha256,
        });
    }

    let extract_dir = work_dir.path().join("extract");
    create_private_dir(&extract_dir)?;
    extract_archive_member_safely(&archive_path, &extract_dir, &target_tag, &asset.target)?;

    let extracted_bin = verify_extracted_binary(&extract_dir, &target_tag, &asset.target)?;
    replace_executable_atomic(&extracted_bin, &options.install_path)?;

    Ok(UpdateOutcome {
        current_version: options.current_version.clone(),
        target_version: target_tag,
        status: UpdateStatus::Updated,
        target: asset.target,
        install_path: options.install_path.clone(),
        managed_by: None,
        upgrade_command: None,
    })
}

fn detect_effective_package_manager(install_path: &Path) -> Option<PackageManager> {
    detect_package_manager(install_path).or_else(|| {
        fs::canonicalize(install_path)
            .ok()
            .and_then(|resolved| detect_package_manager(&resolved))
    })
}

fn extract_archive_member_safely(
    archive_path: &Path,
    extract_dir: &Path,
    target_tag: &VersionTag,
    target_triple: &str,
) -> Result<(), SealError> {
    let mut list_cmd = Command::new("tar");
    list_cmd.arg("-tzf").arg(archive_path);
    let path_listing = decode_utf8(
        run_command(&mut list_cmd, "tar")?,
        "listing release archive entries",
    )?;

    let mut verbose_cmd = Command::new("tar");
    verbose_cmd.arg("-tvzf").arg(archive_path);
    let verbose_listing = decode_utf8(
        run_command(&mut verbose_cmd, "tar")?,
        "inspecting release archive entry types",
    )?;

    let expected_member = format!("seal-{target_tag}-{target_triple}/seal");
    let matched_member =
        validate_archive_listings(&path_listing, &verbose_listing, &expected_member)?;

    let mut extract_cmd = Command::new("tar");
    extract_cmd
        .arg("-xzf")
        .arg(archive_path)
        .arg("--no-same-owner")
        .arg("--no-same-permissions")
        .arg("-C")
        .arg(extract_dir)
        .arg("--")
        .arg(&matched_member);
    let _ = run_command(&mut extract_cmd, "tar")?;
    Ok(())
}

fn validate_archive_listings(
    path_listing: &str,
    verbose_listing: &str,
    expected_member: &str,
) -> Result<String, SealError> {
    let path_entries: Vec<&str> = path_listing
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    let verbose_entries: Vec<&str> = verbose_listing
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();

    if path_entries.len() != verbose_entries.len() {
        return Err(SealError::UpdateFailed {
            context: "inspecting release archive".to_owned(),
            reason: format!(
                "archive listing mismatch ({} paths vs {} verbose entries)",
                path_entries.len(),
                verbose_entries.len()
            ),
        });
    }

    let expected_dot_member = format!("./{expected_member}");
    let mut matched_member: Option<String> = None;

    for (entry_path, verbose_line) in path_entries.iter().zip(verbose_entries.iter()) {
        validate_archive_entry_path(entry_path)?;
        let mode_char = verbose_line.chars().next();
        match mode_char {
            Some('-') => {
                if *entry_path == expected_member || *entry_path == expected_dot_member {
                    matched_member = Some((*entry_path).to_owned());
                }
            }
            Some('d') => {}
            Some('l') => {
                return Err(SealError::SymlinkDisallowed {
                    path: PathBuf::from(entry_path),
                });
            }
            Some('h') => {
                return Err(SealError::UpdateFailed {
                    context: "inspecting release archive".to_owned(),
                    reason: format!("hardlink archive entry is disallowed: {entry_path:?}"),
                });
            }
            other => {
                return Err(SealError::UpdateFailed {
                    context: "inspecting release archive".to_owned(),
                    reason: format!("disallowed archive entry type {other:?} for {entry_path:?}"),
                });
            }
        }
    }

    matched_member.ok_or_else(|| SealError::UpdateFailed {
        context: "inspecting release archive".to_owned(),
        reason: format!("expected regular file {expected_member:?} not found in archive"),
    })
}

fn validate_archive_entry_path(entry: &str) -> Result<(), SealError> {
    if entry.chars().any(char::is_control) || entry.starts_with('/') || entry.contains('\\') {
        return Err(SealError::UpdateFailed {
            context: "inspecting release archive".to_owned(),
            reason: format!("unsafe archive entry path {entry:?}"),
        });
    }
    for component in Path::new(entry).components() {
        if matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        ) {
            return Err(SealError::UpdateFailed {
                context: "inspecting release archive".to_owned(),
                reason: format!("archive entry escapes extraction directory: {entry:?}"),
            });
        }
    }
    Ok(())
}

fn verify_extracted_binary(
    extract_dir: &Path,
    target_tag: &VersionTag,
    target_triple: &str,
) -> Result<PathBuf, SealError> {
    let stage_dir = extract_dir.join(format!("seal-{target_tag}-{target_triple}"));
    let stage_meta = fs::symlink_metadata(&stage_dir).map_err(|source| SealError::Io {
        context: format!("inspecting extracted directory {}", stage_dir.display()),
        source,
    })?;
    if stage_meta.file_type().is_symlink() {
        return Err(SealError::SymlinkDisallowed { path: stage_dir });
    }
    if !stage_meta.file_type().is_dir() {
        return Err(SealError::UpdateFailed {
            context: "inspecting extracted archive".to_owned(),
            reason: format!("expected directory at {}", stage_dir.display()),
        });
    }

    let extracted_bin = stage_dir.join("seal");
    let bin_meta = fs::symlink_metadata(&extracted_bin).map_err(|source| SealError::Io {
        context: format!("inspecting extracted binary {}", extracted_bin.display()),
        source,
    })?;
    if bin_meta.file_type().is_symlink() {
        return Err(SealError::SymlinkDisallowed {
            path: extracted_bin,
        });
    }
    if !bin_meta.file_type().is_file() {
        return Err(SealError::NotARegularFile {
            path: extracted_bin,
        });
    }

    enforce_executable_file_mode(&extracted_bin)?;

    let mut version_cmd = Command::new(&extracted_bin);
    version_cmd.arg("--version");
    let stdout = run_command(&mut version_cmd, "seal --version")?;
    let version_line = parse_version_line(&stdout, "seal", "seal")?;
    let expected_line = format!("seal {}", target_tag.without_v());
    if version_line != expected_line {
        return Err(SealError::UpdateFailed {
            context: "verifying extracted binary".to_owned(),
            reason: format!(
                "extracted binary reported {version_line:?}, expected {expected_line:?}"
            ),
        });
    }

    Ok(extracted_bin)
}

fn decode_utf8(bytes: Vec<u8>, context: &str) -> Result<String, SealError> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(_err) => Err(SealError::InvalidUtf8 {
            context: context.to_owned(),
        }),
    }
}

fn is_safe_archive_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(windows)]
const fn null_device() -> &'static str {
    "NUL"
}

#[cfg(not(windows))]
const fn null_device() -> &'static str {
    "/dev/null"
}

struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn new() -> Result<Self, SealError> {
        let base = std::path::absolute(std::env::temp_dir()).map_err(|source| SealError::Io {
            context: "resolving absolute temporary directory".to_owned(),
            source,
        })?;
        for _ in 0..16 {
            let mut entropy = [0_u8; 16];
            getrandom::fill(&mut entropy).map_err(|err| SealError::UpdateFailed {
                context: "creating private temporary directory".to_owned(),
                reason: format!("OS RNG failure: {err}"),
            })?;
            let candidate = base.join(format!("seal-update-{}", encode_hex_lower(&entropy)));
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(SealError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(SealError::UpdateFailed {
            context: "creating private temporary directory".to_owned(),
            reason: "failed to allocate a unique temporary directory".to_owned(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::TempDir;

    use super::{
        CurlFetcher, PrivateTempDir, ReleaseFetcher, UpdateOptions, current_platform_targets,
        detect_effective_package_manager, detect_package_manager, parse_sha256sums,
        select_release_asset, sha256_file, target_candidates_for, update_binary,
        validate_archive_entry_path, validate_archive_listings,
    };
    use crate::error::SealError;
    use crate::model::{PackageManager, UpdateStatus, VersionTag};

    struct MockFetcher {
        latest_tag: VersionTag,
        checksums: String,
        archive_bytes: Vec<u8>,
        latest_calls: AtomicUsize,
        checksum_calls: AtomicUsize,
        download_calls: AtomicUsize,
    }

    impl MockFetcher {
        fn new(latest_tag: &str, checksums: String, archive_bytes: Vec<u8>) -> Self {
            Self {
                latest_tag: VersionTag::parse(latest_tag).unwrap(),
                checksums,
                archive_bytes,
                latest_calls: AtomicUsize::new(0),
                checksum_calls: AtomicUsize::new(0),
                download_calls: AtomicUsize::new(0),
            }
        }
    }

    impl ReleaseFetcher for MockFetcher {
        fn fetch_latest_tag(&self) -> Result<VersionTag, SealError> {
            self.latest_calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.latest_tag.clone())
        }

        fn fetch_checksums(&self, _tag: &VersionTag) -> Result<String, SealError> {
            self.checksum_calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.checksums.clone())
        }

        fn download_archive(
            &self,
            _tag: &VersionTag,
            _archive_name: &str,
            dest_path: &Path,
        ) -> Result<(), SealError> {
            self.download_calls.fetch_add(1, Ordering::Relaxed);
            fs::write(dest_path, &self.archive_bytes).map_err(|source| SealError::Io {
                context: format!("writing mock archive to {}", dest_path.display()),
                source,
            })
        }
    }

    #[cfg(unix)]
    fn build_tar_gz_archive(
        tag: &str,
        target: &str,
        bin_script: Option<&str>,
        symlink_target: Option<&Path>,
    ) -> (Vec<u8>, String) {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let staging = TempDir::new().unwrap();
        let stage_name = format!("seal-{tag}-{target}");
        let stage_dir = staging.path().join(&stage_name);
        fs::create_dir_all(&stage_dir).unwrap();

        let bin_path = stage_dir.join("seal");
        if let Some(link_to) = symlink_target {
            symlink(link_to, &bin_path).unwrap();
        } else if let Some(script) = bin_script {
            fs::write(&bin_path, script).unwrap();
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let archive_path = staging.path().join(format!("{stage_name}.tar.gz"));
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(staging.path())
            .arg(&stage_name)
            .status()
            .unwrap();
        assert!(status.success(), "creating test tar.gz archive failed");

        let sha = sha256_file(&archive_path).unwrap();
        let bytes = fs::read(&archive_path).unwrap();
        (bytes, sha)
    }

    #[cfg(unix)]
    fn build_tar_gz_with_hardlink(tag: &str, target: &str) -> (Vec<u8>, String) {
        use std::os::unix::fs::PermissionsExt;

        let staging = TempDir::new().unwrap();
        let stage_name = format!("seal-{tag}-{target}");
        let stage_dir = staging.path().join(&stage_name);
        fs::create_dir_all(&stage_dir).unwrap();

        let bin_path = stage_dir.join("seal");
        fs::write(&bin_path, b"#!/bin/sh\necho 'seal 0.7.0'\n").unwrap();
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::hard_link(&bin_path, stage_dir.join("seal-hardlink")).unwrap();

        let archive_path = staging.path().join(format!("{stage_name}.tar.gz"));
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(staging.path())
            .arg(&stage_name)
            .status()
            .unwrap();
        assert!(status.success());

        let sha = sha256_file(&archive_path).unwrap();
        let bytes = fs::read(&archive_path).unwrap();
        (bytes, sha)
    }

    #[test]
    fn version_tag_validates_normalizes_and_orders_per_semver() {
        assert_eq!(VersionTag::parse("0.6.0").unwrap().as_str(), "v0.6.0");
        assert_eq!(VersionTag::parse("v0.6.0").unwrap().without_v(), "0.6.0");
        assert_eq!(
            VersionTag::parse("1.2.3-rc.1").unwrap().as_str(),
            "v1.2.3-rc.1"
        );
        assert_eq!(
            VersionTag::parse("v2.10.4-alpha-1.2").unwrap().as_str(),
            "v2.10.4-alpha-1.2"
        );

        // SemVer 2.0.0 numeric & prerelease precedence.
        assert!(VersionTag::parse("v0.10.0").unwrap() > VersionTag::parse("v0.6.0").unwrap());
        let ordered: Vec<VersionTag> = [
            "v0.6.0-alpha",
            "v0.6.0-alpha.1",
            "v0.6.0-alpha.beta",
            "v0.6.0-beta",
            "v0.6.0-beta.2",
            "v0.6.0-beta.11",
            "v0.6.0-rc.1",
            "v0.6.0",
            "v0.10.0",
        ]
        .into_iter()
        .map(|s| VersionTag::parse(s).unwrap())
        .collect();
        for pair in ordered.windows(2) {
            assert!(pair[0] < pair[1], "expected {} < {}", pair[0], pair[1]);
        }

        for invalid in [
            "",
            "v",
            "vv0.6.0",
            "0.6",
            "0.6.0.1",
            "v01.6.0",
            "v0.06.0",
            "v0.6.0-01",
            "v0.6.a",
            " v0.6.0",
            "v0.6.0 ",
            "../v0.6.0",
            "v0.6.0/evil",
            "v0.6.0\\evil",
            "v0.6.0..1",
            "v0.6.0\n",
            "v0.6.0\0",
            "v0.6.0-",
            "v0.6.0-rc..1",
            "v0.6.0-.rc1",
            "v0.6.0-rc1.",
            "v0.6.0;id",
        ] {
            let err = VersionTag::parse(invalid).unwrap_err();
            assert!(
                matches!(err, SealError::InvalidVersionTag { .. }),
                "expected InvalidVersionTag for {invalid:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn parse_and_select_sha256sums_handles_crlf_binary_prefix_and_musl_priority() {
        let musl_hash = "A".repeat(64);
        let gnu_hash = "b".repeat(64);
        let darwin_hash = "c".repeat(64);
        let sums = format!(
            "{gnu_hash}  seal-v0.6.0-x86_64-unknown-linux-gnu.tar.gz\r\n\
             {musl_hash} *seal-v0.6.0-x86_64-unknown-linux-musl.tar.gz\r\n\
             {darwin_hash}  seal-v0.6.0-aarch64-apple-darwin.tar.gz\r\n"
        );

        let parsed = parse_sha256sums(&sums).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed["seal-v0.6.0-x86_64-unknown-linux-musl.tar.gz"],
            "a".repeat(64)
        );

        let tag = VersionTag::parse("0.6.0").unwrap();
        let linux_candidates = target_candidates_for("linux", "x86_64").unwrap();
        let asset = select_release_asset(&sums, &tag, linux_candidates).unwrap();
        assert_eq!(asset.target, "x86_64-unknown-linux-musl");
        assert_eq!(
            asset.archive_name,
            "seal-v0.6.0-x86_64-unknown-linux-musl.tar.gz"
        );
        assert_eq!(asset.sha256, "a".repeat(64));

        // Falls back to gnu when musl entry is absent.
        let gnu_only = format!("{gnu_hash}  seal-v0.6.0-x86_64-unknown-linux-gnu.tar.gz\n");
        let gnu_asset = select_release_asset(&gnu_only, &tag, linux_candidates).unwrap();
        assert_eq!(gnu_asset.target, "x86_64-unknown-linux-gnu");

        // Missing entry errors clearly.
        let darwin_candidates = target_candidates_for("macos", "x86_64").unwrap();
        let missing = select_release_asset(&sums, &tag, darwin_candidates).unwrap_err();
        assert!(matches!(missing, SealError::UpdateFailed { .. }));

        // Malformed digest is rejected.
        let bad = "not-a-sha256  seal-v0.6.0-x86_64-unknown-linux-musl.tar.gz\n";
        assert!(matches!(
            parse_sha256sums(bad),
            Err(SealError::UpdateFailed { .. })
        ));
    }

    #[test]
    fn detect_package_manager_and_upgrade_commands() {
        let tag = VersionTag::parse("v0.6.0").unwrap();
        let cases = [
            (
                "/home/dev/.local/share/mise/installs/github-badmachines-seal/0.5.0/seal",
                Some(PackageManager::Mise),
                Some("mise upgrade github:badmachines/seal"),
            ),
            (
                "/srv/mise/installs/github-badmachines-seal/0.5.0/seal",
                Some(PackageManager::Mise),
                Some("mise upgrade github:badmachines/seal"),
            ),
            (
                "/opt/homebrew/Cellar/seal/0.5.0/bin/seal",
                Some(PackageManager::Homebrew),
                Some("brew upgrade seal"),
            ),
            (
                "/usr/local/Cellar/seal/0.5.0/bin/seal",
                Some(PackageManager::Homebrew),
                Some("brew upgrade seal"),
            ),
            (
                "/home/linuxbrew/.linuxbrew/Cellar/seal/0.5.0/bin/seal",
                Some(PackageManager::Homebrew),
                Some("brew upgrade seal"),
            ),
            (
                "/home/dev/.linuxbrew/Cellar/seal/0.5.0/bin/seal",
                Some(PackageManager::Homebrew),
                Some("brew upgrade seal"),
            ),
            (
                "/home/dev/.cargo/bin/seal",
                Some(PackageManager::Cargo),
                Some(
                    "cargo install --git https://github.com/badmachines/seal.git --tag v0.6.0 --locked",
                ),
            ),
            ("/home/dev/.local/bin/seal", None, None),
            ("/usr/local/bin/seal", None, None),
        ];

        for (path, expected_pm, expected_cmd) in cases {
            let detected = detect_package_manager(Path::new(path));
            assert_eq!(detected, expected_pm, "path: {path}");
            assert_eq!(
                detected.map(|pm| pm.upgrade_command(&tag)),
                expected_cmd.map(str::to_owned),
                "path: {path}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn detect_effective_package_manager_resolves_leaf_and_ancestor_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();

        // Leaf symlink pointing into `.cargo/bin/`.
        let cargo_bin = dir.path().join(".cargo/bin");
        fs::create_dir_all(&cargo_bin).unwrap();
        let cargo_seal = cargo_bin.join("seal");
        fs::write(&cargo_seal, b"bin").unwrap();
        let leaf_link = dir.path().join("seal-leaf-link");
        symlink(&cargo_seal, &leaf_link).unwrap();
        assert_eq!(
            detect_effective_package_manager(&leaf_link),
            Some(PackageManager::Cargo)
        );

        // Symlinked ancestor directory (`opt/seal -> .linuxbrew/Cellar/seal/0.5.0`).
        let cellar = dir.path().join(".linuxbrew/Cellar/seal/0.5.0/bin");
        fs::create_dir_all(&cellar).unwrap();
        let cellar_seal = cellar.join("seal");
        fs::write(&cellar_seal, b"bin").unwrap();
        let opt_dir = dir.path().join("opt");
        fs::create_dir_all(&opt_dir).unwrap();
        symlink(
            dir.path().join(".linuxbrew/Cellar/seal/0.5.0"),
            opt_dir.join("seal"),
        )
        .unwrap();
        let via_symlinked_parent = opt_dir.join("seal/bin/seal");
        assert_eq!(
            detect_effective_package_manager(&via_symlinked_parent),
            Some(PackageManager::Homebrew)
        );
    }

    #[test]
    fn target_candidates_cover_supported_and_reject_unsupported_platforms() {
        assert_eq!(
            target_candidates_for("linux", "x86_64").unwrap(),
            &["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"]
        );
        assert_eq!(
            target_candidates_for("linux", "aarch64").unwrap(),
            &["aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu"]
        );
        assert_eq!(
            target_candidates_for("macos", "aarch64").unwrap(),
            &["aarch64-apple-darwin"]
        );
        assert_eq!(
            target_candidates_for("macos", "x86_64").unwrap(),
            &["x86_64-apple-darwin"]
        );
        assert!(matches!(
            target_candidates_for("windows", "x86_64"),
            Err(SealError::UnsupportedPlatform { .. })
        ));
        assert!(matches!(
            target_candidates_for("linux", "riscv64"),
            Err(SealError::UnsupportedPlatform { .. })
        ));
    }

    #[test]
    fn validate_archive_listings_rejects_traversal_backslash_symlinks_hardlinks_and_devices() {
        for bad_path in [
            "/etc/passwd",
            "../escape/seal",
            "seal-v0.7.0/../../escape",
            "seal-v0.7.0\\seal",
            "seal-v0.7.0/\nseal",
        ] {
            assert!(
                matches!(
                    validate_archive_entry_path(bad_path),
                    Err(SealError::UpdateFailed { .. })
                ),
                "expected failure for {bad_path:?}"
            );
        }

        let expected = "seal-v0.7.0-x86_64-unknown-linux-musl/seal";
        assert!(matches!(
            validate_archive_listings(
                expected,
                "lrwxrwxrwx 0/0 0 2026-01-01 00:00 seal-v0.7.0-x86_64-unknown-linux-musl/seal -> /bin/sh",
                expected,
            ),
            Err(SealError::SymlinkDisallowed { .. })
        ));
        assert!(matches!(
            validate_archive_listings(
                expected,
                "hrwxr-xr-x 0/0 0 2026-01-01 00:00 seal-v0.7.0-x86_64-unknown-linux-musl/seal link to foo",
                expected,
            ),
            Err(SealError::UpdateFailed { .. })
        ));
        assert!(matches!(
            validate_archive_listings(
                expected,
                "prw-r--r-- 0/0 0 2026-01-01 00:00 seal-v0.7.0-x86_64-unknown-linux-musl/seal",
                expected,
            ),
            Err(SealError::UpdateFailed { .. })
        ));
        assert_eq!(
            validate_archive_listings(
                &format!("./{expected}\n"),
                &format!("-rwxr-xr-x  0 staff 100 Dec 31 01:30 ./{expected}\n"),
                expected,
            )
            .unwrap(),
            format!("./{expected}")
        );
    }

    #[test]
    fn update_binary_up_to_date_no_downgrade_check_mode_and_managed_install() {
        let dir = TempDir::new().unwrap();
        let install_path = dir.path().join("seal");
        fs::write(&install_path, b"old-binary").unwrap();
        let v060 = VersionTag::parse("0.6.0").unwrap();

        // 1. Equal version -> UpToDate, skips checksum & archive downloads.
        let up_to_date_fetcher = MockFetcher::new("v0.6.0", String::new(), Vec::new());
        let outcome = update_binary(
            &up_to_date_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: None,
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap();
        assert_eq!(outcome.status, UpdateStatus::UpToDate);
        assert_eq!(outcome.current_version, v060);
        assert_eq!(outcome.target_version, v060);
        assert_eq!(up_to_date_fetcher.latest_calls.load(Ordering::Relaxed), 1);
        assert_eq!(up_to_date_fetcher.checksum_calls.load(Ordering::Relaxed), 0);
        assert_eq!(up_to_date_fetcher.download_calls.load(Ordering::Relaxed), 0);

        // 2. Newer local build (`v0.6.0`) vs older latest (`v0.5.0`) -> UpToDate (never downgrades).
        let older_latest = MockFetcher::new("v0.5.0", String::new(), Vec::new());
        let no_downgrade = update_binary(
            &older_latest,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: None,
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap();
        assert_eq!(no_downgrade.status, UpdateStatus::UpToDate);
        assert_eq!(no_downgrade.target_version.as_str(), "v0.5.0");
        assert_eq!(older_latest.checksum_calls.load(Ordering::Relaxed), 0);

        // Explicit `--version v0.5.0` still allows intentional pin/rollback under `--check`.
        let explicit_pin = update_binary(
            &older_latest,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: Some(VersionTag::parse("v0.5.0").unwrap()),
                check_only: true,
                install_path: install_path.clone(),
            },
        )
        .unwrap();
        assert_eq!(explicit_pin.status, UpdateStatus::UpdateAvailable);

        // 3. `--check` reports UpdateAvailable without downloading archive or mutating binary.
        let avail_fetcher = MockFetcher::new("v0.7.0", String::new(), Vec::new());
        let avail = update_binary(
            &avail_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: None,
                check_only: true,
                install_path: install_path.clone(),
            },
        )
        .unwrap();
        assert_eq!(avail.status, UpdateStatus::UpdateAvailable);
        assert_eq!(avail.target_version.as_str(), "v0.7.0");
        assert_eq!(avail.managed_by, None);
        assert_eq!(avail_fetcher.checksum_calls.load(Ordering::Relaxed), 0);
        assert_eq!(avail_fetcher.download_calls.load(Ordering::Relaxed), 0);
        assert_eq!(fs::read(&install_path).unwrap(), b"old-binary");

        // 4. Managed install: `--check` succeeds with hint; non-check refuses with ManagedInstall.
        let mise_path = PathBuf::from(
            "/home/dev/.local/share/mise/installs/github-badmachines-seal/0.6.0/seal",
        );
        let managed_check = update_binary(
            &avail_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: None,
                check_only: true,
                install_path: mise_path.clone(),
            },
        )
        .unwrap();
        assert_eq!(managed_check.status, UpdateStatus::UpdateAvailable);
        assert_eq!(managed_check.managed_by, Some(PackageManager::Mise));
        assert_eq!(
            managed_check.upgrade_command.as_deref(),
            Some("mise upgrade github:badmachines/seal")
        );

        let managed_err = update_binary(
            &avail_fetcher,
            &UpdateOptions {
                current_version: v060,
                requested_version: None,
                check_only: false,
                install_path: mise_path,
            },
        )
        .unwrap_err();
        assert!(matches!(
            managed_err,
            SealError::ManagedInstall {
                manager: PackageManager::Mise,
                ref upgrade_command,
                ..
            } if upgrade_command == "mise upgrade github:badmachines/seal"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn update_binary_rejects_checksum_mismatch_symlink_hardlink_and_bad_version() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let target = current_platform_targets().unwrap()[0];
        let dir = TempDir::new().unwrap();
        let install_path = dir.path().join("seal");
        fs::write(&install_path, b"#!/bin/sh\necho 'seal 0.6.0'\n").unwrap();
        fs::set_permissions(&install_path, fs::Permissions::from_mode(0o755)).unwrap();
        let original_bytes = fs::read(&install_path).unwrap();
        let v060 = VersionTag::parse("0.6.0").unwrap();
        let v070 = VersionTag::parse("0.7.0").unwrap();

        // 1. Checksum mismatch fails before extraction and leaves target untouched.
        let (good_tar, good_sha) = build_tar_gz_archive(
            "v0.7.0",
            target,
            Some("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'seal 0.7.0'; fi\n"),
            None,
        );
        let wrong_sha = "0".repeat(64);
        let bad_sums = format!("{wrong_sha}  seal-v0.7.0-{target}.tar.gz\n");
        let mismatch_fetcher = MockFetcher::new("v0.7.0", bad_sums, good_tar.clone());
        let mismatch_err = update_binary(
            &mismatch_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: Some(v070.clone()),
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(mismatch_err, SealError::ChecksumMismatch { .. }));
        assert_eq!(fs::read(&install_path).unwrap(), original_bytes);

        // 2. Symlinked archive entry is rejected BEFORE extraction without touching target.
        let (sym_tar, sym_sha) =
            build_tar_gz_archive("v0.7.0", target, None, Some(Path::new("/bin/sh")));
        let sym_sums = format!("{sym_sha} *seal-v0.7.0-{target}.tar.gz\r\n");
        let sym_fetcher = MockFetcher::new("v0.7.0", sym_sums, sym_tar);
        let sym_err = update_binary(
            &sym_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: Some(v070.clone()),
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(sym_err, SealError::SymlinkDisallowed { .. }));
        assert_eq!(fs::read(&install_path).unwrap(), original_bytes);

        // 3. Hardlink entry inside archive is rejected BEFORE extraction.
        let (hl_tar, hl_sha) = build_tar_gz_with_hardlink("v0.7.0", target);
        let hl_sums = format!("{hl_sha}  seal-v0.7.0-{target}.tar.gz\n");
        let hl_fetcher = MockFetcher::new("v0.7.0", hl_sums, hl_tar);
        let hl_err = update_binary(
            &hl_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: Some(v070.clone()),
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(hl_err, SealError::UpdateFailed { .. }));
        assert_eq!(fs::read(&install_path).unwrap(), original_bytes);

        // 4. Extracted binary reporting wrong `--version` is rejected without touching target.
        let (wrong_ver_tar, wrong_ver_sha) = build_tar_gz_archive(
            "v0.7.0",
            target,
            Some("#!/bin/sh\necho 'seal 0.9.9'\n"),
            None,
        );
        let wrong_ver_sums = format!("{wrong_ver_sha}  seal-v0.7.0-{target}.tar.gz\n");
        let wrong_ver_fetcher = MockFetcher::new("v0.7.0", wrong_ver_sums, wrong_ver_tar);
        let wrong_ver_err = update_binary(
            &wrong_ver_fetcher,
            &UpdateOptions {
                current_version: v060.clone(),
                requested_version: Some(v070.clone()),
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(wrong_ver_err, SealError::UpdateFailed { .. }));
        assert_eq!(fs::read(&install_path).unwrap(), original_bytes);

        // 5. Symlinked target executable is rejected before downloading anything.
        let symlink_exe = dir.path().join("seal-link");
        symlink(&install_path, &symlink_exe).unwrap();
        let good_sums = format!("{good_sha}  seal-v0.7.0-{target}.tar.gz\n");
        let link_fetcher = MockFetcher::new("v0.7.0", good_sums, good_tar);
        let link_err = update_binary(
            &link_fetcher,
            &UpdateOptions {
                current_version: v060,
                requested_version: Some(v070),
                check_only: false,
                install_path: symlink_exe,
            },
        )
        .unwrap_err();
        assert!(matches!(link_err, SealError::SymlinkDisallowed { .. }));
        assert_eq!(link_fetcher.checksum_calls.load(Ordering::Relaxed), 0);
        assert_eq!(link_fetcher.download_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(unix)]
    #[test]
    fn update_binary_extracts_verifies_and_replaces_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let target = current_platform_targets().unwrap()[0];
        let dir = TempDir::new().unwrap();
        let install_path = dir.path().join("seal");
        fs::write(&install_path, b"#!/bin/sh\necho 'seal 0.6.0'\n").unwrap();
        fs::set_permissions(&install_path, fs::Permissions::from_mode(0o755)).unwrap();

        let (good_tar, good_sha) = build_tar_gz_archive(
            "v0.7.0",
            target,
            Some("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'seal 0.7.0'; fi\n"),
            None,
        );
        let good_sums = format!("{good_sha}  seal-v0.7.0-{target}.tar.gz\n");
        let happy_fetcher = MockFetcher::new("v0.7.0", good_sums, good_tar);
        let outcome = update_binary(
            &happy_fetcher,
            &UpdateOptions {
                current_version: VersionTag::parse("0.6.0").unwrap(),
                requested_version: None,
                check_only: false,
                install_path: install_path.clone(),
            },
        )
        .unwrap();
        assert_eq!(outcome.status, UpdateStatus::Updated);
        assert_eq!(outcome.current_version.as_str(), "v0.6.0");
        assert_eq!(outcome.target_version.as_str(), "v0.7.0");
        assert_eq!(outcome.target, target);
        assert_eq!(outcome.install_path, install_path);
        assert_eq!(outcome.managed_by, None);

        let mode = fs::metadata(&install_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        let ver_out = Command::new(&install_path)
            .arg("--version")
            .output()
            .unwrap();
        assert!(ver_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&ver_out.stdout).trim(),
            "seal 0.7.0"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_temp_dir_sets_0700_is_absolute_and_cleans_up_on_drop() {
        use std::os::unix::fs::PermissionsExt;

        let created_path = {
            let tmp = PrivateTempDir::new().unwrap();
            assert!(tmp.path().is_absolute());
            let mode = fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
            fs::write(tmp.path().join("artifact.bin"), b"data").unwrap();
            tmp.path().to_path_buf()
        };
        assert!(!created_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn curl_fetcher_enforces_tls_flags_separator_redirect_validation_and_size_bound() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let args_log = dir.path().join("curl.args");
        let stub = dir.path().join("mock-curl");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "{log}"
for arg in "$@"; do
  case "$arg" in
    https://github.com/badmachines/seal/releases/latest)
      printf 'https://github.com/badmachines/seal/releases/tag/v0.7.0'
      exit 0
      ;;
    https://github.com/badmachines/seal/releases/download/v0.7.0/SHA256SUMS.txt)
      printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  seal-v0.7.0-x86_64-unknown-linux-musl.tar.gz\n'
      exit 0
      ;;
    https://github.com/badmachines/seal/releases/download/v0.8.0/SHA256SUMS.txt)
      dd if=/dev/zero bs=4096 count=300 2>/dev/null | tr '\0' 'a'
      exit 0
      ;;
  esac
done
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then out="$arg"; fi
  prev="$arg"
done
if [ -n "$out" ]; then
  printf 'archive-payload' > "$out"
fi
"#,
            log = args_log.display()
        );
        fs::write(&stub, script).unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

        let fetcher = CurlFetcher::with_curl_bin(stub);

        // 1. fetch_latest_tag parses tag and passes `--proto-redir =https` and `--`.
        let latest = fetcher.fetch_latest_tag().unwrap();
        assert_eq!(latest.as_str(), "v0.7.0");
        let recorded = fs::read_to_string(&args_log).unwrap();
        assert!(recorded.contains("--proto-redir\n=https\n"));
        assert!(recorded.contains("--\nhttps://github.com/badmachines/seal/releases/latest\n"));

        // 2. fetch_checksums succeeds within bound and passes `--max-filesize`.
        let sums = fetcher.fetch_checksums(&latest).unwrap();
        assert!(sums.contains("seal-v0.7.0-x86_64-unknown-linux-musl.tar.gz"));
        let sums_args = fs::read_to_string(&args_log).unwrap();
        assert!(sums_args.contains("--max-filesize\n1048576\n"));
        assert!(sums_args.contains(
            "--\nhttps://github.com/badmachines/seal/releases/download/v0.7.0/SHA256SUMS.txt\n"
        ));

        // 3. Oversized checksum response (> 1 MiB) is killed and rejected.
        let v080 = VersionTag::parse("v0.8.0").unwrap();
        let oversized = fetcher.fetch_checksums(&v080).unwrap_err();
        assert!(matches!(oversized, SealError::UpdateFailed { .. }));

        // 4. download_archive writes destination file and passes `--` before URL.
        let dest = dir.path().join("out.tar.gz");
        fetcher
            .download_archive(
                &latest,
                "seal-v0.7.0-x86_64-unknown-linux-musl.tar.gz",
                &dest,
            )
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"archive-payload");
        let dl_args = fs::read_to_string(&args_log).unwrap();
        assert!(dl_args.contains("--\nhttps://github.com/badmachines/seal/releases/download/v0.7.0/seal-v0.7.0-x86_64-unknown-linux-musl.tar.gz\n"));

        // 5. Unexpected redirect URL is rejected.
        let bad_stub = dir.path().join("mock-curl-bad-redirect");
        fs::write(
            &bad_stub,
            "#!/bin/sh\nprintf 'https://evil.example/releases/tag/v0.7.0'\n",
        )
        .unwrap();
        fs::set_permissions(&bad_stub, fs::Permissions::from_mode(0o755)).unwrap();
        let bad_fetcher = CurlFetcher::with_curl_bin(bad_stub);
        assert!(matches!(
            bad_fetcher.fetch_latest_tag(),
            Err(SealError::UpdateFailed { .. })
        ));
    }
}
