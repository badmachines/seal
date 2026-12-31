//! Shared subprocess execution, version parsing, and secret-safe stderr
//! sanitization for `sops` and `op` adapters.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::SealError;

/// Maximum non-empty lines preserved from external tool stderr excerpts.
///
/// Sized to retain multi-line SOPS key-loading diagnostics (typically 6-7 lines,
/// ending with the missing identity file path) without dumping verbose traces.
const MAX_STDERR_EXCERPT_LINES: usize = 8;

/// Maximum characters preserved from external tool stderr excerpts.
///
/// Sized alongside [`MAX_STDERR_EXCERPT_LINES`] so SOPS's missing-identity
/// diagnostics preserve the resolved key file path.
const MAX_STDERR_EXCERPT_CHARS: usize = 600;

/// Secret token prefixes scrubbed from external tool stderr output.
const REDACTED_STDERR_PREFIXES: &[&[u8]] = &[b"AGE-SECRET-KEY-", b"AGE-PLUGIN-", b"ops_"];

/// Executes `cmd` with optional secret stdin bytes, zeroizing stdout on error
/// and zeroizing raw stderr unconditionally after sanitization.
///
/// # Errors
///
/// Returns [`SealError::Io`] or [`SealError::ExternalCommandFailed`].
pub(crate) fn run_secret_command(
    cmd: &mut Command,
    program_label: &str,
    stdin_bytes: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|source| SealError::Io {
        context: format!("spawning {program_label}"),
        source,
    })?;

    let mut write_err: Option<io::Error> = None;
    if let Some(bytes) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        if let Err(err) = stdin.write_all(bytes) {
            write_err = Some(err);
        }
        drop(stdin);
    }

    let output = child.wait_with_output().map_err(|source| SealError::Io {
        context: format!("waiting on {program_label}"),
        source,
    })?;

    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);

    if !output.status.success() {
        let sanitized = sanitize_stderr(&stderr);
        drop(stderr);
        drop(stdout);
        return Err(SealError::ExternalCommandFailed {
            program: program_label.to_owned(),
            status: output.status.code(),
            stderr: sanitized,
        });
    }

    drop(stderr);

    if let Some(source) = write_err {
        drop(stdout);
        return Err(SealError::Io {
            context: format!("writing stdin to {program_label}"),
            source,
        });
    }

    Ok(stdout)
}

/// Executes a non-secret external command with null stdin, capturing stdout
/// and returning a sanitized [`SealError::ExternalCommandFailed`] on failure.
///
/// # Errors
///
/// Returns [`SealError::Io`] or [`SealError::ExternalCommandFailed`].
pub(crate) fn run_command(cmd: &mut Command, program_label: &str) -> Result<Vec<u8>, SealError> {
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| SealError::Io {
            context: format!("spawning {program_label}"),
            source,
        })?;
    if !output.status.success() {
        return Err(SealError::ExternalCommandFailed {
            program: program_label.to_owned(),
            status: output.status.code(),
            stderr: sanitize_stderr(&output.stderr),
        });
    }
    Ok(output.stdout)
}

/// Executes a non-secret external command while bounding stdout in memory to
/// `max_stdout_bytes`, killing and reaping the child immediately if exceeded.
///
/// # Errors
///
/// Returns [`SealError::Io`], [`SealError::UpdateFailed`], or
/// [`SealError::ExternalCommandFailed`].
pub(crate) fn run_command_bounded(
    cmd: &mut Command,
    program_label: &str,
    max_stdout_bytes: usize,
) -> Result<Vec<u8>, SealError> {
    const MAX_STDERR_READ: u64 = 64 * 1024;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|source| SealError::Io {
        context: format!("spawning {program_label}"),
        source,
    })?;

    let limit = u64::try_from(max_stdout_bytes).unwrap_or(u64::MAX);
    let mut stdout_buf = Vec::new();
    let mut exceeded = false;

    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(limit.saturating_add(1))
            .read_to_end(&mut stdout_buf)
            .map_err(|source| SealError::Io {
                context: format!("reading stdout from {program_label}"),
                source,
            })?;
        if stdout_buf.len() > max_stdout_bytes {
            exceeded = true;
            let _ = child.kill();
        }
    }

    let mut stderr_buf = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(MAX_STDERR_READ).read_to_end(&mut stderr_buf);
    }

    let status = child.wait().map_err(|source| SealError::Io {
        context: format!("waiting on {program_label}"),
        source,
    })?;

    if exceeded {
        return Err(SealError::UpdateFailed {
            context: format!("reading output from {program_label}"),
            reason: format!("response exceeds {max_stdout_bytes} byte limit"),
        });
    }

    if !status.success() {
        return Err(SealError::ExternalCommandFailed {
            program: program_label.to_owned(),
            status: status.code(),
            stderr: sanitize_stderr(&stderr_buf),
        });
    }

    Ok(stdout_buf)
}

/// Extracts the first non-empty trimmed line from `<tool> --version` stdout.
///
/// # Errors
///
/// Returns [`SealError::ExternalCommandFailed`] if stdout is empty.
pub(crate) fn parse_version_line(
    stdout: &[u8],
    program_label: &str,
    tool_name: &str,
) -> Result<String, SealError> {
    let text = String::from_utf8_lossy(stdout);
    let line = text.lines().next().unwrap_or_default().trim();
    if line.is_empty() {
        return Err(SealError::ExternalCommandFailed {
            program: program_label.to_owned(),
            status: Some(0),
            stderr: format!("{tool_name} --version produced empty output"),
        });
    }
    Ok(line.to_owned())
}

/// Sanitizes and caps external command stderr output so diagnostics stay
/// concise, control-character-free, and free of `age` private-key tokens.
#[must_use]
pub fn sanitize_stderr(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut lines: Vec<String> = Vec::with_capacity(MAX_STDERR_EXCERPT_LINES);
    let mut total_chars = 0_usize;

    for raw_line in text.lines() {
        if total_chars > MAX_STDERR_EXCERPT_CHARS {
            break;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cleaned: String = trimmed
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let sanitized = compact_long_age_recipients(&scrub_secret_tokens(&cleaned));

        // SOPS formats multi-line key-group failures as YAML block-scalar style
        // trees (`- | <first line>` followed by indented `| <continuation>` lines);
        // fold continuations onto the preceding bullet so wrapped key paths stay intact.
        if let Some(rest) = sanitized.strip_prefix("| ")
            && let Some(prev) = lines.last_mut()
        {
            let piece = rest.trim();
            if !piece.is_empty() {
                prev.push(' ');
                prev.push_str(piece);
                total_chars += 1 + piece.chars().count();
            }
            continue;
        }
        if sanitized == "|" && !lines.is_empty() {
            continue;
        }
        if lines.len() >= MAX_STDERR_EXCERPT_LINES {
            break;
        }
        let normalized = match sanitized.strip_prefix("- | ") {
            Some(rest) => format!("- {}", rest.trim()),
            None => sanitized,
        };
        if !lines.is_empty() {
            total_chars += 3;
        }
        total_chars += normalized.chars().count();
        lines.push(normalized);
    }

    let joined = lines.join(" | ");
    if joined.chars().count() > MAX_STDERR_EXCERPT_CHARS {
        let mut truncated: String = joined.chars().take(MAX_STDERR_EXCERPT_CHARS).collect();
        truncated.push_str("...");
        truncated
    } else {
        joined
    }
}

fn scrub_secret_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0_usize;

    while idx < bytes.len() {
        let matched = REDACTED_STDERR_PREFIXES.iter().find(|prefix| {
            bytes
                .get(idx..idx + prefix.len())
                .is_some_and(|slice| slice.eq_ignore_ascii_case(prefix))
        });

        if matched.is_some() {
            out.push_str("[REDACTED]");
            while idx < bytes.len()
                && !bytes[idx].is_ascii_whitespace()
                && !matches!(bytes[idx], b'"' | b'\'' | b',' | b')' | b']' | b'}')
            {
                idx += 1;
            }
        } else if let Some(ch) = input[idx..].chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Compacts oversized post-quantum `age1...` public recipient strings (>80 chars)
/// so multi-kilobyte Bech32 keys do not crowd out SOPS's actionable error lines
/// and missing key file paths within [`MAX_STDERR_EXCERPT_CHARS`].
fn compact_long_age_recipients(input: &str) -> String {
    const MAX_RECIPIENT_TOKEN_LEN: usize = 80;
    const PREFIX_KEEP: usize = 24;
    const SUFFIX_KEEP: usize = 8;

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0_usize;

    while idx < bytes.len() {
        let starts_age_recipient = bytes
            .get(idx..idx + 4)
            .is_some_and(|slice| slice.eq_ignore_ascii_case(b"age1"))
            && (idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric());

        if starts_age_recipient {
            let start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_alphanumeric() {
                idx += 1;
            }
            let token = &input[start..idx];
            if token.len() > MAX_RECIPIENT_TOKEN_LEN {
                out.push_str(&token[..PREFIX_KEEP]);
                out.push_str("...");
                out.push_str(&token[token.len() - SUFFIX_KEEP..]);
            } else {
                out.push_str(token);
            }
        } else if let Some(ch) = input[idx..].chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::sanitize_stderr;

    #[test]
    fn sanitize_stderr_scrubs_age_secret_and_plugin_tokens() {
        let raw = b"failed: invalid key AGE-SECRET-KEY-1ABCDEF1234567890 in input\nsecond: AGE-PLUGIN-YUBIKEY-1XYZ987\nthird: ops_eyJhbGciOiJTESTTOKEN123";
        let sanitized = sanitize_stderr(raw);
        assert!(!sanitized.contains("AGE-SECRET-KEY-"));
        assert!(!sanitized.contains("ABCDEF1234567890"));
        assert!(!sanitized.contains("AGE-PLUGIN-"));
        assert!(!sanitized.contains("XYZ987"));
        assert!(!sanitized.contains("ops_"));
        assert!(!sanitized.contains("TESTTOKEN123"));
        assert!(sanitized.contains("[REDACTED]"));
    }

    #[test]
    fn sanitize_stderr_preserves_multiline_sops_missing_key_path_and_caps_overflow() {
        let sops_missing_key = concat!(
            "Failed to get the data key required to decrypt the SOPS file.\n",
            "\n",
            "Group 0: FAILED\n",
            "  age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p: FAILED\n",
            "    - | failed to parse input as Bech32-encoded age private key\n",
            "    - | failed to load age identities\n",
            "    - | Did not find keys in /home/example/.config/sops/age/keys.txt\n",
            "Recovery failed because no master key was able to decrypt the file.\n",
        );
        let preserved = sanitize_stderr(sops_missing_key.as_bytes());
        assert!(preserved.contains("Did not find keys in /home/example/.config/sops/age/keys.txt"));
        assert!(preserved.contains("Recovery failed"));
        assert!(!preserved.ends_with("..."));

        // More than 8 non-empty lines are capped at 8 lines, while secret tokens
        // on lines 5..=8 are still scrubbed.
        let ten_lines = concat!(
            "line-1\nline-2\nline-3\nline-4\n",
            "line-5 AGE-SECRET-KEY-1SHOULDBESCRUBBED\n",
            "line-6\nline-7\nline-8\nline-9-dropped\nline-10-dropped\n",
        );
        let capped_lines = sanitize_stderr(ten_lines.as_bytes());
        assert!(capped_lines.contains("line-8"));
        assert!(!capped_lines.contains("line-9-dropped"));
        assert!(!capped_lines.contains("SHOULDBESCRUBBED"));
        assert!(capped_lines.contains("[REDACTED]"));

        // Excerpts exceeding 600 characters are truncated with an ellipsis.
        let long_line = "x".repeat(750);
        let capped_chars = sanitize_stderr(long_line.as_bytes());
        assert!(capped_chars.ends_with("..."));
        assert_eq!(capped_chars.chars().count(), 603);

        // Oversized PQ `age1pq1...` recipients are compacted so the trailing key path survives.
        let pq_recipient = format!("age1pq1{}", "q".repeat(1900));
        let pq_stderr = format!(
            "Group 0: FAILED\n  {pq_recipient}: FAILED\n    - | Did not find keys in /home/example/.config/sops/age/keys.txt\n"
        );
        let sanitized_pq = sanitize_stderr(pq_stderr.as_bytes());
        assert!(
            sanitized_pq.contains("Did not find keys in /home/example/.config/sops/age/keys.txt")
        );
        assert!(sanitized_pq.contains("age1pq1qqqqqqqqqqqqqqqqq...qqqqqqqq"));
    }
}
