//! Shared subprocess execution, version parsing, and secret-safe stderr
//! sanitization for `sops` and `op` adapters.

use std::io::{self, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::SealError;

/// Maximum characters preserved from external tool stderr excerpts.
const MAX_STDERR_EXCERPT_CHARS: usize = 400;

/// Secret token prefixes scrubbed from external tool stderr output.
const REDACTED_STDERR_PREFIXES: &[&[u8]] = &[b"AGE-SECRET-KEY-", b"AGE-PLUGIN-"];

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
    let lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4)
        .map(|line| {
            let cleaned: String = line
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            scrub_secret_tokens(&cleaned)
        })
        .collect();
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

#[cfg(test)]
mod tests {
    use super::sanitize_stderr;

    #[test]
    fn sanitize_stderr_scrubs_age_secret_and_plugin_tokens() {
        let raw = b"failed: invalid key AGE-SECRET-KEY-1ABCDEF1234567890 in input\nsecond: AGE-PLUGIN-YUBIKEY-1XYZ987";
        let sanitized = sanitize_stderr(raw);
        assert!(!sanitized.contains("AGE-SECRET-KEY-"));
        assert!(!sanitized.contains("ABCDEF1234567890"));
        assert!(!sanitized.contains("AGE-PLUGIN-"));
        assert!(!sanitized.contains("XYZ987"));
        assert!(sanitized.contains("[REDACTED]"));
    }
}
