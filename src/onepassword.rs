//! 1Password CLI (`op`) integration for zero-disk-touch secret imports.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::error::SealError;
use crate::model::{OpReference, SecretValue};

/// Trait abstracting `op` CLI invocations for testability.
pub trait OpRunner {
    /// Reads a secret referenced by `op://vault/item/field` into a zeroized buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `op read` fails or returns an empty value.
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError>;

    /// Returns the first line of `op --version`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `op` cannot be executed.
    fn version(&self) -> Result<String, SealError>;
}

/// Production [`OpRunner`] backed by the 1Password CLI (`op`).
#[derive(Debug, Clone)]
pub struct ProcessOp {
    binary: PathBuf,
}

impl ProcessOp {
    /// Creates a new runner invoking `binary` (defaults to `op`).
    #[must_use]
    pub fn new(binary: PathBuf) -> Self {
        Self { binary }
    }
}

impl OpRunner for ProcessOp {
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError> {
        let output = Command::new(&self.binary)
            .args(["read", "--no-newline", reference.as_str()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|source| SealError::Io {
                context: format!("spawning {}", self.binary.display()),
                source,
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: output.status.code(),
                stderr,
            });
        }

        let raw = String::from_utf8_lossy(&output.stdout).into_owned();
        SecretValue::new(raw)
    }

    fn version(&self) -> Result<String, SealError> {
        let output = Command::new(&self.binary)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|source| SealError::Io {
                context: format!("spawning {}", self.binary.display()),
                source,
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: output.status.code(),
                stderr,
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned())
    }
}
