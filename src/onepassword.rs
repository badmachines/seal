//! 1Password CLI (`op`) integration for zero-disk-touch secret imports.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use zeroize::{Zeroize, Zeroizing};

use crate::error::SealError;
use crate::model::{OpReference, SecretValue};
use crate::sops::sanitize_stderr;

/// Trait abstracting `op` CLI invocations for testability.
pub trait OpRunner {
    /// Reads a secret referenced by `op://vault/item/field` into a zeroized buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `op read` fails or returns an empty/non-UTF-8 value.
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError>;

    /// Returns the first non-empty line of `op --version`.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `op` cannot be executed or prints no version.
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

    fn run(&self, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let output = Command::new(&self.binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|source| SealError::Io {
                context: format!("spawning {}", self.binary.display()),
                source,
            })?;

        if !output.status.success() {
            let mut stdout_to_scrub = output.stdout;
            stdout_to_scrub.zeroize();
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: output.status.code(),
                stderr: sanitize_stderr(&output.stderr),
            });
        }

        Ok(Zeroizing::new(output.stdout))
    }
}

impl OpRunner for ProcessOp {
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError> {
        let mut bytes = self.run(&["read", "--no-newline", reference.as_str()])?;
        let owned = std::mem::take(&mut *bytes);
        drop(bytes);

        let raw = match String::from_utf8(owned) {
            Ok(s) => s,
            Err(err) => {
                let mut invalid = err.into_bytes();
                invalid.zeroize();
                return Err(SealError::InvalidUtf8 {
                    context: format!("reading 1Password reference {}", reference.as_str()),
                });
            }
        };
        SecretValue::try_new(raw)
    }

    fn version(&self) -> Result<String, SealError> {
        let bytes = self.run(&["--version"])?;
        let text = String::from_utf8_lossy(&bytes);
        let line = text.lines().next().unwrap_or_default().trim();
        if line.is_empty() {
            return Err(SealError::ExternalCommandFailed {
                program: self.binary.display().to_string(),
                status: Some(0),
                stderr: "op --version produced empty output".to_owned(),
            });
        }
        Ok(line.to_owned())
    }
}
