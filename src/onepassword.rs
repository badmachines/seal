//! 1Password CLI (`op`) integration for zero-disk-touch secret imports,
//! age-key loading, and zero-disk keypair provisioning.

use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::SealError;
use crate::model::{OpItemSegment, OpReference, SecretValue};
use crate::process::{parse_version_line, run_secret_command};

/// Field label used for the concealed `age` private key stored in 1Password.
pub const OP_AGE_PRIVATE_KEY_FIELD: &str = "private key";

/// Field label used for the `age` public recipient key stored in 1Password.
pub const OP_AGE_PUBLIC_KEY_FIELD: &str = "public key";

/// Trait abstracting `op` CLI invocations for testability.
pub trait OpRunner {
    /// Reads a secret referenced by `op://vault/item/field` into a zeroized buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `op read` fails or returns an empty/non-UTF-8 value.
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError>;

    /// Creates a 1Password item holding an `age` keypair (`private key` as
    /// `CONCEALED` and `public key` as `STRING`), transferring the private key
    /// exclusively over stdin (never in process `argv`).
    ///
    /// Returns the canonical ID-based `op://<vault.id>/<item.id>/private key`
    /// reference parsed from `op item create --format json` output.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if `op item create` fails or returns malformed JSON.
    fn create_age_key_item(
        &self,
        vault: &OpItemSegment,
        title: &OpItemSegment,
        public_key: &str,
        private_key: &SecretValue,
    ) -> Result<OpReference, SealError>;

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

#[derive(Serialize)]
struct OpItemTemplate<'a> {
    title: &'a str,
    category: &'static str,
    fields: [OpItemField<'a>; 2],
}

#[derive(Serialize)]
struct OpItemField<'a> {
    id: &'static str,
    #[serde(rename = "type")]
    field_type: &'static str,
    label: &'static str,
    value: &'a str,
}

/// Non-secret metadata subset extracted from `op item create --format json`
/// stdout. Secret field values in the response are ignored during
/// deserialization and scrubbed when the raw response buffer drops.
#[derive(Deserialize)]
struct CreatedOpItem {
    id: String,
    vault: CreatedOpVault,
}

#[derive(Deserialize)]
struct CreatedOpVault {
    id: String,
}

impl ProcessOp {
    /// Creates a new runner invoking `binary` (defaults to `op`).
    #[must_use]
    pub fn new(binary: PathBuf) -> Self {
        Self { binary }
    }

    fn run_with_stdin(
        &self,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(args);
        let label = self.binary.display().to_string();
        run_secret_command(&mut cmd, &label, stdin_bytes)
    }
}

impl OpRunner for ProcessOp {
    fn read_secret(&self, reference: &OpReference) -> Result<SecretValue, SealError> {
        let mut bytes = self.run_with_stdin(&["read", "--no-newline", reference.as_str()], None)?;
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

    fn create_age_key_item(
        &self,
        vault: &OpItemSegment,
        title: &OpItemSegment,
        public_key: &str,
        private_key: &SecretValue,
    ) -> Result<OpReference, SealError> {
        let template = OpItemTemplate {
            title: title.as_str(),
            category: "SECURE_NOTE",
            fields: [
                OpItemField {
                    id: "private_key",
                    field_type: "CONCEALED",
                    label: OP_AGE_PRIVATE_KEY_FIELD,
                    value: private_key.expose(),
                },
                OpItemField {
                    id: "public_key",
                    field_type: "STRING",
                    label: OP_AGE_PUBLIC_KEY_FIELD,
                    value: public_key,
                },
            ],
        };
        let payload =
            Zeroizing::new(
                serde_json::to_vec(&template).map_err(|err| SealError::Json {
                    context: "serializing 1Password item template".to_owned(),
                    reason: format!("serialization failed ({:?})", err.classify()),
                })?,
            );

        // Pass JSON strictly over stdin (`-`), never in argv. Parse only
        // non-secret IDs from the JSON response and immediately scrub stdout.
        let response = self.run_with_stdin(
            &[
                "item",
                "create",
                "--vault",
                vault.as_str(),
                "--format",
                "json",
                "-",
            ],
            Some(&payload),
        )?;
        let parsed: Result<CreatedOpItem, _> = serde_json::from_slice(&response);
        drop(response);

        let created = parsed.map_err(|err| SealError::Json {
            context: "parsing 1Password item create response".to_owned(),
            reason: format!(
                "invalid JSON (line {}, column {})",
                err.line(),
                err.column()
            ),
        })?;

        let vault_id = OpItemSegment::parse(&created.vault.id)?;
        let item_id = OpItemSegment::parse(&created.id)?;
        OpReference::parse(&format!(
            "op://{}/{}/{OP_AGE_PRIVATE_KEY_FIELD}",
            vault_id.as_str(),
            item_id.as_str()
        ))
    }

    fn version(&self) -> Result<String, SealError> {
        let bytes = self.run_with_stdin(&["--version"], None)?;
        let label = self.binary.display().to_string();
        parse_version_line(&bytes, &label, "op")
    }
}
