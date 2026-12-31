//! Pure-Rust `age` X25519 key generation, Bech32 recipient validation, and
//! zero-allocation secret-marker redaction helpers.

use std::io;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Checksum, Hrp};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::SealError;
use crate::model::SecretValue;

/// Maximum length of an `age1...` token echoed in validation diagnostics.
const MAX_ECHOED_RECIPIENT_LEN: usize = 128;

/// Decoded byte length of an X25519 `age1...` public key.
const X25519_KEY_BYTES: usize = 32;

/// Decoded byte length of a hybrid ML-KEM-768 + X25519 `age1pq1...` public key
/// (`1184` ML-KEM-768 encapsulation key + `32` X25519 public key).
const PQ_KEY_BYTES: usize = 1216;

/// Decoded byte length of a compressed SEC-1 P-256 `age1tag1...` public key.
const TAG_P256_COMPRESSED_BYTES: usize = 33;

/// Decoded byte length of a hybrid ML-KEM-768 + uncompressed P-256
/// `age1tagpq1...` public key (`1184` ML-KEM-768 + `65` uncompressed SEC-1).
const TAG_PQ_UNCOMPRESSED_BYTES: usize = 1249;

/// Byte offset where the P-256 point starts inside an `age1tagpq1...` key.
const MLKEM768_EK_BYTES: usize = 1184;

/// Non-zero scalar used to verify X25519 contributory behavior without low-order points.
const CONTRIBUTORY_PROBE_SCALAR: [u8; 32] = [0x07; 32];

/// Secret-key substrings that must never be echoed in error diagnostics.
const SECRET_MARKERS: &[&[u8]] = &[b"AGE-SECRET-KEY", b"AGE-PLUGIN-", b"PRIVATE KEY-----"];

/// BIP-173 Bech32 checksum without the 90-character limit so long `age1pq1...`
/// and plugin recipients decode according to the `age` specification.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl Checksum for Bech32Long {
    type MidstateRepr = u32;
    type CorrectionField = <Bech32 as Checksum>::CorrectionField;

    const ROOT_GENERATOR: Self::CorrectionField = Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: std::ops::RangeInclusive<usize> = Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32::TARGET_RESIDUE;
}

/// Returns `true` if `raw` contains any ASCII case-insensitive secret-key marker,
/// without allocating.
#[must_use]
pub(crate) fn contains_secret_marker(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    SECRET_MARKERS.iter().any(|needle| {
        bytes
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    })
}

/// Applies an echo allowlist to a candidate recipient string for error messages:
/// only short, single-line, whitespace-free `age1...` tokens free of secret
/// markers are echoed; everything else is redacted as `"[REDACTED]"`.
#[must_use]
pub(crate) fn redact_recipient_for_error(raw: &str) -> String {
    let is_safe = raw.len() <= MAX_ECHOED_RECIPIENT_LEN
        && raw.starts_with("age1")
        && !raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && !contains_secret_marker(raw);
    if is_safe {
        raw.to_owned()
    } else {
        "[REDACTED]".to_owned()
    }
}

/// Generates a fresh classic X25519 `age` keypair (`age1...` public key and
/// zeroized `AGE-SECRET-KEY-1...` private key) using OS randomness.
///
/// # Errors
///
/// Returns [`SealError::Io`] if OS randomness fails.
pub(crate) fn generate_x25519_keypair() -> Result<(String, SecretValue), SealError> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|err| SealError::Io {
        context: "generating age X25519 keypair from OS randomness".to_owned(),
        source: io::Error::other(err.to_string()),
    })?;

    let secret = StaticSecret::from(*seed);
    let public = PublicKey::from(&secret);

    let pub_hrp = Hrp::parse_unchecked("age");
    let sec_hrp = Hrp::parse_unchecked("age-secret-key-");

    let public_key = encode_bech32_long(pub_hrp, public.as_bytes());
    let sk_bytes = Zeroizing::new(secret.to_bytes());
    let encoded_lower = Zeroizing::new(encode_bech32_long(sec_hrp, sk_bytes.as_ref()));
    let private_raw = encoded_lower.to_ascii_uppercase();

    drop(encoded_lower);
    drop(sk_bytes);
    drop(secret);
    drop(seed);

    let private_key = SecretValue::try_new(private_raw)?;
    Ok((public_key, private_key))
}

/// Validates an `age` recipient string from `.sops.yaml`.
///
/// Supports:
/// - Classic X25519 (`age1...`): valid Bech32, exact 32 bytes, contributory point
/// - Post-quantum hybrid (`age1pq1...`): valid Bech32, exact 1216 bytes, contributory X25519 tail
/// - Tagged classic (`age1tag1...`): valid Bech32, exact 33-byte compressed SEC-1 P-256 point
/// - Tagged post-quantum (`age1tagpq1...`): valid Bech32, exact 1249-byte ML-KEM-768 + P-256 key
/// - Hardware/custom `age` plugin recipients (`age1<plugin>1...`, e.g. `age1se1...`,
///   `age1yubikey1...`, `age1tpm1...`): valid lowercase Bech32 with non-empty data
///
/// Strictly rejects uppercase identities, `AGE-SECRET-KEY-*`, `AGE-PLUGIN-*`,
/// and multi-line pasted key blocks without ever echoing secret material.
///
/// # Errors
///
/// Returns [`SealError::InvalidAgeRecipient`].
pub(crate) fn validate_age_recipient(raw: &str) -> Result<(), SealError> {
    if contains_secret_marker(raw) {
        return Err(SealError::InvalidAgeRecipient {
            recipient: "[REDACTED]".to_owned(),
            reason: "expected a public age recipient, not a private key or identity".to_owned(),
        });
    }

    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(SealError::InvalidAgeRecipient {
            recipient: redact_recipient_for_error(raw),
            reason: "age recipients must be lowercase Bech32".to_owned(),
        });
    }

    let parsed = CheckedHrpstring::new::<Bech32Long>(raw)
        .ok()
        .ok_or_else(|| SealError::InvalidAgeRecipient {
            recipient: redact_recipient_for_error(raw),
            reason: "invalid Bech32 encoding".to_owned(),
        })?;
    parsed
        .validate_segwit_padding()
        .ok()
        .ok_or_else(|| SealError::InvalidAgeRecipient {
            recipient: redact_recipient_for_error(raw),
            reason: "invalid Bech32 padding".to_owned(),
        })?;

    let hrp = parsed.hrp();
    let data: Vec<u8> = parsed.byte_iter().collect();

    let validation = match hrp.as_str() {
        "age" => validate_x25519_bytes(&data),
        "age1pq" => validate_pq_bytes(&data),
        "age1tag" => validate_tag_bytes(&data),
        "age1tagpq" => validate_tagpq_bytes(&data),
        other => validate_plugin_recipient(other, &data),
    };

    validation.map_err(|reason| SealError::InvalidAgeRecipient {
        recipient: redact_recipient_for_error(raw),
        reason: reason.to_owned(),
    })
}

fn validate_x25519_bytes(data: &[u8]) -> Result<(), &'static str> {
    let key: [u8; X25519_KEY_BYTES] = data
        .try_into()
        .ok()
        .ok_or("incorrect X25519 public key length (expected 32 bytes)")?;
    check_x25519_contributory(key)
}

fn validate_pq_bytes(data: &[u8]) -> Result<(), &'static str> {
    if data.len() != PQ_KEY_BYTES {
        return Err("incorrect PQ public key length (expected 1216 bytes)");
    }
    let Some(tail) = data.last_chunk::<X25519_KEY_BYTES>() else {
        return Err("incorrect PQ public key length");
    };
    check_x25519_contributory(*tail)
}

fn validate_tag_bytes(data: &[u8]) -> Result<(), &'static str> {
    if data.len() != TAG_P256_COMPRESSED_BYTES {
        return Err("incorrect tagged P-256 public key length (expected 33 bytes)");
    }
    if !matches!(data.first(), Some(0x02 | 0x03)) {
        return Err("tagged P-256 key must be a compressed SEC-1 point");
    }
    Ok(())
}

fn validate_tagpq_bytes(data: &[u8]) -> Result<(), &'static str> {
    if data.len() != TAG_PQ_UNCOMPRESSED_BYTES {
        return Err("incorrect tagged PQ public key length (expected 1249 bytes)");
    }
    if data.get(MLKEM768_EK_BYTES) != Some(&0x04) {
        return Err("tagged PQ key must contain an uncompressed SEC-1 P-256 point");
    }
    Ok(())
}

fn validate_plugin_recipient(hrp: &str, data: &[u8]) -> Result<(), &'static str> {
    let Some(plugin_name) = hrp.strip_prefix("age1") else {
        return Err("incorrect HRP (expected age1...)");
    };
    if plugin_name.is_empty()
        || !plugin_name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err("invalid age plugin name in HRP");
    }
    if data.is_empty() {
        return Err("age plugin recipient payload must not be empty");
    }
    Ok(())
}

fn check_x25519_contributory(bytes: [u8; 32]) -> Result<(), &'static str> {
    let pk = PublicKey::from(bytes);
    let scalar = StaticSecret::from(CONTRIBUTORY_PROBE_SCALAR);
    if !scalar.diffie_hellman(&pk).was_contributory() {
        return Err("non-contributory X25519 recipient key");
    }
    Ok(())
}

fn encode_bech32_long(hrp: Hrp, data: &[u8]) -> String {
    bech32::encode_lower::<Bech32Long>(hrp, data).expect("Bech32Long has no length limit")
}
