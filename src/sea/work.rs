//! Proof of Work and content hashing — Gun.js `sea/work.js` equivalent.
//!
//! Provides two modes of cryptographic hashing:
//!
//! - **PBKDF2 mode** (default): Key derivation using PBKDF2-HMAC-SHA256
//!   with 100,000 iterations and a random 9-byte salt (matching Gun.js).
//!   Used for password hashing and key derivation.
//!
//! - **SHA-256 mode**: Direct SHA-256 hash of input data. Triggered when
//!   `WorkOptions::name` starts with `"sha"` (case-insensitive).
//!
//! # Blocking
//!
//! PBKDF2 is CPU-intensive and runs via [`tokio::task::spawn_blocking`].
//!
//! # Example
//!
//! ```no_run
//! use beam::sea::{work, WorkOptions};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() {
//! let hash = work(b"password", None, WorkOptions::default()).await.unwrap();
//! assert!(!hash.is_empty());
//! # }
//! ```

use super::{SeaError, WorkOptions};
use base64::prelude::*;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Compute proof-of-work or content hash.
///
/// # PBKDF2 Mode (default)
///
/// - Algorithm: PBKDF2-HMAC-SHA256
/// - Iterations: 100,000 (configurable via `WorkOptions::iterations`)
/// - Salt: random 9 bytes if not provided (matching Gun.js)
/// - Output: base64-encoded derived key
///
/// # SHA-256 Mode
///
/// - Triggered when `WorkOptions::name` starts with `"sha"` (case-insensitive)
/// - Direct SHA-256 hash of input data
/// - Output: base64-encoded hash
///
/// # Arguments
///
/// * `data` — Input bytes to hash
/// * `salt` — Optional salt (PBKDF2 mode only). If `None`, uses `WorkOptions::salt`
///   or generates a random 9-byte salt.
/// * `opts` — Configuration (see [`WorkOptions`])
///
/// # Errors
///
/// Returns [`SeaError::Crypto`] on task join failure or internal error.
/// Derive the raw key material without choosing an alphabet.
///
/// ⚠️ Re-exported from `super::work`; [`WorkOptions`] lives in [`super`] and
/// must be imported from `crate::sea::WorkOptions`.
///
/// Split out so a caller that must accept *both* encodings — see
/// [`crate::sea::user::User::auth`] — can derive once and encode twice rather
/// than paying PBKDF2's 100 000 iterations twice.
pub(crate) async fn work_bytes(
    data: &[u8],
    salt: Option<&[u8]>,
    opts: WorkOptions,
) -> Result<Vec<u8>, SeaError> {
    let opts = Arc::new(opts);
    let data = data.to_vec();

    // Check if SHA-256 mode
    let name_lower = opts
        .name
        .as_ref()
        .map(|n| n.to_lowercase())
        .unwrap_or_else(|| "pbkdf2".to_string());

    if name_lower.starts_with("sha") {
        // SHA-256 hashing mode
        return tokio::task::spawn_blocking(move || {
            let mut hasher = Sha256::new();
            hasher.update(&data);
            let hash = hasher.finalize();
            Ok(hash.to_vec())
        })
        .await
        .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?;
    }

    // PBKDF2 key derivation mode (default)
    let salt = if let Some(s) = salt {
        s.to_vec()
    } else if let Some(ref opt_salt) = opts.salt {
        opt_salt.clone()
    } else {
        // Generate random 9-byte salt (matching Gun.js)
        let mut salt_bytes = vec![0u8; 9];
        rand::rng().fill_bytes(&mut salt_bytes);
        salt_bytes
    };

    let iterations = opts.iterations.unwrap_or(100_000);
    let length_bits = opts.length.unwrap_or(512);
    let length_bytes = length_bits / 8;

    // Gun feeds the salt through `new TextEncoder().encode(opt.salt || salt)`.
    // `salt` there is a BINARY string (`shim.random(9)` yields code points
    // 0..=255), so TextEncoder turns each byte at or above 0x80 into a
    // two-byte UTF-8 sequence -- i.e. Latin-1 first, then UTF-8. Passing the
    // raw bytes (what BEAM used to do) silently derives a different key on any
    // salt containing a high byte, which a random 9-byte salt has ~511 times
    // out of 512.
    // Measured 2026-11-28 against gun v0.2020.1241: salt
    // 00 7f 80 ff 41..45 encodes as 00 7f c2 80 c3 bf 41..45.
    let mut salt_utf8 = Vec::with_capacity(salt.len());
    super::b64::push_latin1_as_utf8(&mut salt_utf8, &salt);

    // Perform PBKDF2 in blocking task (CPU-intensive)
    let result = tokio::task::spawn_blocking(move || {
        let mut output = vec![0u8; length_bytes];
        pbkdf2_hmac::<Sha256>(&data, &salt_utf8, iterations, &mut output);
        output
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?;

    Ok(result)
}

/// The pre-2026-11-28 derivation: raw salt bytes, no Latin-1 -> UTF-8 pass.
///
/// Kept solely so passphrase-protected records written before the fix still
/// open. See [`crate::sea::user::User::auth`] for the fallback and why it is
/// safe.
pub(crate) async fn work_bytes_legacy(
    data: &[u8],
    salt: &[u8],
    opts: WorkOptions,
) -> Result<Vec<u8>, SeaError> {
    let data = data.to_vec();
    let salt = salt.to_vec();
    let iterations = opts.iterations.unwrap_or(100_000);
    let length_bits = opts.length.unwrap_or(512);
    let length_bytes = length_bits / 8;

    tokio::task::spawn_blocking(move || {
        let mut output = vec![0u8; length_bytes];
        pbkdf2_hmac::<Sha256>(&data, &salt, iterations, &mut output);
        Ok(output)
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
}

/// Derive a Gun-compatible key/proof string.
///
/// Gun's `SEA.work` returns `shim.Buffer.from(result,'binary').toString('base64')`
/// — **standard padded** base64. Measured 2026-11-28 against v0.2020.1241: an
/// 88-character PBKDF2 output containing `+` and `/` and ending `==`, with zero
/// `-` or `_`.
///
/// ⚠️ This string is not merely displayed — it is the passphrase that keys
/// [`crate::sea::user::encrypt_pass`], so its alphabet changes the AES key. A
/// record created before this fix stored a url-safe proof and only the *salt*,
/// which is why [`crate::sea::user::User::auth`] retries the legacy encoding
/// rather than recomputing with the new one only.
pub async fn work(data: &[u8], salt: Option<&[u8]>, opts: WorkOptions) -> Result<String, SeaError> {
    let raw = work_bytes(data, salt, opts).await?;
    Ok(BASE64_STANDARD.encode(&raw))
}

/// The pre-2026-11-28 encoding of [`work`]'s output (url-safe, unpadded).
///
/// Kept only so existing passphrase-protected records keep opening; see
/// [`crate::sea::user::User::auth`].
pub(crate) fn encode_proof_legacy(raw: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_work_pbkdf2_default() {
        let result = work(b"password", None, WorkOptions::default())
            .await
            .unwrap();
        assert!(!result.is_empty());
        // 512 bits = 64 bytes -> 88 chars STANDARD padded base64, matching
        // gun's `Buffer.from(result,'binary').toString('base64')`. Measured
        // 2026-11-28 against gun v0.2020.1241: 88 chars, ends `==`.
        assert_eq!(result.len(), 88);
        assert!(
            result.ends_with("=="),
            "gun's work output is padded: {result}"
        );
        assert!(
            !result.contains('-') && !result.contains('_'),
            "url-safe alphabet would not match gun: {result}"
        );
    }

    #[tokio::test]
    async fn test_work_sha256_mode() {
        let opts = WorkOptions {
            name: Some("SHA-256".to_string()),
            ..Default::default()
        };
        let result = work(b"data", None, opts).await.unwrap();
        // SHA-256 = 32 bytes -> 44 chars STANDARD padded base64.
        assert_eq!(result.len(), 44);
        assert!(result.ends_with('='), "padded: {result}");
    }

    #[tokio::test]
    async fn test_work_sha256_deterministic() {
        let opts = WorkOptions {
            name: Some("sha".to_string()),
            ..Default::default()
        };
        let a = work(b"same input", None, opts.clone()).await.unwrap();
        let b = work(b"same input", None, opts).await.unwrap();
        assert_eq!(a, b, "SHA-256 should be deterministic for same input");
    }

    #[tokio::test]
    async fn test_work_pbkdf2_different_salt_different_output() {
        let opts = WorkOptions::default();
        let a = work(b"password", Some(b"salt_a"), opts.clone())
            .await
            .unwrap();
        let b = work(b"password", Some(b"salt_b"), opts).await.unwrap();
        assert_ne!(a, b, "different salts should produce different outputs");
    }

    #[tokio::test]
    async fn test_work_pbkdf2_same_salt_same_output() {
        let opts = WorkOptions::default();
        let a = work(b"password", Some(b"same_salt"), opts.clone())
            .await
            .unwrap();
        let b = work(b"password", Some(b"same_salt"), opts).await.unwrap();
        assert_eq!(a, b, "same salt should produce same output");
    }

    #[tokio::test]
    async fn test_work_custom_iterations() {
        let opts = WorkOptions {
            iterations: Some(100),
            ..Default::default()
        };
        let result = work(b"password", Some(b"salt"), opts).await.unwrap();
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_work_empty_data() {
        let result = work(b"", Some(b"salt"), WorkOptions::default())
            .await
            .unwrap();
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_work_sha256_known_value() {
        // SHA-256 of empty string = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let opts = WorkOptions {
            name: Some("sha".to_string()),
            ..Default::default()
        };
        let result = work(b"", None, opts).await.unwrap();
        // STANDARD padded base64 of SHA-256(""), which is gun's encoding.
        // This vector is deliberately chosen because it is the case where the
        // two alphabets differ most visibly: the url-safe form is
        // "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" (unpadded, `-`/`_`),
        // while this one contains `+` and `/` and ends `=`. Pinning the
        // standard form here is what makes a regression to url-safe a named
        // failure rather than a silent interop break.
        let expected = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert_eq!(result, expected);
        // And the legacy encoding is still produced by the retained helper.
        assert_eq!(
            encode_proof_legacy(&hex_to_bytes(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )),
            "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
            "legacy url-safe form must stay available for old records"
        );
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }
}
