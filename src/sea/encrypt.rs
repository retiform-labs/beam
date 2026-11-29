//! AES-GCM encryption — Gun.js `sea/encrypt.js` equivalent.
//!
//! Uses an ECDH-derived (or `epriv`-derived) secret, a SHA-256 KDF and
//! AES-256-GCM. The KDF matches `gun/sea/aeskey.js`: `SHA-256(key + salt)`.
//!
//! # Wire format
//!
//! Returns `{ct, iv, s}` — ciphertext, nonce and salt — each encoded as
//! **standard padded base64**, which is what `sea/encrypt.js` emits
//! (`Buffer.from(ct,'binary').toString('base64')` and `SeaArray.toString('base64')`,
//! the latter a plain `btoa`). See [`crate::sea::b64`] for why this crate no
//! longer emits URL-safe base64 and still accepts it.
//!
//! `iv` is 12 random bytes here. Gun generates **15** (`shim.random(15)` in
//! `sea/encrypt.js`) — AES-GCM accepts any nonce length, and 12 is the length
//! NIST recommends, so this is a deliberate difference rather than a defect:
//! measured against gun v0.2020.1241, a 12-byte nonce decrypts correctly on the
//! gun side. Decryption accepts 12, 15 or any other nonce length the peer sent
//! (see [`crate::sea::decrypt`]), because refusing a peer's valid envelope would
//! make the implementation the problem.
//!
//! `s` is a **9-byte salt**, not a signature. Gun names the field `s` in both
//! `SEA.encrypt`'s output and `SEA.sign`'s output, which makes the collision
//! easy to assume; the two are unrelated. It is base64-encoded like the others.

#![allow(deprecated)]

use super::b64::{decode_lenient, push_latin1_as_utf8};
use super::{KeyPair, SeaError};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::aes::cipher::consts::{U12, U15};
use aes_gcm::{Aes256Gcm, AesGcm};
use base64::prelude::*;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Encrypt with an already-derived 32-byte key.
///
/// Dispatches on the nonce length so an arbitrary-length nonce is a clean error
/// rather than a panic. `Aes256Gcm` is `AesGcm<Aes256, U12>`, so passing a
/// nonce of any other length to `Nonce::from_slice` would panic inside
/// `generic_array` — a peer-supplied 15-byte IV would take the process down.
/// The generic form is used for the non-12 case.
pub(crate) fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], msg: &[u8]) -> Result<Vec<u8>, SeaError> {
    match nonce.len() {
        12 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| SeaError::Encryption(format!("failed to create cipher: {}", e)))?
            .encrypt(aes_gcm::Nonce::<U12>::from_slice(nonce), msg)
            .map_err(|e| SeaError::Encryption(format!("encryption failed: {}", e))),
        15 => AesGcm::<Aes256, U15>::new_from_slice(key)
            .map_err(|e| SeaError::Encryption(format!("failed to create cipher: {}", e)))?
            .encrypt(aes_gcm::Nonce::<U15>::from_slice(nonce), msg)
            .map_err(|e| SeaError::Encryption(format!("encryption failed: {}", e))),
        n => Err(SeaError::Encryption(format!(
            "unsupported AES-GCM nonce length: {} (expected 12 or 15)",
            n
        ))),
    }
}

/// AES-GCM decrypt with an already-derived 32-byte key.
///
/// Mirror of [`aes_gcm_encrypt`]; see its note on the nonce-length dispatch.
pub(crate) fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, SeaError> {
    match nonce.len() {
        12 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| SeaError::Decryption(format!("failed to create cipher: {}", e)))?
            .decrypt(aes_gcm::Nonce::<U12>::from_slice(nonce), ciphertext)
            .map_err(|_| {
                SeaError::Decryption("decryption failed — tampered or wrong key".to_string())
            }),
        15 => AesGcm::<Aes256, U15>::new_from_slice(key)
            .map_err(|e| SeaError::Decryption(format!("failed to create cipher: {}", e)))?
            .decrypt(aes_gcm::Nonce::<U15>::from_slice(nonce), ciphertext)
            .map_err(|_| {
                SeaError::Decryption("decryption failed — tampered or wrong key".to_string())
            }),
        n => Err(SeaError::Decryption(format!(
            "unsupported AES-GCM nonce length: {} (expected 12 or 15)",
            n
        ))),
    }
}

/// Encrypt data using AES-256-GCM.
///
/// # Shared encryption (`their_epub = Some`)
/// ECDH shared secret → SHA-256(secret_string + latin1(salt)) → AES-256-GCM key
///
/// # Self encryption (`their_epub = None`)
/// `epriv` directly → SHA-256(epriv + latin1(salt)) → AES-256-GCM key
///
/// Returns `{ct, iv, s}` — ciphertext, nonce and salt — all **standard padded
/// base64**, matching `sea/encrypt.js`.
pub async fn encrypt(
    data: &Value,
    pair: &KeyPair,
    their_epub: Option<&str>,
) -> Result<Value, SeaError> {
    // Serialize data to string (IO-bound, safe in async)
    let msg = serde_json::to_string(data)
        .map_err(|e| SeaError::Encryption(format!("serialization error: {}", e)))?;

    // Random salt (9 bytes, matching Gun.js) and nonce (12 bytes for AES-GCM)
    let mut salt_bytes = [0u8; 9];
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut salt_bytes);
    rand::rng().fill_bytes(&mut nonce_bytes);

    // Clone data needed inside blocking closure
    let pair = pair.clone();
    let their_epub = their_epub.map(|s| s.to_string());
    let salt_owned = salt_bytes.to_vec();
    let nonce_owned = nonce_bytes.to_vec();

    // Run SHA-256 KDF + AES-GCM in spawn_blocking to avoid blocking the async executor
    let result = tokio::task::spawn_blocking(move || {
        // Derive AES key
        let aes_key = if let Some(ref their_pub) = their_epub {
            // Shared encryption: ECDH → SHA-256
            let shared_secret = super::secret::secret_sync(their_pub, &pair)?;
            derive_aes_key_sync(&shared_secret, &salt_owned)?
        } else {
            // Self encryption: epriv directly as SHA-256 input
            let epriv = pair
                .epriv_key
                .as_ref()
                .ok_or_else(|| SeaError::Encryption("missing epriv key".to_string()))?;
            derive_aes_key_sync(epriv, &salt_owned)?
        };

        let ciphertext = aes_gcm_encrypt(&aes_key, &nonce_owned, msg.as_bytes())?;

        // Encode everything as STANDARD PADDED base64 — what gun writes.
        Ok::<(String, String, String), SeaError>((
            BASE64_STANDARD.encode(&ciphertext),
            BASE64_STANDARD.encode(&nonce_owned),
            BASE64_STANDARD.encode(&salt_owned),
        ))
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?;

    let (ct_b64, iv_b64, s_b64) = result?;

    Ok(serde_json::json!({
        "ct": ct_b64,
        "iv": iv_b64,
        "s": s_b64
    }))
}

/// Derive the AES-256 key exactly as Gun does.
///
/// `gun/sea/aeskey.js`: `const combo = key + (salt).toString('utf8')`, then
/// `sha256(combo)`. `(salt).toString('utf8')` in Gun is
/// `SeaArray.prototype.toString('utf8')`, a `String.fromCharCode` over each
/// byte — **Latin-1**, not UTF-8 decoding. The JS string is then UTF-8 encoded
/// by `TextEncoder` inside `sha256.js`. [`push_latin1_as_utf8`] reproduces that
/// byte-for-byte.
///
/// This is the shared KDF used by [`encrypt`], [`crate::sea::decrypt::decrypt`]
/// and the passphrase helpers in [`crate::sea::user`].
pub(crate) fn derive_aes_key_sync(secret_b64: &str, salt: &[u8]) -> Result<Vec<u8>, SeaError> {
    let mut combo = Vec::with_capacity(secret_b64.len() + salt.len() * 2);
    combo.extend_from_slice(secret_b64.as_bytes());
    push_latin1_as_utf8(&mut combo, salt);
    Ok(Sha256::digest(&combo).to_vec())
}

/// The KDF BEAM used before the Latin-1 correction, retained for **decryption
/// only**.
///
/// The old code did `String::from_utf8_lossy(salt)` and hashed
/// `format!("{}{}", secret, salt_str)`. On a salt containing any byte at or
/// above `0x80` that is a different string from Gun's Latin-1 form, so a
/// different key — and since a random 9-byte salt contains at least one high
/// byte about 511 times out of 512, essentially every envelope BEAM wrote
/// before this change needs this derivation to open.
///
/// It is never used to *encrypt*. Decryption tries the Gun-correct KDF first
/// and falls back to this one when the AES-GCM tag rejects the result, so the
/// fallback cannot mis-decrypt: a wrong key fails authentication.
pub(crate) fn derive_aes_key_legacy(secret_b64: &str, salt: &[u8]) -> Result<Vec<u8>, SeaError> {
    let salt_str = String::from_utf8_lossy(salt);
    let combo = format!("{}{}", secret_b64, salt_str);
    Ok(Sha256::digest(combo.as_bytes()).to_vec())
}

/// Encrypt data using a raw symmetric key (AES-256-GCM, no ECDH/PBKDF2).
///
/// # Requirements
/// * `key` must be exactly 32 bytes (AES-256 key size)
///
/// # Returns
/// `{ct: ciphertext_b64, iv: nonce_b64}` — salt (`s`) is omitted because
/// PBKDF2 is not used. Both fields are **standard padded base64**, consistent
/// with the rest of the crate. There is no Gun counterpart for this function,
/// so the alphabet change is for consistency; the lenient decoder keeps
/// previously-written values readable.
pub async fn encrypt_symmetric(data: &Value, key: &[u8]) -> Result<Value, SeaError> {
    if key.len() != 32 {
        return Err(SeaError::Encryption(format!(
            "encrypt_symmetric: key must be 32 bytes, got {}",
            key.len()
        )));
    }

    let msg = serde_json::to_string(data)
        .map_err(|e| SeaError::Encryption(format!("serialization error: {}", e)))?;

    // Random nonce (12 bytes for AES-GCM)
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let key_owned = key.to_vec();
    let nonce_owned = nonce_bytes.to_vec();

    let result = tokio::task::spawn_blocking(move || {
        let ciphertext = aes_gcm_encrypt(&key_owned, &nonce_owned, msg.as_bytes())?;
        Ok::<(String, String), SeaError>((
            BASE64_STANDARD.encode(&ciphertext),
            BASE64_STANDARD.encode(&nonce_owned),
        ))
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?;

    let (ct_b64, iv_b64) = result?;

    Ok(serde_json::json!({
        "ct": ct_b64,
        "iv": iv_b64
    }))
}

/// Decode a base64 field that may arrive in either alphabet. Re-exported so
/// [`crate::sea::decrypt`] and [`crate::sea::user`] share one decoder.
pub(crate) fn decode_field(value: &str, field: &str) -> Result<Vec<u8>, SeaError> {
    decode_lenient(value).map_err(|_| SeaError::Decryption(format!("invalid {} base64", field)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::generate_pair;
    use serde_json::json;

    #[tokio::test]
    async fn test_encrypt_decrypt_roundtrip() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"message": "hello"});
        let encrypted = encrypt(&data, &pair, None).await.unwrap();
        let decrypted = super::super::decrypt::decrypt(&encrypted, &pair, None)
            .await
            .unwrap();
        assert_eq!(decrypted, data);
    }

    #[tokio::test]
    async fn test_encrypt_with_their_epub() {
        let alice = generate_pair().await.unwrap();
        let bob = generate_pair().await.unwrap();
        let data = json!("secret data");
        let encrypted = encrypt(&data, &alice, bob.epub_key.as_deref())
            .await
            .unwrap();
        let decrypted = super::super::decrypt::decrypt(&encrypted, &bob, alice.epub_key.as_deref())
            .await
            .unwrap();
        assert_eq!(decrypted, data);
    }

    #[tokio::test]
    async fn test_encrypt_emits_standard_padded_base64() {
        // The whole point of the fix: every field must be a well-formed
        // STANDARD base64 string. A URL-safe string containing `-` or `_`
        // would fail the strict standard test below.
        let pair = generate_pair().await.unwrap();
        let data = json!({"k": "v"});
        let encrypted = encrypt(&data, &pair, None).await.unwrap();
        for field in ["ct", "iv", "s"] {
            let v = encrypted[field].as_str().expect("field is a string");
            assert!(
                v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='),
                "{} = {:?} is not standard base64 (contains a URL-safe character)",
                field,
                v
            );
            assert!(!v.contains('-'), "{} contains '-' (URL-safe)", field);
            assert!(!v.contains('_'), "{} contains '_' (URL-safe)", field);
            // Decodes under the strict standard engine, padding included.
            BASE64_STANDARD.decode(v).unwrap_or_else(|e| {
                panic!("{} = {:?} fails strict standard decode: {}", field, v, e)
            });
        }
        // Salt is the documented 9 bytes.
        let s = BASE64_STANDARD
            .decode(encrypted["s"].as_str().unwrap())
            .unwrap();
        assert_eq!(s.len(), 9, "salt must be 9 bytes");
    }

    #[tokio::test]
    async fn test_encrypt_symmetric_roundtrip() {
        let key = [0x42u8; 32];
        let data = json!({"key": "value"});
        let encrypted = encrypt_symmetric(&data, &key).await.unwrap();
        let decrypted = super::super::decrypt::decrypt_symmetric(&encrypted, &key)
            .await
            .unwrap();
        assert_eq!(decrypted, data);
    }

    #[tokio::test]
    async fn test_encrypt_symmetric_wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];
        let data = json!("secret");
        let encrypted = encrypt_symmetric(&data, &key).await.unwrap();
        assert!(
            super::super::decrypt::decrypt_symmetric(&encrypted, &wrong_key)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_encrypt_symmetric_bad_key_length() {
        let key = [0u8; 16]; // too short
        let data = json!("test");
        assert!(encrypt_symmetric(&data, &key).await.is_err());
    }

    #[test]
    fn test_derive_aes_key_sync_deterministic() {
        let salt = b"salt123";
        let key1 = derive_aes_key_sync("secret", salt).unwrap();
        let key2 = derive_aes_key_sync("secret", salt).unwrap();
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 32); // SHA-256 = 32 bytes
    }

    #[test]
    fn test_derive_aes_key_sync_different_inputs() {
        let salt = b"salt";
        let key1 = derive_aes_key_sync("secret1", salt).unwrap();
        let key2 = derive_aes_key_sync("secret2", salt).unwrap();
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_derive_aes_key_sync_matches_measured_gun_vector() {
        // Measured against gun v0.2020.1241 (tests/wire-live copy):
        //   secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" (43 chars)
        //   salt   = 00 7f 80 ff 41 42 43 44 45
        //   gun SHA-256(secret + latin1(salt) as UTF-8) =
        //     859412bdd0e294ad8fe2a5987f9188e4597cfd18b5880421ca0218259d700103
        // The legacy lossy derivation for the same inputs yields
        //     8a32b17171673e556e508760348d1a3787cf36e1ff0abef7f87a5258f2335c19
        // so this vector separates the two KDFs rather than merely pinning one.
        let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let salt = [0x00u8, 0x7f, 0x80, 0xff, 0x41, 0x42, 0x43, 0x44, 0x45];
        let gun = derive_aes_key_sync(secret, &salt).unwrap();
        assert_eq!(
            gun,
            vec![
                0x85, 0x94, 0x12, 0xbd, 0xd0, 0xe2, 0x94, 0xad, 0x8f, 0xe2, 0xa5, 0x98, 0x7f, 0x91,
                0x88, 0xe4, 0x59, 0x7c, 0xfd, 0x18, 0xb5, 0x88, 0x04, 0x21, 0xca, 0x02, 0x18, 0x25,
                0x9d, 0x70, 0x01, 0x03,
            ],
            "gun-correct KDF no longer matches the measured vector"
        );
        let legacy = derive_aes_key_legacy(secret, &salt).unwrap();
        assert_eq!(
            legacy,
            vec![
                0x8a, 0x32, 0xb1, 0x71, 0x71, 0x67, 0x3e, 0x55, 0x6e, 0x50, 0x87, 0x60, 0x34, 0x8d,
                0x1a, 0x37, 0x87, 0xcf, 0x36, 0xe1, 0xff, 0x0a, 0xbe, 0xf7, 0xf8, 0x7a, 0x52, 0x58,
                0xf2, 0x33, 0x5c, 0x19,
            ],
            "LEGACY KDF drifts from the measured vector — old ciphertext would stop opening"
        );
        assert_ne!(
            gun, legacy,
            "fixture is inert: both KDFs agree on this input"
        );
    }

    #[test]
    fn test_aes_gcm_encrypt_rejects_unsupported_nonce() {
        // A 16-byte nonce must be a clean error, not a generic_array panic.
        let key = [0x11u8; 32];
        let err = aes_gcm_encrypt(&key, &[0u8; 16], b"x").unwrap_err();
        assert!(
            format!("{err}").contains("unsupported AES-GCM nonce length"),
            "expected a named error, got {err}"
        );
    }
}
