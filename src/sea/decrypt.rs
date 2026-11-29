#![allow(deprecated)]
//! AES-GCM decryption — reverse of [`crate::sea::encrypt`].
//!
//! # Leniency is the point
//!
//! Every base64 field is decoded via [`crate::sea::b64::decode_lenient`], so an
//! envelope in either alphabet — standard padded (what Gun writes, and what
//! this crate now writes) or URL-safe unpadded (what this crate used to write)
//! — opens. Nothing BEAM has already stored becomes unrecoverable.
//!
//! # Two KDFs, tried in order
//!
//! `s` is a 9-byte salt. Gun's KDF is `SHA-256(key + latin1(salt))`; this crate
//! used to compute `SHA-256(key + from_utf8_lossy(salt))`. Those differ on any
//! salt with a byte at or above `0x80`, which random 9-byte salts almost always
//! have. Decryption therefore tries the Gun-correct key first and falls back to
//! the legacy key. **This cannot mis-decrypt**: AES-GCM authenticates, so a
//! wrong key is a hard failure, never plausible garbage.

use super::b64::decode_lenient;
use super::encrypt::{aes_gcm_decrypt, derive_aes_key_legacy, derive_aes_key_sync};
use super::{KeyPair, SeaError};
use serde_json::Value;

/// Decrypt data using AES-256-GCM.
///
/// Parses `{ct, iv, s}` — ciphertext, nonce and salt — in either base64
/// alphabet. Shared decrypt: `their_epub = Some`. Self decrypt: `their_epub = None`.
pub async fn decrypt(
    encrypted: &Value,
    pair: &KeyPair,
    their_epub: Option<&str>,
) -> Result<Value, SeaError> {
    // Extract fields
    let ct = encrypted
        .get("ct")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SeaError::Decryption("missing ct".to_string()))?;

    let iv = encrypted
        .get("iv")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SeaError::Decryption("missing iv".to_string()))?;

    let s = encrypted
        .get("s")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SeaError::Decryption("missing s".to_string()))?;

    // Decode from base64 — standard padded or URL-safe unpadded.
    let ciphertext =
        decode_lenient(ct).map_err(|_| SeaError::Decryption("invalid ct base64".to_string()))?;
    let nonce_bytes =
        decode_lenient(iv).map_err(|_| SeaError::Decryption("invalid iv base64".to_string()))?;
    let salt_bytes =
        decode_lenient(s).map_err(|_| SeaError::Decryption("invalid s base64".to_string()))?;

    // Clone data for spawn_blocking closure
    let pair = pair.clone();
    let their_epub = their_epub.map(|s| s.to_string());

    // Run SHA-256 KDF + AES-GCM in spawn_blocking
    let plaintext = tokio::task::spawn_blocking(move || {
        // The secret string feeding the KDF: ECDH shared secret for shared
        // encryption, `epriv` for self encryption. Identical on both sides.
        let secret = if let Some(ref their_pub) = their_epub {
            super::secret::secret_sync(their_pub, &pair)?
        } else {
            pair.epriv_key
                .clone()
                .ok_or_else(|| SeaError::Decryption("missing epriv key".to_string()))?
        };

        // Gun-correct KDF first; legacy lossy KDF as a fallback for records
        // written before the correction. A bad guess fails the AEAD tag.
        let gun_key = derive_aes_key_sync(&secret, &salt_bytes)?;
        match aes_gcm_decrypt(&gun_key, &nonce_bytes, &ciphertext) {
            Ok(pt) => Ok::<Vec<u8>, SeaError>(pt),
            Err(primary_err) => {
                let legacy_key = derive_aes_key_legacy(&secret, &salt_bytes)?;
                aes_gcm_decrypt(&legacy_key, &nonce_bytes, &ciphertext).map_err(|_| primary_err)
            }
        }
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?;

    let plaintext = plaintext?;

    // Parse JSON
    let plaintext_str = String::from_utf8(plaintext)
        .map_err(|_| SeaError::Decryption("invalid UTF-8 in plaintext".to_string()))?;

    serde_json::from_str(&plaintext_str)
        .map_err(|e| SeaError::Decryption(format!("invalid JSON in plaintext: {}", e)))
}

/// Decrypt data using a raw symmetric key (AES-256-GCM, no ECDH/PBKDF2).
///
/// # Requirements
/// * `key` must be exactly 32 bytes (AES-256 key size)
/// * `encrypted` must be in `{ct, iv}` format (no `s` field, as no PBKDF2 was used)
///
/// Accepts either base64 alphabet, so values written before the alphabet change
/// still open.
pub async fn decrypt_symmetric(encrypted: &Value, key: &[u8]) -> Result<Value, SeaError> {
    if key.len() != 32 {
        return Err(SeaError::Decryption(format!(
            "decrypt_symmetric: key must be 32 bytes, got {}",
            key.len()
        )));
    }

    let ct = encrypted
        .get("ct")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SeaError::Decryption("missing ct".to_string()))?;

    let iv = encrypted
        .get("iv")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SeaError::Decryption("missing iv".to_string()))?;

    let ciphertext =
        decode_lenient(ct).map_err(|_| SeaError::Decryption("invalid ct base64".to_string()))?;
    let nonce_bytes =
        decode_lenient(iv).map_err(|_| SeaError::Decryption("invalid iv base64".to_string()))?;

    let key_owned = key.to_vec();

    let plaintext =
        tokio::task::spawn_blocking(move || aes_gcm_decrypt(&key_owned, &nonce_bytes, &ciphertext))
            .await
            .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?;

    let plaintext = plaintext?;

    let plaintext_str = String::from_utf8(plaintext)
        .map_err(|_| SeaError::Decryption("invalid UTF-8 in plaintext".to_string()))?;

    serde_json::from_str(&plaintext_str)
        .map_err(|e| SeaError::Decryption(format!("invalid JSON in plaintext: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::b64::B64_STANDARD_LENIENT;
    use crate::sea::generate_pair;
    use base64::prelude::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_decrypt_self_encrypted() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"secret": "data"});
        let encrypted = super::super::encrypt::encrypt(&data, &pair, None)
            .await
            .unwrap();
        let decrypted = decrypt(&encrypted, &pair, None).await.unwrap();
        assert_eq!(decrypted, data);
    }

    #[tokio::test]
    async fn test_decrypt_wrong_key_fails() {
        let alice = generate_pair().await.unwrap();
        let bob = generate_pair().await.unwrap();
        let data = json!("secret");
        let encrypted = super::super::encrypt::encrypt(&data, &alice, None)
            .await
            .unwrap();
        assert!(decrypt(&encrypted, &bob, None).await.is_err());
    }

    #[tokio::test]
    async fn test_decrypt_missing_field_fails() {
        let pair = generate_pair().await.unwrap();
        let bad_data = json!({"ct": "abc"}); // missing iv and s
        assert!(decrypt(&bad_data, &pair, None).await.is_err());
    }

    #[tokio::test]
    async fn test_decrypt_symmetric_bad_key_length() {
        let key = [0u8; 16]; // too short
        let encrypted = json!({"ct": "abc", "iv": "def"});
        assert!(decrypt_symmetric(&encrypted, &key).await.is_err());
    }

    /// ⭐ REGRESSION — ciphertext BEAM wrote before the alphabet change.
    ///
    /// The bytes below were produced by a scratch harness that reproduced the
    /// OLD algorithm exactly: URL-safe unpadded base64, the lossy-UTF-8 KDF, and
    /// a salt deliberately containing `0x80` and `0xff` so the legacy KDF and
    /// Gun's Latin-1 KDF give different keys. If the lenient decoder or the KDF
    /// fallback regresses, this stops opening.
    #[tokio::test]
    async fn test_legacy_url_safe_lossy_ciphertext_still_decrypts() {
        let pair = KeyPair {
            pub_key: "Bao1SBDpRZljnW-6sYHQTUTSL0dJCURxu4MYcNJTGU8.Up8fouyszw_-Hk2Dbnbpi_Eb1xcj7u2fZKadvz_Symk".to_string(),
            priv_key: String::new(),
            epub_key: Some("Bao1SBDpRZljnW-6sYHQTUTSL0dJCURxu4MYcNJTGU8.Up8fouyszw_-Hk2Dbnbpi_Eb1xcj7u2fZKadvz_Symk".to_string()),
            epriv_key: Some("-1nvKDFmOCtuoD6kcQLVQCzF4oLypVjP_EHmGB4cDyE".to_string()),
        };
        let legacy = json!({
            "ct": "ulADd5-mDYjKPVTKVtlBC3_03bRD8PBCYWGXhLGGXMpeDMqvIbdQO8MVfSI6TLMgxxrpyflZtls",
            "iv": "AQIDBAUGBwgJCgsM",
            "s": "gP8AQUJDREVG"
        });
        let expected = json!({"beam": "legacy", "n": 7, "list": ["a", "b"]});
        let decrypted = decrypt(&legacy, &pair, None)
            .await
            .expect("legacy URL-safe + lossy-KDF ciphertext must still decrypt");
        assert_eq!(decrypted, expected);
    }

    /// A 15-byte nonce is what Gun emits. It must decrypt, not panic.
    #[tokio::test]
    async fn test_decrypts_fifteen_byte_nonce() {
        let pair = generate_pair().await.unwrap();
        let epriv = pair.epriv_key.clone().unwrap();
        let msg = br#"{"gun":"15-byte iv"}"#;
        let salt = [7u8; 9];
        let nonce = [3u8; 15]; // what shim.random(15) produces, at the length Gun uses

        let key = derive_aes_key_sync(&epriv, &salt).unwrap();
        let ct = super::super::encrypt::aes_gcm_encrypt(&key, &nonce, msg).unwrap();

        let env = json!({
            "ct": BASE64_STANDARD.encode(&ct),
            "iv": BASE64_STANDARD.encode(nonce),
            "s": BASE64_STANDARD.encode(salt),
        });
        let decrypted = decrypt(&env, &pair, None)
            .await
            .expect("a 15-byte nonce must decrypt");
        assert_eq!(decrypted, json!({"gun": "15-byte iv"}));
    }

    /// An unsupported nonce length is a named error, never a panic.
    #[tokio::test]
    async fn test_unsupported_nonce_length_is_an_error_not_a_panic() {
        let pair = generate_pair().await.unwrap();
        let env = json!({
            "ct": BASE64_STANDARD.encode([0u8; 32]),
            "iv": BASE64_STANDARD.encode([0u8; 17]),
            "s": BASE64_STANDARD.encode([0u8; 9]),
        });
        let err = decrypt(&env, &pair, None).await.unwrap_err();
        assert!(
            format!("{err}").contains("unsupported AES-GCM nonce length"),
            "expected a named error, got {err}"
        );
    }

    /// Adversarial: a truncated `ct` must fail authentication, not decode short.
    #[tokio::test]
    async fn test_truncated_ciphertext_rejected() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"payload": "some longer plaintext so ct has body"});
        let enc = super::super::encrypt::encrypt(&data, &pair, None)
            .await
            .unwrap();
        let ct = enc["ct"].as_str().unwrap();
        let raw = decode_lenient(ct).unwrap();
        // Drop the trailing authentication tag bytes.
        let truncated = &raw[..raw.len() - 8];
        let mut tampered = enc.clone();
        tampered["ct"] = json!(B64_STANDARD_LENIENT.encode(truncated));
        assert!(
            decrypt(&tampered, &pair, None).await.is_err(),
            "a truncated ciphertext must be rejected by the AEAD"
        );
    }

    /// Adversarial: over-long `iv` (one extra byte) must be rejected.
    #[tokio::test]
    async fn test_overlong_iv_rejected() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"x": 1});
        let enc = super::super::encrypt::encrypt(&data, &pair, None)
            .await
            .unwrap();
        let iv = decode_lenient(enc["iv"].as_str().unwrap()).unwrap();
        let mut longer = iv.clone();
        longer.push(0);
        let mut tampered = enc.clone();
        tampered["iv"] = json!(BASE64_STANDARD.encode(&longer));
        assert!(
            decrypt(&tampered, &pair, None).await.is_err(),
            "an over-long iv must be rejected"
        );
    }

    /// Adversarial: a mutated salt changes the key and must fail the AEAD.
    #[tokio::test]
    async fn test_mutated_salt_rejected() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"x": 1});
        let enc = super::super::encrypt::encrypt(&data, &pair, None)
            .await
            .unwrap();
        let salt = decode_lenient(enc["s"].as_str().unwrap()).unwrap();
        let mut other = salt.clone();
        other[0] ^= 0xFF;
        let mut tampered = enc.clone();
        tampered["s"] = json!(BASE64_STANDARD.encode(&other));
        assert!(
            decrypt(&tampered, &pair, None).await.is_err(),
            "a mutated salt must produce a different key and fail authentication"
        );
    }
}
