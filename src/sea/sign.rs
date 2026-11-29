//! Digital signatures — Gun.js `sea/sign.js` equivalent.
//!
//! Signs JSON data using ECDSA P-256, returning the Gun.js wire format
//! `{"m": message, "s": signature}` where:
//!
//! - `m` is the JSON-serialized message
//! - `s` is the **standard padded base64** encoded 64-byte signature (r || s)
//!
//! # Double hashing — load-bearing for wire compatibility
//!
//! Gun.js signs `SHA256(SHA256(json))`, **not** `SHA256(json)`. In
//! `gun/sea/sign.js` the message is hashed once (`sha(json)`) and that digest
//! is then handed to WebCrypto's
//! `sign({name:'ECDSA', hash:{name:'SHA-256'}}, key, digest)`, which hashes it
//! a second time before signing. `gun/sea/verify.js` mirrors it exactly
//! (`sha(json.m)`, then the same WebCrypto call).
//!
//! `p256`'s `Signer`/`Verifier` implement ES256 and hash internally, so passing
//! raw message bytes here yields a *single* hash: no Gun.js peer can verify our
//! output, and we cannot verify theirs. We therefore pre-hash and hand the
//! digest to `sign()`, producing `SHA256(SHA256(message))` — exactly the shape
//! [`crate::message`]'s `verify_sig` already uses for the legacy `{":","~"}`
//! wire format.
//!
//! # Signature encoding — load-bearing for wire compatibility
//!
//! Gun.js emits signatures as **standard padded base64** and the public key as
//! **base64url-no-pad**. `gun/sea/sign.js` does
//! `Buffer.from(sig, 'binary').toString(opt.encode || 'base64')`, and
//! `gun/sea/pair.js` builds `key.pub` from a JWK export whose `x`/`y` coordinates
//! are base64url. We mirror each separately; see the inline comment at the
//! encode site.
//!
//! # Blocking
//!
//! Signing is CPU-intensive and runs via [`tokio::task::spawn_blocking`]
//! so the async executor is not blocked.
//!
//! # Example
//!
//! ```no_run
//! use beam::sea::{generate_pair, sign};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() {
//! let pair = generate_pair().await.unwrap();
//! let data = serde_json::json!({"hello": "world"});
//! let signed = sign(&data, &pair).await.unwrap();
//! assert!(signed.get("m").is_some());
//! assert!(signed.get("s").is_some());
//! # }
//! ```

use super::{KeyPair, SeaError};
use base64::prelude::*;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::convert::TryInto;

/// Sign JSON data with a key pair's private key.
///
/// The data is JSON-serialized, then signed using ECDSA P-256 with
/// SHA-256. The signature is returned in Gun.js format:
/// `{"m": message, "s": base64_signature}`.
///
/// # Arguments
///
/// * `data` — JSON value to sign (will be cloned and serialized)
/// * `pair` — Key pair containing the private key
///
/// # Errors
///
/// - [`SeaError::InvalidKey`] — private key is not 32 bytes or malformed
/// - [`SeaError::Crypto`] — serialization or signing error
pub async fn sign(data: &Value, pair: &KeyPair) -> Result<Value, SeaError> {
    let message = serde_json::to_string(data)
        .map_err(|e| SeaError::Crypto(format!("serialization error: {}", e)))?;
    let sig_b64 = sign_bytes(message.as_bytes(), pair).await?;
    Ok(serde_json::json!({
        "m": message,
        "s": sig_b64
    }))
}

/// Sign ALREADY-SERIALISED bytes, returning gun's standard padded base64
/// signature over the double hash `SHA256(SHA256(message))`.
///
/// This is the shared core of [`sign`] and of any caller that must sign a byte
/// string it rendered itself. [`crate::sea::sign_value_at`] is the one such
/// caller today: it builds the located preimage `{#: soul, .: key, :: payload,
/// `>: state}` by hand so the `>` segment can carry gun's ECMA-262 number form.
/// serde renders an integral `f64` as `1764331200000.0`; gun renders the same
/// JS number as `1764331200000`. Different bytes, different digest -- which is
/// why a real gun peer refused every integral-state write.
///
/// Signing bytes directly is deliberate. The alternative -- building a
/// `serde_json::Value` whose `>` is a `RawValue` -- re-introduces a dependency
/// on serde's key ordering and on a serde feature flag for no gain, and it
/// still cannot express a number spelling serde will not produce.
///
/// The double-hash and encoding rules are explained in the module header; they
/// live in exactly one place, [`sign_message_b64`].
///
/// # Errors
///
/// - [`SeaError::InvalidKey`] -- private key is not 32 bytes or malformed
/// - [`SeaError::Crypto`] -- invalid private key, or the blocking task failed
pub async fn sign_bytes(message: &[u8], pair: &KeyPair) -> Result<String, SeaError> {
    let message = message.to_vec();
    let priv_key = pair.priv_key.clone();
    tokio::task::spawn_blocking(move || sign_message_b64(&message, &priv_key))
        .await
        .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
}

/// Synchronous core: pre-hash, sign with ES256, encode as standard base64.
///
/// Split out so [`sign_bytes`] runs entirely inside `spawn_blocking`, and so
/// the hashing and encoding rules exist in one place rather than being copied
/// into every caller.
fn sign_message_b64(message: &[u8], priv_key: &str) -> Result<String, SeaError> {
    let priv_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(priv_key)
        .map_err(|_| SeaError::InvalidKey)?;

    if priv_bytes.len() != 32 {
        return Err(SeaError::InvalidKey);
    }

    let priv_array: [u8; 32] = priv_bytes.try_into().map_err(|_| SeaError::InvalidKey)?;

    let signing_key = SigningKey::from_bytes(&priv_array.into())
        .map_err(|e| SeaError::Crypto(format!("invalid private key: {}", e)))?;

    // Gun.js double-hashes: SHA256(SHA256(message)). `p256`'s Signer is ES256
    // and hashes internally, so we pre-hash and sign the digest -- a single
    // `sign(message)` would hash once and no gun peer could verify it.
    let digest = Sha256::digest(message);
    let signature: Signature = signing_key.sign(&digest);

    // Standard padded base64 (r||s, 64 bytes) -- gun's `'base64'` alphabet.
    // The PUBLIC KEY is a different case and stays base64url-no-pad; see the
    // module header. Do not "unify" them.
    Ok(BASE64_STANDARD.encode(&signature.to_bytes()[..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::{generate_pair, verify_sync};
    use serde_json::json;

    #[tokio::test]
    async fn test_sign_basic() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"hello": "world"});
        let signed = sign(&data, &pair).await.unwrap();

        assert!(
            signed.get("m").is_some(),
            "signed output should have 'm' field"
        );
        assert!(
            signed.get("s").is_some(),
            "signed output should have 's' field"
        );
    }

    #[tokio::test]
    async fn test_sign_verify_roundtrip() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"message": "test", "count": 42});
        let signed = sign(&data, &pair).await.unwrap();

        // Verify against the pub key
        let verified = verify_sync(&signed, &pair.pub_key).unwrap();
        assert_eq!(verified, data);
    }

    #[tokio::test]
    async fn test_sign_empty_object() {
        let pair = generate_pair().await.unwrap();
        let data = json!({});
        let signed = sign(&data, &pair).await.unwrap();
        let verified = verify_sync(&signed, &pair.pub_key).unwrap();
        assert_eq!(verified, data);
    }

    #[tokio::test]
    async fn test_sign_wrong_key_fails_verification() {
        let pair_a = generate_pair().await.unwrap();
        let pair_b = generate_pair().await.unwrap();
        let data = json!({"secret": "data"});
        let signed = sign(&data, &pair_a).await.unwrap();

        // Verify with wrong pub key should fail
        assert!(verify_sync(&signed, &pair_b.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_sign_invalid_priv_key() {
        let pair = generate_pair().await.unwrap();
        let mut bad_pair = pair.clone();
        bad_pair.priv_key = "invalid_base64".to_string();
        let data = json!({"test": 1});
        assert!(sign(&data, &bad_pair).await.is_err());
    }

    #[tokio::test]
    async fn test_sign_wrong_length_priv_key() {
        let pair = generate_pair().await.unwrap();
        let mut bad_pair = pair.clone();
        // 16 bytes instead of 32
        bad_pair.priv_key = BASE64_URL_SAFE_NO_PAD.encode([0u8; 16]);
        let data = json!({"test": 1});
        assert!(sign(&data, &bad_pair).await.is_err());
    }
}
