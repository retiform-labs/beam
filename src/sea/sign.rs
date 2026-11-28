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
    let data = data.clone();
    let priv_key = pair.priv_key.clone();

    tokio::task::spawn_blocking(move || {
        // Serialize data to JSON string
        let message = serde_json::to_string(&data)
            .map_err(|e| SeaError::Crypto(format!("serialization error: {}", e)))?;

        // Decode private key from base64
        let priv_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(&priv_key)
            .map_err(|_| SeaError::InvalidKey)?;

        if priv_bytes.len() != 32 {
            return Err(SeaError::InvalidKey);
        }

        let priv_array: [u8; 32] = priv_bytes.try_into().map_err(|_| SeaError::InvalidKey)?;

        // Create signing key from private key bytes
        let signing_key = SigningKey::from_bytes(&priv_array.into())
            .map_err(|e| SeaError::Crypto(format!("invalid private key: {}", e)))?;

        // Gun.js double-hashes: SHA256(SHA256(message)). `p256`'s Signer is
        // ES256 and hashes internally, so we pre-hash and sign the digest —
        // a single `sign(message.as_bytes())` would only hash once and no
        // Gun.js peer could verify it.
        let digest = Sha256::digest(message.as_bytes());
        let signature: Signature = signing_key.sign(&digest);
        let sig_bytes = signature.to_bytes();

        // Encode the signature in STANDARD padded base64 (r||s, 64 bytes).
        //
        // `gun/sea/sign.js` emits it with
        // `shim.Buffer.from(sig, 'binary').toString(opt.encode || 'base64')`
        // — Node's `'base64'`, i.e. the standard alphabet, `+` `/`, `=`
        // padding. `gun/sea/verify.js` reads it back the same way
        // (`shim.Buffer.from(json.s, opt.encode || 'base64')`), so anything
        // else is undecodable by a Gun.js peer.
        //
        // The PUBLIC KEY is a different case and stays base64url-no-pad:
        // `gun/sea/pair.js` builds `key.pub` as `x + '.' + y` from a **JWK**
        // export, and JWK coordinates are base64url. Two encodings, two
        // reasons — do not "unify" them.
        let sig_b64 = BASE64_STANDARD.encode(&sig_bytes[..]);

        // Return in Gun.js format: {m: message, s: signature}
        Ok(serde_json::json!({
            "m": message,
            "s": sig_b64
        }))
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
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
