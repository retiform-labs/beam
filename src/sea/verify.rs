//! Signature verification — Gun.js `sea/verify.js` equivalent.
//!
//! Verifies ECDSA P-256 signatures produced by [`crate::sea::sign::sign`] or
//! by Gun.js itself. The signed data is in Gun.js format
//! `{"m": message, "s": signature}`.
//!
//! # Functions
//!
//! - [`verify_sync`] — verifies a `{"m": ..., "s": ...}` [`Value`] where `m` is
//!   a **string**. Convenient, but it re-serialises.
//! - [`verify_sync_raw`] — verifies over the **exact bytes** of `m`, which may
//!   be a JSON object (certificates) or a JSON string. **Use this for anything
//!   received from the wire**; see the tradeoff note below.
//! - [`verify_async`] — async wrapper via `spawn_blocking` (preferred in async code)
//!
//! # Double hashing — load-bearing for wire compatibility
//!
//! Gun.js signs `SHA256(SHA256(m))`, not `SHA256(m)`: `gun/sea/verify.js` does
//! `var hash = await sha(json.m)` and then hands that digest to WebCrypto's
//! `verify({name:'ECDSA', hash:{name:'SHA-256'}}, key, sig, hash)`, which hashes
//! it again. `p256`'s `Verifier` implements ES256 and hashes internally, so we
//! pre-hash with `Sha256` and hand it the digest — the same shape
//! [`crate::message`]'s `verify_sig` already uses for the legacy `{":","~"}`
//! format.
//!
//! # Why `verify_sync` cannot be exactly faithful
//!
//! An ECDSA signature covers **bytes**, and Gun's `m` is the literal JSON text
//! the signer produced. Once a caller has parsed the envelope into a
//! [`Value`], those bytes are gone: re-serialising a `serde_json::Map` emits a
//! different key order than Gun's insertion order (`serde_json` sorts
//! alphabetically without the `preserve_order` feature), so the signature no
//! longer covers the bytes we would verify. That is invisible for the shallow
//! `{c,w}` certificate shape — which happens to serialise identically — and
//! fails for `{c,e,r,w,rb,wb}`. **Callers holding wire data must use
//! [`verify_sync_raw`].** `verify_sync` is kept for callers that only ever see
//! values this crate produced itself.
//!
//! # Example
//!
//! ```no_run
//! use beam::sea::{generate_pair, sign, verify_sync};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() {
//! let pair = generate_pair().await.unwrap();
//! let data = serde_json::json!({"hello": "world"});
//! let signed = sign(&data, &pair).await.unwrap();
//! let verified = verify_sync(&signed, &pair.pub_key).unwrap();
//! assert_eq!(verified, data);
//! # }
//! ```

use super::SeaError;
use base64::prelude::*;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::convert::TryInto;

/// Decode a Gun.js signature, accepting both base64 alphabets.
///
/// Gun.js emits signatures as **standard padded base64** — `gun/sea/sign.js`
/// does `Buffer.from(sig, 'binary').toString(opt.encode || 'base64')` and
/// `gun/sea/verify.js` reads it back the same way. That alphabet uses `+`, `/`
/// and `=` padding.
///
/// BEAM historically emitted **base64url-no-pad** (`-`, `_`, no padding), and
/// signatures in that form are still on disk in user graph nodes and in
/// `~pub/grant/...` payloads. Rejecting them would strand every account and
/// every grant written before this change, so we accept both — standard first
/// (what a Gun peer sends), url-safe as the fallback.
///
/// # Why the length assertion is load-bearing
///
/// A permissive decoder that returns an empty or short buffer would let a
/// truncated signature through to `Signature::from_slice`, which fails anyway —
/// but a *zero-length* decode is not a signature at all, and silently treating
/// "could not decode" as "decoded to nothing" turns every malformed input into
/// a crypto error with a misleading message. We assert exactly 64 bytes
/// (`r || s` for P-256) and return [`SeaError::VerificationFailed`] otherwise.
fn decode_signature(s_b64: &str) -> Result<[u8; 64], SeaError> {
    // One decoder for the whole `sea` module -- `decode_lenient` tries the
    // standard alphabet then falls back to url-safe unpadded. Gun writes
    // signatures in the standard alphabet, but documents signed before that
    // was established used url-safe, and both must keep verifying.
    let bytes = super::b64::decode_lenient(s_b64).map_err(|_| SeaError::VerificationFailed)?;

    if bytes.len() != 64 {
        return Err(SeaError::VerificationFailed);
    }

    bytes.try_into().map_err(|_| SeaError::VerificationFailed)
}

/// Verify an ECDSA P-256 signature over **exactly** the given bytes.
///
/// This is the single primitive both public entry points funnel through. It
/// applies Gun.js's double hash: the covered bytes are hashed once with
/// `Sha256`, and that digest is handed to `p256`'s `Verifier`, which hashes it
/// again as part of ES256 — yielding `SHA256(SHA256(covered))`, exactly what
/// `gun/sea/verify.js` produces via `sha(json.m)` followed by WebCrypto's
/// `verify({hash:{name:'SHA-256'}}, ..., hash)`.
///
/// # Errors
///
/// - [`SeaError::InvalidKey`] — `pub_key` is not `"x.y"` base64url
/// - [`SeaError::VerificationFailed`] — `s_b64` is malformed or does not cover
///   `covered`
/// - [`SeaError::Crypto`] — `pub_key` decodes but is not a valid P-256 point
fn verify_bytes(covered: &[u8], s_b64: &str, pub_key: &str) -> Result<(), SeaError> {
    // Parse public key (format: x.y)
    let parts: Vec<&str> = pub_key.split('.').collect();
    if parts.len() != 2 {
        return Err(SeaError::InvalidKey);
    }

    let x = BASE64_URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| SeaError::InvalidKey)?;
    let y = BASE64_URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| SeaError::InvalidKey)?;

    // Reconstruct uncompressed public key (0x04 || x || y)
    let mut pub_bytes: Vec<u8> = Vec::with_capacity(65);
    pub_bytes.push(0x04);
    pub_bytes.extend_from_slice(&x);
    pub_bytes.extend_from_slice(&y);

    let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes)
        .map_err(|e| SeaError::Crypto(format!("invalid public key: {}", e)))?;

    // Decode signature (r||s, 64 bytes) — see `decode_signature` for why both
    // base64 alphabets are accepted and why the length is asserted there.
    let sig_array = decode_signature(s_b64)?;

    let signature = Signature::from_slice(&sig_array).map_err(|_| SeaError::VerificationFailed)?;

    // Double hash: we hash once, `p256` hashes the digest again (ES256).
    // Omitting the pre-hash would leave us verifying SHA256(m) where Gun.js
    // signed SHA256(SHA256(m)) — every real Gun signature would be rejected.
    let digest = Sha256::digest(covered);
    verifying_key
        .verify(&digest, &signature)
        .map_err(|_| SeaError::VerificationFailed)
}

/// Mirror Gun.js's `S.parse`: parse the text, and fall back to the raw string
/// when it is not JSON. Gun.js returns `t` unchanged when `shim.parse` throws,
/// so a signature over a non-JSON string yields that string rather than an
/// error.
fn parse_or_string(text: &str) -> Value {
    match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => Value::String(text.to_string()),
    }
}

/// Verify a Gun.js SEA envelope over the **exact bytes** of `m`.
///
/// This is the faithful verifier: an ECDSA signature covers bytes, and `m` on
/// the wire is the literal JSON text the signer produced. Hand it the text you
/// received and nothing else.
///
/// # Arguments
///
/// * `m_json` — the **literal text** of the envelope's `m`, which may be
///   * a JSON object — Gun's certificate shape (`{"c":...,"w":...}`), which
///     `SEA.certify` produces because `SEA.sign` sets `m` to the object itself
///     when the input is not a string; or
///   * a quoted JSON string — `"{\"hello\":\"world\"}"`, the plain-signature
///     shape.
/// * `s_b64` — signature, raw 64-byte `r || s`. Accepted in **standard padded
///   base64** (Gun.js's own encoding) or **base64url-no-pad** (what BEAM wrote
///   before the parity fix). See [`decode_signature`].
/// * `pub_key` — public key in `"x.y"` base64url format
///
/// # Returns
///
/// The verified payload, mirroring `gun/sea/verify.js`'s `S.parse(json.m)`:
/// - `m` as a quoted string → the *parsed* inner JSON, or the raw string when
///   the inner text is not JSON
/// - `m` as an object → that object
///
/// Note the asymmetry between the two shapes: for a string, the **signed bytes
/// are the string's content** (unquoted) because Gun.js's `sha()` uses a string
/// argument as-is; for anything else it stringifies first, so the signed bytes
/// are the object text exactly as transmitted.
///
/// # Errors
///
/// - [`SeaError::Crypto`] — `m_json` is neither a valid JSON value nor… (it is
///   always a valid JSON value if it parses; an unparseable `m_json` is a
///   protocol error, not a verification failure)
/// - [`SeaError::InvalidKey`] — `pub_key` is malformed
/// - [`SeaError::VerificationFailed`] — signature missing, malformed, or not
///   valid over these exact bytes
///
/// # Security
///
/// Constant-time verification via `p256`; not susceptible to timing attacks.
pub fn verify_sync_raw(m_json: &str, s_b64: &str, pub_key: &str) -> Result<Value, SeaError> {
    let parsed: Value = serde_json::from_str(m_json)
        .map_err(|e| SeaError::Crypto(format!("invalid JSON in m: {}", e)))?;

    match parsed {
        // Plain-signature shape: `m` is a JSON *string*, and Gun.js hashed that
        // string's content directly (its `sha()` does not re-quote a string).
        Value::String(inner) => {
            verify_bytes(inner.as_bytes(), s_b64, pub_key)?;
            Ok(parse_or_string(&inner))
        }
        // Certificate shape: `m` is an object on the wire, and the object's own
        // text is what was hashed. Verifying the received text is the whole
        // point — re-serialising would reorder keys and break the signature.
        other => {
            verify_bytes(m_json.as_bytes(), s_b64, pub_key)?;
            Ok(other)
        }
    }
}

/// Verify a signature from an already-parsed envelope `{"m": ..., "s": ...}`.
///
/// # Prefer [`verify_sync_raw`] for wire data
///
/// This function cannot always reproduce the signed bytes, because parsing
/// destroys them:
///
/// - `m` as a **string** — byte-exact. The signed bytes are the string's
///   content, which the parsed `Value` still holds verbatim. Fully faithful.
/// - `m` as an **object** — *best effort only*. `serde_json` has no
///   `preserve_order`, so re-serialising an object emits keys **alphabetically**
///   where Gun writes them in **insertion order** (`{c,e,r,w,rb,wb}`). For a
///   certificate whose only keys sort into the same order (`{c,w}`) the bytes
///   coincide and verification succeeds; for `{c,e,r,w,rb,wb}` they do not and
///   a genuine Gun certificate is **rejected**. Worse, the shallow case passes,
///   so this failure is easy to miss in testing.
///
/// Callers that received their envelope from a peer must hold the raw `m` text
/// and use [`verify_sync_raw`].
///
/// # Errors
///
/// As [`verify_sync_raw`], plus [`SeaError::VerificationFailed`] when `m` or `s`
/// is absent or `s` is not a string.
pub fn verify_sync(signed_data: &Value, pub_key: &str) -> Result<Value, SeaError> {
    let m = signed_data.get("m").ok_or(SeaError::VerificationFailed)?;
    let signature = signed_data
        .get("s")
        .and_then(|v| v.as_str())
        .ok_or(SeaError::VerificationFailed)?;

    match m {
        // Byte-exact path: delegate straight through.
        Value::String(inner) => {
            verify_bytes(inner.as_bytes(), signature, pub_key)?;
            Ok(parse_or_string(inner))
        }
        // Lossy path — see the doc comment above. We serialise once and accept
        // whatever byte order `serde_json` chooses.
        other => {
            let text = serde_json::to_string(other)
                .map_err(|e| SeaError::Crypto(format!("serialization error: {}", e)))?;
            verify_bytes(text.as_bytes(), signature, pub_key)?;
            Ok(other.clone())
        }
    }
}

/// Verify a signature asynchronously via `spawn_blocking`.
///
/// This is the preferred function for async contexts — it offloads the
/// CPU-intensive verification to a blocking thread pool.
///
/// See [`verify_sync`] for argument and error documentation.
pub async fn verify_async(signed_data: &Value, pub_key: &str) -> Result<Value, SeaError> {
    let data = signed_data.clone();
    let key = pub_key.to_string();
    tokio::task::spawn_blocking(move || verify_sync(&data, &key))
        .await
        .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::{KeyPair, generate_pair, sign};
    use p256::ecdsa::{SigningKey, signature::Signer};
    use serde_json::json;

    /// Independently sign arbitrary literal text the way Gun.js does, so the
    /// tests below do not lean on the very code under test to build their
    /// inputs. `gun/sea/sign.js` hashes the text once (`sha(json)`) and then
    /// WebCrypto hashes the digest again — replicated here by feeding `p256`
    /// the digest and letting its ES256 implementation hash the second time.
    fn gun_sign_text(text: &str, pair: &KeyPair) -> String {
        let priv_bytes = BASE64_URL_SAFE_NO_PAD.decode(&pair.priv_key).unwrap();
        let priv_array: [u8; 32] = priv_bytes.try_into().unwrap();
        let signing_key = SigningKey::from_bytes(&priv_array.into()).unwrap();
        let digest = Sha256::digest(text.as_bytes());
        let sig: Signature = signing_key.sign(&digest);
        BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }

    /// Same double-hash scheme, but encoded the way Gun.js actually emits it:
    /// **standard padded base64**. `gun/sea/sign.js` does
    /// `Buffer.from(sig,'binary').toString(opt.encode || 'base64')`.
    fn gun_sign_text_standard(text: &str, pair: &KeyPair) -> String {
        let priv_bytes = BASE64_URL_SAFE_NO_PAD.decode(&pair.priv_key).unwrap();
        let priv_array: [u8; 32] = priv_bytes.try_into().unwrap();
        let signing_key = SigningKey::from_bytes(&priv_array.into()).unwrap();
        let digest = Sha256::digest(text.as_bytes());
        let sig: Signature = signing_key.sign(&digest);
        BASE64_STANDARD.encode(sig.to_bytes())
    }

    #[tokio::test]
    async fn test_verify_sync_valid() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"hello": "world"});
        let signed = sign(&data, &pair).await.unwrap();
        let verified = verify_sync(&signed, &pair.pub_key).unwrap();
        assert_eq!(verified, data);
    }

    #[tokio::test]
    async fn test_verify_sync_wrong_key() {
        let pair_a = generate_pair().await.unwrap();
        let pair_b = generate_pair().await.unwrap();
        let data = json!({"secret": "data"});
        let signed = sign(&data, &pair_a).await.unwrap();
        assert!(verify_sync(&signed, &pair_b.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_verify_async_valid() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"async": true});
        let signed = sign(&data, &pair).await.unwrap();
        let verified = verify_async(&signed, &pair.pub_key).await.unwrap();
        assert_eq!(verified, data);
    }

    #[tokio::test]
    async fn test_verify_tampered_message() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"original": true});
        let mut signed = sign(&data, &pair).await.unwrap();
        // Tamper with the message — replace m with a different payload
        let tampered = serde_json::to_string(&json!({"tampered": true})).unwrap();
        signed["m"] = json!(tampered);
        assert!(verify_sync(&signed, &pair.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_verify_missing_m_field() {
        let pair = generate_pair().await.unwrap();
        let bad = json!({"s": "some_sig"});
        assert!(verify_sync(&bad, &pair.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_verify_missing_s_field() {
        let pair = generate_pair().await.unwrap();
        let bad = json!({"m": "some_msg"});
        assert!(verify_sync(&bad, &pair.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_verify_malformed_pub_key() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"test": 1});
        let signed = sign(&data, &pair).await.unwrap();
        // No dot in pub key
        assert!(verify_sync(&signed, "invalidkey").is_err());
    }

    #[tokio::test]
    async fn test_verify_short_signature() {
        let pair = generate_pair().await.unwrap();
        let signed = json!({
            "m": "{}",
            "s": "short"
        });
        assert!(verify_sync(&signed, &pair.pub_key).is_err());
    }

    // ── verify_sync_raw: the faithful, byte-exact verifier ────────────────

    /// Unit 2 — `m` as a JSON object verifies over its exact bytes.
    #[tokio::test]
    async fn verify_sync_raw_accepts_object_m() {
        let pair = generate_pair().await.unwrap();
        let m_text = r#"{"c":["certificant"],"w":"skills/"}"#;
        let s_b64 = gun_sign_text(m_text, &pair);

        let payload = verify_sync_raw(m_text, &s_b64, &pair.pub_key).unwrap();
        assert_eq!(payload["w"], json!("skills/"));
    }

    /// Unit 3 — `m` as a quoted JSON string verifies over the string content.
    #[tokio::test]
    async fn verify_sync_raw_accepts_quoted_string_m() {
        let pair = generate_pair().await.unwrap();
        let inner = r#"{"hello":"world"}"#;
        // JSON-encode the inner text to get the wire form of `m`.
        let m_text = serde_json::to_string(inner).unwrap();
        let s_b64 = gun_sign_text(inner, &pair);

        let payload = verify_sync_raw(&m_text, &s_b64, &pair.pub_key).unwrap();
        assert_eq!(payload, json!({"hello": "world"}));
    }

    /// Unit 4 — `verify_sync_raw` returns the parsed payload, and mirrors
    /// Gun.js's `S.parse` fallback for a non-JSON string payload.
    #[tokio::test]
    async fn verify_sync_raw_returns_parsed_payload() {
        let pair = generate_pair().await.unwrap();

        let obj_text = r#"{"a":1,"b":[2,3]}"#;
        let s_obj = gun_sign_text(obj_text, &pair);
        assert_eq!(
            verify_sync_raw(obj_text, &s_obj, &pair.pub_key).unwrap(),
            json!({"a": 1, "b": [2, 3]})
        );

        // A non-JSON string payload: Gun.js's S.parse returns the string as-is.
        let bare = "not json at all";
        let s_bare = gun_sign_text(bare, &pair);
        let m_text = serde_json::to_string(bare).unwrap();
        assert_eq!(
            verify_sync_raw(&m_text, &s_bare, &pair.pub_key).unwrap(),
            json!("not json at all"),
            "non-JSON string payloads must verify and round-trip as the string"
        );
    }

    /// Adversarial 5 — a SIGNED single-hash signature is REJECTED.
    ///
    /// This is the test that proves we did not quietly accept both regimes:
    /// a signature over `SHA256(m)` alone (what BEAM produced before the fix,
    /// and what `signing_key.sign(bytes)` yields) must not verify.
    #[tokio::test]
    async fn verify_sync_raw_rejects_single_hash_signature() {
        let pair = generate_pair().await.unwrap();
        let priv_bytes = BASE64_URL_SAFE_NO_PAD.decode(&pair.priv_key).unwrap();
        let priv_array: [u8; 32] = priv_bytes.try_into().unwrap();
        let signing_key = SigningKey::from_bytes(&priv_array.into()).unwrap();

        let text = r#"{"hello":"world"}"#;
        // SINGLE hash: hand p256 the raw bytes, it hashes once.
        let single: Signature = signing_key.sign(text.as_bytes());
        let s_b64 = BASE64_URL_SAFE_NO_PAD.encode(single.to_bytes());

        assert!(
            verify_sync_raw(text, &s_b64, &pair.pub_key).is_err(),
            "a single-hashed signature must be rejected — Gun.js double-hashes"
        );
    }

    /// Adversarial 6 — perturbing the key ORDER of `m` invalidates the
    /// signature, even though the parsed value is semantically identical.
    #[tokio::test]
    async fn verify_sync_raw_rejects_reordered_keys() {
        let pair = generate_pair().await.unwrap();
        let gun_order = r#"{"c":["cert"],"r":".*","w":"skills/"}"#;
        let s_b64 = gun_sign_text(gun_order, &pair);
        assert!(verify_sync_raw(gun_order, &s_b64, &pair.pub_key).is_ok());

        let reordered = r#"{"c":["cert"],"w":"skills/","r":".*"}"#;
        assert!(
            verify_sync_raw(reordered, &s_b64, &pair.pub_key).is_err(),
            "the signature covers bytes, not semantics — reordering must fail"
        );
    }

    /// Adversarial 7 — REGRESSION GUARD for the B3 defect: a certificate in
    /// Gun's insertion order `{c,e,r,w,rb,wb}` must not verify once re-encoded
    /// alphabetically `{c,e,r,rb,w,wb}`.
    ///
    /// This only bites because the certificate carries ≥2 of r/w/rb/wb — the
    /// shallow `{c,w}` shape sorts into the same order and would pass either
    /// way, hiding the bug.
    #[tokio::test]
    async fn verify_sync_raw_rejects_alphabetical_reserialisation() {
        let pair = generate_pair().await.unwrap();
        let gun_order =
            r#"{"c":["cert"],"e":1800000000000,"r":".*","w":"skills/","rb":".*","wb":".*"}"#;
        let s_b64 = gun_sign_text(gun_order, &pair);
        assert!(
            verify_sync_raw(gun_order, &s_b64, &pair.pub_key).is_ok(),
            "Gun's own insertion order must verify"
        );

        // Same object, alphabetically ordered — what serde_json emits.
        let alphabetical =
            r#"{"c":["cert"],"e":1800000000000,"r":".*","rb":".*","w":"skills/","wb":".*"}"#;
        assert_ne!(gun_order, alphabetical, "the two orders must differ");
        assert!(
            verify_sync_raw(alphabetical, &s_b64, &pair.pub_key).is_err(),
            "an alphabetically re-serialised certificate must NOT verify"
        );

        // And the shallow shape, which agrees under both orders, still passes —
        // documented here so nobody reads the test above as a general ban.
        let shallow = r#"{"c":["cert"],"w":"skills/"}"#;
        let s_shallow = gun_sign_text(shallow, &pair);
        assert!(verify_sync_raw(shallow, &s_shallow, &pair.pub_key).is_ok());
    }

    /// Adversarial 8a — wrong public key.
    #[tokio::test]
    async fn verify_sync_raw_rejects_wrong_key() {
        let a = generate_pair().await.unwrap();
        let b = generate_pair().await.unwrap();
        let text = r#"{"c":["x"],"w":".*"}"#;
        let s_b64 = gun_sign_text(text, &a);
        assert!(verify_sync_raw(text, &s_b64, &b.pub_key).is_err());
    }

    /// Adversarial 8b — malformed signature: bad base64, and right base64 of
    /// the wrong length.
    #[tokio::test]
    async fn verify_sync_raw_rejects_malformed_signature() {
        let pair = generate_pair().await.unwrap();
        let text = r#"{"c":["x"],"w":".*"}"#;

        assert!(verify_sync_raw(text, "!!!not base64!!!", &pair.pub_key).is_err());
        assert!(verify_sync_raw(text, "c2hvcnQ", &pair.pub_key).is_err());
        // 64 zero bytes: well-formed length, invalid r||s.
        assert!(
            verify_sync_raw(
                text,
                &BASE64_URL_SAFE_NO_PAD.encode([0u8; 64]),
                &pair.pub_key
            )
            .is_err()
        );
    }

    /// Adversarial 8c — absent `m` / `s` on the parsed-envelope entry point.
    #[tokio::test]
    async fn verify_sync_rejects_missing_fields() {
        let pair = generate_pair().await.unwrap();
        assert!(verify_sync(&json!({"s": "sig"}), &pair.pub_key).is_err());
        assert!(verify_sync(&json!({"m": "{}"}), &pair.pub_key).is_err());
        // `s` present but not a string.
        assert!(verify_sync(&json!({"m": "{}", "s": 5}), &pair.pub_key).is_err());
    }

    /// Adversarial 8d — an unparseable `m` text is a protocol error, not a
    /// silent pass.
    #[tokio::test]
    async fn verify_sync_raw_rejects_unparseable_m() {
        let pair = generate_pair().await.unwrap();
        assert!(verify_sync_raw("{not json", "c2hvcnQ", &pair.pub_key).is_err());
    }

    /// Regression 9 — NAMES THE DEFECT. A cert signed by `certify()` then
    /// verified through the byte-exact path round-trips, and the same cert
    /// verified through the parsed path is only trustworthy when the key order
    /// survives. Guards against a future refactor that reverts either half.
    #[tokio::test]
    async fn sea_sign_matches_gun_double_hash() {
        let authority = generate_pair().await.unwrap();
        let policies = json!({"w": "skills/", "r": ".*"});
        let cert =
            crate::sea::certify::certify(&authority, &["certificant".to_string()], Some(&policies))
                .await
                .unwrap();

        let m_text = cert["m"].as_str().expect("certify m is a string");
        let s_b64 = cert["s"].as_str().unwrap();

        // Produced by our own sign path; must verify byte-exactly.
        assert!(
            verify_sync_raw(m_text, s_b64, &authority.pub_key).is_ok(),
            "our own sign() output must verify through verify_sync_raw"
        );

        // And a signature we build independently over the same text must agree
        // with our verifier — the two implementations must be the same scheme.
        let independent = gun_sign_text(m_text, &authority);
        assert!(
            verify_sync_raw(m_text, &independent, &authority.pub_key).is_ok(),
            "an independent double-hash signature must verify identically"
        );

        // The single-hash variant must be rejected, proving the two regimes are
        // distinguishable and only one is accepted.
        let priv_bytes = BASE64_URL_SAFE_NO_PAD.decode(&authority.priv_key).unwrap();
        let priv_array: [u8; 32] = priv_bytes.try_into().unwrap();
        let signing_key = SigningKey::from_bytes(&priv_array.into()).unwrap();
        let single: Signature = signing_key.sign(m_text.as_bytes());
        let single_b64 = BASE64_URL_SAFE_NO_PAD.encode(single.to_bytes());
        assert!(verify_sync_raw(m_text, &single_b64, &authority.pub_key).is_err());
    }
    // ── B5: signature base64 alphabet (Gun.js parity) ─────────────────────

    /// The real Gun.js signature carried by this crate's own fixture
    /// (`message.rs` -> `valid_user_signed_data`). It contains `+`, `/` and `==`
    /// — the three things `BASE64_URL_SAFE_NO_PAD` rejects — so it is the
    /// single best proof that the decoder accepts a genuine Gun signature.
    const REAL_GUN_SIG: &str =
        "JW+tFHHVBaY+zm/uzUoGVlogvXXQIA3vFNT0f0uX6tnnPGrRevDWzEmnVYy+ChxS6AJi5THiPyOc2HorIIM5wg==";
    const REAL_GUN_PUB: &str =
        "BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8";

    /// Regression 10a — the REAL Gun signature string decodes under our
    /// decoder. This is the B5 defect named: before the fix,
    /// `BASE64_URL_SAFE_NO_PAD.decode(REAL_GUN_SIG)` errored, so no genuine
    /// Gun.js signature could ever verify.
    #[test]
    fn decode_signature_accepts_a_real_gun_signature() {
        assert!(
            REAL_GUN_SIG.contains('+') && REAL_GUN_SIG.contains('/') && REAL_GUN_SIG.contains("=="),
            "fixture must exercise the standard alphabet, else it proves nothing"
        );
        assert!(
            BASE64_URL_SAFE_NO_PAD.decode(REAL_GUN_SIG).is_err(),
            "the url-safe decoder must REJECT it — that is the defect being fixed"
        );
        let sig = decode_signature(REAL_GUN_SIG).expect("standard base64 must decode");
        assert_eq!(sig.len(), 64);
    }

    /// Regression 10b — the same real Gun signature verifies END TO END over
    /// the exact bytes of the object it covers.
    ///
    /// The signed text is reconstructed the way `message.rs::verify_sig` builds
    /// it for the legacy format: `{"#": soul, ".": child, ":": data, ">": ts}`.
    /// `serde_json` sorts keys alphabetically (`#` `.` `:` `>`), which is the
    /// insertion order that shape uses, so the bytes are reproducible.
    #[test]
    fn verify_bytes_accepts_a_real_gun_signature() {
        let node_soul = "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8";
        let profile_soul = "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile";
        // Exactly the object `message.rs::verify_sig` builds for the legacy
        // `{: , ~: }` wire format, for the `profile` child of the user node.
        let signed = json!({
            "#": node_soul,
            ".": "profile",
            ":": { "#": profile_soul },
            ">": 1653463165115u64
        });
        let covered = signed.to_string();

        verify_bytes(covered.as_bytes(), REAL_GUN_SIG, REAL_GUN_PUB)
            .expect("a genuine Gun.js signature must verify over its exact bytes");
    }

    /// Adversarial 10c — a truncated or over-long signature is REJECTED, never
    /// silently decoded to zero bytes.
    #[test]
    fn decode_signature_rejects_wrong_length() {
        let truncated = &REAL_GUN_SIG[..REAL_GUN_SIG.len() - 8];
        assert!(
            decode_signature(truncated).is_err(),
            "a truncated signature must be rejected"
        );

        assert!(decode_signature(&BASE64_STANDARD.encode([0xABu8; 65])).is_err());
        assert!(decode_signature(&BASE64_STANDARD.encode([0xABu8; 32])).is_err());
        assert!(decode_signature("").is_err());
        assert!(decode_signature("!!!not base64!!!").is_err());
    }

    /// Adversarial 10d — BACKWARD COMPAT: the same 64 bytes verify in either
    /// alphabet. Old BEAM data (url-safe) must keep working alongside Gun's
    /// (standard); neither may be privileged into a rejection of the other.
    #[tokio::test]
    async fn verify_sync_raw_accepts_both_signature_alphabets() {
        let pair = generate_pair().await.unwrap();
        let text = r#"{"c":["cert"],"w":"skills/"}"#;

        let standard = gun_sign_text_standard(text, &pair);
        let urlsafe = gun_sign_text(text, &pair);

        assert_eq!(
            BASE64_STANDARD.decode(&standard).unwrap(),
            BASE64_URL_SAFE_NO_PAD.decode(&urlsafe).unwrap(),
            "the two encodings must carry identical bytes"
        );
        assert_ne!(standard, urlsafe, "the two spellings must actually differ");

        assert!(
            verify_sync_raw(text, &standard, &pair.pub_key).is_ok(),
            "standard padded base64 (what Gun sends) must verify"
        );
        assert!(
            verify_sync_raw(text, &urlsafe, &pair.pub_key).is_ok(),
            "base64url-no-pad (what BEAM wrote before the fix) must still verify"
        );
    }

    /// Round-trip 10e — `sign` emits the STANDARD alphabet, not url-safe.
    #[tokio::test]
    async fn sign_emits_standard_base64_alphabet() {
        let pair = generate_pair().await.unwrap();
        let signed = sign(&json!({"hello": "world"}), &pair).await.unwrap();
        let s = signed["s"].as_str().expect("s is a string");

        assert!(
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='),
            "signature must use only the standard alphabet [A-Za-z0-9+/=], got {}",
            s
        );
        assert!(
            !s.contains('-') && !s.contains('_'),
            "signature must NOT contain url-safe characters, got {}",
            s
        );
        assert_eq!(
            s.len(),
            88,
            "64 bytes padded to a multiple of 4 is 88 chars"
        );
        assert!(s.ends_with("=="), "64 bytes always pads with ==, got {}", s);

        assert_eq!(
            verify_sync(&signed, &pair.pub_key).unwrap(),
            json!({"hello": "world"})
        );
    }
}
