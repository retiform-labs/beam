//! SEA.certify — capability certificates for delegated authorization
//!
//! Based on Gun.js SEA.certify and SEA.verify.certify semantics.
//! An authority signs a JSON payload authorizing certificants to
//! perform actions under certain policies.
//!
//! Certificate format (pre-signing):
//! ```json
//! { "c": ["pubkey1", "pubkey2"],   // certificants
//!   "e": 1716460800000,            // expiry (optional, ms since epoch)
//!   "r": ".*",                     // read policy (optional)
//!   "w": ".*",                     // write policy (optional)
//!   "rb": "",                      // read block (optional)
//!   "wb": "" }                     // write block (optional)
//! ```
//!
//! Signed format: {m: payload_json, s: signature_b64}

use super::{KeyPair, SeaError};
use serde_json::Value as JsonValue;

/// Build and sign a capability certificate.
///
/// # Arguments
/// * `authority` — The keypair of the authority granting rights
/// * `certificants` — List of pubkeys being authorized (the "c" field)
/// * `policies` — Optional JsonValue with recognized keys: e, r, w, rb, wb
///
/// Returns a signed certificate in Gun.js format: `{m: ..., s: ...}`
pub async fn certify(
    authority: &KeyPair,
    certificants: &[String],
    policies: Option<&JsonValue>,
) -> Result<JsonValue, SeaError> {
    let mut cert = serde_json::json!({
        "c": certificants,
    });

    if let Some(pol) = policies {
        if let Some(obj) = pol.as_object() {
            for key in ["e", "r", "w", "rb", "wb"] {
                if let Some(v) = obj.get(key) {
                    cert[key] = v.clone();
                }
            }
        }
    }

    super::sign::sign(&cert, authority).await
}

/// Enforce a certificate's optional `e` (expiry) claim.
///
/// Shared by [`verify_certificate`] and [`verify_certificate_raw`] so the two
/// entry points cannot drift. An absent or non-numeric `e` means "no expiry";
/// a numeric `e` earlier than now is a verification failure.
fn check_expiry(payload: &JsonValue) -> Result<(), SeaError> {
    if let Some(expiry) = payload.get("e").and_then(|e| e.as_f64()) {
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as f64;
        if expiry < now {
            return Err(SeaError::VerificationFailed);
        }
    }
    Ok(())
}

/// Verify a signed certificate from an already-parsed envelope.
///
/// ⚠️ **This is the LOSSY path.** `SEA.certify` puts the certificate *object*
/// in `m`, and `gun/sea/certify.js` signs that object's own text. Once the
/// envelope has been parsed into a [`JsonValue`], those bytes are gone:
/// `serde_json` has no `preserve_order`, so re-serialising emits keys
/// alphabetically (`{c,e,r,rb,w,wb}`) where Gun wrote them in insertion order
/// (`{c,e,r,w,rb,wb}`). A shallow `{c,w}` certificate happens to sort into the
/// same order and therefore verifies either way, which hides the defect; a
/// certificate carrying two or more of `r`/`w`/`rb`/`wb` is **rejected**.
///
/// Kept for backward compatibility with callers that only ever hold values this
/// crate produced, and with certificates written to disk before the raw path
/// existed.
///
/// **Use [`verify_certificate_raw`] for anything received from a peer** — it
/// verifies the exact bytes and is faithful for every certificate shape.
///
/// # Errors
///
/// As [`super::verify::verify_sync`], plus [`SeaError::VerificationFailed`]
/// when the certificate's `e` claim is in the past.
pub fn verify_certificate(
    signed_cert: &JsonValue,
    authority_pubkey: &str,
) -> Result<JsonValue, SeaError> {
    let payload = super::verify::verify_sync(signed_cert, authority_pubkey)?;
    check_expiry(&payload)?;
    Ok(payload)
}

/// Verify a signed certificate over the **exact bytes** of its `m`.
///
/// This is the faithful certificate verifier. `gun/sea/certify.js` signs the
/// serialised certificate object, so the only safe thing to verify is the
/// literal `m` text the authority produced — key order and all. Hand it the
/// text you received, never a re-serialisation of it.
///
/// # Arguments
///
/// * `cert_m_json` — the literal text of the envelope's `m`, i.e. the
///   certificate object exactly as transmitted
///   (`{"c":[...],"e":...,"r":...,"w":...,"rb":...,"wb":...}`).
/// * `cert_s_b64` — the envelope's `s`, in standard padded base64 (Gun.js) or
///   base64url-no-pad (legacy BEAM).
/// * `authority_pub` — the authority's public key, `"x.y"` base64url.
///
/// # Returns
///
/// The verified certificate payload, with the `e` claim already enforced.
///
/// # Errors
///
/// As [`super::verify::verify_sync_raw`], plus [`SeaError::VerificationFailed`]
/// when the certificate's `e` claim is in the past.
pub fn verify_certificate_raw(
    cert_m_json: &str,
    cert_s_b64: &str,
    authority_pub: &str,
) -> Result<JsonValue, SeaError> {
    let payload = super::verify::verify_sync_raw(cert_m_json, cert_s_b64, authority_pub)?;
    check_expiry(&payload)?;
    Ok(payload)
}

/// Check if a given pubkey appears in the certificants list.
pub fn is_certified(payload: &JsonValue, pubkey: &str) -> bool {
    payload
        .get("c")
        .and_then(|c| c.as_array())
        .map(|arr| arr.iter().any(|v| v.as_str() == Some(pubkey)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::generate_pair;
    use crate::sea::verify::verify_sync;
    use serde_json::json;

    #[tokio::test]
    async fn test_certify_basic() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let cert = certify(&authority, std::slice::from_ref(&alice.pub_key), None)
            .await
            .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();
        assert!(is_certified(&payload, &alice.pub_key));
    }

    #[tokio::test]
    async fn test_certify_with_policies() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let policies = json!({"w": "skills/", "r": ".*"});
        let cert = certify(
            &authority,
            std::slice::from_ref(&alice.pub_key),
            Some(&policies),
        )
        .await
        .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();
        assert_eq!(payload["w"].as_str(), Some("skills/"));
        assert_eq!(payload["r"].as_str(), Some(".*"));
    }

    #[tokio::test]
    async fn test_certify_expired() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let policies = json!({"e": 1000.0_f64}); // 1970
        let cert = certify(&authority, &[alice.pub_key], Some(&policies))
            .await
            .unwrap();
        assert!(verify_certificate(&cert, &authority.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_certify_wrong_authority() {
        let authority = generate_pair().await.unwrap();
        let imposter = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let cert = certify(&authority, &[alice.pub_key], None).await.unwrap();
        assert!(verify_certificate(&cert, &imposter.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_certify_multiple_certificants() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let bob = generate_pair().await.unwrap();
        let cert = certify(
            &authority,
            &[alice.pub_key.clone(), bob.pub_key.clone()],
            None,
        )
        .await
        .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();
        assert!(is_certified(&payload, &alice.pub_key));
        assert!(is_certified(&payload, &bob.pub_key));
        assert!(!is_certified(&payload, "unknown"));
    }

    #[test]
    fn test_is_certified_missing_c_field() {
        let payload = json!({"other": "data"});
        assert!(!is_certified(&payload, "anykey"));
    }

    #[test]
    fn test_is_certified_empty_array() {
        let payload = json!({"c": []});
        assert!(!is_certified(&payload, "anykey"));
    }
    // ── B6: byte-exact certificate verification ───────────────────────────

    /// Independently sign literal text the way Gun.js does: hash once, then let
    /// `p256`'s ES256 implementation hash the digest again — `SHA256(SHA256(t))`.
    /// Encoded as **standard padded base64**, which is what `gun/sea/sign.js`
    /// emits (`Buffer.from(sig,'binary').toString(opt.encode || 'base64')`).
    fn gun_sign_standard(text: &str, pair: &crate::sea::KeyPair) -> String {
        use base64::prelude::*;
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        use sha2::{Digest, Sha256};

        let priv_bytes = BASE64_URL_SAFE_NO_PAD.decode(&pair.priv_key).unwrap();
        let priv_array: [u8; 32] = priv_bytes.try_into().unwrap();
        let signing_key = SigningKey::from_bytes(&priv_array.into()).unwrap();
        let digest = Sha256::digest(text.as_bytes());
        let sig: Signature = signing_key.sign(&digest);
        BASE64_STANDARD.encode(sig.to_bytes())
    }

    /// The full block-shaped certificate `SEA.certify` produces, in Gun's
    /// **insertion order** `{c,e,r,w,rb,wb}`. Order is load-bearing: it is not
    /// alphabetical (`rb` sorts before `w`), so any re-serialisation breaks the
    /// signature — which is exactly what these tests need to be able to detect.
    const BLOCK_CERT_M: &str =
        r#"{"c":["certificantpub"],"e":99999999999999,"r":".*","w":"skills/","rb":"","wb":""}"#;

    /// Regression 11a — a certificate-shaped object `m` verifies over its exact
    /// bytes through the raw entry point.
    #[tokio::test]
    async fn verify_certificate_raw_accepts_block_shaped_certificate() {
        let authority = generate_pair().await.unwrap();
        let s = gun_sign_standard(BLOCK_CERT_M, &authority);

        let payload = verify_certificate_raw(BLOCK_CERT_M, &s, &authority.pub_key)
            .expect("a block-shaped certificate must verify over its exact bytes");

        assert!(is_certified(&payload, "certificantpub"));
        assert_eq!(payload["w"].as_str(), Some("skills/"));
        assert_eq!(payload["rb"].as_str(), Some(""));
    }

    /// Regression 11b — an expired certificate is rejected through the `_raw`
    /// path. This proves the shared `check_expiry` is actually reached from
    /// `verify_certificate_raw` and was not quietly left behind on the parsed
    /// path only.
    #[tokio::test]
    async fn verify_certificate_raw_rejects_expired_certificate() {
        let authority = generate_pair().await.unwrap();

        // `e` = 1000ms after the epoch — 1970.
        let expired = r#"{"c":["certificantpub"],"e":1000,"r":".*","w":"skills/","rb":"","wb":""}"#;
        let s_expired = gun_sign_standard(expired, &authority);
        assert!(
            verify_certificate_raw(expired, &s_expired, &authority.pub_key).is_err(),
            "an expired certificate must be rejected through the raw path"
        );

        // CONTROL ARM — same shape, far-future `e`, fresh signature. Green here
        // proves the red above is expiry and not a malformed fixture.
        let s_ok = gun_sign_standard(BLOCK_CERT_M, &authority);
        assert!(
            verify_certificate_raw(BLOCK_CERT_M, &s_ok, &authority.pub_key).is_ok(),
            "the control certificate must verify — otherwise the red is meaningless"
        );

        // And the parsed path must agree, so the shared fn cannot drift apart.
        let parsed = json!({"m": BLOCK_CERT_M, "s": s_expired});
        assert!(
            verify_certificate(&parsed, &authority.pub_key).is_err(),
            "the parsed path must reject expiry identically"
        );
    }

    /// Adversarial 11c — the B3 guard on the CERTIFICATE path: the same
    /// certificate re-serialised alphabetically (`rb` before `w`) must NOT
    /// verify, because the signature covers bytes rather than semantics.
    #[tokio::test]
    async fn verify_certificate_raw_rejects_alphabetical_reserialisation() {
        let authority = generate_pair().await.unwrap();
        let s = gun_sign_standard(BLOCK_CERT_M, &authority);

        assert!(
            verify_certificate_raw(BLOCK_CERT_M, &s, &authority.pub_key).is_ok(),
            "Gun's insertion order must verify"
        );

        // Alphabetical: c, e, r, rb, w, wb — what `serde_json` emits for this
        // value, and what the lossy path rebuilds whenever it must serialise.
        let alphabetical =
            r#"{"c":["certificantpub"],"e":99999999999999,"r":".*","rb":"","w":"skills/","wb":""}"#;
        assert_ne!(BLOCK_CERT_M, alphabetical, "the two orders must differ");

        assert!(
            verify_certificate_raw(alphabetical, &s, &authority.pub_key).is_err(),
            "an alphabetically re-serialised certificate must NOT verify"
        );
    }

    /// Necessity 11d — the DIFFERENTIAL that makes 11a/11b/11c non-vacuous.
    ///
    /// 11a-11c prove `verify_certificate_raw` is CORRECT. They do not, on their
    /// own, prove it is NECESSARY: `verify_certificate` takes an `m` that is a
    /// JSON *string*, and on that shape `verify_sync` already hashes the
    /// string's content verbatim, so it is byte-exact too. This test pins the
    /// difference that actually earns `_raw` its place — an `m` that reached us
    /// as an OBJECT on the wire, which the parsed path must re-serialise and
    /// therefore reorders.
    ///
    /// A green here is the whole argument for the new entry point.
    #[tokio::test]
    async fn verify_certificate_raw_is_necessary_for_object_m() {
        let authority = generate_pair().await.unwrap();
        let s = gun_sign_standard(BLOCK_CERT_M, &authority);

        // `_raw` takes the text as received and verifies exactly those bytes.
        assert!(
            verify_certificate_raw(BLOCK_CERT_M, &s, &authority.pub_key).is_ok(),
            "the raw path must verify Gun's insertion order"
        );

        // The SAME certificate routed through the parsed path as an object:
        // this is the shape a real Gun peer's `SEA` envelope produces, and
        // `serde_json` reorders it, so the signature no longer covers the
        // bytes being hashed.
        let as_object: JsonValue = serde_json::from_str(BLOCK_CERT_M).unwrap();
        assert!(
            verify_sync(&json!({ "m": as_object, "s": s }), &authority.pub_key).is_err(),
            "the parsed path MUST fail on an object m; if it passes, _raw is redundant"
        );
    }

}
