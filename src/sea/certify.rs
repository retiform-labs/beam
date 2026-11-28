//! SEA.certify — capability certificates for delegated authorization
//!
//! Based on Gun.js SEA.certify and SEA.verify.certify semantics.
//! An authority signs a JSON payload authorizing certificants to
//! perform actions under certain policies.
//!
//! Certificate format (pre-signing):
//! ```json
//! { "c": ["pubkey1", "pubkey2"],   // certificants — an ARRAY for 2+, or a
//!                                  // bare STRING for exactly one, or the
//!                                  // bare "*" wildcard (gun collapses it)
//!   "e": 1716460800000,            // expiry (optional, ms since epoch)
//!   "r": ".*",                     // read policy (optional)
//!   "w": ".*",                     // write policy (optional)
//!   "rb": "",                      // read block (optional)
//!   "wb": "" }                     // write block (optional)
//! ```
//!
//! Signed format: {m: payload_json, s: signature_b64}

use super::{KeyPair, SeaError};
use super::policy::{Policy, policy_allows};
use serde_json::Value as JsonValue;

/// Render the `c` claim in the exact wire form gun.js emits.
///
/// `gun/sea/certify.js:16-33` collapses the comment's input before signing:
///
/// * a list containing `"*"` collapses to the bare string `"*"`
///   (`certify.js:19`) -- the wildcard subsumes every named certificant;
/// * a single certificant collapses to a bare string (`certify.js:22`);
/// * anything else stays an array, members in the order given.
///
/// Emitting an array where gun emits a string is not cosmetic: gun's
/// membership test is `data.c === certificant || data.c.indexOf('*' ||
/// certificant) > -1` (`gun/sea/index.js:102`), and `'*' || certificant`
/// evaluates to `'*'`. For `c: ["someone"]` both arms are false, so **a gun
/// peer rejects every certificate BEAM issues**. See [`is_certified`] for the
/// consuming half of the same defect.
///
/// An EMPTY slice yields `[]`, which certifies nobody. Gun refuses to issue a
/// certificate at all in that case (`certify.js:35`); BEAM instead emits the
/// honest empty claim, which [`parse_certificate`] accepts and
/// [`Certificants::certifies`] denies to everyone.
fn certificants_json(certificants: &[String]) -> JsonValue {
    if certificants.iter().any(|c| c == "*") {
        return JsonValue::String("*".to_string());
    }
    match certificants {
        [] => JsonValue::Array(Vec::new()),
        [only] => JsonValue::String(only.clone()),
        many => JsonValue::Array(
            many.iter()
                .map(|s| JsonValue::String(s.clone()))
                .collect(),
        ),
    }
}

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
        "c": certificants_json(certificants),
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

/// Check whether a certificate's `c` claim authorises `pubkey`.
///
/// Accepts every shape gun can emit (`gun/sea/certify.js:16-33`):
///
/// * a **bare string** equal to `pubkey`;
/// * the bare string **`"*"`** (the wildcard, which certifies everyone);
/// * an **array** containing `pubkey`;
/// * an **array** containing `"*"`.
///
/// Dispatch is through [`Certificants`] rather than a hand-rolled match, so
/// this function and [`parse_certificate`] share one definition of what `c`
/// means and cannot drift.
///
/// # Backward compatibility
///
/// Pre-fix BEAM certificates carried `c: ["only-one"]`. That is an array and
/// still certifies its member, so nothing issued by an older BEAM stops
/// verifying.
///
/// # Fail-closed
///
/// An absent `c`, or one that is a number, an object, a nested array, or an
/// array holding a non-string, certifies **nobody**. Gun's own test would throw
/// on such a shape; BEAM denies it instead, which is the reading that cannot be
/// turned into an authorisation.
pub fn is_certified(payload: &JsonValue, pubkey: &str) -> bool {
    Certificants::from_json(payload.get("c"))
        .map(|c| c.certifies(pubkey))
        .unwrap_or(false)
}

// ─── Certificate parsing + the policy check (T2) ──────────────────────────
//
// The functions above verify a certificate's SIGNATURE. The types below
// interpret what it CLAIMS. They are deliberately separate: a valid signature
// over an expired or over-broad certificate is still a valid signature, and
// conflating "is authentic" with "is permitted" is how an ACL ends up
// authorising something nobody granted.
//
// ⚠️ **The certificate is NOT covered by the put's own signature.** A put's
// `signed_obj` is `{# , . , : , >}` only — `+` (the certificate) and `*` (the
// putter's pubkey) are siblings of `:` and `~`, OUTSIDE the signed bytes
// (`gun/sea/index.js:158-159` writes them after `msg.put[':']` is finalised).
// The certificate is safe only because gun independently verifies it against
// the GRAPH OWNER (`gun/sea/index.js:98`, `SEA.verify(certificate, pub, …)`
// where `pub` is the owner's key). Never infer from a valid put signature that
// the certificate is vouched for.

use std::fmt;

/// Why a certificate was rejected.
///
/// Every variant is a distinct, auditable reason. Collapsing them to a bare
/// `false` would make "the certificate is a forgery" indistinguishable from
/// "the certificate is fine but the policy did not admit this path" in any
/// log — two very different security facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    /// The certificate payload was not shaped like a certificate.
    Malformed,
    /// A lex term was neither a string nor an object, or carried a non-string
    /// value for a key gun reads.
    MalformedLex,
    /// No lex in `w` admitted the `(path, key)` pair.
    NoMatchingPolicy,
    /// A lex admitted the pair, but its `+` rule required the putter's key to
    /// appear in the path or the key, and it did not.
    PlusRuleViolated,
    /// The putter is not among the certificate's `c` certificants.
    NotCertificated,
    /// The certificate has no `w` claim. Gun requires `c` AND `w` jointly
    /// (`gun/sea/index.js:102`), so a certificate with only `c` authorises
    /// nothing and falls through to rejection.
    MissingWritePolicy,
    /// `put_state > e` — the certificate expired before this write.
    Expired,
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CertError::Malformed => "malformed certificate",
            CertError::MalformedLex => "malformed lex in the write policy",
            CertError::NoMatchingPolicy => "no write policy matched",
            CertError::PlusRuleViolated => "the '+' rule requires the putter in the path or key",
            CertError::NotCertificated => "the putter is not a certificant",
            CertError::MissingWritePolicy => "the certificate carries no write policy",
            CertError::Expired => "the certificate has expired",
        };
        write!(f, "{}", s)
    }
}

impl std::error::Error for CertError {}

/// The `c` claim: who this certificate authorises.
///
/// Gun passes whatever `SEA.certify` was handed — a string OR an array — so
/// both shapes occur on the wire. BEAM models them explicitly rather than
/// silently forgiving either.
///
/// ⚠️ **BEAM certifies a multi-entry `c` CORRECTLY; gun does not.** Gun's
/// membership test is `data.c.indexOf('*' || certificant) > -1`
/// (`gun/sea/index.js:102`), and `'*' || certificant` evaluates to `'*'` — so
/// the expression is `data.c.indexOf('*')`, which for an ARRAY containing no
/// literal `*` is `-1`. **An array certifies nobody in gun**, regardless of
/// order (measured: `[owner, delegate]` and `[delegate, owner]` both
/// rejected). Reproducing that would mean a legitimate delegation silently
/// failing on the security path, so BEAM implements the evident intent and the
/// divergence is pinned by `cert_multi_certificant_allowed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Certificants {
    /// `"c": "pubkey"` — a bare string.
    One(String),
    /// `"c": ["a", "b"]` — an array, empty permitted (certifies nobody).
    Many(Vec<String>),
}

impl Certificants {
    /// Parse the `c` claim from a certificate payload.
    ///
    /// This is the ONE place that knows what shapes `c` may take, so
    /// [`parse_certificate`] and [`is_certified`] cannot drift apart. Gun emits
    /// a bare string for a single certificant and an array for several
    /// (`gun/sea/certify.js:16-33`), so both occur on the wire and both must be
    /// accepted.
    ///
    /// # Backward compatibility
    ///
    /// BEAM-issued certificates written before the wire-form fix always carried
    /// an array, even for a single certificant. Those still parse: an array is
    /// an array regardless of its length, and [`Certificants::certifies`]
    /// matches a member either way. Nothing written by an older BEAM becomes
    /// unverifiable.
    ///
    /// # Errors
    ///
    /// [`CertError::Malformed`] when `c` is absent, is neither a string nor an
    /// array, or holds a non-string entry. A certificate with no usable
    /// certificants authorises nothing, and reading an unparseable `c` as
    /// "everyone" would be the permissive reading.
    pub fn from_json(c: Option<&JsonValue>) -> Result<Certificants, CertError> {
        match c {
            Some(JsonValue::String(s)) => Ok(Certificants::One(s.clone())),
            Some(JsonValue::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.as_str().ok_or(CertError::Malformed)?.to_string());
                }
                Ok(Certificants::Many(out))
            }
            _ => Err(CertError::Malformed),
        }
    }

    /// Does this certificate authorise `putter`?
    ///
    /// A certificant is either the putter's exact pubkey or the literal `"*"`.
    ///
    /// ⚠️ `"*"` must be an EXACT match. Gun's `indexOf` on a *string* `c` is a
    /// substring search, so a certificant merely CONTAINING `*` (e.g.
    /// `"abc*def"`) waves every putter through. Exact equality is the only
    /// reading that survives contact with an attacker. Pinned by
    /// `cert_wildcard_string_substring`.
    pub fn certifies(&self, putter: &str) -> bool {
        match self {
            Certificants::One(c) => c == putter || c == "*",
            Certificants::Many(list) => list.iter().any(|c| c == putter || c == "*"),
        }
    }
}

/// A parsed certificate: what it claims, not whether it is authentic.
///
/// `PartialEq` only — `expiry` is an `f64` and `f64` is not `Eq`.
#[derive(Debug, Clone, PartialEq)]
pub struct Certificate {
    /// The `c` claim.
    pub certificants: Certificants,
    /// The `e` claim, in milliseconds. Absent means no expiry.
    pub expiry: Option<f64>,
    /// The `w` claim.
    pub write: Option<Policy>,
}

/// Parse a verified certificate payload into its claims.
///
/// Call this only on a payload whose signature has already been verified
/// against the graph owner — see [`verify_certificate_raw`].
///
/// # Errors
///
/// [`CertError::Malformed`] when `c` is absent or neither a string nor an
/// array of strings. A certificate with no certificants cannot authorise
/// anything, and treating a missing `c` as "everyone" would be the
/// permissive reading.
pub fn parse_certificate(payload: &JsonValue) -> Result<Certificate, CertError> {
    let certificants = Certificants::from_json(payload.get("c"))?;

    // `e` absent or non-numeric means "no expiry" — gun's `u !== data.e` test.
    let expiry = payload.get("e").and_then(|e| e.as_f64());

    let write = match payload.get("w") {
        Some(w) => Some(Policy::from_json(w)?),
        None => None,
    };

    Ok(Certificate {
        certificants,
        expiry,
        write,
    })
}

/// ⚠️ THE `wb` DIVERGENCE, PINNED AS DATA IN BOTH DIRECTIONS.
///
/// **Gun enforces `wb` (write-block) and BEAM does not.** `sea/index.js:112-118`
/// reads a store path and denies with `"Certificant ${certificant} blocked."`
/// when the value is truthy. It is the ONLY store read in Gun's check path, and
/// Gun marks it `// TODO: INTENT TO DEPRECATE.` (at `:115`).
///
/// **BEAM's ruling D7 forbids implementing it:** the ACL must be decidable from
/// the signed envelope alone — no network, no store read, no clock beyond the
/// put's own `>`. A peer-local store read makes the verdict non-deterministic
/// across peers, which is exactly what D7 exists to prevent. So this is a
/// deliberate PERMISSIVE divergence, not an oversight.
///
/// **The asymmetry worth pinning is sharper than "unimplemented":** BEAM's
/// `certify()` COPIES `wb` into the signed payload (`:79`), so a BEAM-issued
/// certificate carries a signed block-list that BEAM itself then ignores on the
/// read side (`parse_certificate` reads only `c`/`e`/`w`). A peer that trusted
/// the signed bytes would honour a restriction the issuer's own verifier drops.
#[cfg(test)]
mod wb_divergence {
    use super::*;

    /// `certify()` signs `wb` — so the field IS in the signed bytes, and any
    /// peer reading them sees a real restriction.
    #[tokio::test]
    async fn certify_signs_the_wb_field() {
        let authority = crate::sea::generate_pair().await.unwrap();
        let subject = crate::sea::generate_pair().await.unwrap();
        let policies = serde_json::json!({
            "w": "*",
            "wb": "~blocklist",
        });

        let signed = certify(
            &authority,
            std::slice::from_ref(&subject.pub_key),
            Some(&policies),
        )
            .await
            .unwrap();

        let envelope = signed.as_object().expect("signed envelope is an object");
        let m: serde_json::Value =
            serde_json::from_str(envelope["m"].as_str().expect("m is a string")).unwrap();
        assert_eq!(
            m["wb"], "~blocklist",
            "certify() must copy `wb` into the signed payload — if this fails, \
             the writer changed and the divergence narrowed (good news: update \
             this test and §8.14's sibling note)"
        );
        assert_eq!(m["w"], "*", "sanity: `w` is copied too");
    }

    /// `parse_certificate` DISCARDS `wb` — so the verifier never sees it.
    /// This is the other half of the asymmetry and it must stay pinned, because
    /// "we sign it and ignore it" is only safe while everyone knows it.
    #[test]
    fn parse_certificate_discards_the_wb_field() {
        let payload = serde_json::json!({
            "c": "somepub",
            "w": "*",
            "wb": "~blocklist",
            "e": 2000.0,
        });
        let cert = parse_certificate(&payload).expect("parses");
        // The struct has exactly these three fields; there is no `wb` to read.
        assert!(cert.expiry.is_some(), "e was parsed");
        assert!(cert.write.is_some(), "w was parsed");
        // The absence of a wb field is a TYPE property, asserted by
        // construction: `Certificate { certificants, expiry, write }`.
        // Documented here so the next reader does not go looking for it.
    }

    /// A cert carrying ONLY `wb` and no `w` is rejected by BEAM — but for the
    /// WRONG reason (`MissingWritePolicy`, not "blocked"). Gun also requires
    /// `data.w` before it reaches `wb` (`sea/index.js:102`), so both refuse;
    /// the mechanisms differ and neither refuses because of the block.
    #[test]
    fn wb_only_cert_is_rejected_for_the_missing_write_policy_not_the_block() {
        let payload = serde_json::json!({ "c": "somepub", "wb": "~blocklist" });
        let cert = parse_certificate(&payload).expect("parses");
        let err = check_cert(&cert, "somepub", "", "k", 1000.0)
            .expect_err("a cert with no `w` cannot authorise anything");
        assert_eq!(
            err,
            CertError::MissingWritePolicy,
            "rejected for the missing write policy, NOT because of `wb` — \
             BEAM never evaluates `wb` at all"
        );
    }
}

/// Check a certificate's CLAIMS against a specific write.
///
/// This function does not verify the certificate's signature — that is
/// [`verify_certificate_raw`]'s job, and it must have returned `Ok` before
/// this is called. The two are separate because a certificate may be
/// perfectly authentic and still not authorise the write in hand.
///
/// # Arguments
///
/// * `cert` — the parsed claims.
/// * `putter` — the pubkey from the put's `*` field, already confirmed to be
///   the key the payload verified under.
/// * `path` — the soul after its first `/`, from [`super::policy::path_of`].
/// * `key` — the child key being written.
/// * `put_state` — the per-key write timestamp from the put's `>` map.
///
/// # ⚠️ Expiry uses `put_state`, not the wall clock
///
/// Gun compares the certificate's `e` against `msg.put['>']`
/// (`gun/sea/index.js:99`), i.e. the write's own state. A wall clock makes the
/// verdict differ between peers for the same replicated put — one peer sees it
/// as unexpired, another as expired, and the two converge to different states
/// forever. Using the put's state keeps the check deterministic under
/// replication.
///
/// [`verify_certificate`] and [`verify_certificate_raw`] check `e` against the
/// wall clock, because they are standalone verifiers with no put in hand. That
/// is a DIFFERENT question ("is this certificate still live?") and both
/// semantics are recorded here so neither is mistaken for the other.
///
/// # Errors
///
/// See [`CertError`].
pub fn check_cert(
    cert: &Certificate,
    putter: &str,
    path: &str,
    key: &str,
    put_state: f64,
) -> Result<(), CertError> {
    // `if (u !== data && u !== data.e && msg.put['>'] && msg.put['>'] > parseFloat(data.e))`
    if let Some(expiry) = cert.expiry {
        if put_state > expiry {
            return Err(CertError::Expired);
        }
    }

    // `data.c && data.w && (data.c === certificant || …)`
    if !cert.certificants.certifies(putter) {
        return Err(CertError::NotCertificated);
    }

    let policy = cert.write.as_ref().ok_or(CertError::MissingWritePolicy)?;
    policy_allows(policy, path, key, putter)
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

    // ── T2: certificate claims + check_cert ──────────────────────────────
    //
    // These test the CLAIMS layer. The signature layer is covered above and
    // is deliberately separate: an authentic certificate can still be
    // expired, uncertificated, or policy-denied, and conflating the two is
    // how an ACL authorises something nobody granted.

    fn cert_json(c: serde_json::Value, e: Option<f64>, w: Option<serde_json::Value>) -> JsonValue {
        let mut obj = serde_json::Map::new();
        obj.insert("c".into(), c);
        if let Some(e) = e {
            obj.insert("e".into(), json!(e));
        }
        if let Some(w) = w {
            obj.insert("w".into(), w);
        }
        JsonValue::Object(obj)
    }

    #[test]
    fn parse_certificate_accepts_a_string_certificant() {
        let payload = cert_json(json!("alice"), None, Some(json!("shared/thing")));
        let cert = parse_certificate(&payload).expect("well-formed");
        assert_eq!(cert.certificants, Certificants::One("alice".into()));
        assert_eq!(cert.expiry, None);
        assert!(cert.write.is_some());
    }

    #[test]
    fn parse_certificate_accepts_an_array_of_certificants() {
        let payload = cert_json(json!(["alice", "bob"]), None, Some(json!("shared/")));
        let cert = parse_certificate(&payload).expect("well-formed");
        assert_eq!(
            cert.certificants,
            Certificants::Many(vec!["alice".into(), "bob".into()])
        );
    }

    /// A missing `c`, or one of the wrong type, is Malformed — not "everyone".
    #[test]
    fn parse_certificate_rejects_missing_or_bad_c() {
        assert_eq!(
            parse_certificate(&json!({"w": "x"})),
            Err(CertError::Malformed)
        );
        assert_eq!(
            parse_certificate(&json!({"c": 42, "w": "x"})),
            Err(CertError::Malformed)
        );
        assert_eq!(
            parse_certificate(&json!({"c": [42], "w": "x"})),
            Err(CertError::Malformed),
            "a non-string entry in c is malformed"
        );
    }

    /// An absent `e` means no expiry, and a non-numeric `e` is ignored
    /// rather than treated as "expired" or as a parse failure — gun tests
    /// `u !== data.e`, so a present-but-non-numeric `e` never fires.
    #[test]
    fn parse_certificate_treats_absent_or_non_numeric_expiry_as_none() {
        let no_e = cert_json(json!("a"), None, Some(json!("x")));
        assert_eq!(parse_certificate(&no_e).unwrap().expiry, None);

        let string_e = json!({"c": "a", "e": "soon", "w": "x"});
        assert_eq!(parse_certificate(&string_e).unwrap().expiry, None);
    }

    /// `w` absent ⇒ `write` is None, and `check_cert` reports
    /// MissingWritePolicy rather than silently allowing.
    #[test]
    fn parse_certificate_without_w_yields_none() {
        let cert = parse_certificate(&cert_json(json!("alice"), None, None)).unwrap();
        assert!(cert.write.is_none());
        assert_eq!(
            check_cert(&cert, "alice", "shared", "thing", 0.0),
            Err(CertError::MissingWritePolicy)
        );
    }

    // ── Multi-certificant: BEAM correct, gun buggy ───────────────────────

    /// ⚠️ DIVERGENCE PINNED: BEAM certifies a multi-entry `c` CORRECTLY.
    ///
    /// Gun's `data.c.indexOf('*' || certificant)` is always
    /// `indexOf('*')`, which for an array is `-1`, so an ARRAY certifies
    /// nobody in gun regardless of order. Reproducing that would make a
    /// legitimate delegation silently fail on the security path, so BEAM
    /// implements the evident intent. See
    /// `cert_multi_certificant_gun_denies_all` for gun's actual behaviour.
    #[test]
    fn cert_multi_certificant_allowed() {
        let payload = cert_json(
            json!(["alice", "bob"]),
            None,
            Some(json!({"*": "shared/"})),
        );
        let cert = parse_certificate(&payload).unwrap();

        assert_eq!(
            check_cert(&cert, "bob", "shared", "thing", 0.0),
            Ok(()),
            "BEAM certifies every listed certificant"
        );
        assert_eq!(
            check_cert(&cert, "carol", "shared", "thing", 0.0),
            Err(CertError::NotCertificated)
        );
    }

    /// Gun's actual multi-certificant behaviour, reproduced as DATA so the
    /// divergence is pinned on both sides and cannot be quietly "fixed"
    /// in either direction.
    ///
    /// `'*' || certificant` → `'*'`, so the test is `indexOf('*')`:
    ///  - an ARRAY with no literal `*` → -1 → nobody certified
    ///  - a STRING is a substring search → a `*` ANYWHERE waves everyone through
    #[test]
    fn cert_multi_certificant_gun_denies_all() {
        // Model gun's expression directly.
        fn gun_certifies(c: &serde_json::Value, putter: &str) -> bool {
            // `data.c === certificant` — only true for a bare-string c.
            if let Some(s) = c.as_str() {
                if s == putter {
                    return true;
                }
                // `data.c.indexOf('*') > -1` — substring search on a string.
                return s.contains('*');
            }
            // Array: `indexOf('*')` — exact element search for the literal "*".
            if let Some(arr) = c.as_array() {
                return arr.iter().any(|v| v.as_str() == Some("*"));
            }
            false
        }

        // Multi-entry array, both orderings: gun denies the member.
        assert!(!gun_certifies(&json!(["owner", "delegate"]), "delegate"));
        assert!(!gun_certifies(&json!(["delegate", "owner"]), "delegate"));

        // And the literal-* array is the only array form that passes.
        assert!(gun_certifies(&json!(["*"]), "anyone"));

        // BEAM, contrastingly, certifies the member.
        let beam = Certificants::Many(vec!["owner".into(), "delegate".into()]);
        assert!(beam.certifies("delegate"));
    }

    // ── Wildcard semantics ───────────────────────────────────────────────

    /// `"*"` is an EXACT certificant only.
    ///
    /// Gun's `indexOf` on a STRING is a substring search, so `"abc*def"`
    /// waves everyone through. BEAM requires exact equality — a certificant
    /// merely CONTAINING `*` certifies nobody.
    #[test]
    fn cert_wildcard_string_substring() {
        // gun: substring → everyone
        assert!("abc*def".contains('*'));

        // BEAM: exact only
        let substring = Certificants::One("abc*def".into());
        assert!(
            !substring.certifies("stranger"),
            "'abc*def' must NOT certify a stranger — only exact '*' is a wildcard"
        );
        assert!(substring.certifies("abc*def"), "the exact string still matches");

        let wildcard = Certificants::One("*".into());
        assert!(wildcard.certifies("anyone"), "exact '*' certifies everyone");
    }

    // ── Expiry uses the PUT STATE, not the wall clock ─────────────────────

    /// `put_state > e` rejects; `put_state <= e` accepts.
    ///
    /// Gun: `msg.put['>'] > parseFloat(data.e)`. Using the wall clock would
    /// make two peers disagree about the same replicated put, forever.
    #[test]
    fn cert_expired_uses_put_state_not_wall_clock() {
        let payload = cert_json(json!("alice"), Some(1000.0), Some(json!({"*": "shared/"})));
        let cert = parse_certificate(&payload).unwrap();

        assert_eq!(
            check_cert(&cert, "alice", "shared", "thing", 999.0),
            Ok(()),
            "a put state before the expiry is live"
        );
        assert_eq!(
            check_cert(&cert, "alice", "shared", "thing", 1000.0),
            Ok(()),
            "gun uses `>` not `>=` — equality is NOT expired"
        );
        assert_eq!(
            check_cert(&cert, "alice", "shared", "thing", 1001.0),
            Err(CertError::Expired)
        );

        // A wall-clock reading far in the future must NOT matter.
        let ancient = cert_json(json!("alice"), Some(1000.0), Some(json!({"*": "shared/"})));
        let ancient = parse_certificate(&ancient).unwrap();
        assert_eq!(
            check_cert(&ancient, "alice", "shared", "thing", 500.0),
            Ok(()),
            "the verdict depends on the put state alone"
        );
    }

    /// The standalone verifiers keep WALL-CLOCK expiry, and the distinction
    /// is documented — they answer "is this certificate still live?", not
    /// "was this put in time?".
    #[tokio::test]
    async fn cert_expiry_semantics_differ_between_check_cert_and_verify() {
        let authority = generate_pair().await.unwrap();
        // Expired in 1970 → the standalone verifier rejects on the wall clock.
        let expired = r#"{"c":["alice"],"e":1000,"w":{"*":"shared/"}}"#;
        let s = gun_sign_standard(expired, &authority);
        assert!(
            verify_certificate_raw(expired, &s, &authority.pub_key).is_err(),
            "the standalone verifier uses the wall clock"
        );

        // The SAME certificate passes check_cert with an old put state.
        let cert = parse_certificate(&json!({"c": "alice", "e": 1000.0, "w": {"*": "shared/"}}))
            .unwrap();
        assert_eq!(
            check_cert(&cert, "alice", "shared", "thing", 500.0),
            Ok(()),
            "check_cert asks a different question — was the PUT in time?"
        );
    }

    // ── Reject reasons, one test each ────────────────────────────────────

    #[test]
    fn cert_not_certificated() {
        let cert = parse_certificate(&cert_json(json!("alice"), None, Some(json!("shared/"))))
            .unwrap();
        assert_eq!(
            check_cert(&cert, "mallory", "shared", "thing", 0.0),
            Err(CertError::NotCertificated)
        );
    }

    #[test]
    fn cert_no_matching_policy() {
        let cert = parse_certificate(&cert_json(json!("alice"), None, Some(json!("other/"))))
            .unwrap();
        assert_eq!(
            check_cert(&cert, "alice", "shared", "thing", 0.0),
            Err(CertError::NoMatchingPolicy)
        );
    }

    #[test]
    fn cert_malformed_lex_reaches_the_caller_as_malformed() {
        // A `w` array holding a non-string, non-object entry.
        assert_eq!(
            parse_certificate(&cert_json(json!("alice"), None, Some(json!([42])))),
            Err(CertError::MalformedLex)
        );
    }

    // ── Signature layer is separate from the claims layer ────────────────

    /// `cert_signature_invalid` / `cert_wrong_authority`: the raw verifier
    /// rejects a certificate signed by someone other than the graph owner.
    #[tokio::test]
    async fn cert_wrong_authority() {
        let owner = generate_pair().await.unwrap();
        let imposter = generate_pair().await.unwrap();
        let m = r#"{"c":["alice"],"w":"shared/"}"#;

        let s_imposter = gun_sign_standard(m, &imposter);

        // Signed by the imposter, presented as the owner's certificate.
        assert!(
            verify_certificate_raw(m, &s_imposter, &owner.pub_key).is_err(),
            "a certificate must verify against the GRAPH OWNER, not the signer"
        );
        // Control: the same bytes signed by the owner DO verify.
        let s_owner = gun_sign_standard(m, &owner);
        assert!(verify_certificate_raw(m, &s_owner, &owner.pub_key).is_ok());
    }

    /// A corrupted signature is rejected.
    #[tokio::test]
    async fn cert_signature_invalid() {
        let owner = generate_pair().await.unwrap();
        let m = r#"{"c":["alice"],"w":"shared/"}"#;
        let good = gun_sign_standard(m, &owner);

        // Flip one character of the base64 signature.
        let mut bytes: Vec<u8> = good.into_bytes();
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let bad = String::from_utf8(bytes).unwrap();

        assert!(
            verify_certificate_raw(m, &bad, &owner.pub_key).is_err(),
            "a corrupted signature must not verify"
        );
    }

    // ── T2.5: certificate interoperability, both directions ──────────────
    //
    // Gun emits a BARE STRING for a single certificant and an ARRAY for two or
    // more (`gun/sea/certify.js:16-33`). Before this change BEAM always emitted
    // an array and could only consume an array, so it was incompatible with
    // gun in BOTH directions.

    /// ⭐ THE ISSUANCE DEFECT: one certificant must be a bare string.
    ///
    /// Gun's membership test is `data.c === certificant ||
    /// data.c.indexOf('*' || certificant) > -1`, and `'*' || certificant` is
    /// `'*'`. Against `c: ["someone"]` both arms are false, so a gun peer cannot
    /// certify anyone from a BEAM-issued single-certificant certificate.
    #[tokio::test]
    async fn cert_issue_single_certificant_is_a_bare_string() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();

        let cert = certify(
            &authority,
            std::slice::from_ref(&alice.pub_key),
            Some(&json!({"w": "shared/"})),
        )
        .await
        .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();

        assert_eq!(
            payload["c"], json!(alice.pub_key),
            "a single certificant must be a bare STRING, not a 1-element array \
             -- gun cannot verify the array form"
        );
        assert!(
            !payload["c"].is_array(),
            "gun collapses a 1-element certificants list; BEAM must match"
        );
    }

    /// Two certificants stay an array, in the order given.
    #[tokio::test]
    async fn cert_issue_two_certificants_is_an_array_in_order() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let bob = generate_pair().await.unwrap();

        let cert = certify(
            &authority,
            &[bob.pub_key.clone(), alice.pub_key.clone()],
            Some(&json!({"w": "shared/"})),
        )
        .await
        .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();

        assert_eq!(
            payload["c"],
            json!([bob.pub_key.clone(), alice.pub_key.clone()]),
            "two certificants must remain an array, preserving order"
        );
    }

    /// A `"*"` anywhere in the list collapses the WHOLE claim to the bare `"*"`.
    #[tokio::test]
    async fn cert_issue_wildcard_collapses_to_bare_star() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();

        // `"*"` first.
        let cert = certify(
            &authority,
            &["*".to_string(), alice.pub_key.clone()],
            Some(&json!({"w": "shared/"})),
        )
        .await
        .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();
        assert_eq!(
            payload["c"],
            json!("*"),
            "a list containing '*' collapses to the bare string '*'"
        );

        // `"*"` last -- order must not matter.
        let cert2 = certify(
            &authority,
            &[alice.pub_key.clone(), "*".to_string()],
            Some(&json!({"w": "shared/"})),
        )
        .await
        .unwrap();
        let payload2 = verify_certificate(&cert2, &authority.pub_key).unwrap();
        assert_eq!(payload2["c"], json!("*"), "position of '*' is irrelevant");
    }

    /// An empty list certifies nobody and must not become `"*"`.
    #[tokio::test]
    async fn cert_issue_empty_list_certifies_nobody() {
        let authority = generate_pair().await.unwrap();
        let cert = certify(&authority, &[], Some(&json!({"w": "shared/"})))
            .await
            .unwrap();
        let payload = verify_certificate(&cert, &authority.pub_key).unwrap();

        assert_eq!(payload["c"], json!([]), "an empty list stays empty");
        assert!(
            !is_certified(&payload, "anyone"),
            "an empty certificate must authorise nobody"
        );
    }

    /// ⭐ THE CONSUMPTION DEFECT: every shape gun can emit is accepted.
    #[test]
    fn cert_consume_accepts_every_gun_shape() {
        // 1. bare string equal to the pubkey (gun's single-certificant form)
        assert!(
            is_certified(&json!({"c": "alice"}), "alice"),
            "a bare string must certify its owner"
        );
        assert!(
            !is_certified(&json!({"c": "alice"}), "bob"),
            "a bare string must not certify anyone else"
        );

        // 2. the bare wildcard
        assert!(
            is_certified(&json!({"c": "*"}), "anyone"),
            "the bare '*' must certify everyone"
        );

        // 3. an array containing the pubkey (also pre-fix BEAM's own form)
        assert!(
            is_certified(&json!({"c": ["alice"]}), "alice"),
            "an array member must certify -- this is the BACKWARD-COMPAT shape"
        );

        // 4. an array containing the wildcard
        assert!(
            is_certified(&json!({"c": ["*"]}), "anyone"),
            "an array holding '*' must certify everyone"
        );
        assert!(
            is_certified(&json!({"c": ["alice", "*"]}), "anyone"),
            "'*' anywhere in an array certifies everyone"
        );

        // 5. absent / wrong-type pubkey still rejected
        assert!(
            !is_certified(&json!({"c": ["alice", "bob"]}), "carol"),
            "an unlisted key is not certified"
        );
        assert!(!is_certified(&json!({}), "anyone"), "no c -> nobody");
    }

    /// Regression: a pre-change ARRAY-formed certificate still verifies.
    ///
    /// Certificates issued by an older BEAM carry `c: ["only-one"]`. That must
    /// keep working, or this fix would invalidate every cert already on disk.
    #[tokio::test]
    async fn cert_consume_backward_compatible_with_array_issued_certs() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();

        // Sign the OLD wire form by hand -- the array Gun cannot read but BEAM
        // used to always emit.
        let old_form = format!(r#"{{"c":["{}"],"w":"shared/"}}"#, alice.pub_key);
        let s = gun_sign_standard(&old_form, &authority);

        let payload = verify_certificate_raw(&old_form, &s, &authority.pub_key)
            .expect("a pre-change array-formed certificate must still verify");
        assert!(
            is_certified(&payload, &alice.pub_key),
            "a legacy array-formed cert must still certify its member"
        );
    }

    /// Adversarial: malformed `c` values certify nobody and never panic.
    #[test]
    fn cert_consume_malformed_c_certifies_nobody() {
        for bad in [
            json!({"c": null}),
            json!({"c": 42}),
            json!({"c": 3.5}),
            json!({"c": {}}),
            json!({"c": {"pub": "alice"}}),
            json!({"c": [42]}),
            json!({"c": [null]}),
            json!({"c": [["nested"]]}),
            json!({"c": true}),
        ] {
            let label = bad.to_string();
            assert!(
                !is_certified(&bad, "alice"),
                "malformed c must certify nobody: {label}"
            );
            // And the parser must reject it rather than invent certificants.
            assert!(
                parse_certificate(&bad).is_err(),
                "parse_certificate must reject malformed c: {label}"
            );
        }
    }

    /// An EMPTY array is VALID and certifies nobody.
    ///
    /// This is a deliberate distinction from the malformed cases above: the
    /// shape is well-formed (`Certificants::Many(vec![])`, whose doc comment
    /// records "empty permitted (certifies nobody)"), so it must PARSE without
    /// error and simply deny everyone. Treating it as malformed would conflate
    /// "this certificate authorises none" with "this certificate is garbage",
    /// and only the second is a reason to distrust the message.
    #[test]
    fn cert_consume_empty_array_parses_but_denies_everyone() {
        let payload = json!({"c": [], "w": {"*": "shared/"}});
        assert!(
            parse_certificate(&payload).is_ok(),
            "an empty array is well-formed and must parse"
        );
        assert!(
            !is_certified(&payload, "alice"),
            "an empty array must certify nobody"
        );
        assert!(
            !is_certified(&payload, "*"),
            "even the literal '*' is not certified by an empty list"
        );
    }

    /// The two entry points agree on every shape -- the whole point of routing
    /// both through `Certificants::from_json`.
    #[test]
    fn cert_parse_and_is_certified_agree_on_shape() {
        let shapes = [
            (json!({"c": "alice", "w": {"*": "shared/"}}), true, false),
            (json!({"c": "*", "w": {"*": "shared/"}}), true, false),
            (json!({"c": ["alice"], "w": {"*": "shared/"}}), true, false),
            (json!({"c": ["bob"], "w": {"*": "shared/"}}), false, false),
            (json!({"c": [], "w": {"*": "shared/"}}), false, false),
            (json!({"c": 42, "w": {"*": "shared/"}}), false, true),
            (json!({"w": {"*": "shared/"}}), false, true),
        ];
        for (payload, expect_certifies, expect_parse_err) in shapes {
            let label = payload.to_string();
            assert_eq!(
                is_certified(&payload, "alice"),
                expect_certifies,
                "is_certified disagreed for {label}"
            );
            assert_eq!(
                parse_certificate(&payload).is_err(),
                expect_parse_err,
                "parse_certificate disagreed for {label}"
            );
        }
    }

    /// The certificate is NOT covered by the put's own signature: `+` and `*`
    /// live outside `signed_obj`'s `{# . : >}`. This pins the structural fact
    /// the gate depends on — the cert is authenticated only by its own
    /// independent verification against the owner.
    #[test]
    fn cert_is_not_covered_by_the_put_signature() {
        let signed_obj = json!({
            "#": "~owner/shared",
            ".": "thing",
            ":": {"hello": "world"},
            ">": 1000.0,
        });
        let keys: Vec<&String> = signed_obj.as_object().unwrap().keys().collect();
        assert!(!keys.iter().any(|k| k.as_str() == "+"), "`+` is NOT signed");
        assert!(!keys.iter().any(|k| k.as_str() == "*"), "`*` is NOT signed");
    }

}
