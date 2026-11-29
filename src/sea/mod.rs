//! SEA (Security, Encryption, Authorization) module
//! Based on Gun.js sea/ directory
//! Provides encryption, authentication, and authorization capabilities

pub(crate) mod b64;
pub mod certify;
pub mod decrypt;
pub mod encrypt;
pub mod lex;
pub mod pair;
pub mod policy;
pub mod secret;
pub mod session;
pub mod sign;
pub mod user;
pub mod verify;
pub mod work;

use crate::types::Value as BeamValue;
use async_trait::async_trait;
use serde_json::Value as JsonValue;
use std::fmt;
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

/// Key pair for signing and encryption
#[derive(Clone, Debug)]
pub struct KeyPair {
    /// Public key for signing (ECDSA, P-256) in x.y base64 format
    pub pub_key: String,
    /// Private key for signing (ECDSA, P-256) base64 encoded scalar
    pub priv_key: String,
    /// Public key for encryption (ECDH, P-256) in x.y base64 format
    pub epub_key: Option<String>,
    /// Private key for encryption (ECDH, P-256) base64 encoded scalar
    pub epriv_key: Option<String>,
}

impl Zeroize for KeyPair {
    fn zeroize(&mut self) {
        self.priv_key.zeroize();
        self.pub_key.zeroize();
        if let Some(ref mut e) = self.epub_key {
            e.zeroize();
        }
        self.epub_key = None;
        if let Some(ref mut e) = self.epriv_key {
            e.zeroize();
        }
        self.epriv_key = None;
    }
}

/// Options for SEA.work()
#[derive(Clone, Debug)]
pub struct WorkOptions {
    pub name: Option<String>,
    pub iterations: Option<u32>,
    pub salt: Option<Vec<u8>>,
    pub hash: Option<String>,
    pub length: Option<usize>,
    pub encode: Option<String>,
}

impl Default for WorkOptions {
    fn default() -> Self {
        Self {
            name: Some("PBKDF2".to_string()),
            iterations: Some(100_000),
            salt: None,
            hash: Some("SHA-256".to_string()),
            length: Some(512),
            encode: Some("base64".to_string()),
        }
    }
}

/// SEA module error types
#[derive(Debug)]
pub enum SeaError {
    Crypto(String),
    InvalidKey,
    VerificationFailed,
    Encryption(String),
    Decryption(String),
    UserExists,
    AuthFailed,
    NotAuthenticated,
    SessionStorage(String),
    /// A graph path is malformed for use as a key.
    ///
    /// Distinct from [`SeaError::Crypto`] and [`SeaError::InvalidKey`], which
    /// name key-material faults: a caller seeing "crypto error" for a bad path
    /// string would look in the wrong place.
    InvalidPath(String),
}

impl fmt::Display for SeaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeaError::Crypto(s) => write!(f, "crypto error: {}", s),
            SeaError::InvalidKey => write!(f, "invalid key format"),
            SeaError::VerificationFailed => write!(f, "signature verification failed"),
            SeaError::Encryption(s) => write!(f, "encryption error: {}", s),
            SeaError::Decryption(s) => write!(f, "decryption error: {}", s),
            SeaError::UserExists => write!(f, "user already exists"),
            SeaError::AuthFailed => write!(f, "wrong user or password"),
            SeaError::NotAuthenticated => write!(f, "not authenticated"),
            SeaError::SessionStorage(s) => write!(f, "session storage error: {}", s),
            SeaError::InvalidPath(s) => write!(f, "invalid path: {}", s),
        }
    }
}

impl std::error::Error for SeaError {}

/// Session state behind `Arc<RwLock>` for shared invalidation across clones
#[derive(Clone, Debug)]
pub struct SessionState {
    pub pair: KeyPair,
    pub alias: Option<String>,
    pub is_authenticated: bool,
}

impl Zeroize for SessionState {
    fn zeroize(&mut self) {
        self.pair.zeroize();
        if let Some(ref mut a) = self.alias {
            a.zeroize();
        }
        self.alias = None;
        self.is_authenticated = false;
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.pair.zeroize();
    }
}

/// Identity metadata for an authenticated user.
/// Mirrors Gun.js `user.is` semantics.
#[derive(Clone, Debug)]
pub struct Identity {
    pub alias: String,
    pub pub_key: String,
    pub epub_key: Option<String>,
}

/// Authenticated user with shared session state
/// Clones share the same underlying session — leave() invalidates all holders.
#[derive(Clone)]
pub struct User {
    pub(crate) inner: Arc<RwLock<SessionState>>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.read().map_err(|_| fmt::Error)?;
        f.debug_struct("User")
            .field("alias", &inner.alias)
            .field("is_authenticated", &inner.is_authenticated)
            .field("pub_key", &inner.pair.pub_key)
            .finish_non_exhaustive()
    }
}

impl User {
    pub fn from_state(state: SessionState) -> Self {
        Self {
            inner: Arc::new(RwLock::new(state)),
        }
    }

    pub fn pub_key(&self) -> String {
        self.inner.read().unwrap().pair.pub_key.clone()
    }

    pub fn pair(&self) -> KeyPair {
        self.inner.read().unwrap().pair.clone()
    }

    pub fn alias(&self) -> Option<String> {
        self.inner.read().unwrap().alias.clone()
    }

    pub fn is_authenticated(&self) -> bool {
        self.inner.read().unwrap().is_authenticated
    }

    /// Return the user's identity if authenticated.
    /// Mirrors Gun.js `user.is` — returns alias, pub, epub or None.
    pub fn is(&self) -> Option<Identity> {
        let inner = self.inner.read().ok()?;
        if !inner.is_authenticated {
            return None;
        }
        Some(Identity {
            alias: inner.alias.clone()?,
            pub_key: inner.pair.pub_key.clone(),
            epub_key: inner.pair.epub_key.clone(),
        })
    }

    /// Clear key pair from memory and mark unauthenticated (all clones invalidated)
    pub fn leave(&self) {
        if let Ok(mut inner) = self.inner.write() {
            inner.pair.zeroize();
            inner.alias.zeroize();
            inner.alias = None;
            inner.is_authenticated = false;
        }
    }
}

/// Session storage trait for recall() persistence — async by default
#[async_trait]
pub trait SessionStorage: Send + Sync {
    async fn save(&self, alias: &str, pair: &KeyPair) -> Result<(), SeaError>;
    async fn load(&self, alias: &str) -> Result<Option<KeyPair>, SeaError>;
    async fn clear(&self, alias: &str) -> Result<(), SeaError>;
}

/// Generate a new key pair for signing and encryption
pub async fn generate_pair() -> Result<KeyPair, SeaError> {
    pair::generate_pair().await
}

/// Sign data with a key pair
pub async fn sign(data: &JsonValue, pair: &KeyPair) -> Result<JsonValue, SeaError> {
    sign::sign(data, pair).await
}

/// Verify a signature synchronously (for use from message.rs).
///
/// ⚠️ Prefer [`verify_sync_raw`] for anything received from a peer: this entry
/// point only has the *parsed* envelope, so when `m` is a JSON object the signed
/// bytes are gone and it can only re-serialise — which reorders keys and
/// rejects genuine Gun.js certificates. See [`verify::verify_sync`].
pub fn verify_sync(signed_data: &JsonValue, pub_key: &str) -> Result<JsonValue, SeaError> {
    verify::verify_sync(signed_data, pub_key)
}

/// Verify a Gun.js SEA envelope over the **exact bytes** of `m`.
///
/// `m_json` is the literal text of the envelope's `m`, which may be a JSON
/// object (Gun's certificate shape) or a quoted JSON string. This is the
/// faithful verifier — ECDSA covers bytes, and only `m_json` supplies them.
///
/// See [`verify::verify_sync_raw`] for the full contract.
pub fn verify_sync_raw(m_json: &str, s_b64: &str, pub_key: &str) -> Result<JsonValue, SeaError> {
    verify::verify_sync_raw(m_json, s_b64, pub_key)
}

/// Verify a signature (async wrapper for backwards compat)
pub async fn verify(signed_data: &JsonValue, pub_key: &str) -> Result<JsonValue, SeaError> {
    verify_sync(signed_data, pub_key)
}

/// Verify a signature asynchronously (non-blocking wrapper via spawn_blocking)
/// Preferred for new code that must not block the async executor.
pub async fn verify_async(signed_data: &JsonValue, pub_key: &str) -> Result<JsonValue, SeaError> {
    let data = signed_data.clone();
    let key = pub_key.to_string();
    tokio::task::spawn_blocking(move || verify_sync(&data, &key))
        .await
        .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
}

pub use certify::{CertError, Certificants, Certificate, check_cert, parse_certificate};
pub use lex::{Lex, lex_match, match_exact};
pub use policy::{Policy, path_of, policy_allows};
/// Re-export synchronous secret derivation for use inside spawn_blocking closures
pub use secret::secret_sync;
pub use user::{accept_grant, verify_trust};

/// Compute proof-of-work or content hash
pub async fn work(data: &[u8], salt: Option<&[u8]>, opts: WorkOptions) -> Result<String, SeaError> {
    work::work(data, salt, opts).await
}

/// Derive shared secret from ECDH key exchange
pub async fn secret(their_epub: &str, pair: &KeyPair) -> Result<String, SeaError> {
    secret::secret(their_epub, pair).await
}

/// Encrypt data using AES-GCM
pub async fn encrypt(
    data: &JsonValue,
    pair: &KeyPair,
    their_epub: Option<&str>,
) -> Result<JsonValue, SeaError> {
    encrypt::encrypt(data, pair, their_epub).await
}

/// Decrypt data using AES-GCM
pub async fn decrypt(
    encrypted: &JsonValue,
    pair: &KeyPair,
    their_epub: Option<&str>,
) -> Result<JsonValue, SeaError> {
    decrypt::decrypt(encrypted, pair, their_epub).await
}

// ─── Symmetric cipher re-exports (no ECDH/PBKDF2) ───

/// Encrypt data using a raw 32-byte AES-256 key.
pub async fn encrypt_symmetric(data: &JsonValue, key: &[u8]) -> Result<JsonValue, SeaError> {
    encrypt::encrypt_symmetric(data, key).await
}

/// Decrypt data using a raw 32-byte AES-256 key.
pub async fn decrypt_symmetric(encrypted: &JsonValue, key: &[u8]) -> Result<JsonValue, SeaError> {
    decrypt::decrypt_symmetric(encrypted, key).await
}
// ─── Capability certificate re-exports ───

/// Build and sign a capability certificate authorizing certificants.
pub async fn certify(
    certificants: &[String],
    policies: Option<&JsonValue>,
    authority: &KeyPair,
) -> Result<JsonValue, SeaError> {
    certify::certify(authority, certificants, policies).await
}

/// Verify a signed certificate against authority pubkey (sync).
///
/// # Lossy path
///
/// This takes an already-parsed certificate envelope. When `m` arrived as a
/// JSON **string** -- which is the shape [`certify`] itself produces -- the
/// signed bytes are that string's content and this function verifies them
/// verbatim, so it is byte-exact.
///
/// It is NOT faithful for a real Gun.js certificate, where `m` is an **object**
/// on the wire: this path must re-serialise it, `serde_json` reorders the keys,
/// and the signature no longer covers the bytes being hashed. For that shape use
/// [`verify_certificate_raw`], which verifies the received text exactly.
pub fn verify_certificate(
    signed_cert: &JsonValue,
    authority_pubkey: &str,
) -> Result<JsonValue, SeaError> {
    certify::verify_certificate(signed_cert, authority_pubkey)
}

/// Verify a signed certificate from its **raw** transmitted text (sync).
///
/// Takes `m` as the exact JSON text that was received and `s` as its base64
/// signature, so an object-shaped certificate keeps its original key order and
/// the signature covers the bytes actually signed. Use this for any certificate
/// that came from a Gun peer; [`verify_certificate`] is only faithful for
/// `m`-as-string envelopes such as the ones [`certify`] produces.
pub fn verify_certificate_raw(
    cert_m_json: &str,
    cert_s_b64: &str,
    authority_pubkey: &str,
) -> Result<JsonValue, SeaError> {
    certify::verify_certificate_raw(cert_m_json, cert_s_b64, authority_pubkey)
}

/// Check if a pubkey appears in certificate's certificants list.
pub fn is_pubkey_certified(payload: &JsonValue, pubkey: &str) -> bool {
    certify::is_certified(payload, pubkey)
}

/// Unwrap a stored signed value to its payload, accepting BOTH envelope shapes.
///
/// BEAM has written two shapes over its life and a peer may hold either:
///
/// * **old format** `{"__": payload, "~": signature}` — what [`sign_value_at`]
///   emits, and what a real Gun peer emits. The payload is at `":"`.
/// * **new format** `{"m": message, "s": signature}` — what [`sign_value`]
///   emits, where `m` is the JSON TEXT of the payload.
///
/// Anything else is returned unchanged, which keeps pre-signature values and
/// non-envelope user data readable.
///
/// # Why a shared helper rather than three inline copies
///
/// `sea::user` unwrapped this inline at three call sites with an
/// `else { outer }` fallback. Adding the `":"` arm in three places is three
/// chances to miss one, and a missed arm hands the caller an envelope instead
/// of a payload — a silent read break with no error, on data that just started
/// being written.
///
/// # Errors
///
/// `Err` only when the input parses as JSON and claims to be an envelope whose
/// payload cannot be recovered (an `m` that is not a string, or JSON text that
/// does not parse). A caller seeing `Err` holds data that is genuinely
/// malformed, not merely old.
pub fn unwrap_envelope(text: &str) -> Result<JsonValue, SeaError> {
    let outer: JsonValue = serde_json::from_str(text)
        .map_err(|e| SeaError::Crypto(format!("bad envelope json: {}", e)))?;

    // A non-object can never be an envelope — hand it straight back. Done
    // first so the `get` calls below cannot silently read a scalar.
    let Some(obj) = outer.as_object() else {
        return Ok(outer);
    };

    let has_m = obj.contains_key("m");
    let has_colon = obj.contains_key(":");
    let has_sig = obj.contains_key("~");

    // ⚠️ AMBIGUITY IS REFUSED, NOT RESOLVED BY ARM ORDER.
    //
    // This function previously checked `m` first and `:` only as a fallback,
    // so `{":": legit, "m": attacker}` returned the attacker's payload. The
    // gate does not catch that shape: it takes the new-format branch only when
    // `m` AND `s` are both present, so this frame falls through to the
    // old-format arm, verifies `~` over the preimage built from `:`, and
    // ACCEPTS. Authenticating one value and delivering a different one is the
    // whole of the read/write split; refusing the ambiguity is the only way
    // the two surfaces can be guaranteed to agree.
    if has_m && has_colon {
        return Err(SeaError::Crypto(
            "ambiguous envelope: carries both `m` and `:`, so the reader and the \
             gate cannot agree on which value was authenticated"
                .into(),
        ));
    }

    // New format `{m,s}`: `m` carries the payload as JSON text.
    if has_m {
        let msg = obj["m"]
            .as_str()
            .ok_or_else(|| SeaError::Crypto("envelope m was not a string".into()))?;
        return serde_json::from_str(msg)
            .map_err(|e| SeaError::Crypto(format!("bad envelope m: {}", e)));
    }

    // Old format `{: , ~}`: the payload is the `:` field. The `~` is required,
    // because a lone `:` is ordinary user data that happens to use a legal
    // (if unusual) JSON key — unwrapping it silently replaced the object with
    // one of its own members.
    if has_colon && has_sig {
        return Ok(obj[":"].clone());
    }

    // A signature with no payload is a MALFORMED envelope, not data. Returning
    // it unchanged is precisely the outcome this helper's doc comment says it
    // exists to prevent: "a missed arm hands the caller an envelope instead of
    // a payload — a silent read break with no error."
    if has_sig {
        return Err(SeaError::Crypto(
            "envelope carries a signature but no payload field (neither `m` nor `:`)".into(),
        ));
    }

    Ok(outer)
}

/// Sign JSON data and wrap as a BEAM Value::Text for user-space puts.
/// The returned value is a JSON-serialized {"m": message, "s": signature} string.
/// Call this before db.put(value) when writing authenticated user data.
pub async fn sign_value(data: &JsonValue, pair: &KeyPair) -> Result<BeamValue, SeaError> {
    let signed = sign(data, pair).await?;
    let text = serde_json::to_string(&signed)
        .map_err(|e| SeaError::Crypto(format!("serialize signed: {}", e)))?;
    Ok(BeamValue::Text(text))
}

/// The exact bytes gun hashes for a located value: `{#: soul, .: key, :: payload, >: state}`.
///
/// # Why this exists as one function
///
/// The writer ([`sign_value_at`]) and the inbound gate (`Message::verify_sig`)
/// must hash **identical bytes**. They used to build the object independently
/// through `serde_json::json!`, which was correct only as long as serde's map
/// ordering coincided with gun's deep-sort order -- true today (`#` 0x23 < `.`
/// 0x2E < `:` 0x3A < `>` 0x3E, and serde_json without `preserve_order` is a
/// `BTreeMap`), but a coincidence rather than a contract. Routing both sides
/// through one explicit byte builder removes the coincidence and makes
/// divergence structurally impossible.
///
/// # The `>` segment is the defect this closes (F1)
///
/// `state` is an `f64`, and the two ecosystems spell integral values
/// differently:
///
/// - serde_json renders `1764331200000.0_f64` as `1764331200000.0`
/// - JavaScript renders the same number as `1764331200000`
///
/// Different bytes means a different SHA-256, so a real gun peer refused every
/// BEAM write whose state was integral -- which is *every first write in each
/// millisecond*, because [`crate::utils::next_state`] returns the raw
/// millisecond on its first call and subdivides only on collisions. Fractional
/// states happened to agree, which is why the defect survived: the arithmetic
/// majority of a busy millisecond verified.
///
/// The `>` segment therefore renders through
/// [`crate::message::Message::js_number_string`], BEAM's ECMA-262 §7.1.12.1
/// number formatter, which is also what `content_hash_input` uses for
/// `Value::Number`. There is exactly one number-spelling rule in the crate.
///
/// # The emitted wire format is unchanged
///
/// Only the SIGNED BYTES change. The envelope stays `{\":\": payload, \"~\":
/// signature}` and the frame keeps whatever `>` spelling the put carries, so
/// peers already emitting `1764331200000.0` still read our frames and the
/// stored wire bytes are byte-for-byte what they were.
pub fn located_preimage(soul: &str, child_key: &str, payload: &JsonValue, state: f64) -> String {
    // `to_string` on a &str yields a JSON string with correct escaping, so a
    // soul or key containing a quote or backslash cannot break the preimage
    // apart. `expect` is unreachable: serialising a `Value` into a `String`
    // cannot fail (only a writer can), and the formatting can never produce an
    // error. A panic here would mean the allocator failed.
    let soul_json = serde_json::to_string(soul).expect("serialize soul");
    let key_json = serde_json::to_string(child_key).expect("serialize child key");
    let payload_json = serde_json::to_string(payload).expect("serialize payload");
    let state_json = crate::message::Message::js_number_string(state);
    format!("{{\"#\":{soul_json},\".\":{key_json},\":\":{payload_json},\">\":{state_json}}}")
}

/// Sign a value **at its location** and wrap as a `BeamValue::Text` envelope.
///
/// This is the ONLY signing entry point a signed-soul write should use.
/// [`sign_value`] signatures cover the payload alone, so a peer cannot tell
/// that a blob was written here rather than at some other key in some other
/// soul under the same owner — which is why the inbound gate refuses the
/// `{m,s}` shape outright (`docs/gun-parity-divergences.md` §8.17).
///
/// The signed bytes are the located object `{#: soul, .: child_key, :,
/// payload, >: state}` and the emitted envelope is the old-format
/// `{\":\": payload, \"~\": signature}` — byte-for-byte the shape a real Gun
/// peer produces and verifies. MEASURED against Gun v0.2020.1241: its own
/// writer emits exactly this, and its verifier accepts it while rejecting a
/// bare `{\"#\": ...}` child with "Unverified data."
///
/// # Arguments
///
/// * `payload` — the value to sign (an encrypted blob, a link object, a scalar)
/// * `pair` — the signing key; must be the owner of `soul` for the write to
///   verify downstream
/// * `soul` — the soul the value will be emitted under ON THE WIRE. Note this
///   is the **parent** soul for a leaf value: `to_writer` skips any soul whose
///   only child is `_`, so a leaf travels on its parent under the last path
///   segment. Signing a location the wire never carries is the defect this
///   whole arc exists to close.
/// * `child_key` — the key the value will appear under on `soul`
/// * `state` — the `>` timestamp the put will carry. MUST be the same value
///   the wire emits or verification fails; callers get it from the put, never
///   from a fresh clock read.
///
/// # Errors
///
/// Inherits [`sign`]'s errors, plus a serialization error if the envelope
/// cannot be rendered.
pub async fn sign_value_at(
    payload: &JsonValue,
    pair: &KeyPair,
    soul: &str,
    child_key: &str,
    state: f64,
) -> Result<BeamValue, SeaError> {
    // ONE byte builder, shared with the verifier (`Message::verify_sig`). See
    // `located_preimage` for why the `>` segment cannot go through serde: it
    // renders an integral `f64` as `...000.0` where gun renders `...000`, and
    // the digest is over bytes.
    let preimage = located_preimage(soul, child_key, payload, state);
    // Sign the BYTES, not a `Value` -- there is no `Value` whose `>` serde will
    // render in gun's form. `sign_bytes` shares its hashing and encoding core
    // with `sign`, so the double-hash rule still lives in exactly one place.
    let sig = sign::sign_bytes(preimage.as_bytes(), pair).await?;

    let mut envelope = serde_json::Map::new();
    envelope.insert(":".to_string(), payload.clone());
    envelope.insert("~".to_string(), JsonValue::String(sig));

    let text = serde_json::to_string(&JsonValue::Object(envelope))
        .map_err(|e| SeaError::Crypto(format!("serialize located envelope: {}", e)))?;
    Ok(BeamValue::Text(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::session::InMemorySessionStorage;
    use base64::prelude::*;

    use serde_json::json;

    #[tokio::test]
    async fn test_generate_pair() {
        let pair = generate_pair().await.unwrap();
        assert!(!pair.pub_key.is_empty());
        assert!(!pair.priv_key.is_empty());
        assert!(pair.epub_key.is_some());
        assert!(pair.epriv_key.is_some());
        let parts: Vec<&str> = pair.pub_key.split('.').collect();
        assert_eq!(parts.len(), 2);
    }

    // ───────────────────────────────────────────────────────────────────
    // F1 — the `>` state must render in GUN's number form, not serde's.
    // ───────────────────────────────────────────────────────────────────
    //
    // Measured defect: `sign_value_at` built the preimage through
    // `serde_json::json!`, which renders an integral `f64` as
    // `1764331200000.0`. Gun's `SEA.opt.pack` rebuilds `>` as a JS number and
    // stringifies it as `1764331200000`. Different bytes, different SHA-256,
    // so a real gun peer refused EVERY write whose state was integral —
    // which, because `utils::next_state()` returns the raw millisecond on its
    // first call and only subdivides on collisions, is every first write in
    // each millisecond.
    //
    // These two assertions pin the exact byte literals. They are the unit
    // half; the executed-Gun proof lives in `sea_cross_impl_parity`.

    /// An INTEGRAL state must render without a trailing `.0`.
    ///
    /// The literal below is the byte string that was verified ACCEPTED by a
    /// real gun v0.2020.1241 peer (`SEA.opt.pack` + `SEA.verify`). If this
    /// ever starts reading `...000.0`, F1 has regressed and interop is gone.
    #[test]
    fn located_preimage_renders_integral_state_without_trailing_zero() {
        let got = located_preimage("~abc.def", "k", &json!("HELLO"), 1_764_331_200_000.0);
        assert_eq!(
            got, r##"{"#":"~abc.def",".":"k",":":"HELLO",">":1764331200000}"##,
            "integral `>` must render as gun's `String(1764331200000)`, with NO `.0`"
        );
        assert!(
            !got.contains(".0}"),
            "a trailing `.0` on `>` is the F1 defect: no gun peer verifies it"
        );
    }

    /// A FRACTIONAL state must render unchanged — this is the accidental-
    /// agreement case that let the defect survive.
    #[test]
    fn located_preimage_renders_fractional_state_verbatim() {
        assert_eq!(
            located_preimage("~abc.def", "k", &json!("HELLO"), 1_764_331_200_000.001),
            r##"{"#":"~abc.def",".":"k",":":"HELLO",">":1764331200000.001}"##
        );
        assert_eq!(
            located_preimage("~abc.def", "k", &json!("HELLO"), 1_764_331_200_000.5),
            r##"{"#":"~abc.def",".":"k",":":"HELLO",">":1764331200000.5}"##
        );
    }

    /// The preimage must be byte-identical to what serde produces when the
    /// number is parsed from gun's spelling. This is the cross-check that the
    /// formatter and the field ORDER both match: a `BTreeMap` sorts these four
    /// keys to `#`, `.`, `:`, `>` (0x23 < 0x2E < 0x3A < 0x3E), which is also
    /// gun's yson deep-sort order.
    #[test]
    fn located_preimage_matches_serde_for_the_javascript_spelling() {
        let state = 1_764_331_200_000.0_f64;
        let expected = serde_json::to_string(
            &serde_json::from_str::<JsonValue>(&format!(
                r##"{{"#":"~abc.def",".":"k",":":"HELLO",">":{}}}"##,
                crate::message::Message::js_number_string(state)
            ))
            .expect("parse the JS-spelled preimage"),
        )
        .expect("re-serialize");
        assert_eq!(
            located_preimage("~abc.def", "k", &json!("HELLO"), state),
            expected,
            "the explicit byte builder must agree with serde over JS's number spelling;              if they diverge, one side is rendering `>` differently from the other"
        );
    }

    /// A payload containing quotes and backslashes must not break the preimage
    /// apart. The builder escapes via `serde_json::to_string`, not `format!`.
    #[test]
    fn located_preimage_escapes_payload_and_soul() {
        let p = json!({ "a": "he said \"hi\"", "b": "back\\slash" });
        let got = located_preimage("~x\"y", "k\\z", &p, 1000.0);
        // The whole thing must still parse as one JSON object with four keys.
        let v: JsonValue = serde_json::from_str(&got).expect("preimage must be valid JSON");
        let obj = v.as_object().expect("preimage must be an object");
        assert_eq!(obj.len(), 4, "exactly four keys; got {got}");
        assert_eq!(obj[">"], json!(1000), "`>` is a NUMBER, never a string");
        assert_eq!(obj["#"], json!("~x\"y"));
        assert_eq!(obj["."], json!("k\\z"));
        assert_eq!(obj[":"], p);
    }

    /// `>` must be a bare JSON number in the preimage — never a quoted string.
    /// Gun hashes `">":1764331200000`, and a quoted `">":"1764331200000"`
    /// would be a different document that no peer produces.
    #[test]
    fn located_preimage_state_is_unquoted() {
        let got = located_preimage("~s", "k", &json!(1), 1_764_331_200_000.0);
        assert!(
            got.contains(r##"">":1764331200000"##),
            "the `>` segment must be an unquoted number; got {got}"
        );
        assert!(
            !got.contains(r##"">":"1764331200000""##),
            "`>` must NOT be a JSON string; got {got}"
        );
    }

    /// `unwrap_envelope` recovers the payload from all THREE shapes a read path
    /// can encounter, and returns anything else unchanged.
    ///
    /// This is a plan obligation that had no test at all: the helper existed,
    /// `sea::user` called it, and nothing proved it discriminated. A read that
    /// silently hands the caller an envelope instead of a payload is a break
    /// with no error, on data that only just started being written — which is
    /// exactly the failure the helper was extracted to prevent.
    #[test]
    fn unwrap_envelope_handles_all_three_shapes() {
        // 1. New format `{m,s}`: `m` carries the payload as JSON TEXT.
        let payload = json!({ "ct": "CIPHER", "iv": "nonce" });
        let new_fmt = json!({ "m": payload.to_string(), "s": "SIGNATURE" }).to_string();
        assert_eq!(
            unwrap_envelope(&new_fmt).unwrap(),
            payload,
            "new-format `{{m,s}}` must yield the parsed payload, not the envelope"
        );

        // 2. Old format `{':','~'}`: the payload IS the `:` field.
        let old_fmt = json!({ ":": payload.clone(), "~": "SIGNATURE" }).to_string();
        assert_eq!(
            unwrap_envelope(&old_fmt).unwrap(),
            payload,
            "old-format `{{':','~'}}` must yield the `:` field"
        );

        // 3. Anything else is returned UNCHANGED — the pre-signature and plain
        //    user-data cases. This arm is what keeps the helper safe to call on
        //    every read rather than only on values known to be envelopes.
        let plain = json!({ "hello": "world", "n": 7 }).to_string();
        assert_eq!(
            unwrap_envelope(&plain).unwrap(),
            json!({ "hello": "world", "n": 7 }),
            "a non-envelope object must be returned unchanged"
        );
        let scalar = json!("just a string").to_string();
        assert_eq!(
            unwrap_envelope(&scalar).unwrap(),
            json!("just a string"),
            "a bare JSON scalar must be returned unchanged"
        );

        // 4. ERROR paths — a claimed envelope whose payload cannot be recovered
        //    must be `Err`, never a silent fallback to the outer object. A
        //    fallback here would hand the caller `{m: 42, s: …}` and the read
        //    would proceed on garbage.
        let bad_m = json!({ "m": 42, "s": "SIG" }).to_string();
        assert!(
            unwrap_envelope(&bad_m).is_err(),
            "an `m` that is not a string is malformed data, not old data"
        );
        let unparseable_m = json!({ "m": "not json at all", "s": "SIG" }).to_string();
        assert!(
            unwrap_envelope(&unparseable_m).is_err(),
            "`m` that is not parseable JSON is malformed data"
        );
    }

    /// An AMBIGUOUS envelope must be REFUSED, never resolved by arm order.
    ///
    /// `unwrap_envelope` checked `m` before `:`, so a frame carrying BOTH — a
    /// legitimate `:` covered by a valid signature, plus an attacker's `m` —
    /// returned the attacker's payload. The gate does not catch that shape: it
    /// takes the new-format branch only when `m` AND `s` are both present, so
    /// `{:, m, ~}` falls through to the old-format arm, verifies `~` over the
    /// preimage built from `:`, and ACCEPTS. The reader then handed back `m`.
    ///
    /// One value authenticated, a different value delivered. THIS IS THE
    /// READ/WRITE SPLIT, stated as a test: the two surfaces must agree about
    /// which field is the payload, and the only safe way to agree is to refuse
    /// a frame that claims two.
    #[test]
    fn unwrap_envelope_refuses_an_ambiguous_payload() {
        let legit = json!({ "ct": "LEGITIMATE", "iv": "nonce" });
        let attacker = json!({ "ct": "ATTACKER", "iv": "nonce" });
        let ambiguous = json!({
            ":": legit,
            "m": attacker.to_string(),
            "~": "SIGNATURE_OVER_THE_COLON_VALUE",
        })
        .to_string();

        match unwrap_envelope(&ambiguous) {
            Err(_) => {}
            Ok(got) => panic!(
                "an envelope carrying BOTH `:` and `m` must be REFUSED as \
                 ambiguous; returning {got} means the reader and the gate can \
                 disagree about which value was authenticated"
            ),
        }
    }

    /// An envelope with a signature but NO payload field must be `Err`, not a
    /// silent pass-through of the envelope itself.
    ///
    /// The function's own doc comment names this as the failure it exists to
    /// prevent: *"a missed arm hands the caller an envelope instead of a
    /// payload — a silent read break with no error."* `Ok(outer)` was still
    /// reachable for `{"~": "SIG"}`, which is exactly that outcome. Plain user
    /// data must keep flowing; a claimed envelope with no recoverable payload
    /// must not.
    #[test]
    fn unwrap_envelope_refuses_a_payloadless_envelope() {
        let sig_only = json!({ "~": "SIGNATURE" }).to_string();
        assert!(
            unwrap_envelope(&sig_only).is_err(),
            "a `~`-only object is a claimed envelope with no payload; returning \
             it unchanged hands the caller the envelope"
        );

        // CONTROL: plain user data that merely shares a field name must still
        // pass through. Without this, a blanket refusal of anything holding `~`
        // would satisfy the assertion above and break legitimate reads.
        let plain = json!({ "name": "alice", "n": 3 }).to_string();
        assert_eq!(
            unwrap_envelope(&plain).unwrap(),
            json!({ "name": "alice", "n": 3 }),
            "ordinary user data must pass through unchanged"
        );
    }

    /// A literal `:` key in ordinary user data must NOT be silently unwrapped.
    ///
    /// The pass-through arm is eager: any object with a `:` field had that
    /// field returned instead of the object. `:` is a legal (if unusual) JSON
    /// key, so user data shaped `{"": "x"}` was silently replaced by `"x"`.
    /// The old-format envelope is recognisable by carrying `~` as well; a lone
    /// `:` is data.
    #[test]
    fn unwrap_envelope_does_not_unwrap_data_that_merely_has_a_colon_key() {
        let data = json!({ ":": "just a value", "other": 1 }).to_string();
        assert_eq!(
            unwrap_envelope(&data).unwrap(),
            json!({ ":": "just a value", "other": 1 }),
            "an object with a `:` key but NO `~` is user data, not an envelope"
        );
    }

    /// End-to-end in-process: `sign_value_at` at an integral state produces an
    /// envelope whose signature verifies over the CANONICAL preimage.
    #[tokio::test]
    async fn sign_value_at_signs_the_canonical_preimage() {
        let pair = generate_pair().await.unwrap();
        let soul = format!("~{}", pair.pub_key);
        let payload = json!({ "hello": "world" });
        let state = 1_764_331_200_000.0_f64;

        let env = sign_value_at(&payload, &pair, &soul, "k", state)
            .await
            .expect("sign_value_at");
        let BeamValue::Text(text) = env else {
            panic!("sign_value_at must produce Value::Text")
        };
        let parsed: JsonValue = serde_json::from_str(&text).unwrap();
        let sig = parsed["~"].as_str().expect("~ is a string");

        let preimage = located_preimage(&soul, "k", &payload, state);
        verify_sync_raw(&preimage, sig, &pair.pub_key).expect(
            "signature must verify over the canonical preimage; if this fails the writer              and the verifier disagree about how `>` renders",
        );

        // And the LEGACY serde rendering must NOT verify: that difference is
        // the entire defect, and asserting it here means a future "fix" that
        // silently reverts to serde's f64 render goes red instead of quietly
        // reintroducing an interop break.
        let legacy = serde_json::json!({
            "#": soul, ".": "k", ":": payload, ">": state
        })
        .to_string();
        assert!(
            verify_sync_raw(&legacy, sig, &pair.pub_key).is_err(),
            "the legacy `...000.0` rendering must NOT verify — if it does, the writer              is still signing serde's spelling and gun will refuse every integral write"
        );
    }

    #[tokio::test]
    async fn test_sign_verify_roundtrip() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"hello": "world"});
        let signed = sign(&data, &pair).await.unwrap();
        let verified = verify(&signed, &pair.pub_key).await.unwrap();
        assert_eq!(verified, data);
    }

    #[tokio::test]
    async fn test_verify_wrong_key_fails() {
        let pair = generate_pair().await.unwrap();
        let wrong = generate_pair().await.unwrap();
        let data = json!({"test": "data"});
        let signed = sign(&data, &pair).await.unwrap();
        assert!(verify(&signed, &wrong.pub_key).await.is_err());
    }

    #[tokio::test]
    async fn test_work_pbkdf2_deterministic() {
        let salt = b"test";
        let data = b"pass";
        let opts = WorkOptions::default();
        let r1 = work(data, Some(salt), opts.clone()).await.unwrap();
        let r2 = work(data, Some(salt), opts.clone()).await.unwrap();
        assert_eq!(r1, r2);
    }

    #[tokio::test]
    async fn test_work_sha256() {
        let result = work(
            b"hello",
            None,
            WorkOptions {
                name: Some("SHA-256".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_secret_shared_equality() {
        let alice = generate_pair().await.unwrap();
        let bob = generate_pair().await.unwrap();
        let ab = secret(bob.epub_key.as_ref().unwrap(), &alice)
            .await
            .unwrap();
        let ba = secret(alice.epub_key.as_ref().unwrap(), &bob)
            .await
            .unwrap();
        assert_eq!(ab, ba);
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_roundtrip() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"secret": "msg"});
        let enc = encrypt(&data, &pair, None).await.unwrap();
        let dec = decrypt(&enc, &pair, None).await.unwrap();
        assert_eq!(dec, data);
    }

    #[tokio::test]
    async fn test_user_create_and_auth() {
        let mut node = crate::Node::new();
        let user = User::create("testuser", "testpass", &mut node)
            .await
            .unwrap();
        assert!(user.is_authenticated());
        assert_eq!(user.alias(), Some("testuser".to_string()));
        let auth = User::auth("testuser", "testpass", &mut node).await.unwrap();
        assert_eq!(auth.pub_key(), user.pub_key());
    }

    #[tokio::test]
    async fn test_user_create_duplicate() {
        let mut node = crate::Node::new();
        let _ = User::create("dupuser", "duppass", &mut node).await.unwrap();
        assert!(User::create("dupuser", "duppass", &mut node).await.is_ok());
    }

    #[tokio::test]
    async fn test_user_leave_zeroizes() {
        let mut node = crate::Node::new();
        let user = User::create("leaveuser", "leavepass", &mut node)
            .await
            .unwrap();
        assert!(!user.pair().priv_key.is_empty());
        user.leave();
        assert!(!user.is_authenticated());
        assert!(user.pair().priv_key.is_empty());
        assert!(user.pair().pub_key.is_empty());
        assert!(user.pair().epriv_key.is_none());
        assert!(user.pair().epub_key.is_none());
    }

    #[tokio::test]
    async fn test_user_builder_create() {
        let mut node = crate::Node::new();
        let user = node.user().create("b", "p").await.unwrap();
        assert_eq!(user.alias(), Some("b".to_string()));
        assert!(user.is_authenticated());
    }

    #[tokio::test]
    async fn test_user_builder_auth() {
        let mut node = crate::Node::new();
        let user = node.user().create("a", "p").await.unwrap();
        let auth = node.user().auth("a", "p").await.unwrap();
        assert_eq!(auth.pub_key(), user.pub_key());
    }

    // === Session Tests (extracted InMemorySessionStorage) ===

    #[tokio::test]
    async fn test_session_memory_save_load_recall() {
        let mut node = crate::Node::new();
        let storage = InMemorySessionStorage::new();
        let user = User::create("sessuser", "sesspass", &mut node)
            .await
            .unwrap();
        user.save_to(&storage).await.unwrap();
        let recalled = User::recall("sessuser", &storage).await.unwrap();
        assert!(recalled.is_authenticated());
        assert_eq!(recalled.pub_key(), user.pub_key());
    }

    #[tokio::test]
    async fn test_session_recall_missing() {
        let storage = InMemorySessionStorage::new();
        assert!(matches!(
            User::recall("nosuch", &storage).await,
            Err(SeaError::AuthFailed)
        ));
    }

    #[tokio::test]
    async fn test_session_leave_invalidates_clones() {
        let mut node = crate::Node::new();
        let user = User::create("cloneuser", "clonepass", &mut node)
            .await
            .unwrap();
        let clone = user.clone();
        user.leave();
        assert!(!user.is_authenticated());
        assert!(!clone.is_authenticated());
        assert!(user.pair().priv_key.is_empty());
        assert!(clone.pair().priv_key.is_empty());
    }

    #[tokio::test]
    async fn test_session_caller_side_remember() {
        let mut node = crate::Node::new();
        let storage = InMemorySessionStorage::new();
        let _ = User::create("remember_user", "remember_pass", &mut node)
            .await
            .unwrap();
        let user = node
            .user()
            .auth("remember_user", "remember_pass")
            .await
            .unwrap();
        user.save_to(&storage).await.unwrap();
        assert!(User::recall("remember_user", &storage).await.is_ok());
    }

    #[tokio::test]
    async fn test_verify_async_roundtrip() {
        let pair = generate_pair().await.unwrap();
        let data = json!({"hello": "world"});
        let signed = sign(&data, &pair).await.unwrap();
        let verified = verify_async(&signed, &pair.pub_key).await.unwrap();
        assert_eq!(verified, data);
    }

    // ─── SEA.certify tests ───

    #[tokio::test]
    async fn test_certify_and_verify() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();
        let bob = generate_pair().await.unwrap();

        let certificants = vec![alice.pub_key.clone(), bob.pub_key.clone()];
        let policies = Some(json!({"e": 9999999999999.0_f64, "r": ".*", "w": "skills/"}));
        let signed = certify(&certificants, policies.as_ref(), &authority)
            .await
            .unwrap();

        // Verify with correct authority
        let payload = verify_certificate(&signed, &authority.pub_key).unwrap();
        assert!(is_pubkey_certified(&payload, &alice.pub_key));
        assert!(is_pubkey_certified(&payload, &bob.pub_key));
        assert!(!is_pubkey_certified(&payload, "someRandomKey"));
        assert_eq!(payload["r"].as_str(), Some(".*"));
        assert_eq!(payload["w"].as_str(), Some("skills/"));
    }

    #[tokio::test]
    async fn test_certify_expired_fails() {
        let authority = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();

        // Expiry in the past (1970)
        let policies = Some(json!({"e": 1000.0_f64}));
        let signed = certify(
            std::slice::from_ref(&alice.pub_key),
            policies.as_ref(),
            &authority,
        )
        .await
        .unwrap();

        assert!(verify_certificate(&signed, &authority.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_certify_wrong_authority_fails() {
        let authority = generate_pair().await.unwrap();
        let wrong = generate_pair().await.unwrap();
        let alice = generate_pair().await.unwrap();

        let signed = certify(&[alice.pub_key], None, &authority).await.unwrap();
        assert!(verify_certificate(&signed, &wrong.pub_key).is_err());
    }

    #[tokio::test]
    async fn test_trust_grant_accept_roundtrip() {
        let mut node = crate::Node::new();

        // Alice and Bob each create accounts
        let alice_user = User::create("alice_int", "secretA", &mut node)
            .await
            .unwrap();
        let bob_user = User::create("bob_int", "secretB", &mut node).await.unwrap();

        let alice_pair = alice_user.pair();
        let bob_pair = bob_user.pair();

        // Alice trusts Bob to write at path "test/data"
        alice_user
            .trust(&bob_pair.pub_key, Some("test/data"), &mut node)
            .await
            .unwrap();

        // Alice grants Bob access to secret at "test/data"
        alice_user
            .grant(
                &bob_pair.pub_key,
                bob_pair.epub_key.as_ref().unwrap(),
                "test/data",
                &mut node,
            )
            .await
            .unwrap();

        // Verify trust from Bob's perspective
        let trusted = verify_trust(
            &alice_pair.pub_key,
            &bob_pair.pub_key,
            Some("test/data"),
            &mut node,
        )
        .await
        .unwrap();
        assert!(trusted, "Bob should be trusted by Alice for test/data");

        // Bob accepts the grant and recovers the secret
        let secret = accept_grant(
            "test/data",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &bob_pair,
            &mut node,
        )
        .await
        .unwrap();

        // Secret should be a non-empty base64 string
        assert!(!secret.is_empty(), "secret should be recovered");
    }

    #[tokio::test]
    async fn test_two_copy_grant_owner_can_recover() {
        let mut node = crate::Node::new();

        let alice_user = User::create("alice2", "passA", &mut node).await.unwrap();
        let bob_user = User::create("bob2", "passB", &mut node).await.unwrap();

        let alice_pair = alice_user.pair();
        let bob_pair = bob_user.pair();

        // Alice grants Bob
        alice_user
            .grant(
                &bob_pair.pub_key,
                bob_pair.epub_key.as_ref().unwrap(),
                "docs/shared",
                &mut node,
            )
            .await
            .unwrap();

        // Alice (as owner) reads her own backup copy at ~{pub}/grant/{path}/{my_pub}
        let mut owner_grant = node
            .get(&format!("~{}", alice_pair.pub_key))
            .get("grant")
            .get("docs__shared")
            .get(&alice_pair.pub_key);

        let owner_text = owner_grant.once(None).await.and_then(|v| match v {
            BeamValue::Text(t) => Some(t),
            _ => None,
        });

        assert!(owner_text.is_some(), "owner backup copy should exist");

        // The backup is an old-format LOCATION envelope: `:` payload, `~`
        // signature binding `{#soul, .key, :payload, >state}`. NOT the retired
        // `{m,s}` shape, whose signature bound the payload only and could not
        // say where the value belonged.
        let parsed: JsonValue = serde_json::from_str(&owner_text.unwrap()).unwrap();
        assert!(
            parsed.get(":").is_some() && parsed.get("~").is_some(),
            "backup must be an old-format {{':','~'}} location envelope, got {parsed}"
        );
        assert!(
            parsed.get("m").is_none(),
            "backup must not be the retired {{m,s}} shape"
        );
        assert!(
            parsed[":"].is_object(),
            "backup payload must be the enc OBJECT, not a string of one"
        );
    }

    #[tokio::test]
    async fn test_user_secret_roundtrip() {
        let mut node = crate::Node::new();
        let user = User::create("secretAlice", "hunter42", &mut node)
            .await
            .unwrap();
        let pair = user.pair();

        let payload = json!({"token": "abracadabra", "exp": 1234567890});
        user.secret(&payload, "wallet/key", &mut node)
            .await
            .unwrap();

        let path_key = "wallet__key";
        let mut secret_node = node
            .get(&format!("~{}", pair.pub_key))
            .get("secret")
            .get(path_key);

        let stored = secret_node
            .once(None)
            .await
            .and_then(|v| match v {
                BeamValue::Text(t) => Some(t),
                _ => None,
            })
            .expect("secret should be stored");

        let outer: JsonValue = serde_json::from_str(&stored).unwrap();
        // Old-format location envelope: the encrypted object lives at `:`.
        let enc: JsonValue = outer[":"].clone();

        let epub = pair.epub_key.as_ref().unwrap();
        let dh = secret(epub, &pair).await.unwrap();
        let dh_bytes = BASE64_URL_SAFE_NO_PAD.decode(&dh).unwrap();

        let decrypted = decrypt_symmetric(&enc, &dh_bytes).await.unwrap();
        assert_eq!(decrypted, payload);
    }

    #[tokio::test]
    async fn test_secret_grant_accept_full_roundtrip() {
        let mut node = crate::Node::new();

        // 1. Alice creates user and stores a self-encrypted secret
        let alice = User::create("roundtripAlice", "alicePass", &mut node)
            .await
            .unwrap();
        let alice_pair = alice.pair();
        let secret_data = json!({"api_key": "sk-live-4242", "tier": "pro"});
        alice
            .secret(&secret_data, "api/credentials", &mut node)
            .await
            .unwrap();

        // 2. Bob creates user
        let bob = User::create("roundtripBob", "bobPass", &mut node)
            .await
            .unwrap();
        let bob_pair = bob.pair();

        // 3. Alice trusts Bob for the same path
        alice
            .trust(&bob_pair.pub_key, Some("api/credentials"), &mut node)
            .await
            .unwrap();

        // 4. Alice grants Bob a random shared secret (grant generates 16 bytes internally)
        let bob_epub = bob_pair.epub_key.as_ref().expect("bob has epub");
        alice
            .grant(&bob_pair.pub_key, bob_epub, "api/credentials", &mut node)
            .await
            .unwrap();

        // 5. Bob accepts the grant and recovers a shared secret
        let alice_epub = alice_pair.epub_key.as_ref().expect("alice has epub");
        let recovered = accept_grant(
            "api/credentials",
            &alice_pair.pub_key,
            alice_epub,
            &bob_pair,
            &mut node,
        )
        .await
        .unwrap();
        assert!(
            !recovered.is_empty(),
            "Bob should recover a non-empty secret"
        );
        assert_eq!(
            recovered.len(),
            22,
            "grant generates 16 bytes => 22 chars base64 no-pad"
        );

        // 6. Alice's self-encrypted data is still intact and independent
        let mut alice_secret = node
            .get(&format!("~{}", alice_pair.pub_key))
            .get("secret")
            .get("api__credentials");

        let self_enc = alice_secret.once(None).await.and_then(|v| match v {
            BeamValue::Text(t) => Some(t),
            _ => None,
        });
        assert!(
            self_enc.is_some(),
            "Alice's self-encrypted secret should still exist"
        );

        // Verify Bob's recovered secret !== Alice's self-encrypted data (different things)
        let outer: JsonValue = serde_json::from_str(&self_enc.unwrap()).unwrap();
        // Old-format location envelope: the encrypted object lives at `:`.
        let enc: JsonValue = outer[":"].clone();

        let epub = alice_pair.epub_key.as_ref().unwrap();
        let dh = secret(epub, &alice_pair).await.unwrap();
        let dh_bytes = BASE64_URL_SAFE_NO_PAD.decode(&dh).unwrap();

        let decrypted = decrypt_symmetric(&enc, &dh_bytes).await.unwrap();
        assert_eq!(
            decrypted, secret_data,
            "Alice's self-encrypted copy should match original"
        );
    }

    /// Reachability — `verify_certificate_raw` is exported at the `sea` ROOT,
    /// not merely public inside `sea::certify`. Without this, a caller reaching
    /// for the byte-exact variant must know a submodule path, and a later
    /// tidy-up could un-export it with nothing failing.
    ///
    /// The fixture is built through the PUBLIC api: `certify` emits an
    /// `m`-as-string envelope, so its own string content is exactly the text
    /// that was signed and can be replayed through the raw entry point.
    #[tokio::test]
    async fn verify_certificate_raw_is_reexported_at_the_sea_root() {
        let authority = generate_pair().await.unwrap();
        let signed = certify(
            &["certificantpub".to_string()],
            Some(&json!({"w": "skills/", "r": ".*", "rb": "", "wb": ""})),
            &authority,
        )
        .await
        .unwrap();

        let m = signed["m"].as_str().expect("certify emits m as a string");
        let s = signed["s"].as_str().expect("s is a string");

        // Called through the `sea` root re-export, not the submodule path.
        let payload = verify_certificate_raw(m, s, &authority.pub_key)
            .expect("the sea-root re-export must verify a certificate");
        assert!(is_pubkey_certified(&payload, "certificantpub"));
        assert_eq!(payload["w"].as_str(), Some("skills/"));

        // And it is the SAME certificate the parsed path accepts, so the two
        // entry points agree on our own shape.
        assert!(verify_certificate(&signed, &authority.pub_key).is_ok());
    }
}
