#![allow(deprecated)]
//! User authentication and session management
//! Provides create/auth/leave/recall using BEAM's graph persistence

use super::encrypt::{aes_gcm_decrypt, aes_gcm_encrypt, decode_field, derive_aes_key_legacy};
use super::work::{encode_proof_legacy, work_bytes, work_bytes_legacy};
use super::{
    KeyPair, SeaError, SessionState, SessionStorage, User, WorkOptions, certify, decrypt,
    decrypt_symmetric, encrypt, encrypt_symmetric, generate_pair, is_pubkey_certified, secret,
    unwrap_envelope, verify_certificate_raw, verify_sync, work,
};
use crate::{Node, Value as BeamValue};
use rand::RngCore;
use serde_json::{Value as JsonValue, json};

impl User {
    /// Create a new user with alias and password.
    /// Stores encrypted key pair in BEAM's graph at `~@alias`.
    pub async fn create(alias: &str, pass: &str, db: &mut Node) -> Result<Self, SeaError> {
        let pair = generate_pair().await?;

        // Derive proof from alias + password
        let proof_input = format!("{}{}", alias, pass);
        // Generate random 9-byte salt per Gun.js convention
        let mut salt_bytes = [0u8; 9];
        rand::rng().fill_bytes(&mut salt_bytes);

        let proof = work(
            proof_input.as_bytes(),
            Some(&salt_bytes),
            WorkOptions::default(),
        )
        .await?;
        // Build key pair data to encrypt
        let auth_data = json!({
            "pub": pair.pub_key,
            "priv": pair.priv_key,
            "epub": pair.epub_key,
            "epriv": pair.epriv_key,
        });

        // Encrypt auth data with proof
        let encrypted_auth = encrypt_pass(&auth_data, &proof).await?;

        // Store in BEAM at ~@alias as JSON text
        let alias_payload = json!({
            "pub": pair.pub_key,
            "epub": pair.epub_key,
            "auth": encrypted_auth,
            "salt": BASE64_STANDARD.encode(salt_bytes),
        });
        let mut alias_node = db.get("~@").get(alias);
        let _ = alias_node
            .put(BeamValue::Text(alias_payload.to_string()))
            .await;

        let state = SessionState {
            pair,
            alias: Some(alias.to_string()),
            is_authenticated: true,
        };
        Ok(User::from_state(state))
    }

    /// Authenticate existing user from BEAM's graph.
    pub async fn auth(alias: &str, pass: &str, db: &mut Node) -> Result<Self, SeaError> {
        let mut alias_node = db.get("~@").get(alias);
        let value = alias_node.once(None).await.ok_or(SeaError::AuthFailed)?;

        let text = match value {
            BeamValue::Text(t) => t,
            _ => return Err(SeaError::AuthFailed),
        };

        let alias_data: JsonValue =
            serde_json::from_str(&text).map_err(|_| SeaError::AuthFailed)?;

        let encrypted_auth = alias_data.get("auth").ok_or(SeaError::AuthFailed)?;

        let salt_decoded = if let Some(salt_b64) = alias_data.get("salt").and_then(|v| v.as_str()) {
            decode_field(salt_b64, "alias salt")
                .unwrap_or_else(|_| alias.as_bytes().to_vec())
        } else {
            alias.as_bytes().to_vec()
        };

        let proof_input = format!("{}{}", alias, pass);
        // Derive ONCE and encode twice: PBKDF2 at 100 000 iterations is the
        // expensive part, and the two candidate proofs differ only in base64
        // alphabet. Gun's SEA.work emits standard padded; records written
        // before 2026-11-28 stored the url-safe unpadded form, and since only
        // the salt is persisted the encoding cannot be recovered from the
        // record — so both must be tried.
        let raw_key = work_bytes(
            proof_input.as_bytes(),
            Some(&salt_decoded),
            WorkOptions::default(),
        )
        .await?;
        let gun_proof = BASE64_STANDARD.encode(&raw_key);
        let decrypted = match decrypt_pass(encrypted_auth, &gun_proof).await {
            Ok(v) => v,
            Err(_) => {
                // Pre-2026-11-28 records differ in TWO ways, and they must be
                // undone TOGETHER: the proof was url-safe unpadded, and the
                // salt was fed to PBKDF2 as raw bytes rather than Latin-1 ->
                // UTF-8. Mixing the new derivation with the old alphabet (or
                // vice versa) yields a third, wrong key, so this branch pairs
                // them deliberately.
                //
                // Falling back is safe because AES-GCM authenticates: a wrong
                // key fails the tag check and can never produce plausible
                // garbage, so this cannot silently accept corrupt data.
                let legacy_key = work_bytes_legacy(
                    proof_input.as_bytes(),
                    &salt_decoded,
                    WorkOptions::default(),
                )
                .await?;
                let legacy_proof = encode_proof_legacy(&legacy_key);
                decrypt_pass(encrypted_auth, &legacy_proof)
                    .await
                    .map_err(|_| SeaError::AuthFailed)?
            }
        };

        let pair = KeyPair {
            pub_key: decrypted
                .get("pub")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            priv_key: decrypted
                .get("priv")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            epub_key: decrypted
                .get("epub")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            epriv_key: decrypted
                .get("epriv")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        };

        let state = SessionState {
            pair,
            alias: Some(alias.to_string()),
            is_authenticated: true,
        };
        Ok(User::from_state(state))
    }

    /// Create user directly from existing key pair.
    pub fn from_pair(pair: KeyPair, alias: Option<&str>) -> Self {
        let state = SessionState {
            pair,
            alias: alias.map(|s| s.to_string()),
            is_authenticated: true,
        };
        User::from_state(state)
    }

    /// Recall user from session storage.
    pub async fn recall(alias: &str, storage: &dyn SessionStorage) -> Result<Self, SeaError> {
        let pair = storage
            .load(alias)
            .await
            .map_err(|e| SeaError::SessionStorage(format!("{}", e)))?;

        if let Some(pair) = pair {
            let state = SessionState {
                pair,
                alias: Some(alias.to_string()),
                is_authenticated: true,
            };
            Ok(User::from_state(state))
        } else {
            Err(SeaError::AuthFailed)
        }
    }

    /// Save current session to storage.
    ///
    /// Note: clones the [`KeyPair`] and alias out of the session lock
    /// before awaiting `storage.save(...)` to keep the future `Send`.
    /// Holding the `std::sync::RwLock` read guard across an `.await`
    /// would make the returned future non-`Send` (the std guard is not
    /// `Send`), which breaks callers that need to await auth flows
    /// while holding a tokio lock (e.g. the MCP `identity_auth` tool).
    pub async fn save_to(&self, storage: &dyn SessionStorage) -> Result<(), SeaError> {
        let (alias, pair) = {
            let inner = self
                .inner
                .read()
                .map_err(|_| SeaError::SessionStorage("lock poisoned".to_string()))?;
            if !inner.is_authenticated {
                return Err(SeaError::NotAuthenticated);
            }
            let alias = inner.alias.clone().ok_or(SeaError::NotAuthenticated)?;
            let pair = inner.pair.clone();
            (alias, pair)
        }; // guard dropped here, before any await
        storage.save(&alias, &pair).await
    }
}

// --- Passphrase-based AES-GCM helpers (no KeyPair needed) ---

async fn encrypt_pass(data: &JsonValue, passphrase: &str) -> Result<JsonValue, SeaError> {
    let data = data.clone();
    let passphrase = passphrase.to_string();

    tokio::task::spawn_blocking(move || {
        let msg = serde_json::to_string(&data)
            .map_err(|e| SeaError::Encryption(format!("serialization: {}", e)))?;

        let mut salt = [0u8; 9];
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce);

        let aes_key = derive_key_sync(&passphrase, &salt)?;

        let ciphertext = aes_gcm_encrypt(&aes_key, &nonce, msg.as_bytes())?;

        // Standard padded base64 on write, matching gun/sea/user.js:117 which
        // stores the auth blob as `SEA{"ct":..,"iv":..,"s":..}` with the
        // alphabet `Buffer.toString('base64')` produces.
        Ok(json!({
            "ct": BASE64_STANDARD.encode(&ciphertext),
            "iv": BASE64_STANDARD.encode(nonce),
            "s": BASE64_STANDARD.encode(salt),
        }))
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
}

async fn decrypt_pass(encrypted: &JsonValue, passphrase: &str) -> Result<JsonValue, SeaError> {
    let encrypted = encrypted.clone();
    let passphrase = passphrase.to_string();

    tokio::task::spawn_blocking(move || {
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

        let ciphertext = decode_field(ct, "ct")?;
        let nonce = decode_field(iv, "iv")?;
        let salt = decode_field(s, "s")?;

        // Gun-correct KDF first, legacy lossy KDF as a fallback so auth blobs
        // written before the Latin-1 correction still open. A wrong guess fails
        // the AES-GCM tag, so the fallback cannot mis-decrypt.
        let gun_key = derive_key_sync(&passphrase, &salt)?;
        let plaintext = match aes_gcm_decrypt(&gun_key, &nonce, &ciphertext) {
            Ok(pt) => pt,
            Err(primary) => {
                let legacy_key = derive_aes_key_legacy(&passphrase, &salt)?;
                aes_gcm_decrypt(&legacy_key, &nonce, &ciphertext).map_err(|_| primary)?
            }
        };

        let text = String::from_utf8(plaintext)
            .map_err(|_| SeaError::Decryption("bad utf8".to_string()))?;

        serde_json::from_str(&text).map_err(|e| SeaError::Decryption(format!("bad json: {}", e)))
    })
    .await
    .map_err(|e| SeaError::Crypto(format!("task join error: {}", e)))?
}

// Passphrase-based key derivation uses the shared `derive_aes_key_sync` from
// `encrypt.rs` — SHA-256(key_string + salt_utf8), matching Gun.js aeskey.js.
use super::encrypt::derive_aes_key_sync as derive_key_sync;
use base64::prelude::*;

/// Builder for creating or authenticating users from a Node
pub struct UserBuilder<'a> {
    node: &'a mut Node,
}

impl Node {
    /// Begin user creation or authentication on this node
    pub fn user(&mut self) -> UserBuilder<'_> {
        UserBuilder { node: self }
    }
}

impl<'a> UserBuilder<'a> {
    /// Create a new user with alias and password
    pub async fn create(self, alias: &str, pass: &str) -> Result<User, SeaError> {
        User::create(alias, pass, self.node).await
    }

    /// Authenticate an existing user with alias and password
    pub async fn auth(self, alias: &str, pass: &str) -> Result<User, SeaError> {
        User::auth(alias, pass, self.node).await
    }
}

// ─── Social primitives: trust, grant, verify ───

/// Encode a path string for safe use as a graph key.
///
/// # The transformation is NOT injective
///
/// `/` maps to `__` with no escape sequence and no inverse, so the literal
/// path `a__b` and the nested path `a/b` encode to the *same* key (`a__b`).
/// Two distinct logical paths would then share one graph node: a trust
/// certificate written for one silently authorises the other, and a grant or
/// secret written for one is read out from under the other.
///
/// That is why `__` is **rejected** rather than encoded. On the accepted
/// domain -- inputs that contain no `__` -- the mapping *is* injective, so the
/// rejection restores the property without touching the encoding itself.
///
/// # Why reject instead of changing the encoding
///
/// A genuinely injective encoding (percent-escaping, length-prefixing, or a
/// real escape character) would migrate every existing key at all five call
/// sites *and* every grant, secret and trust node already on disk, for a
/// collision that today requires a caller to deliberately choose a path
/// containing a literal `__`. `trust` and `grant` are owner-initiated, so the
/// present risk is corruption-by-typo rather than privilege escalation.
///
/// WARNING: **if paths ever become peer-supplied, this rejection is NOT
/// sufficient and the encoding MUST become a real injective one.** A remote
/// peer choosing two colliding paths would turn a typo guard into a capability
/// confusion.
///
/// # Errors
///
/// `SeaError::InvalidPath` when `path` contains `__`. A dedicated variant is
/// used rather than reusing `Crypto`/`InvalidKey`: those name key-material
/// faults, and a caller reading "crypto error" for a malformed path string
/// would be misled about where the problem is.
fn encode_path(path: &str) -> Result<String, SeaError> {
    if path.contains("__") {
        return Err(SeaError::InvalidPath(format!(
            "path must not contain `__` (it is the encoded form of `/`): {:?}",
            path
        )));
    }
    Ok(path.replace('/', "__"))
}

impl User {
    /// Delegate write trust to a recipient for an optional path.
    /// Stores a capability certificate at `~{pub}/trust/{path}`.
    pub async fn trust(
        &self,
        recipient_pubkey: &str,
        path: Option<&str>,
        db: &mut Node,
    ) -> Result<(), SeaError> {
        // Clone out of the guard, then DROP it before the first `.await`.
        // A `std::sync::RwLock` read guard held across an await point makes the
        // future non-`Send`; that is exactly what the file-level
        // `#![allow(clippy::await_holding_lock)]` was hiding. The guard is not
        // needed past this clone, so holding it bought nothing and cost `Send`.
        let pair_owned = {
            let inner = self
                .inner
                .read()
                .map_err(|_| SeaError::SessionStorage("lock poisoned".to_string()))?;
            if !inner.is_authenticated {
                return Err(SeaError::NotAuthenticated);
            }
            inner.pair.clone()
        };
        let pair = &pair_owned;

        let certificants = vec![recipient_pubkey.to_string()];
        let policies = path.map(|p| json!({"w": p}));
        let signed = certify(&certificants, policies.as_ref(), pair).await?;

        let path_key = match path {
            Some(p) => encode_path(p)?,
            None => "global".to_string(),
        };
        let mut trust_node = db
            .get(&format!("~{}", pair.pub_key))
            .get("trust")
            .get(&path_key);
        // ⚠️ BOTH SIGNATURES MUST SURVIVE, and that dictates the shape.
        //
        // `certify` returns `{m,s}` — the certificate body plus the AUTHORITY's
        // signature over it. `verify_trust` needs that signature to prove the
        // authority granted the capability, and it verifies the raw `m` bytes
        // (a re-serialisation is lossy — see the note there).
        //
        // Wrapping only the certificate BODY in a location envelope would
        // destroy that signature. Wrapping the whole `{m,s}` as the payload
        // keeps both: an outer `{':','~'}` signing {#,.,:,>} for the gate, and
        // the inner `{m,s}` intact for `verify_trust`.
        //
        // Two signatures over two different claims, which is exactly right:
        // the outer one says "the authority wrote this HERE", the inner says
        // "the authority granted this CAPABILITY".
        trust_node
            .put_signed_json(BeamValue::Text(signed.to_string()), &signed, pair)
            .await
            .map_err(|e| SeaError::Crypto(format!("trust put failed: {}", e)))?;

        Ok(())
    }

    /// Grant a recipient access to decrypt data at a path.
    /// Stores signed ECDH-encrypted copies at `~{pub}/grant/{path}/{recipient}` and `~{pub}/grant/{path}/{my_pub}`.
    pub async fn grant(
        &self,
        recipient_pubkey: &str,
        recipient_epub: &str,
        data_path: &str,
        db: &mut Node,
    ) -> Result<(), SeaError> {
        // Clone out of the guard, then DROP it before the first `.await`.
        // A `std::sync::RwLock` read guard held across an await point makes the
        // future non-`Send`; that is exactly what the file-level
        // `#![allow(clippy::await_holding_lock)]` was hiding. The guard is not
        // needed past this clone, so holding it bought nothing and cost `Send`.
        let pair_owned = {
            let inner = self
                .inner
                .read()
                .map_err(|_| SeaError::SessionStorage("lock poisoned".to_string()))?;
            if !inner.is_authenticated {
                return Err(SeaError::NotAuthenticated);
            }
            inner.pair.clone()
        };
        let pair = &pair_owned;
        let path_key = encode_path(data_path)?;

        // 1. Retrieve or create a 16-byte random secret for this data path
        let sec = {
            let mut secret_node = db
                .get(&format!("~{}", pair.pub_key))
                .get("secrets")
                .get(&path_key);
            match secret_node.once(None).await {
                Some(BeamValue::Text(enc_text)) => {
                    // Accept BOTH envelope shapes. `{m,s}` is the legacy
                    // write format; `{':','~'}` is what `put_signed` now
                    // writes and what a real Gun peer writes.
                    //
                    // ⚠️ The old-format arm does NOT re-verify here, and that
                    // is deliberate rather than an oversight: its signature
                    // covers `{#: soul, .: key, :: payload, >: state}` and the
                    // `>` state is not available on this path (`once()` yields
                    // the value alone). Verification for that shape happens at
                    // INGEST — `Message::try_from` refuses an unverifiable
                    // child in signed space — which is the same boundary at
                    // which Gun verifies (`check.pub`). The AEAD tag below is
                    // then the integrity guard on the plaintext, under a key an
                    // attacker cannot forge.
                    let enc = unwrap_envelope(&enc_text)
                        .map_err(|e| SeaError::Decryption(format!("bad secret envelope: {}", e)))?;
                    decrypt(&enc, pair, None)
                        .await?
                        .as_str()
                        .ok_or_else(|| SeaError::Decryption("secret not string".into()))?
                        .to_string()
                }
                _ => {
                    let mut bytes = [0u8; 16];
                    rand::rng().fill_bytes(&mut bytes);
                    let new_sec = BASE64_URL_SAFE_NO_PAD.encode(bytes);
                    let enc = encrypt(&json!(new_sec), pair, None).await?;
                    // Signed AT the emitted location via `put_signed`, so the
                    // envelope covers `{#: soul, .: key, :: payload, >: state}`
                    // and a peer can tell this blob belongs HERE.
                    secret_node
                        .put_signed_json(BeamValue::Text(enc.to_string()), &enc, pair)
                        .await
                        .map_err(|e| SeaError::Crypto(format!("secret put failed: {}", e)))?;
                    new_sec
                }
            }
        };

        // 2. ECDH shared secret with recipient
        let dh = secret(recipient_epub, pair).await?;
        let dh_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(&dh)
            .map_err(|_| SeaError::Crypto("bad dh".into()))?;

        // 3. Encrypt data secret with shared secret
        let enc_for_recipient = encrypt_symmetric(&json!(sec), &dh_bytes).await?;

        // 4a. Store recipient copy
        let mut grant_node = db
            .get(&format!("~{}", pair.pub_key))
            .get("grant")
            .get(&path_key)
            .get(recipient_pubkey);
        grant_node
            .put_signed_json(
                BeamValue::Text(enc_for_recipient.to_string()),
                &enc_for_recipient,
                pair,
            )
            .await
            .map_err(|e| SeaError::Crypto(format!("grant put failed: {}", e)))?;

        // 4b. Store owner backup, encrypted under the SAME key agreement the
        // reader derives.
        //
        // `accept_grant` opens every copy with
        // `decrypt_symmetric(enc, secret(owner_epub, pair))` -- the raw
        // ECDH(epriv, owner_epub) x-coordinate as the AES key. The recipient
        // copy above already satisfies that contract
        // (`encrypt_symmetric(.., &dh_bytes)`, where `dh_bytes` is the same
        // ECDH secret from the granting side).
        //
        // The owner copy used to call `encrypt(&json!(sec), pair, None)`,
        // which is a DIFFERENT KDF -- `SHA256(epriv + salt)` -- and emits an
        // `s` salt field the symmetric reader never reads. So the owner could
        // never decrypt their own backup: the signature verified and the AEAD
        // then failed, every time.
        //
        // Fixing the WRITER rather than the reader keeps the two copies
        // symmetric and leaves the single reader contract untouched.
        // ECDH(epriv, own_epub) is a valid self key agreement and is derivable
        // only by the holder of the private key, which is exactly the
        // confidentiality property this backup needs.
        //
        // NOTE: any owner backup written before this change is encrypted with
        // the old `SHA256(epriv + salt)` key and remains undecryptable by
        // `accept_grant`. That is accepted, not migrated -- see the
        // `owner_backup_written_by_old_writer_is_unrecoverable` test.
        let owner_epub = pair
            .epub_key
            .as_ref()
            .ok_or_else(|| SeaError::Crypto("no epub".into()))?;
        let owner_dh = secret(owner_epub, pair).await?;
        let owner_dh_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(&owner_dh)
            .map_err(|_| SeaError::Crypto("bad owner dh".into()))?;
        let enc_for_owner = encrypt_symmetric(&json!(sec), &owner_dh_bytes).await?;
        let mut owner_grant_node = db
            .get(&format!("~{}", pair.pub_key))
            .get("grant")
            .get(&path_key)
            .get(&pair.pub_key);
        owner_grant_node
            .put_signed_json(
                BeamValue::Text(enc_for_owner.to_string()),
                &enc_for_owner,
                pair,
            )
            .await
            .map_err(|e| SeaError::Crypto(format!("owner grant put failed: {}", e)))?;

        Ok(())
    }

    /// Encrypt and store data under a self-derived symmetric key.
    /// Only this user can decrypt it — the key comes from ECDH(self.pub, self.priv).
    /// Stored at `~{pub}/secret/{path_key}` as a signed payload.
    pub async fn secret(
        &self,
        data: &JsonValue,
        path: &str,
        db: &mut Node,
    ) -> Result<(), SeaError> {
        // Clone out of the guard, then DROP it before the first `.await`.
        // A `std::sync::RwLock` read guard held across an await point makes the
        // future non-`Send`; that is exactly what the file-level
        // `#![allow(clippy::await_holding_lock)]` was hiding. The guard is not
        // needed past this clone, so holding it bought nothing and cost `Send`.
        let pair_owned = {
            let inner = self
                .inner
                .read()
                .map_err(|_| SeaError::SessionStorage("lock poisoned".to_string()))?;
            if !inner.is_authenticated {
                return Err(SeaError::NotAuthenticated);
            }
            inner.pair.clone()
        };
        let pair = &pair_owned;
        let path_key = encode_path(path)?;
        let user_root = format!("~{}", pair.pub_key);

        // Derive self-symmetric key: ECDH with own ephemeral public key
        let epub = pair
            .epub_key
            .as_ref()
            .ok_or_else(|| SeaError::Crypto("no epub".into()))?;
        let dh = secret(epub, pair).await?;
        let dh_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(&dh)
            .map_err(|_| SeaError::Crypto("bad dh".into()))?;

        // Encrypt and sign
        let enc = encrypt_symmetric(data, &dh_bytes).await?;

        let mut secret_node = db.get(&user_root).get("secret").get(&path_key);
        secret_node
            .put_signed_json(BeamValue::Text(enc.to_string()), &enc, pair)
            .await
            .map_err(|e| SeaError::Crypto(format!("secret put failed: {}", e)))?;

        Ok(())
    }
}

/// Verify a trust certificate from the graph.
/// Returns true if `writer_pubkey` is certified by `authority_pubkey` for the given path.
pub async fn verify_trust(
    authority_pubkey: &str,
    writer_pubkey: &str,
    path: Option<&str>,
    db: &mut Node,
) -> Result<bool, SeaError> {
    let path_key = match path {
        Some(p) => encode_path(p)?,
        None => "global".to_string(),
    };
    let mut trust_node = db
        .get(&format!("~{}", authority_pubkey))
        .get("trust")
        .get(&path_key);

    let cert_text = match trust_node.once(None).await {
        Some(BeamValue::Text(t)) => t,
        _ => return Ok(false),
    };

    // ⚠️ VERIFY THE RECEIVED BYTES, NOT A RE-SERIALISATION.
    //
    // This used to parse the whole envelope into a `JsonValue` and call
    // `verify_certificate` (the lossy path). That was WRONG for a real peer,
    // and the reason is subtle enough to spell out:
    //
    // `verify_certificate`'s object branch re-serialises `m` through
    // `serde_json`, whose `BTreeMap` is ALPHABETICAL. Gun has TWO
    // `JSON.stringifyAsync` implementations and which one was installed at
    // `SEA.sign` time decides the signed byte order:
    //
    //   * `gun/sea/shim.js` installs a plain `JSON.stringify` fallback
    //     (`||=`) -> INSERTION order.
    //   * `gun/lib/yson.js` overrides it with a deep key sort
    //     (`Object.keys(data).sort()`, lib/yson.js:199) -> ALPHABETICAL.
    //
    // `gun/index.js` (Node) pulls yson in; the browser bundle `gun.js` does
    // NOT. So a Node peer signs alphabetically and a BROWSER PEER SIGNS
    // INSERTION-ORDERED -- and the lossy path can only ever reproduce the
    // first. Measured: the same `{c,e,r,w,rb,wb}` cert signs as
    // `{"c","e","r","rb","w","wb"}` under yson and
    // `{"c","e","r","w","rb","wb"}` without it.
    //
    // `verify_certificate_raw` verifies the text as received and reproduces
    // BOTH. That is why this is a faithfulness fix, not a preference:
    // `direction_i_lossy_verifier_is_alphabetical_only_raw_is_faithful`
    // pins the pair of verdicts, and `direction_h` could not see this because
    // its probe helper hashes via `shim.stringify` (the sorted variant), so
    // it only ever produced alphabetical bytes.
    //
    // Mirrors `src/message.rs`'s wire-ingest gate, which already does this via
    // `CertEnv { m: &RawValue, s: &str }`. `raw_value` on the parse recovers
    // the exact bytes without a second string round-trip.
    #[derive(serde::Deserialize)]
    struct TrustEnv<'a> {
        m: &'a serde_json::value::RawValue,
        s: &'a str,
    }

    // The stored value is a LOCATION envelope whose payload is the certificate
    // envelope. Strip the outer layer, keeping the inner bytes verbatim so
    // `verify_certificate_raw` sees exactly what the authority signed.
    //
    // A legacy value (written before location binding) is the bare `{m,s}`, so
    // both shapes must parse. Detected by shape, not by try/retry.
    //
    // ⚠️ WHY THIS DOES NOT CALL `sea::unwrap_envelope`: that helper PARSES the
    // payload and hands back a `JsonValue`. Here the inner bytes must reach
    // `verify_certificate_raw` EXACTLY as the authority signed them, and
    // re-serialising a parsed value reorders keys (serde_json uses a BTreeMap
    // without `preserve_order`) and would invalidate every certificate. So the
    // duplication is load-bearing, not neglect — which is exactly why the
    // ambiguity guard has to exist in both places rather than being inherited.
    // The pair test in `tests/envelope_pair_agreement.rs` holds the two in
    // agreement on the property that matters: same input, same payload.
    let cert_text = {
        let outer: JsonValue =
            serde_json::from_str(&cert_text).map_err(|_| SeaError::VerificationFailed)?;
        match (outer.get(":"), outer.get("m")) {
            // ⚠️ AMBIGUITY IS REFUSED HERE TOO. This is the THIRD surface that
            // decides which field is the payload, and it decided by its own
            // rule: `(Some(:), None)` unwraps, anything else passes the whole
            // object through. A frame carrying BOTH fields therefore handed the
            // entire outer object to `TrustEnv`, which reads `m` — silently
            // ignoring the `:` sibling. The gate refuses that shape today, so
            // this is unreachable from ingest; it is latent, and the point of
            // the ingest guard is that the next narrowed gate does not turn a
            // reader inconsistency into a data loss.
            (Some(_), Some(_)) => return Err(SeaError::VerificationFailed),
            // Location envelope wrapping the cert envelope: re-serialise the
            // INNER object. Lossless here because the inner object is the cert
            // envelope itself, whose own `m` is a string and stays byte-exact.
            (Some(payload), None) => payload.to_string(),
            _ => cert_text,
        }
    };

    let env: TrustEnv = serde_json::from_str(&cert_text).map_err(|_| SeaError::VerificationFailed)?;

    let payload = verify_certificate_raw(env.m.get(), env.s, authority_pubkey)
        .map_err(|_| SeaError::VerificationFailed)?;

    Ok(is_pubkey_certified(&payload, writer_pubkey))
}

/// Accept a grant and return the shared decryption secret for a data path.
pub async fn accept_grant(
    data_path: &str,
    owner_pubkey: &str,
    owner_epub: &str,
    pair: &KeyPair,
    db: &mut Node,
) -> Result<String, SeaError> {
    let path_key = encode_path(data_path)?;
    let mut grant_node = db
        .get(&format!("~{}", owner_pubkey))
        .get("grant")
        .get(&path_key)
        .get(&pair.pub_key);

    let enc_text = grant_node
        .once(None)
        .await
        .and_then(|v| match v {
            BeamValue::Text(t) => Some(t),
            _ => None,
        })
        .ok_or_else(|| SeaError::Decryption("no grant found".into()))?;

    let outer: JsonValue = serde_json::from_str(&enc_text)
        .map_err(|e| SeaError::Decryption(format!("bad grant json: {}", e)))?;

    // ⚠️ THIRD SURFACE THAT PICKS A PAYLOAD FIELD — refused consistently.
    //
    // This site orders old-format FIRST (`:` && `~`), which happens to agree
    // with the ingest gate's precedence. That agreement is currently a
    // coincidence of two independent rules, not a construction. The gate now
    // refuses `m` + `:` outright, so state it here too: three surfaces deciding
    // is the defect shape, and the only durable fix is each one refusing the
    // ambiguous input rather than each one happening to prefer the same field.
    if outer.get("m").is_some() && outer.get(":").is_some() {
        return Err(SeaError::Decryption(
            "ambiguous grant envelope: carries both `m` and `:`".into(),
        ));
    }

    let enc_json = if outer.get(":").is_some() && outer.get("~").is_some() {
        // Old-format envelope — what `put_signed` writes and what a real Gun
        // peer writes. Unwrap to the `:` payload.
        //
        // ⚠️ LIKE THE SECRET READ, THIS IS NOT RE-VERIFIED HERE. The signature
        // covers `{#, ., :, >}` and the `>` state is unavailable on this path,
        // so the signature cannot be reconstructed — verification happened at
        // ingest (`Message::try_from`), which is Gun's own boundary. What
        // remains here is the AEAD tag, under a key derived by ECDH from the
        // owner's epub and the caller's private key, which an attacker cannot
        // forge. Note this is WEAKER than the `{m,s}` arm below, which
        // re-verifies byte-exactly; that asymmetry is inherent to the format,
        // not a choice.
        outer[":"].clone()
    } else if outer.get("m").is_some() && outer.get("s").is_some() {
        // The grant blob is a SEA envelope and MUST be verified before its
        // ciphertext is handed to the AEAD.
        //
        // Who signed it: `User::grant` signs every copy with the OWNER's pair —
        // both the recipient copy (`sign_value(&enc_for_recipient, pair)`) and
        // the owner backup (`sign_value(&enc_for_owner, pair)`), where `pair` is
        // the granting user's. The blob we are reading lives at
        // `~{owner_pubkey}/grant/{path}/{recipient_pub}`, so the signer is the
        // owner, and `owner_pubkey` is the key to verify against.
        //
        // `m` is a JSON *string*, so `verify_sync` is byte-exact here: the
        // signed bytes are the string's content, which a parsed Value still
        // holds verbatim. No `_raw` variant is needed on this path.
        verify_sync(&outer, owner_pubkey)
            .map_err(|_| SeaError::VerificationFailed)?;

        let msg = outer["m"]
            .as_str()
            .ok_or_else(|| SeaError::Decryption("m not string".into()))?;
        serde_json::from_str(msg).map_err(|e| SeaError::Decryption(format!("bad m: {}", e)))?
    } else {
        // Legacy bare payload — written before grant blobs were wrapped in a
        // SEA envelope. There is no signature to check, so the AES-GCM AEAD tag
        // is the sole integrity guard; it is still substantive, because the key
        // is derived by ECDH from the owner's epub and the caller's private key
        // and an attacker cannot forge a tag without it.
        outer
    };

    let dh = secret(owner_epub, pair).await?;
    let dh_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(&dh)
        .map_err(|_| SeaError::Decryption("bad dh".into()))?;

    let sec_json = decrypt_symmetric(&enc_json, &dh_bytes).await?;
    let sec = sec_json
        .as_str()
        .ok_or_else(|| SeaError::Decryption("secret not string".into()))?;
    Ok(sec.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sea::{generate_pair, sign_value};

    /// A newly created user must be able to authenticate with the same
    /// passphrase. This is the plain create -> auth round trip under the
    /// gun-correct derivation.
    #[tokio::test]
    async fn create_then_auth_roundtrips() {
        let mut node = crate::Node::new();
        let created = User::create("alice_rt", "passA", &mut node).await.unwrap();
        let expected_pub = created.pub_key();

        let authed = User::auth("alice_rt", "passA", &mut node).await.unwrap();
        assert_eq!(authed.pub_key(), expected_pub);
        assert!(authed.alias().is_some());
    }

    /// Wrong passphrase must fail, and must fail as `AuthFailed` rather than
    /// leaking whether the alias exists.
    #[tokio::test]
    async fn auth_rejects_wrong_passphrase() {
        let mut node = crate::Node::new();
        User::create("alice_bad", "passA", &mut node).await.unwrap();
        let err = User::auth("alice_bad", "wrongpass", &mut node)
            .await
            .expect_err("wrong passphrase must not authenticate");
        assert!(matches!(err, SeaError::AuthFailed), "got {err:?}");
    }

    /// REGRESSION — the paired legacy fallback.
    ///
    /// Records written before 2026-11-28 differ from current ones in TWO
    /// independent ways, and they must be undone together:
    ///
    ///   * the proof string was url-safe unpadded (now standard padded), and
    ///   * the salt reached PBKDF2 as raw bytes (gun crosses Latin-1 -> UTF-8).
    ///
    /// Mixing one new half with one old half yields a third, wrong key, so a
    /// test that only flips the alphabet would pass against a broken pairing.
    /// This fixture builds a genuinely old record and requires it to open.
    #[tokio::test]
    async fn legacy_auth_record_still_authenticates() {
        use crate::sea::WorkOptions;
        use crate::sea::work::work_bytes_legacy;

        // A salt with high bytes, chosen so the two derivations provably
        // differ (see the measured vector in work.rs).
        let salt: [u8; 9] = [0x00, 0x7f, 0x80, 0xff, 0x41, 0x42, 0x43, 0x44, 0x45];
        let alias = "alice_legacy";
        let pass = "passL";

        let pair = crate::sea::generate_pair().await.unwrap();
        let auth_data = json!({
            "pub": pair.pub_key,
            "priv": pair.priv_key,
            "epub": pair.epub_key,
            "epriv": pair.epriv_key,
        });

        // --- reproduce the OLD writer exactly ---
        let proof_input = format!("{}{}", alias, pass);
        let legacy_raw = work_bytes_legacy(
            proof_input.as_bytes(),
            &salt,
            WorkOptions::default(),
        )
        .await
        .unwrap();
        let legacy_proof = super::encode_proof_legacy(&legacy_raw);
        let old_auth = super::encrypt_pass(&auth_data, &legacy_proof)
            .await
            .unwrap();

        // Sanity: the new derivation must NOT produce this same proof, or the
        // fixture would be unable to distinguish the pairing.
        let new_proof = crate::sea::work::work(
            proof_input.as_bytes(),
            Some(&salt),
            WorkOptions::default(),
        )
        .await
        .unwrap();
        assert_ne!(
            new_proof, legacy_proof,
            "fixture cannot distinguish the derivations; pick a salt with high bytes"
        );

        let mut node = crate::Node::new();
        let payload = json!({
            "pub": pair.pub_key,
            "epub": pair.epub_key,
            "auth": old_auth,
            "salt": BASE64_STANDARD.encode(salt),
        });
        let mut n = node.get("~@").get(alias);
        let _ = n.put(BeamValue::Text(payload.to_string())).await;

        // --- the assertion: the paired fallback opens it ---
        let authed = User::auth(alias, pass, &mut node)
            .await
            .expect("a pre-fix record must still authenticate");
        assert_eq!(authed.pub_key(), pair.pub_key);
        assert_eq!(authed.pair().priv_key, pair.priv_key);
    }

    /// Read the raw text stored at `~{owner}/grant/{path_key}/{leaf}`.
    async fn read_grant(
        node: &mut Node,
        owner_pub: &str,
        path_key: &str,
        leaf: &str,
    ) -> Option<String> {
        let mut n = node
            .get(&format!("~{}", owner_pub))
            .get("grant")
            .get(path_key)
            .get(leaf);
        match n.once(None).await {
            Some(BeamValue::Text(t)) => Some(t),
            _ => None,
        }
    }

    async fn write_grant(
        node: &mut Node,
        owner_pub: &str,
        path_key: &str,
        leaf: &str,
        text: &str,
    ) {
        let mut n = node
            .get(&format!("~{}", owner_pub))
            .get("grant")
            .get(path_key)
            .get(leaf);
        let _ = n.put(BeamValue::Text(text.to_string())).await;
    }

    /// Build the (alice, bob, node) fixture with alice having granted bob
    /// access to `docs/shared`.
    async fn granted_fixture() -> (User, User, Node) {
        let mut node = crate::Node::new();
        let alice = User::create("alice_g", "passA", &mut node).await.unwrap();
        let bob = User::create("bob_g", "passB", &mut node).await.unwrap();

        let bob_pair = bob.pair();
        alice
            .grant(
                &bob_pair.pub_key,
                bob_pair.epub_key.as_ref().unwrap(),
                "docs/shared",
                &mut node,
            )
            .await
            .unwrap();

        (alice, bob, node)
    }

    /// Baseline — a valid grant still round-trips with the new ECDSA gate in
    /// front of the AEAD. Without this there is no evidence the guard is a
    /// second gate rather than a replacement for the first.
    #[tokio::test]
    async fn accept_grant_valid_roundtrip() {
        let (alice, bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        let sec = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &bob_pair,
            &mut node,
        )
        .await
        .expect("a well-formed grant must still be accepted");

        assert!(!sec.is_empty(), "the recovered secret must not be empty");
    }

    /// Both grant copies are LOCATION envelopes whose payload is the encrypted
    /// object — never a JSON string of it.
    ///
    /// # What this test no longer asserts, and why that is correct
    ///
    /// It used to call `verify_sync` on the stored value. That became
    /// impossible BY DESIGN: the signature covers `{#soul, .key, :payload,
    /// >state}`, and `>` is not recoverable from a `once()` read (which yields
    /// the value alone). Verification moved to the INBOUND gate
    /// (`Message::try_from`) — Gun's own boundary, `check.pub` — and the read
    /// path keeps only the AEAD. See
    /// `beam_sign_value_old_format_arc_2026_11_28`.
    ///
    /// So this asserts what IS true at this layer: the exact shape the writer
    /// emits, for both copies. A regression to `{m,s}` or to a string payload
    /// both break here.
    #[tokio::test]
    async fn accept_grant_copies_carry_a_location_envelope() {
        let (alice, bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        for (label, leaf) in [
            ("owner backup", alice_pair.pub_key.clone()),
            ("recipient copy", bob_pair.pub_key.clone()),
        ] {
            let text = read_grant(&mut node, &alice_pair.pub_key, "docs__shared", &leaf)
                .await
                .unwrap_or_else(|| panic!("{label} must exist"));

            let env: JsonValue = serde_json::from_str(&text).unwrap();

            // Old-format location envelope: `:` payload + `~` signature.
            assert!(
                env.get(":").is_some() && env.get("~").is_some(),
                "{label} must be an old-format {{':','~'}} location envelope, got {text}"
            );

            // NOT the retired new-format shape.
            assert!(
                env.get("m").is_none() && env.get("s").is_none(),
                "{label} must not be a new-format {{m,s}} envelope; its signature                  binds payload only and cannot say where the value belongs"
            );

            // The payload is the encrypted OBJECT, not a string containing one.
            // A string here is what made `decrypt` fail `Decryption("missing ct")`.
            //
            // `ct` + `iv` are the invariant: both grant copies are written with
            // `encrypt_symmetric`, which emits exactly those two. The `s` field
            // belongs to the ASYMMETRIC `encrypt` path (it carries the ephemeral
            // public key) and is deliberately absent here — asserting it on this
            // path would have described a shape the writer never produces.
            let payload = env.get(":").expect("payload");
            assert!(
                payload.is_object(),
                "{label} payload must be an object ({{ct,iv}}), got {payload}"
            );
            for field in ["ct", "iv"] {
                assert!(
                    payload.get(field).is_some(),
                    "{label} payload must carry `{field}`, got {payload}"
                );
            }
        }
    }

    /// **PIN — the read path does NOT verify the envelope signature.**
    ///
    /// This is the deliberate asymmetry, stated rather than hidden. The
    /// old-format signature covers `{#soul, .key, :payload, >state}`; `>` is
    /// not available on a `once()` read, so the signature cannot be
    /// reconstructed here. Verification belongs at the INBOUND gate, which is
    /// where the blob entered local storage in the first place — so a value
    /// being read locally has already passed it.
    ///
    /// # Why a test that accepts a tampered signature is worth having
    ///
    /// Because the alternative is a silent assumption. If someone later adds
    /// read-side signature checking, this goes RED and they must update it
    /// deliberately — they cannot mistake the change for a refactor.
    ///
    /// The tamper must be one the AEAD cannot see: flipping `~` leaves the
    /// ciphertext untouched, so the payload still opens. That is the whole
    /// point — it isolates the layer being described.
    #[tokio::test]
    async fn pin_read_path_does_not_verify_the_envelope_signature() {
        let (alice, bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        let text = read_grant(&mut node, &alice_pair.pub_key, "docs__shared", &bob_pair.pub_key)
            .await
            .expect("recipient copy must exist");
        let mut env: JsonValue = serde_json::from_str(&text).unwrap();

        // Corrupt the signature only. Ciphertext untouched.
        let sig = env["~"].as_str().expect("signature").to_string();
        let mut chars: Vec<char> = sig.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        env["~"] = json!(chars.into_iter().collect::<String>());

        write_grant(
            &mut node,
            &alice_pair.pub_key,
            "docs__shared",
            &bob_pair.pub_key,
            &env.to_string(),
        )
        .await;

        // The AEAD is the read-layer guard, and it is untouched — so this opens.
        accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &bob_pair,
            &mut node,
        )
        .await
        .expect(
            "read path must not reject on the envelope signature: verification is \
             the INBOUND gate's job (`Message::try_from`), and the AEAD is what \
             guards this layer. If this now fails, read-side verification was \
             added -- update this pin deliberately rather than deleting it.",
        );
    }

    /// Adversarial — corrupted ciphertext is rejected by the AEAD.
    ///
    /// This is the read layer's actual guarantee, and it is independent of the
    /// envelope signature: even a blob whose signature was valid at ingest
    /// cannot have its `ct` corrupted and still open, because the AES-GCM tag
    /// covers it under a key derived by ECDH from the owner's epub.
    ///
    /// ⚠️ The re-sign step this test used to perform is gone: re-signing now
    /// produces the retired `{m,s}` shape, which the writer no longer emits and
    /// the gate refuses. An attacker cannot re-sign as the owner anyway, so the
    /// old framing was measuring less than it claimed.
    #[tokio::test]
    async fn accept_grant_rejects_tampered_ciphertext() {
        let (alice, bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        let text = read_grant(&mut node, &alice_pair.pub_key, "docs__shared", &bob_pair.pub_key)
            .await
            .expect("recipient copy must exist");
        let mut env: JsonValue = serde_json::from_str(&text).unwrap();

        // Payload lives at `:` in the location envelope.
        let mut enc = env[":"].clone();
        assert!(enc.is_object(), "payload must be the enc object, got {enc}");

        let ct = enc["ct"].as_str().expect("ct").to_string();
        let mut chars: Vec<char> = ct.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        enc["ct"] = json!(chars.into_iter().collect::<String>());
        env[":"] = enc;

        write_grant(
            &mut node,
            &alice_pair.pub_key,
            "docs__shared",
            &bob_pair.pub_key,
            &env.to_string(),
        )
        .await;

        let res = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &bob_pair,
            &mut node,
        )
        .await;

        assert!(
            res.is_err(),
            "a grant with corrupted ciphertext must fail the AEAD"
        );
    }

    /// Security, read layer — a grant blob opens ONLY for the key pair it was
    /// encrypted to.
    ///
    /// # Why this replaced "rejects a wrong signer"
    ///
    /// The old test proved that a blob signed by Mallory was refused. That
    /// check no longer exists at read (verification is the inbound gate's job —
    /// see `pin_read_path_does_not_verify_the_envelope_signature`), so keeping
    /// the assertion would have required re-adding a check the design removed.
    ///
    /// What DOES hold here, and is worth pinning, is stronger in one sense: the
    /// symmetric key comes from ECDH(owner epub, recipient priv). A third party
    /// holding the identical stored blob cannot open it, because it cannot
    /// derive that key. An impostor therefore gains nothing from being able to
    /// copy the bytes.
    #[tokio::test]
    async fn accept_grant_opens_only_for_the_addressed_recipient() {
        let (alice, bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        // Control: the addressed recipient opens it.
        accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &bob_pair,
            &mut node,
        )
        .await
        .expect("control: the addressed recipient must be able to open the grant");

        // Mallory derives her own ECDH secret against alice's epub. It is a
        // well-formed key, just not the right one -- so the AEAD tag fails.
        let mallory = generate_pair().await.unwrap();
        let res = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &mallory,
            &mut node,
        )
        .await;

        assert!(
            res.is_err(),
            "a grant addressed to bob must not open for a third party"
        );
    }
    // ─── T3.2: encode_path non-injectivity ───
    //
    // `encode_path` maps `/` -> `__` with no escape and no inverse, so the
    // literal `a__b` and the nested `a/b` would collide on one graph key.
    // The boundary now REJECTS `__` rather than mangle it. These tests pin
    // both halves: the collision is real, and the reject closes it.

    /// The collision is real: `a__b` and `a/b` DO map to the same key when the
    /// guard is absent. This is the defect the rejection exists to prevent, so
    /// it is asserted directly rather than assumed.
    #[test]
    fn encode_path_would_collide_without_the_guard() {
        // The transformation under rejection, spelled out so the test states
        // the collision rather than implying it.
        let literal = "a__b".replace('/', "__");
        let nested = "a/b".replace('/', "__");
        assert_eq!(
            literal, nested,
            "the raw transformation must collide, or the guard guards nothing"
        );
        assert_eq!(literal, "a__b");
    }

    /// A literal `__` in a caller-chosen path is refused.
    #[test]
    fn encode_path_rejects_literal_double_underscore() {
        let err = encode_path("a__b").expect_err("`__` must be rejected");
        assert!(
            matches!(err, SeaError::InvalidPath(_)),
            "want InvalidPath, got {err:?}"
        );
    }

    /// The nested form is the legitimate one and still encodes exactly as
    /// before -- the rejection must not narrow the accepted domain for
    /// ordinary paths.
    #[test]
    fn encode_path_accepts_nested_path() {
        assert_eq!(
            encode_path("a/b").expect("nested path must be accepted"),
            "a__b"
        );
        assert_eq!(encode_path("x/y/z").unwrap(), "x__y__z");
    }

    /// The round-trip SHAPE, documented by test even though no decoder exists.
    ///
    /// There is deliberately no `decode_path`: the encoding is one-way and the
    /// key is only ever compared, never rendered back to a path. This test
    /// records that decision so a future reader does not "helpfully" add an
    /// inverse that would have to un-ambiguate `__`.
    #[test]
    fn encode_path_is_one_way_by_design() {
        let key = encode_path("docs/shared").unwrap();
        assert_eq!(key, "docs__shared");
        // Two distinct source paths produce two distinct keys, which is the
        // injectivity we actually need on the accepted domain.
        let other = encode_path("docs/shared/v2").unwrap();
        assert_ne!(key, other);
    }

    /// Adversarial boundaries around the guard.
    #[test]
    fn encode_path_boundary_cases() {
        // Empty is accepted -- an empty path is odd but not a collision: it
        // cannot be confused with any nested form.
        assert_eq!(encode_path("").expect("empty is allowed"), "");

        // A path of ONLY the separator is rejected: it is exactly what `/`
        // encodes to, so accepting it would collide with the root path.
        assert!(encode_path("__").is_err(), "`__` alone must be rejected");

        // Leading and trailing `__` are rejected too -- the collision does not
        // care where the doubled underscore sits.
        assert!(encode_path("__lead").is_err(), "leading `__` rejected");
        assert!(encode_path("trail__").is_err(), "trailing `__` rejected");
        assert!(encode_path("mid__dle").is_err(), "interior `__` rejected");

        // A single underscore is harmless: it is not the encoded form of `/`.
        assert_eq!(
            encode_path("a_b").expect("single underscore is fine"),
            "a_b"
        );
    }

    /// End-to-end: the reject reaches the public API, not just the helper.
    /// A `trust` call with a colliding path must fail rather than silently
    /// write a certificate the other path could read.
    #[tokio::test]
    async fn trust_rejects_a_colliding_path() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_collide", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_collide", "passB", &mut node)
            .await
            .unwrap();
        let bob_pair = bob.pair();

        let res = alice
            .trust(&bob_pair.pub_key, Some("a__b"), &mut node)
            .await;
        assert!(
            matches!(res, Err(SeaError::InvalidPath(_))),
            "trust must surface InvalidPath, got {res:?}"
        );

        // Control: the legitimate nested form still works, so the reject did
        // not close the happy path.
        alice
            .trust(&bob_pair.pub_key, Some("a/b"), &mut node)
            .await
            .expect("the nested form must still be accepted");
    }

    // ─── T3.3: the owner backup key-derivation mismatch ───

    /// REGRESSION for the defect this commit fixes: the owner's own backup at
    /// `~{owner}/grant/{path}/{owner_pub}` must decrypt through
    /// `accept_grant`.
    ///
    /// Before the fix this failed at the AEAD: the writer used
    /// `SHA256(epriv + salt)` and the reader used the raw ECDH x-coordinate.
    /// Watched red first -- see the commit message.
    #[tokio::test]
    async fn owner_backup_roundtrips_through_accept_grant() {
        let (alice, _bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();

        // Read the owner copy exactly as `accept_grant` would: owner_pubkey is
        // alice, and the `pair` is alice's own.
        let recovered = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &alice_pair,
            &mut node,
        )
        .await
        .expect("the owner must be able to decrypt their own backup");

        assert!(!recovered.is_empty(), "recovered secret must not be empty");
    }

    /// Both copies must yield the SAME secret.
    ///
    /// This is the property that makes the backup a backup: if the owner and
    /// the recipient recovered different secrets, one of them would be
    /// decrypting the wrong data.
    #[tokio::test]
    async fn owner_and_recipient_recover_the_same_secret() {
        let (alice, bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();
        let alice_epub = alice_pair.epub_key.as_ref().unwrap();

        let from_owner = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_epub,
            &alice_pair,
            &mut node,
        )
        .await
        .expect("owner copy must decrypt");

        let from_recipient = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_epub,
            &bob_pair,
            &mut node,
        )
        .await
        .expect("recipient copy must decrypt");

        assert_eq!(
            from_owner, from_recipient,
            "both copies must carry the same data secret"
        );
    }

    /// A backup written by the OLD writer is unrecoverable, and that is
    /// accepted rather than migrated.
    ///
    /// This test writes exactly what the old `grant()` produced --
    /// `encrypt(&json!(sec), pair, None)` under `SHA256(epriv + salt)` -- and
    /// asserts `accept_grant` refuses it. Asserting the failure is the point:
    /// it pins the migration decision so nobody silently "fixes" the reader to
    /// accept a key the writer no longer produces.
    #[tokio::test]
    async fn owner_backup_written_by_old_writer_is_unrecoverable() {
        let (alice, _bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();

        // Reproduce the OLD owner-backup bytes byte-for-byte. The secret value
        // is irrelevant -- only the KDF matters to this assertion.
        let legacy_enc = encrypt(&json!("AAAABBBBCCCCDDDDEEEEFF"), &alice_pair, None)
            .await
            .expect("old-writer encryption must succeed");
        let legacy_signed = sign_value(&legacy_enc, &alice_pair).await.unwrap();
        let legacy_text = match legacy_signed {
            BeamValue::Text(t) => t,
            other => panic!("sign_value returned {other:?}"),
        };

        // The signature over this legacy blob is valid, so a rejection cannot
        // be blamed on the gate.
        let legacy_json: JsonValue = serde_json::from_str(&legacy_text).unwrap();
        verify_sync(&legacy_json, &alice_pair.pub_key)
            .expect("control: the legacy blob is correctly signed");

        write_grant(
            &mut node,
            &alice_pair.pub_key,
            "docs__shared",
            &alice_pair.pub_key,
            &legacy_text,
        )
        .await;

        let res = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &alice_pair,
            &mut node,
        )
        .await;

        assert!(
            res.is_err(),
            "an owner backup under the RETIRED `SHA256(epriv+salt)` KDF must stay \
             unrecoverable through accept_grant; if this starts passing, the \
             reader has been changed to accept a key the writer no longer makes"
        );
    }

    /// The owner backup is AEAD-protected: corrupted ciphertext is rejected.
    ///
    /// Same layer as `accept_grant_rejects_tampered_ciphertext`, on the owner's
    /// own copy. The re-sign step is gone for the same reason — re-signing now
    /// emits the retired shape, and an attacker could not produce it anyway.
    #[tokio::test]
    async fn owner_backup_rejects_tampered_ciphertext() {
        let (alice, _bob, mut node) = granted_fixture().await;
        let alice_pair = alice.pair();

        let text = read_grant(
            &mut node,
            &alice_pair.pub_key,
            "docs__shared",
            &alice_pair.pub_key,
        )
        .await
        .expect("owner backup must exist");
        let mut env: JsonValue = serde_json::from_str(&text).unwrap();

        let mut enc = env[":"].clone();
        assert!(enc.is_object(), "payload must be the enc object, got {enc}");

        let ct = enc["ct"].as_str().expect("ct").to_string();
        let mut chars: Vec<char> = ct.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        enc["ct"] = json!(chars.into_iter().collect::<String>());
        env[":"] = enc;

        write_grant(
            &mut node,
            &alice_pair.pub_key,
            "docs__shared",
            &alice_pair.pub_key,
            &env.to_string(),
        )
        .await;

        let res = accept_grant(
            "docs/shared",
            &alice_pair.pub_key,
            alice_pair.epub_key.as_ref().unwrap(),
            &alice_pair,
            &mut node,
        )
        .await;

        assert!(
            res.is_err(),
            "an owner backup with corrupted ciphertext must fail the AEAD"
        );
    }

    // ─── T3.3 coverage: failure paths the recon named ───

    /// `secret()` has NO callers in `src/` outside its own tests (it is
    /// exercised by `sea::mod` integration tests). It is live API, not dead
    /// code, so it gets a failure-path test here rather than removal.
    #[tokio::test]
    async fn secret_rejects_unauthenticated_user() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_unauth", "passA", &mut node)
            .await
            .unwrap();
        alice.leave();
        assert!(!alice.is_authenticated(), "control: leave() unauthenticated");

        let res = alice.secret(&json!({"k": "v"}), "some/path", &mut node).await;
        assert!(
            matches!(res, Err(SeaError::NotAuthenticated)),
            "an unauthenticated user must not be able to write a secret, got {res:?}"
        );
    }

    /// `trust()`'s `NotAuthenticated` arm -- same shape, different primitive.
    #[tokio::test]
    async fn trust_rejects_unauthenticated_user() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_unauth2", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_unauth2", "passB", &mut node)
            .await
            .unwrap();
        let bob_pair = bob.pair();
        alice.leave();

        let res = alice.trust(&bob_pair.pub_key, Some("a/b"), &mut node).await;
        assert!(
            matches!(res, Err(SeaError::NotAuthenticated)),
            "an unauthenticated user must not be able to issue trust, got {res:?}"
        );
    }

    /// `grant()`'s `NotAuthenticated` arm.
    #[tokio::test]
    async fn grant_rejects_unauthenticated_user() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_unauth3", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_unauth3", "passB", &mut node)
            .await
            .unwrap();
        let bob_pair = bob.pair();
        alice.leave();

        let res = alice
            .grant(
                &bob_pair.pub_key,
                bob_pair.epub_key.as_ref().unwrap(),
                "docs/shared",
                &mut node,
            )
            .await;
        assert!(
            matches!(res, Err(SeaError::NotAuthenticated)),
            "an unauthenticated user must not be able to issue a grant, got {res:?}"
        );
    }

    // ─── T3.3 coverage: verify_trust failure paths ───
    //
    // `verify_trust` has a SINGLE `Ok(false)` arm in this file (`_ => return
    // Ok(false)` when the trust node is absent or not Text). The recon brief
    // said "four"; measured, it is one. The other falsy outcomes come from
    // `is_pubkey_certified` returning false, which is covered below.

    /// No trust node at all -> `Ok(false)`, not an error. Absence of a
    /// certificate is a legitimate "not trusted", not a failure to answer.
    #[tokio::test]
    async fn verify_trust_is_false_when_no_certificate_exists() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_vt1", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_vt1", "passB", &mut node)
            .await
            .unwrap();
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        let got = verify_trust(
            &alice_pair.pub_key,
            &bob_pair.pub_key,
            Some("never/trusted"),
            &mut node,
        )
        .await
        .expect("absence must be Ok(false), not an error");

        assert!(!got, "an absent certificate means not trusted");
    }

    /// A certificate exists but certifies a DIFFERENT key -> `Ok(false)`.
    /// This is the `is_pubkey_certified` false arm.
    #[tokio::test]
    async fn verify_trust_is_false_for_an_uncertified_writer() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_vt2", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_vt2", "passB", &mut node)
            .await
            .unwrap();
        let mallory = User::create("mallory_vt2", "passM", &mut node)
            .await
            .unwrap();
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();
        let mallory_pair = mallory.pair();

        // Alice trusts BOB only.
        alice
            .trust(&bob_pair.pub_key, Some("scoped/path"), &mut node)
            .await
            .unwrap();

        // Control: bob IS trusted.
        assert!(
            verify_trust(
                &alice_pair.pub_key,
                &bob_pair.pub_key,
                Some("scoped/path"),
                &mut node
            )
            .await
            .unwrap(),
            "control: bob must be trusted"
        );

        // Mallory is not on the certificate.
        let got = verify_trust(
            &alice_pair.pub_key,
            &mallory_pair.pub_key,
            Some("scoped/path"),
            &mut node,
        )
        .await
        .expect("an uncertified writer is Ok(false), not an error");
        assert!(!got, "mallory was never certified for this path");
    }

    /// A trust node holding a NON-envelope value is likewise `Ok(false)` via
    /// the same `_ =>` arm -- this is the "wrong BeamValue variant" half of it.
    #[tokio::test]
    async fn verify_trust_is_false_when_node_is_not_text() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_vt3", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_vt3", "passB", &mut node)
            .await
            .unwrap();
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        // Write a non-Text value where a certificate would live.
        let mut n = node
            .get(&format!("~{}", alice_pair.pub_key))
            .get("trust")
            .get("weird__path");
        let _ = n.put(BeamValue::Bit(true)).await;

        let got = verify_trust(
            &alice_pair.pub_key,
            &bob_pair.pub_key,
            Some("weird/path"),
            &mut node,
        )
        .await
        .expect("a non-Text node is Ok(false), not an error");
        assert!(!got, "a Bit is not a certificate");
    }

    /// A trust node holding TEXT THAT IS NOT JSON -> `VerificationFailed`.
    /// This is the error arm, distinct from the three `Ok(false)` arms above.
    #[tokio::test]
    async fn verify_trust_errors_on_malformed_certificate_json() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_vt4", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_vt4", "passB", &mut node)
            .await
            .unwrap();
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        let mut n = node
            .get(&format!("~{}", alice_pair.pub_key))
            .get("trust")
            .get("bad__json");
        let _ = n.put(BeamValue::Text("not json at all".to_string())).await;

        let res = verify_trust(
            &alice_pair.pub_key,
            &bob_pair.pub_key,
            Some("bad/json"),
            &mut node,
        )
        .await;
        assert!(
            matches!(res, Err(SeaError::VerificationFailed)),
            "malformed certificate JSON must be VerificationFailed, got {res:?}"
        );
    }

    /// The `global` (path = None) slot is a distinct key from any real path.
    /// A `None` trust and a `Some("global")` trust must not be confused.
    #[tokio::test]
    async fn verify_trust_none_path_uses_the_global_slot() {
        let mut node = crate::Node::new();
        let alice = User::create("alice_vt5", "passA", &mut node)
            .await
            .unwrap();
        let bob = User::create("bob_vt5", "passB", &mut node)
            .await
            .unwrap();
        let alice_pair = alice.pair();
        let bob_pair = bob.pair();

        // Trust with NO path writes the `global` slot.
        alice
            .trust(&bob_pair.pub_key, None, &mut node)
            .await
            .unwrap();

        // Reading with None sees it.
        assert!(
            verify_trust(&alice_pair.pub_key, &bob_pair.pub_key, None, &mut node)
                .await
                .unwrap(),
            "the global slot must authorise bob"
        );

        // Reading a DIFFERENT path does not.
        assert!(
            !verify_trust(
                &alice_pair.pub_key,
                &bob_pair.pub_key,
                Some("unrelated/path"),
                &mut node
            )
            .await
            .unwrap(),
            "a global trust must not leak into a scoped path"
        );
    }

    /// Regression: the public `User` futures must be `Send`.
    ///
    /// `trust`, `grant` and `secret` each used to hold a `std::sync::RwLock`
    /// read guard across an `.await`. A std guard is not `Send`, so all three
    /// futures were non-`Send` — unspawnable, unjoinable across a task
    /// boundary, and invisible because a file-level
    /// `#![allow(clippy::await_holding_lock)]` suppressed the lint that would
    /// have said so.
    ///
    /// This is a COMPILE-TIME assertion. It runs nothing; the `impl Send + '_`
    /// return bounds are the whole check, and they stop compiling if the
    /// property is ever lost. A runtime test could not observe `Send`-ness at
    /// all, because a non-`Send` future cannot be built into a test harness to
    /// be inspected in the first place.
    ///
    /// Proven to bite: reverting ONE site to the old guard-at-the-top shape
    /// makes `cargo clippy -p beamdb --lib -- -D warnings` report
    /// `clippy::await_holding_lock` naming every await point inside that
    /// function (`user.rs:561/567/568/571` when the reverted site was `secret`).
    ///
    /// # ⚠️ NATIVE ONLY — and that gate is load-bearing
    ///
    /// `Send` matters because spawning onto tokio's multi-threaded runtime
    /// requires it. On `wasm32` the runtime is single-threaded and the
    /// convention is inverted: `spawn_local` requires `!Send`, and
    /// `tokio_with_wasm::time::Timeout` is deliberately not `Send`.
    ///
    /// Without this gate the assertion breaks the wasm build —
    /// `cargo build --target wasm32-unknown-unknown --tests` fails with
    /// "future cannot be sent between threads safely" on `node.rs`'s timeout
    /// and on each of the three futures. That is not a regression in the
    /// futures; it is the property being asserted where it does not apply.
    ///
    /// MEASURED 2026-11-28: this test shipped ungated, the native suite stayed
    /// green, and `just test-wasm` failed for a day. Cause of the invisibility:
    /// no wasm job exists in `ci.yaml`, so the only job that could have caught
    /// it never ran.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn public_user_futures_are_send() {
        fn _trust_fut<'a>(
            u: &'a User,
            r: &'a str,
            p: Option<&'a str>,
            db: &'a mut Node,
        ) -> impl Send + 'a {
            u.trust(r, p, db)
        }
        fn _grant_fut<'a>(
            u: &'a User,
            r: &'a str,
            e: &'a str,
            p: &'a str,
            db: &'a mut Node,
        ) -> impl Send + 'a {
            u.grant(r, e, p, db)
        }
        fn _secret_fut<'a>(
            u: &'a User,
            d: &'a JsonValue,
            p: &'a str,
            db: &'a mut Node,
        ) -> impl Send + 'a {
            u.secret(d, p, db)
        }
    }
}
