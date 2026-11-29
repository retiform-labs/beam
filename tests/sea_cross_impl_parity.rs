#![cfg(not(target_arch = "wasm32"))]
//! Cross-implementation parity harness: BEAM <-> real gun.js SEA.
//!
//! This is the only test in the tree that executes BOTH crypto implementations
//! against each other. Every other claim of "Gun.js parity" reasons about
//! source; this file asserts it.
//!
//! # The Gun copy under test -- name it, it matters
//!
//! Loads `tests/wire-live/node_modules/gun` = **v0.2020.1241**, vendored
//! in-tree and the exact copy the wire-live relay loads. Two other copies
//! exist on this box: `/home/guan/src/gun-js` (v0.2020.1239) and
//! `tests/wire-mirror/node_modules/gun` (v0.2020.1241). A result here is a
//! result for **v0.2020.1241 only**; `gun-js` differs by two patch versions
//! and is not automatically governed by it.
//!
//! # Direction coverage
//!
//! - **A** BEAM signs -> Gun verifies.
//! - **B** Gun signs -> BEAM verifies (through the raw-bytes verifier).
//! - **C** Certificates both ways, using the BLOCK shape `{c,r,w,rb,wb}`.
//!   The shallow `{c,w}` shape serialises accidentally-alphabetically on both
//!   sides and would pass while production fails; it is deliberately NOT used.
//! - **D** A forged signature is rejected by BOTH.
//! - **E** Certificate interoperability, both directions: a BEAM single-
//!   certificant cert is certified under GUN'S OWN predicate, and a gun
//!   bare-string cert is certified by BEAM's `is_certified`. C proves the
//!   signatures cross; E proves the `c` CLAIM crosses, which is a different
//!   question and was broken independently.
//!
//! # These tests are `#[ignore]`d
//!
//! They need Node.js and the vendored gun tree. Run them explicitly:
//!
//! ```sh
//! cargo test -p beamdb --test sea_cross_impl_parity -- --ignored --test-threads=1
//! ```
//!
//! A missing Node binary is a **hard failure** when the test is run, never a
//! silent pass: [`node_bin`] panics naming the exact expected path. A skipped
//! test reported as a pass is the `falsifier_reality_check` section-6 shape.
//!
//! # Regression role
//!
//! Once green this is the guard that any future change to `sea::sign`,
//! `sea::verify`, or `sea::certify` did not silently break wire compatibility.

use beam::sea::{
    KeyPair, certify, generate_pair, is_pubkey_certified, sign, verify_certificate,
    verify_certificate_raw, verify_sync_raw,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// Absolute path to the Node binary used when `node` is not on PATH.
///
/// `node` is NOT on the non-interactive PATH on this box; nvm owns it.
const NODE_FALLBACK: &str = "/home/guan/.nvm/versions/node/v22.22.2/bin/node";

/// Locate the Node binary, or panic with a message naming where it was sought.
///
/// Order: `BEAM_NODE_BIN` override -> first `node` on `PATH` -> [`NODE_FALLBACK`].
/// A miss is a failure, not a skip -- see the module doc.
fn node_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("BEAM_NODE_BIN") {
        let p = PathBuf::from(&explicit);
        assert!(p.is_file(), "BEAM_NODE_BIN={explicit} is not a file");
        return p;
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let candidate = Path::new(dir).join("node");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let fallback = PathBuf::from(NODE_FALLBACK);
    assert!(
        fallback.is_file(),
        "node not found on PATH and the expected fallback {NODE_FALLBACK} does not exist. \
         This test needs Node.js; set BEAM_NODE_BIN or run `cd tests/wire-live && npm install`."
    );
    fallback
}

/// Directory holding `sea_parity_probe.mjs` and its `node_modules/gun`.
fn probe_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wire-live")
}

static REQ_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Run one request through the Node probe and return its `result` object.
///
/// Gun prints a greeting and `SEA.certify` prints a warning, so we scan stdout
/// from the bottom for the last line that parses as a JSON object carrying
/// `ok`. An `ok:false` line is surfaced as a panic so a probe-side error can
/// never be mistaken for a passing assertion.
fn run_probe(req: &Value) -> Value {
    let dir = probe_dir();
    let probe = dir.join("sea_parity_probe.mjs");
    assert!(
        probe.is_file(),
        "probe script missing at {}",
        probe.display()
    );
    let n = REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let req_path = std::env::temp_dir().join(format!(
        "beam_sea_parity_req_{}_{n}.json",
        std::process::id()
    ));
    std::fs::write(
        &req_path,
        serde_json::to_vec(req).expect("serialize request"),
    )
    .expect("write request file");

    let out = Command::new(node_bin())
        .arg(&probe)
        .arg(&req_path)
        .current_dir(&dir)
        .output()
        .expect("failed to spawn node probe");
    let _ = std::fs::remove_file(&req_path);

    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines().rev() {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let Some(ok) = v.get("ok") else { continue };
        if ok.as_bool() == Some(true) {
            return v.get("result").cloned().unwrap_or(Value::Null);
        }
        panic!(
            "node probe reported an error: {}",
            v.get("error").cloned().unwrap_or(Value::Null)
        );
    }
    panic!(
        "node probe produced no parseable result line.\n--- stdout ---\n{stdout}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A `KeyPair` carrying only signing material, built from a probe-generated pair.
///
/// `generate_pair` produces encryption keys as well; the probe's pair has them,
/// but the parity assertions below are signature-only so they are left unset.
fn signing_pair(pub_key: &str, priv_key: &str) -> KeyPair {
    KeyPair {
        pub_key: pub_key.to_string(),
        priv_key: priv_key.to_string(),
        epub_key: None,
        epriv_key: None,
    }
}

/// Fetch a fresh gun.js-generated pair from the probe.
fn gun_pair() -> (String, String) {
    let r = run_probe(&json!({"op": "pair"}));
    let pub_key = r["pub"].as_str().expect("probe pair.pub").to_string();
    let priv_key = r["priv"].as_str().expect("probe pair.priv").to_string();
    (pub_key, priv_key)
}

/// Replace one character of a base64 signature, far from the padding.
///
/// Index 5 is well inside the 88-character standard-base64 encoding of a
/// 64-byte signature, so the string stays a well-formed base64 blob of the
/// same length and the only thing that changes is the signed value.
fn forge_signature(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    assert!(chars.len() > 10, "signature unexpectedly short: {s}");
    chars[5] = if chars[5] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

/// Decode base64 in whichever alphabet it happens to be, for test-side
/// manipulation of envelope fields.
///
/// ⚠️ Deliberately NOT `BASE64_STANDARD.decode`: tests that mutate or re-encode
/// an envelope must be able to read the bytes regardless of the alphabet the
/// code under test currently emits, or their failure mode becomes "my helper
/// could not parse the string" instead of the property they exist to check.
/// Measured 2026-11-28 — F4 and F5 went red under the url-safe falsifier for
/// exactly that reason, which is a test defect, not the code's.
fn decode_any(s: &str) -> Vec<u8> {
    use base64::prelude::*;
    BASE64_STANDARD
        .decode(s)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(s))
        .or_else(|_| BASE64_URL_SAFE.decode(s))
        .unwrap_or_else(|e| panic!("test helper could not decode {s:?}: {e}"))
}

/// Assert every envelope field is standard-alphabet base64.
///
/// This is the DETERMINISTIC half of the interop claim. Relying on gun's
/// decrypt failing is not enough: a url-safe string that happens to contain no
/// `-` or `_` decodes identically under both alphabets, so a short random
/// envelope can pass by luck. Measured 2026-11-28 — F3 passed under the
/// url-safe falsifier for precisely that reason.
fn assert_standard_base64(envelope: &Value, ctx: &str) {
    for field in ["ct", "iv", "s"] {
        let v = envelope[field]
            .as_str()
            .unwrap_or_else(|| panic!("{ctx}: {field} is not a string: {envelope}"));
        assert!(
            !v.contains('-') && !v.contains('_'),
            "{ctx}: {field} = {v:?} uses the URL-safe alphabet -- gun's atob \
             decoder cannot read this"
        );
        assert!(
            v.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='),
            "{ctx}: {field} = {v:?} is not standard base64"
        );
    }
}

// ---------------------------------------------------------------------------
// Direction A -- BEAM signs, gun.js verifies
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_a_beam_signs_gun_verifies() {
    // Key material from GUN -- so this also proves BEAM accepts gun's key
    // encoding (`pub` = "x.y" base64url, `priv` = 32-byte base64url scalar).
    let (pub_key, priv_key) = gun_pair();
    let pair = signing_pair(&pub_key, &priv_key);

    let payload = json!({"hello": "world", "n": 42, "nested": {"a": [1, 2, 3]}});
    let signed = sign(&payload, &pair).await.expect("BEAM sign");

    // BEAM puts the serialised text in `m` as a JSON *string*; gun's `sha()`
    // hashes a string argument verbatim, so both sides hash the same bytes.
    let m = signed["m"].as_str().expect("m is a string").to_string();
    let s = signed["s"].as_str().expect("s is a string").to_string();

    let verified = run_probe(&json!({"op": "verify", "pub": pub_key, "m": m, "s": s}));
    assert_eq!(
        verified["ok"],
        json!(true),
        "gun.js REJECTED a BEAM signature -- Direction A parity is broken. probe said: {verified}"
    );
    assert_eq!(
        verified["raw"], payload,
        "gun.js verified but returned different data than BEAM signed"
    );
}

// ---------------------------------------------------------------------------
// Direction F1 -- BEAM's LOCATED envelope, executed through gun's pack+verify
// ---------------------------------------------------------------------------
//
// THE defect this direction exists for:
//
//   BEAM signed the located object with `>` rendered by serde, which prints an
//   integral `f64` as `1764331200000.0`. Gun's `SEA.opt.pack` rebuilds `>` as a
//   JS NUMBER and stringifies it as `1764331200000`. Different bytes, different
//   SHA-256, so `SEA.verify` throws `Signature did not match.` and EVERY write
//   whose state happened to be integral was refused by every real peer.
//
// `utils::next_state()` returns the raw millisecond on its first call in a given
// millisecond and only subdivides on collisions, so the integral case is the
// COMMON case, not an edge.
//
// # Three arms, and the control is not optional
//
// `integral` -- the pre-fix failure. Must be ACCEPTED.
// `fractional` -- agreed accidentally before the fix. Must STILL be accepted;
//   without it, a fix that mangled every state would pass the integral arm.
// `control` -- gun signs its own located object and gun verifies it. If this
//   row fails the harness is broken and neither BEAM row means anything. That
//   is the arm whose absence produced two earlier all-refused tables that read
//   as findings.
//
// A test with no passing control is worthless, and this one names its control
// in the assertion text so a future reader cannot quietly drop it.

/// Run one located-envelope round trip through gun's `pack` + `verify`.
///
/// ⚠️ `pub` IS REQUIRED and its absence fails SILENTLY. `SEA.verify(packed,
/// req.pub)` reads `.pub` off its second argument; with `undefined` the
/// property access throws inside gun's own try/catch, `verify` returns
/// `undefined`, and the verdict comes back `accepted:false, threw:null` --
/// which reads exactly like a signature failure. Dropping it here reproduced,
/// in Rust, the identical hand-transcription bug that made two earlier probe
/// runs report an all-refused table. The control arm is what caught it.
fn gun_verdict(
    pub_key: &str,
    soul: &str,
    key: &str,
    payload: &Value,
    envelope_text: &str,
    state: f64,
) -> Value {
    run_probe(&json!({
        "op": "verify_located",
        "pub": pub_key,
        "soul": soul,
        "key": key,
        "payload": payload,
        "envelope_text": envelope_text,
        "state": state,
    }))
}

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f1_gun_accepts_beam_located_envelope() {
    let (pub_key, priv_key) = gun_pair();
    let pair = signing_pair(&pub_key, &priv_key);
    let soul = format!("~{pub_key}");
    let key = "k";
    let payload = json!({ "hello": "world" });

    // -- CONTROL: gun signs the located object, gun verifies it ---------------
    let control_state = 1_764_331_200_000.0_f64;
    let control = run_probe(&json!({
        "op": "sign_located",
        "pub": pub_key,
        "priv": priv_key,
        "soul": soul,
        "key": key,
        "payload": payload,
        "state": control_state,
    }));
    let control_sig = control["s"].as_str().expect("control s").to_string();
    let mut control_env_map = serde_json::Map::new();
    control_env_map.insert(":".to_string(), payload.clone());
    control_env_map.insert("~".to_string(), json!(control_sig));
    let control_env = Value::Object(control_env_map).to_string();
    let control_verdict = gun_verdict(&pub_key, &soul, key, &payload, &control_env, control_state);
    assert_eq!(
        control_verdict["accepted"],
        json!(true),
        "CONTROL FAILED: gun could not verify a gun signature. The harness is broken and the \
         BEAM rows below are not evidence. probe said: {control_verdict}"
    );

    // -- ARM 1: INTEGRAL state, the pre-fix failure --------------------------
    let integral_state = 1_764_331_200_000.0_f64;
    let env_integral = beam::sea::sign_value_at(&payload, &pair, &soul, key, integral_state)
        .await
        .expect("BEAM sign_value_at");
    let beam::types::Value::Text(text) = env_integral else {
        panic!("sign_value_at must produce Value::Text")
    };
    let verdict = gun_verdict(&pub_key, &soul, key, &payload, &text, integral_state);
    assert_eq!(
        verdict["accepted"],
        json!(true),
        "GUN REFUSED a BEAM integral-state envelope. This is F1: the preimage must render \
         `>` as `1764331200000`, never `1764331200000.0`. envelope: {text} probe: {verdict}"
    );

    // -- ARM 2: FRACTIONAL state, must not regress ---------------------------
    let frac_state = 1_764_331_200_000.001_f64;
    let env_frac = beam::sea::sign_value_at(&payload, &pair, &soul, key, frac_state)
        .await
        .expect("BEAM sign_value_at (fractional)");
    let beam::types::Value::Text(frac_text) = env_frac else {
        panic!("sign_value_at must produce Value::Text")
    };
    let frac_verdict = gun_verdict(&pub_key, &soul, key, &payload, &frac_text, frac_state);
    assert_eq!(
        frac_verdict["accepted"],
        json!(true),
        "GUN REFUSED a BEAM fractional-state envelope, which verified BEFORE this fix. \
         The canonicalisation has over-reached. envelope: {frac_text} probe: {frac_verdict}"
    );
}

// ---------------------------------------------------------------------------
// Direction B -- gun.js signs, BEAM verifies
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_b_gun_signs_beam_verifies() {
    // Key material from BEAM -- so this also proves gun accepts BEAM's key
    // encoding, which is the other half of key-format parity.
    let pair = generate_pair().await.expect("BEAM pair");

    // ⚠️ THE PAYLOAD IS DELIBERATELY **NOT** ALPHABETICAL IN INSERTION ORDER.
    //
    // This test previously used `{"alpha","zeta","list"}`, which is alphabetical
    // already -- and it passed for the WRONG REASON. `serde_json`'s `Value` is a
    // `BTreeMap` here (the crate does NOT enable `preserve_order`), so the
    // payload is alphabetised on the Rust side before it is ever serialised into
    // the probe request. A payload whose insertion order already equals its
    // sorted order therefore cannot distinguish "the probe returns the bytes Gun
    // signed" from "the probe returns insertion order".
    //
    // `{"zeta","alpha","list"}` can. If the probe ever regresses to
    // `JSON.stringify`, `m_text` comes back in insertion order and this
    // verification fails.
    let payload = json!({"zeta": 2, "alpha": 1, "list": ["x", "y"]});
    let signed = run_probe(&json!({
        "op": "sign",
        "pub": pair.pub_key,
        "priv": pair.priv_key,
        "payload": {"kind": "object", "value": payload},
    }));

    let m_text = signed["m_text"].as_str().expect("probe m_text");
    let s = signed["s"].as_str().expect("probe s");

    // Pin the mechanism, so a change in Gun's stringifier is a named failure
    // rather than a mysterious signature mismatch.
    assert_eq!(
        m_text, r#"{"alpha":1,"list":["x","y"],"zeta":2}"#,
        "probe no longer returns Gun's SORTED signed bytes -- see the module doc"
    );

    let verified = verify_sync_raw(m_text, s, &pair.pub_key)
        .expect("BEAM REJECTED a gun.js signature -- Direction B parity is broken");
    assert_eq!(
        verified, payload,
        "BEAM verified but returned different data"
    );
}

// ---------------------------------------------------------------------------
// Direction C -- certificates, both ways, using the BLOCK shape
// ---------------------------------------------------------------------------

/// The block-shaped certificate policy in **BEAM's** vocabulary.
///
/// `sea::certify` takes a policy already keyed by the certificate's own field
/// names (`r`, `w`, `rb`, `wb`) and copies them into the cert verbatim.
///
/// Carries all four block/policy pairs so the certificate exercises the full
/// `{c,e,r,w,rb,wb}` body rather than a shallow `{c,w}` pair. ⚠️ CORRECTED
/// 2026-11-28: this doc used to claim gun transmits `{c,e,r,w,rb,wb}` (insertion
/// order) while serde_json produces `{c,e,r,rb,w,wb}` (alphabetical) — MEASURED
/// FALSE. `gun/sea/sha256.js` routes a non-string through `shim.stringify`,
/// which `gun/lib/yson.js:200` overrides with a DEEP KEY-SORTING stringifier, so
/// Gun also signs the alphabetical form. Both sides sort; the risk was never
/// real. The block shape is still used because a richer body exercises more
/// fields. The original (incorrect) rationale read: a shallow `{c,w}`
/// certificate sorts identically on both sides and would pass while production
/// fails.
fn beam_block_policy() -> Value {
    json!({
        "r": "shared/read",
        "w": "shared/write",
        "rb": "blocked/read",
        "wb": "blocked/write",
    })
}

/// The same certificate expressed in **gun.js's INPUT** vocabulary.
///
/// `SEA.certify` reads `policy.read` / `policy.write` and `opt.block.read` /
/// `opt.block.write`, then emits them as `r` / `w` / `rb` / `wb`. Passing
/// `{r,w}` as the input policy makes gun print "No policy found." and return
/// `undefined` -- a silent failure, not an error, so getting these names wrong
/// looks like a crash rather than a typo.
fn gun_certify_request(pub_key: &str, priv_key: &str) -> Value {
    json!({
        "op": "certify",
        "pub": pub_key,
        "priv": priv_key,
        "certificants": ["*"],
        "policy": {"read": "shared/read", "write": "shared/write"},
        "opt": {
            "expiry": FAR_FUTURE_MS,
            "block": {"read": "blocked/read", "write": "blocked/write"},
        },
    })
}

/// Far-future expiry, in ms since epoch, so `check_expiry` never fires.
const FAR_FUTURE_MS: f64 = 4_102_444_800_000.0; // 2100-01-01

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_c1_beam_certifies_gun_verifies() {
    let (pub_key, priv_key) = gun_pair();
    let pair = signing_pair(&pub_key, &priv_key);

    let mut policy = beam_block_policy();
    policy["e"] = json!(FAR_FUTURE_MS);

    let cert = certify(&["*".to_string()], Some(&policy), &pair)
        .await
        .expect("BEAM certify");
    let m = cert["m"].as_str().expect("cert m is a string").to_string();
    let s = cert["s"].as_str().expect("cert s is a string").to_string();

    let verified = run_probe(&json!({"op": "verify", "pub": pub_key, "m": m, "s": s}));
    assert_eq!(
        verified["ok"],
        json!(true),
        "gun.js REJECTED a BEAM block-shaped certificate -- Direction C1 broken. probe: {verified}"
    );
    // gun returns the parsed certificate object; assert the payload survived.
    assert_eq!(verified["raw"]["w"], json!("shared/write"));
    assert_eq!(verified["raw"]["rb"], json!("blocked/read"));
    assert_eq!(verified["raw"]["wb"], json!("blocked/write"));
}

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_c2_gun_certifies_beam_verifies() {
    let pair = generate_pair().await.expect("BEAM pair");

    let signed = run_probe(&gun_certify_request(&pair.pub_key, &pair.priv_key));

    let m_text = signed["m_text"].as_str().expect("probe m_text");
    let s = signed["s"].as_str().expect("probe s");

    // The raw path verifies the EXACT received bytes. Anything that re-serialises
    // would reorder the keys and this would fail for every real certificate.
    // The raw path verifies the EXACT received bytes.
    let verified = match verify_certificate_raw(m_text, s, &pair.pub_key) {
        Ok(v) => v,
        Err(e) => panic!(
            "BEAM REJECTED a real gun.js block certificate -- Direction C2 broken: {e:?}\n\
             m_text={m_text}\n\
             s={s}\n\
             pub={}",
            pair.pub_key
        ),
    };

    assert_eq!(verified["w"], json!("shared/write"), "write policy lost");
    assert_eq!(verified["rb"], json!("blocked/read"), "read block lost");
    assert_eq!(verified["wb"], json!("blocked/write"), "write block lost");
    // gun collapses a SINGLE-element `c` array to the bare string, measured
    // 2026-11-28 against v0.2020.1241: `["*"]` on input becomes `"*"` on the
    // wire. Asserting the array here would fail for a reason that is not a
    // BEAM defect, so pin the measured shape and say why.
    assert_eq!(
        verified["c"],
        json!("*"),
        "certificants changed (gun collapses a 1-element array to a bare string)"
    );
}

// ---------------------------------------------------------------------------
// Direction E -- certificate INTEROPERABILITY, both directions
// ---------------------------------------------------------------------------
//
// Direction C proves each side can *verify the other's signature*. It does NOT
// prove that either side's `c` claim is READABLE by the other's membership
// test. Before this change it was not:
//
//   - BEAM always emitted `c: [...]`, and gun's test is
//     `data.c === certificant || data.c.indexOf('*' || certificant) > -1`.
//     `'*' || certificant` is `'*'`, so against an array of names both arms
//     are false: gun certified NOBODY from a BEAM certificate.
//   - BEAM's `is_certified` read `c.as_array()` only, so it rejected every
//     certificate gun actually emits (a bare string for one certificant).
//
// These two tests assert the interop itself, using gun's own predicate via the
// probe's `certifies` op rather than a paraphrase written on the Rust side.

/// ⭐ Direction E1 — a BEAM single-certificant certificate is accepted by GUN'S
/// OWN membership expression.
///
/// This is the assertion the defect would have failed: before the fix BEAM
/// emitted `c: ["<pub>"]`, gun's predicate returned false, and a delegated write
/// from a BEAM-issued certificate was rejected by every gun peer.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_e1_beam_single_cert_certifies_under_gun_predicate() {
    // Gun's key material, so the certificate is one gun would actually hold.
    let (pub_key, priv_key) = gun_pair();
    let authority = signing_pair(&pub_key, &priv_key);

    let delegate = generate_pair().await.expect("BEAM pair");

    let cert = certify(
        std::slice::from_ref(&delegate.pub_key),
        Some(&json!({"w": "shared/"})),
        &authority,
    )
    .await
    .expect("BEAM certify");

    let m = cert["m"].as_str().expect("cert m is a string");
    let s = cert["s"].as_str().expect("cert s is a string");

    // Step 1: gun verifies the signature over the bytes BEAM signed.
    let verified = run_probe(
        &json!({"op": "verify", "pub": pub_key, "m": serde_json::from_str::<Value>(m).unwrap(), "s": s}),
    );
    assert_eq!(
        verified["ok"],
        json!(true),
        "gun.js REJECTED a BEAM certificate signature -- Direction E1 broken. probe: {verified}"
    );

    // Step 2: the payload gun parsed carries `c` as a BARE STRING.
    let gun_belief = &verified["raw"];
    assert_eq!(
        gun_belief["c"],
        json!(delegate.pub_key),
        "gun parsed c as something other than the bare certificant string -- \
         BEAM is still emitting an array. probe: {verified}"
    );

    // Step 3: THE ASSERTION THAT MATTERS -- gun's own predicate certifies the
    // delegate from the certificate BEAM issued.
    let judged = run_probe(&json!({
        "op": "certifies",
        "cert": gun_belief.clone(),
        "certificant": delegate.pub_key,
    }));
    assert_eq!(
        judged["certifies"],
        json!(true),
        "GUN'S OWN PREDICATE says a BEAM-issued single-certificant certificate \
         certifies NOBODY -- the issuance half of E1 is broken. \
         c={:?} c_is_array={:?} probe={judged}",
        judged["c"],
        judged["c_is_array"]
    );

    // Control: the same predicate must still DENY a key that was not certified.
    let stranger = generate_pair().await.expect("BEAM pair");
    let denied = run_probe(&json!({
        "op": "certifies",
        "cert": gun_belief.clone(),
        "certificant": stranger.pub_key,
    }));
    assert_eq!(
        denied["certifies"],
        json!(false),
        "gun's predicate certified an UNCERTIFICATED key -- the control failed, \
         so the assertion above proves nothing. probe={denied}"
    );
}

/// ⭐ Direction E2 — a GUN-issued certificate is accepted by BEAM's
/// `is_certified`.
///
/// Gun emits `c` as a bare string for a single certificant. Before the fix
/// BEAM's `is_certified` did `.and_then(|c| c.as_array())`, which is `None` for
/// a string, so it returned false for every real gun certificate.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_e2_gun_cert_is_certified_by_beam() {
    let pair = generate_pair().await.expect("BEAM pair");

    // A certificate gun issues for exactly ONE certificant -- the shape that
    // exercises the bare-string branch.
    let request = json!({
        "op": "certify",
        "pub": pair.pub_key,
        "priv": pair.priv_key,
        "certificants": [pair.pub_key.clone()],
        "policy": {"write": "shared/write"},
        "opt": {"expiry": FAR_FUTURE_MS},
    });
    let signed = run_probe(&request);
    let m_text = signed["m_text"].as_str().expect("probe m_text");
    let s = signed["s"].as_str().expect("probe s");

    // First pin what gun actually emitted, so a future gun change is a named
    // failure here rather than a mysterious `is_certified` disagreement.
    let parsed: Value = serde_json::from_str(m_text).expect("cert m parses");
    assert_eq!(
        parsed["c"],
        json!(pair.pub_key),
        "gun no longer emits a bare string for a single certificant -- \
         re-derive the interop argument before trusting this harness. m={m_text}"
    );

    let payload = verify_certificate_raw(m_text, s, &pair.pub_key)
        .expect("BEAM rejected a genuine gun single-certificant certificate");

    // THE ASSERTION THAT MATTERS -- BEAM certifies the real gun certificant.
    assert!(
        is_pubkey_certified(&payload, &pair.pub_key),
        "BEAM's is_certified REJECTED a gun-issued bare-string certificate -- \
         the consumption half of E2 is broken. c={:?}",
        payload["c"]
    );

    // Control: an uncertificated key must still be denied.
    let stranger = generate_pair().await.expect("BEAM pair");
    assert!(
        !is_pubkey_certified(&payload, &stranger.pub_key),
        "BEAM certified an UNCERTIFICATED key -- the control failed"
    );
}

// ---------------------------------------------------------------------------
// Direction D -- adversarial: both sides must reject the same bad inputs
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_d_forged_signature_rejected_by_both() {
    let pair = generate_pair().await.expect("BEAM pair");
    let payload = json!({"msg": "forgery check"});

    // A genuine gun signature over this payload, then one byte flipped.
    let signed = run_probe(&json!({
        "op": "sign",
        "pub": pair.pub_key,
        "priv": pair.priv_key,
        "payload": {"kind": "object", "value": payload},
    }));
    let m_text = signed["m_text"].as_str().expect("m_text").to_string();
    let good_s = signed["s"].as_str().expect("s").to_string();
    let forged_s = forge_signature(&good_s);

    // Control: the unmutated signature verifies on BOTH sides. Without this the
    // test could pass by rejecting everything.
    assert!(
        verify_sync_raw(&m_text, &good_s, &pair.pub_key).is_ok(),
        "control failed: BEAM rejects its own genuine signature"
    );
    let control = run_probe(
        &json!({"op": "verify", "pub": pair.pub_key, "m": serde_json::from_str::<Value>(&m_text).unwrap(), "s": good_s}),
    );
    assert_eq!(
        control["ok"],
        json!(true),
        "control failed: gun rejects a genuine signature"
    );

    // BEAM must reject the forged one.
    assert!(
        verify_sync_raw(&m_text, &forged_s, &pair.pub_key).is_err(),
        "BEAM ACCEPTED a forged signature -- the verifier is not checking"
    );
    // gun must reject the same forged signature.
    let node_forged = run_probe(&json!({
        "op": "verify",
        "pub": pair.pub_key,
        "m": serde_json::from_str::<Value>(&m_text).unwrap(),
        "s": forged_s,
    }));
    assert_eq!(
        node_forged["ok"],
        json!(false),
        "gun.js ACCEPTED a forged signature"
    );
}

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_d_single_hash_signature_rejected_by_both() {
    let pair = generate_pair().await.expect("BEAM pair");
    let payload = json!({"msg": "single hash must not pass"});

    // Signed over SHA256(m) once instead of Gun's SHA256(SHA256(m)).
    let single = run_probe(&json!({
        "op": "sign_single_hash",
        "pub": pair.pub_key,
        "priv": pair.priv_key,
        "payload": {"kind": "object", "value": payload},
    }));
    let m_text = single["m_text"].as_str().expect("m_text").to_string();
    let s = single["s"].as_str().expect("s").to_string();

    // BEAM rejects it -- proving BEAM pre-hashes (i.e. the double-hash change
    // is real, not a comment).
    assert!(
        verify_sync_raw(&m_text, &s, &pair.pub_key).is_err(),
        "BEAM ACCEPTED a single-hash signature -- the double-hash is not implemented"
    );
    // And gun rejects it too, which proves BOTH sides agree on the shape: the
    // change is symmetric rather than one-sided.
    let node = run_probe(&json!({
        "op": "verify",
        "pub": pair.pub_key,
        "m": serde_json::from_str::<Value>(&m_text).unwrap(),
        "s": s,
    }));
    assert_eq!(
        node["ok"],
        json!(false),
        "gun.js ACCEPTED a single-hash signature -- surprising; re-measure the hash depth"
    );
}

#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_d_reordered_cert_m_rejected_by_beam() {
    // Proves `RawValue`/the raw-bytes verifier is load-bearing: a real gun
    // certificate verifies over its transmitted bytes and fails over a
    // re-serialisation that reorders the keys.
    let pair = generate_pair().await.expect("BEAM pair");
    let signed = run_probe(&gun_certify_request(&pair.pub_key, &pair.priv_key));
    let m_text = signed["m_text"].as_str().expect("m_text").to_string();
    let s = signed["s"].as_str().expect("s").to_string();

    // The transmitted bytes verify.
    assert!(
        verify_certificate_raw(&m_text, &s, &pair.pub_key).is_ok(),
        "control failed: BEAM rejects a genuine gun certificate over its own bytes"
    );

    // ⚠️ MEASURED 2026-11-28, and it FALSIFIED this test's original premise.
    //
    // The assumption was that gun transmits `m` in insertion order
    // (`{c,e,r,w,rb,wb}`) while serde_json alphabetises (`{c,e,r,rb,w,wb}`), so a
    // re-serialisation would reorder the keys and prove the raw verifier is
    // load-bearing.
    //
    // On the NODE build it does not. `gun/sea/certify.js` builds the object in
    // insertion order, but then hands it to `SEA.sign`, which does
    // `S.parse(data)` -> `sha(json)` -> and `gun/sea/sha256.js` routes a
    // non-string through `shim.stringify`. `gun/index.js` pulls in
    // `gun/lib/yson.js`, which overrides `JSON.stringifyAsync` with a DEEP
    // KEY-SORTING stringifier, so on THAT build the bytes gun signs are
    // already alphabetical and `serde_json`'s output is byte-identical.
    //
    // ⚠️ THAT IS THE NODE BUILD ONLY, and generalising it to "gun" is the error
    // §8.3 made. A bundle without yson (the browser `gun.js`) signs INSERTION
    // order, which `serde_json` cannot reproduce. Direction I carries fixtures
    // for both; this assertion still pins that this probe's `m_text` -- which
    // goes through `shim.stringify`, the sorted variant -- is alphabetical.
    //
    // Any *other* reordering (the wire carrying some third order) would still
    // be rejected -- which is what the two assertions below prove instead.
    let parsed: Value = serde_json::from_str(&m_text).expect("cert m parses");
    let reserialised = serde_json::to_string(&parsed).expect("re-serialize");
    assert_eq!(
        m_text, reserialised,
        "gun's signed bytes are NOT alphabetical -- the deep-sort mechanism \
         documented above has changed, so re-derive the parity argument before \
         trusting the rest of this harness"
    );

    // A genuinely DIFFERENT byte order must still be rejected.
    //
    // ⚠️ Building it through `serde_json` is impossible here: this crate does
    // NOT enable `preserve_order`, so `Value::Object` IS a `BTreeMap` and any
    // insertion order is discarded before serialisation. (Measured — the first
    // attempt at this test reversed the keys in a `Map` and got byte-identical
    // output back, which is exactly the inert-fixture shape.) The bytes are
    // therefore assembled by hand, reversing the top-level key order. That is a
    // real divergence from what `shim.stringify` can produce.
    let obj = parsed.as_object().expect("cert m is an object");
    let mut parts: Vec<String> = obj
        .iter()
        .map(|(k, v)| format!("{}:{}", json!(k), v))
        .collect();
    parts.reverse();
    let reordered = format!("{{{}}}", parts.join(","));
    assert_ne!(
        m_text, reordered,
        "fixture is INERT: hand-reversed key order produced the same text"
    );
    assert!(
        verify_certificate_raw(&reordered, &s, &pair.pub_key).is_err(),
        "BEAM ACCEPTED a certificate over bytes it was not signed for -- the raw \
         verifier is not verifying the received bytes"
    );
}

// ---------------------------------------------------------------------------
// Direction F -- ENCRYPTION interop, both directions
// ---------------------------------------------------------------------------
//
// Before this arc, BEAM's `sea::encrypt` emitted URL-safe unpadded base64 for
// `ct`, `iv` and `s` while `gun/sea/encrypt.js` emits standard padded. The two
// alphabets disagree on `+`/`/` versus `-`/`_` and on padding, so a BEAM
// ciphertext routinely failed gun's decoder and vice versa. A round-trip inside
// BEAM could never catch this, because both halves share the same alphabet —
// which is exactly why the defect survived.
//
// These tests are the ones that would have failed. They must never be weakened:
// the assertion IS the interop, not a proxy for it.
//
// ⚠️ A SECOND defect was found while writing these, and it is NOT an alphabet
// issue: BEAM's KDF did `String::from_utf8_lossy(salt)` where gun does Latin-1
// (`SeaArray.toString('utf8')` = `String.fromCharCode`). A random 9-byte salt
// contains at least one byte >= 0x80 about 511 times out of 512, so those two
// derivations disagree for essentially every envelope and produce different AES
// keys. Measured: a real gun ciphertext decrypts under the Latin-1 key and
// fails under the lossy key. Both directions below exercise it, because a
// random salt makes it fire almost always.

/// Fetch a full gun pair including the ENCRYPTION half.
///
/// [`gun_pair`] returns only `pub`/`priv` because the signature tests do not
/// need encryption keys. Encryption does, and `epriv` is what the KDF consumes.
fn gun_full_pair() -> (String, String, String, String) {
    let r = run_probe(&json!({"op": "pair"}));
    (
        r["pub"].as_str().expect("pair.pub").to_string(),
        r["priv"].as_str().expect("pair.priv").to_string(),
        r["epub"].as_str().expect("pair.epub").to_string(),
        r["epriv"].as_str().expect("pair.epriv").to_string(),
    )
}

/// ⭐ Direction F1 — BEAM encrypts, REAL gun.js decrypts.
///
/// This is the assertion the defect fails: before the fix, gun returned
/// `undefined` ("Could not decrypt") for every BEAM envelope.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f1_beam_encrypts_gun_decrypts() {
    use beam::sea::encrypt;

    let (pub_key, priv_key, epub, epriv) = gun_full_pair();
    let pair = KeyPair {
        pub_key,
        priv_key,
        epub_key: Some(epub.clone()),
        epriv_key: Some(epriv.clone()),
    };

    let payload = json!({"interop": "encryption", "n": 1234, "nested": {"a": [1, 2]}});
    let envelope = encrypt(&payload, &pair, None).await.expect("BEAM encrypt");

    // Pin the alphabet claim DETERMINISTICALLY first, so the failure names the
    // cause instead of surfacing as a gun-side `undefined`.
    assert_standard_base64(&envelope, "Direction F1");

    let out = run_probe(&json!({
        "op": "decrypt",
        "pub": pair.pub_key,
        "priv": pair.priv_key,
        "epub": pair.epub_key,
        "epriv": pair.epriv_key,
        "envelope": envelope,
    }));

    assert_eq!(
        out["ok"],
        json!(true),
        "gun.js COULD NOT DECRYPT a BEAM envelope -- Direction F1 is broken. probe: {out}"
    );
    assert_eq!(
        out["raw"], payload,
        "gun decrypted but returned different data than BEAM encrypted"
    );
}

/// ⭐ Direction F2 — REAL gun.js encrypts, BEAM decrypts.
///
/// Uses gun's default 15-byte IV, which BEAM previously would have panicked on
/// (`Nonce::from_slice` on a `U12` array). Exercises both the alphabet and the
/// nonce-length dispatch.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f2_gun_encrypts_beam_decrypts() {
    use beam::sea::decrypt;

    let (pub_key, priv_key, epub, epriv) = gun_full_pair();
    let pair = KeyPair {
        pub_key: pub_key.clone(),
        priv_key,
        epub_key: Some(epub.clone()),
        epriv_key: Some(epriv.clone()),
    };

    let payload = json!({"interop": "encryption", "from": "gun", "n": 1234});
    let envelope = run_probe(&json!({
        "op": "encrypt",
        "pub": pub_key,
        "priv": pair.priv_key,
        "epub": epub,
        "epriv": epriv,
        "payload": {"kind": "object", "value": payload},
    }));

    // ⭐ STRUCTURAL PIN (2026-11-28): gun's encrypt output has NO `m` field.
    //
    // This is what makes Gun's own secret writes immune to the class of defect
    // in `gun-parity-divergences.md` §8.17, and it is the fact the `{m,s}`
    // analysis rests on. `sea/encrypt.js` emits `{ct, iv, s}`; the *envelope*
    // is signed later by the put frame's `{':','~'}` wrapper, which binds
    // soul/key/state. BEAM instead takes this `{ct,iv,s}` object, stringifies
    // it, and signs THAT as `m` — producing `{m,s}` whose `m` is object-text,
    // a shape gun's `fall_verify` cannot even hash. So the §8.17 divergence is a
    // composition error on BEAM's side, not a lax check on gun's.
    //
    // If gun ever starts putting an `m` into its encrypt output, the reasoning
    // in §8.17 must be re-derived from scratch. Fail loudly, don't drift.
    assert!(
        envelope.get("m").is_none(),
        "gun's encrypt output now carries an `m` field -- the §8.17 argument that gun          secrets never take the {{m,s}} path no longer holds. Re-derive it before trusting          the divergence write-up. envelope={envelope}"
    );
    assert!(
        envelope.get("ct").is_some() && envelope.get("s").is_some(),
        "gun's encrypt output is no longer {{ct,iv,s}} -- re-check sea/encrypt.js. envelope={envelope}"
    );

    // Pin gun's actual wire shape so a gun upgrade is a named failure.
    let iv = envelope["iv"].as_str().expect("gun iv");
    let iv_bytes = {
        use base64::prelude::*;
        BASE64_STANDARD
            .decode(iv)
            .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(iv))
            .expect("gun iv is base64")
    };
    assert_eq!(
        iv_bytes.len(),
        15,
        "gun no longer uses a 15-byte iv -- re-derive the nonce-length argument \
         before trusting the rest of this harness. iv={iv}"
    );

    let decrypted = decrypt(&envelope, &pair, None)
        .await
        .unwrap_or_else(|e| panic!("BEAM COULD NOT DECRYPT a gun envelope -- Direction F2 is broken: {e:?}\nenvelope={envelope}"));
    assert_eq!(
        decrypted, payload,
        "BEAM decrypted but returned different data"
    );
}

/// Direction F3 — the shared-secret (ECDH) path interops, which is a DIFFERENT
/// branch from self-encryption.
///
/// Gun's protocol here is worth stating precisely, because the obvious guess is
/// wrong: `SEA.encrypt(data, pair)` uses `pair.epriv` (`sea/encrypt.js:11`
/// `var key = (pair||opt).epriv || pair`), so passing a *pair* can only ever
/// mean self-encryption. To encrypt to someone else, gun computes
/// `SEA.secret(theirEpub, pair)` — the ECDH x-coordinate as a base64url string —
/// and passes that **string** as the key (`sea/share.js:75`).
///
/// BEAM models the same thing as `encrypt(data, pair, Some(their_epub))`, which
/// derives the ECDH secret internally. So the interop assertion is:
/// gun's `SEA.secret()` string must equal BEAM's ECDH secret, and the two
/// ciphertexts must open on the other side.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f3_shared_secret_interops_both_ways() {
    use beam::sea::{decrypt, encrypt};

    // Alice is gun's keypair; Bob is BEAM's.
    let (a_pub, a_priv, a_epub, a_epriv) = gun_full_pair();
    let bob = generate_pair().await.expect("BEAM pair");

    // Step 1: BEAM's ECDH secret to Alice, via gun's own SEA.secret computed the
    // other way. If these two strings differ, NOTHING below can interop and the
    // failure belongs here rather than in a ciphertext mismatch.
    let gun_dh = run_probe(&json!({
        "op": "secret",
        "pub": a_pub, "priv": a_priv, "epub": a_epub, "epriv": a_epriv,
        "other_epub": bob.epub_key,
    }));
    let gun_dh = gun_dh["secret"].as_str().expect("gun secret").to_string();
    let beam_dh = beam::sea::secret(&a_epub, &bob).await.expect("BEAM secret");
    assert_eq!(
        gun_dh, beam_dh,
        "BEAM's ECDH secret differs from gun's SEA.secret -- the shared-secret \
         path cannot interop regardless of the base64 alphabet"
    );

    let payload = json!({"shared": true, "n": 99});

    // Step 2: gun encrypts to Bob using the DH string as key; BEAM opens it with
    // `their_epub = Some(alice_epub)`.
    let gun_env = run_probe(&json!({
        "op": "encrypt",
        "pub": a_pub, "priv": a_priv, "epub": a_epub, "epriv": a_epriv,
        "key": gun_dh,
        "payload": {"kind": "object", "value": payload},
    }));
    let opened = decrypt(&gun_env, &bob, Some(&a_epub))
        .await
        .unwrap_or_else(|e| {
            panic!("BEAM could not open a gun shared-secret envelope: {e:?}\nenv={gun_env}")
        });
    assert_eq!(opened, payload);

    // Step 3: BEAM encrypts to Alice; gun opens it with the same DH string.
    let beam_env = encrypt(&payload, &bob, Some(&a_epub))
        .await
        .expect("BEAM shared encrypt");
    // Deterministic alphabet assertion; see `assert_standard_base64`'s note on
    // why gun's decrypt alone is not sufficient evidence here.
    assert_standard_base64(&beam_env, "Direction F3");
    let out = run_probe(&json!({
        "op": "decrypt", "key": gun_dh, "envelope": beam_env,
    }));
    assert_eq!(
        out["ok"],
        json!(true),
        "gun could not open a BEAM shared-secret envelope. probe: {out}"
    );
    assert_eq!(out["raw"], payload);
}

/// Direction F6 — the passphrase KDF (`SEA.work`) produces gun's exact string.
///
/// This is the *fourth* alphabet site and the most dangerous one, because its
/// output is not merely stored — it is used as the AES passphrase for the auth
/// blob, so an alphabet difference changes the key. Gun encodes with
/// `Buffer.from(result,'binary').toString('base64')`: standard, padded.
///
/// Same salt, same input, same options; the strings must be identical
/// character for character. A 512-bit PBKDF2 output is 88 chars and the chance
/// it contains no `+` or `/` is tiny, so this is a strong assertion rather than
/// a lucky one -- but it is still compared against the value gun actually
/// returns, not against BEAM's own expectation.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f6_work_kdf_matches_gun() {
    use base64::prelude::*;
    use beam::sea::{WorkOptions, work};

    // Fixed salt so both sides derive from identical input.
    let salt: [u8; 9] = [0x00, 0x7f, 0x80, 0xff, 0x41, 0x42, 0x43, 0x44, 0x45];
    let data = "aliaspassword";

    let gun = run_probe(&json!({
        "op": "work",
        "data": data,
        "salt_b64": BASE64_STANDARD.encode(salt),
        "opt": {"name": "PBKDF2"},
    }));
    let gun_work = gun["work"].as_str().expect("gun work string");

    let beam_work = work(data.as_bytes(), Some(&salt), WorkOptions::default())
        .await
        .expect("BEAM work");

    assert_eq!(
        beam_work, gun_work,
        "SEA.work disagrees with gun -- the passphrase that keys the auth blob \
         would differ, so no passphrase-protected record could interop"
    );
    // And pin the shape explicitly, so a regression names the cause.
    assert!(
        gun_work.ends_with('='),
        "gun's work output is padded: {gun_work}"
    );
    assert!(
        !gun_work.contains('-') && !gun_work.contains('_'),
        "gun's work output is standard-alphabet: {gun_work}"
    );
}

/// Direction F4 — REGRESSION: a BEAM envelope in the OLD url-safe alphabet is
/// still accepted by BEAM's own decoder.
///
/// This is the "no data loss" half of the asymmetry. The fixture is built at
/// runtime from a fresh pair (re-encoding the same bytes into the old alphabet),
/// so it cannot rot the way a hard-coded blob can — and the unit-level
/// regression in `sea::decrypt` pins a literal one as well.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f4_old_url_safe_envelope_still_decrypts() {
    use base64::prelude::*;
    use beam::sea::{decrypt, encrypt};

    let pair = generate_pair().await.expect("BEAM pair");
    let payload = json!({"legacy": "url-safe"});
    let env = encrypt(&payload, &pair, None).await.expect("encrypt");

    // Re-encode every field into the alphabet BEAM used to emit.
    let mut legacy = env.clone();
    for field in ["ct", "iv", "s"] {
        let raw = decode_any(env[field].as_str().unwrap());
        legacy[field] = json!(BASE64_URL_SAFE_NO_PAD.encode(&raw));
    }
    assert_ne!(
        legacy["ct"], env["ct"],
        "fixture is INERT: re-encoding changed nothing"
    );

    let decrypted = decrypt(&legacy, &pair, None)
        .await
        .expect("a url-safe envelope must still decrypt");
    assert_eq!(decrypted, payload);
}

/// Direction F5 — ADVERSARIAL: gun rejects a tampered BEAM envelope, and BEAM
/// rejects the same tampering. Both sides must agree that the tag is the
/// boundary, not the alphabet.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_f5_tampered_envelope_rejected_by_both() {
    use beam::sea::{decrypt, encrypt};

    let (pub_key, priv_key, epub, epriv) = gun_full_pair();
    let pair = KeyPair {
        pub_key: pub_key.clone(),
        priv_key: priv_key.clone(),
        epub_key: Some(epub.clone()),
        epriv_key: Some(epriv.clone()),
    };

    use base64::prelude::*;
    let payload = json!({"tamper": "check"});
    let env = encrypt(&payload, &pair, None).await.expect("encrypt");

    // Control: the untampered envelope decrypts on BOTH sides.
    assert!(
        decrypt(&env, &pair, None).await.is_ok(),
        "control failed: BEAM rejects its own envelope"
    );
    let control = run_probe(&json!({
        "op": "decrypt", "pub": pub_key, "priv": priv_key,
        "epub": epub, "epriv": epriv, "envelope": env,
    }));
    assert_eq!(
        control["ok"],
        json!(true),
        "control failed: gun rejects a genuine BEAM envelope"
    );

    assert_standard_base64(&env, "Direction F5 control");

    // Flip one byte of the ciphertext body (not the tag).
    let raw = decode_any(env["ct"].as_str().unwrap());
    let mut bad = raw.clone();
    bad[0] ^= 0xFF;
    let mut tampered = env.clone();
    tampered["ct"] = json!(BASE64_STANDARD.encode(&bad));

    assert!(
        decrypt(&tampered, &pair, None).await.is_err(),
        "BEAM ACCEPTED a tampered ciphertext -- the AEAD is not checking"
    );
    let node = run_probe(&json!({
        "op": "decrypt", "pub": pub_key, "priv": priv_key,
        "epub": epub, "epriv": epriv, "envelope": tampered,
    }));
    assert_eq!(
        node["ok"],
        json!(false),
        "gun.js ACCEPTED a tampered ciphertext"
    );
}

// ─── Direction G: signed-space classification ──────────────────────────────
//
// Gun decides "is this soul a user graph?" with `SEA.opt.pub`
// (`sea/index.js:205-216`), and the answer is NOT "does the soul start with
// `~`". It splits on `~` and takes segment [1], so a `~` ANYWHERE marks
// signed space.
//
// BEAM gated on the FIRST CHARACTER, which classified `abc~<pub>` as public
// space and — under the production default `allow_public_space: true` —
// accepted an unsigned write every gun peer rejects. That is an
// authentication bypass, and this direction is the interop proof that the
// ported classifier agrees with gun's own function rather than with a
// paraphrase of it written on this side.
//
// The assertion holds BEAM's `claimed_pubkey` against the LIVE vendored copy
// of gun. A transcription of gun's source could be wrong; this cannot.

#[tokio::test]
#[ignore = "requires Node.js + Gun.js installed in tests/wire-live/"]
async fn direction_g_signed_space_verdicts_match_gun() {
    // Souls chosen to cover every branch of gun's function, including the
    // bypass itself, the two-part rule, the empty-part cases, and the souls
    // that are NOT signed space.
    let souls = [
        // the bypass
        "abc~def.ghi",
        "a~b.c~d.e",
        // ordinary signed space
        "~abc.def",
        "~abc.def/child",
        "abc~abc.def",
        "V~abc.def",
        // two parts only; the tail is discarded
        "abc~def.g.extra",
        "abc~def.ghi.jkl",
        // pubcut does not split on `_` or `-`
        "abc~def-ghi.jkl",
        "abc~def_ghi.jkl",
        // empty parts are not filtered by gun
        "~.abc",
        "~abc.",
        // `~@` — gun's raw function returns a dotted value here; ROUTING is
        // what keeps these out of check.pub, which `soul_space` models.
        "~@alias",
        "~@alias.pub",
        "~@",
        // NOT signed space
        "abc~def",
        "~",
        "",
        "~~a.b",
        "~a",
        "plainpublicsoul",
    ];

    let mut signed = 0usize;
    let mut unsigned = 0usize;

    for soul in souls {
        let node = run_probe(&json!({ "op": "opt_pub", "soul": soul }));
        let gun_verdict: Option<String> = match node.get("verdict") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) => None,
            other => panic!("unexpected opt_pub verdict for {soul:?}: {other:?}"),
        };

        let beam_verdict = beam::message::claimed_pubkey(soul);

        assert_eq!(
            beam_verdict, gun_verdict,
            "SIGNED-SPACE DIVERGENCE for soul {soul:?}: BEAM={beam_verdict:?} gun={gun_verdict:?}. \
             Gun's SEA.opt.pub is the authority — fix BEAM, not the table."
        );

        if gun_verdict.is_some() {
            signed += 1;
        } else {
            unsigned += 1;
        }
    }

    // A positive control on the SHAPE of the result, not just its contents: a
    // probe that silently returned null for everything would satisfy every
    // equality above, so assert both populations were actually reached.
    //
    // ⚠️ The total is DERIVED from the list, and the split is asserted only as
    // "both non-empty", deliberately: I first wrote hardcoded counts here and
    // got one of them wrong (wrote 7, the list has 6), which failed the run
    // while every per-soul equality above had already passed. A hand-kept
    // count beside a list that can be counted is a count that will be wrong.
    // The property that actually matters is that the probe returned a MIX --
    // an all-null or all-dotted response is what this guards against.
    assert_eq!(
        signed + unsigned,
        21,
        "the soul list changed; update this total with it"
    );
    assert!(signed > 0, "probe returned NO signed-space souls");
    assert!(unsigned > 0, "probe returned NO non-signed souls");

    // The single most important assertion in this test, stated separately so
    // a regression names the bypass instead of a table index.
    assert_eq!(
        beam::message::claimed_pubkey("abc~def.ghi").as_deref(),
        Some("def.ghi"),
        "THE BYPASS IS BACK: a content-tilde soul must claim its post-~ key"
    );
}

// ---------------------------------------------------------------------------
// Direction H -- the lossy certificate path, on the NODE gun build only
// ---------------------------------------------------------------------------
//
// ⚠️ READ DIRECTION I FIRST. This test is SOUND but it only ever exercises ONE
// of gun's two signing configurations, and reading its green as "the lossy path
// is fine" is the exact error §8.3 made twice.
//
// What this test does prove, and it is worth keeping: on the Node build
// (`gun/index.js`, which pulls in `gun/lib/yson.js`), the lossy path accepts a
// real certificate in both the flat `{c,e,r,w,rb,wb}` and nested-`w` shapes.
//
// Why it cannot prove more: its probe helper `envelopeText` hashes through
// `shim.stringify`, which is the SORTED variant. Every `m_text` this file has
// ever received is therefore alphabetical, whichever gun configuration produced
// it. Direction I carries committed fixtures for both configurations and is the
// test that settles the browser case.
//
// Original framing, kept because it is why the test exists:
// `docs/gun-parity-divergences.md` §8.3 claimed `verify_trust` rejects a real
// gun certificate carrying two or more of `r`/`w`/`rb`/`wb`, because gun writes
// the cert keys in insertion order `{c,e,r,w,rb,wb}` while `serde_json`
// re-serialises them alphabetically `{c,e,r,rb,w,wb}`. The chain, each link
// measured:
//
//   1. `gun/sea/certify.js` DOES build the payload in insertion order and
//      `JSON.stringify`s it -- so the *string handed to `SEA.sign`* is
//      insertion-ordered.
//   2. `gun/sea/sign.js` then does `var json = await S.parse(data)`, i.e. it
//      PARSES that string back into an object before hashing.
//   3. `gun/sea/sha256.js` routes a non-string through `shim.stringify`.
//   4. `gun/lib/yson.js:200` -- `Object.keys(data).sort()` -- overrides
//      `JSON.stringifyAsync`, which is what `shim.stringify` delegates to (see
//      `gun/sea/shim.js`, `api.stringify` -> `JSON.stringifyAsync`). That
//      override is a DEEP key sort: measured on
//      `{z:1, a:{y:2,b:3}, m:[{q:1,p:2}]}`, both insertion orders produce
//      `{"a":{"b":3,"y":2},"m":[{"p":2,"q":1}],"z":1}`.
//
//   ⇒ On the NODE build, gun's signed bytes are ALPHABETICAL and `serde_json`'s
//     are alphabetical, so they agree BECAUSE BOTH SORT.
//     ⚠️ This is a statement about `gun/index.js` + yson. It is NOT a statement
//     about "gun": see Direction I, where a build without yson signs INSERTION
//     order and the lossy path rejects it.
//
// ⚠️ TWO CORRECTIONS TO EARLIER RECORDS, both found writing this test:
//   - The deep-sorting override is `gun/lib/yson.js:200`, NOT `gun/lib/ison.js`.
//     `lib/ison.js` contains zero occurrences of `.sort` (measured, both the
//     v0.2020.1239 checkout and the v0.2020.1241 vendored tree). A comment in
//     this very file cited `ison.js`; it was wrong for the same reason.
//   - `lib/ison.js` is the IBM YSON fork that provides `JSON.parseAsync`
//     plumbing; `lib/yson.js` is the one that sorts.
//
// The one place the two COULD still diverge is NUMBER FORMATTING, which has
// nothing to do with key order. Measured on v0.2020.1241:
//
//   | value                | shim.stringify        | JSON.stringify (serde) |
//   |----------------------|-----------------------|------------------------|
//   | 4102444800000        | 4102444800000         | 4102444800000          |
//   | 4102444800000.5      | 4102444800000.5       | 4102444800000.5        |
//   | 9007199254740993     | 9007199254740992      | 9007199254740992       |
//   | 1e21                 | 1e+21                 | 1e21                   |  ← DIFFERS
//   | 1e-7                 | 1e-7                  | 1e-7                   |
//
// `1e21` is the only measured divergence in the whole matrix, and it is
// unreachable for a certificate: `e` is a ms-epoch expiry, ~4.1e12 today, and
// `serde_json` renders it as plain digits. An expiry at 1e21 ms is ~31 million
// years, and gun's own `parseFloat` path would have to survive it first.
//
// This test asserts the verdict for BOTH certificate shapes the brief named:
// `w` as a bare string, and `w` as a NESTED OBJECT (`{write:{'#':'shared'}}`),
// because a nested object is the only shape where a top-level-only sort would
// have left a divergence behind.

/// Build a `SEA.certify` request for gun with an arbitrary input policy/opt.
fn gun_certify_with(pub_key: &str, priv_key: &str, policy: Value, opt: Value) -> Value {
    json!({
        "op": "certify",
        "pub": pub_key,
        "priv": priv_key,
        "certificants": ["*"],
        "policy": policy,
        "opt": opt,
    })
}

/// The shared body of the Direction H assertions.
///
/// `want_keys` names the top-level cert keys the shape should carry, so a
/// fixture that silently drops one (gun's `...spread` is conditional on
/// truthiness) fails loudly instead of passing with a smaller cert.
async fn assert_lossy_path_accepts_gun_cert(
    label: &str,
    policy: Value,
    opt: Value,
    want_keys: &[&str],
) {
    let pair = generate_pair().await.expect("BEAM pair");
    let signed = run_probe(&gun_certify_with(
        &pair.pub_key,
        &pair.priv_key,
        policy,
        opt,
    ));

    let m_value = signed.get("m").cloned().expect("probe m");
    let m_text = signed["m_text"].as_str().expect("probe m_text");
    let s = signed["s"].as_str().expect("probe s");

    assert!(
        m_value.is_object(),
        "[{label}] gun returned a non-object `m` -- the whole premise of this \
         test is that a certificate's `m` is an OBJECT on the wire; got {m_value}"
    );

    // ---- fixture power: the shape must actually be the full one -------------
    let parsed: Value = serde_json::from_str(m_text).expect("cert m parses");
    let obj = parsed.as_object().expect("cert m is an object");
    for k in want_keys {
        assert!(
            obj.contains_key(*k),
            "[{label}] fixture is INERT: gun emitted no `{k}` key, so the shape \
             under test is not the shape claimed. m_text={m_text}"
        );
    }

    // ---- control: the faithful verifier must accept these bytes -------------
    assert!(
        verify_certificate_raw(m_text, s, &pair.pub_key).is_ok(),
        "[{label}] CONTROL FAILED: BEAM's raw verifier rejects a genuine gun \
         certificate over its own transmitted bytes, so a lossy rejection below \
         would prove nothing about the lossy path. m_text={m_text}"
    );

    // ---- the same key-order claim, stated as a measurable equality ----------
    //
    // If this ever fails, the deep-sort mechanism has changed and the parity
    // argument in §8.3's correction must be re-derived before anything is
    // trusted downstream.
    assert_eq!(
        m_text,
        serde_json::to_string(&parsed).expect("re-serialize"),
        "[{label}] gun's signed bytes are NO LONGER alphabetical -- re-derive \
         the key-order parity argument before trusting the rest of this harness"
    );

    // ---- the actual question: does `verify_trust`'s verifier accept it? -----
    //
    // `verify_trust` (`src/sea/user.rs`) does exactly this: reads the stored
    // cert TEXT, `serde_json::from_str`s it into a `Value`, and calls
    // `verify_certificate` on that parsed value. Reconstructing the parsed
    // envelope here is reconstructing the real call path, not an approximation.
    let envelope: Value = serde_json::from_str(&format!("{{\"m\":{m_text},\"s\":{}}}", json!(s)))
        .expect("rebuild envelope");

    match verify_certificate(&envelope, &pair.pub_key) {
        Ok(payload) => {
            assert_eq!(
                payload["c"],
                json!("*"),
                "[{label}] lossy path verified the cert but lost the `c` claim"
            );
        }
        Err(e) => panic!(
            "[{label}] §8.3 IS LIVE: the LOSSY path rejected a genuine gun \
             certificate.\nm_text={m_text}\ns={s}\npub={}\nerror={e:?}",
            pair.pub_key
        ),
    }

    // ---- falsifier clause: the verdict above is NOT vacuous ------------------
    //
    // A green `verify_certificate` proves nothing unless the function can
    // actually fail. Verify it under an UNRELATED pubkey and require rejection.
    //
    // What this deliberately does NOT do: hand-reverse the key order and expect
    // the lossy path to reject. It will not, and that is not a defect --
    // `verify_sync` re-serialises through `BTreeMap`, so ANY parseable order
    // becomes alphabetical again before hashing. The lossy path is byte-order
    // INSENSITIVE by construction; only `verify_certificate_raw` can see a
    // reordering, and `direction_d_reordered_cert_m_rejected_by_beam` pins that.
    // Getting this wrong would build an inert fixture asserting a rejection the
    // code can never perform.
    let unrelated = generate_pair().await.expect("second BEAM pair");
    assert!(
        verify_certificate(&envelope, &unrelated.pub_key).is_err(),
        "[{label}] FALSIFIER FAILED: the lossy path accepted a certificate under \
         an UNRELATED pubkey, so its green verdict above proves nothing"
    );
}

/// ⭐ THE ACCEPTANCE TEST for §8.3 — the lossy path against a real gun cert.
///
/// Two shapes, because they fail differently if the sort is top-level-only:
///   1. `w` as a bare string, cert carrying `{c,e,r,w,rb,wb}` -- six keys, five
///      of which sort into an order insertion order does not produce.
///   2. `w` as a NESTED OBJECT `{write:{'#':'shared'}}` -- the only shape where
///      a top-level-only sort would leave the nested key order un-normalised.
#[tokio::test]
#[ignore = "requires Node.js + vendored gun (tests/wire-live); run with --ignored"]
async fn direction_h_lossy_certificate_path_accepts_real_gun_certificates() {
    // Shape 1: the FULL flat cert `{c,e,r,w,rb,wb}`.
    assert_lossy_path_accepts_gun_cert(
        "flat-full",
        json!({"read": "shared/read", "write": "shared/write"}),
        json!({
            "expiry": FAR_FUTURE_MS,
            "block": {"read": "blocked/read", "write": "blocked/write"},
        }),
        &["c", "e", "r", "w", "rb", "wb"],
    )
    .await;

    // Shape 2: `w` is an OBJECT. `{write:{'#':'shared'}}` is gun's exact
    // `certify.js` input for a path-scoped lex, and it is the shape where a
    // shallow sort would still diverge.
    assert_lossy_path_accepts_gun_cert(
        "nested-w-object",
        json!({"write": {"#": "shared"}}),
        json!({"expiry": FAR_FUTURE_MS}),
        &["c", "e", "w"],
    )
    .await;
}

// ---------------------------------------------------------------------------
// Direction I -- WHICH JSON.stringifyAsync WAS INSTALLED AT SIGN TIME?
// ---------------------------------------------------------------------------
//
// ⚠️ THIS SECTION CORRECTS DIRECTION H, WHICH MEASURED ONLY ONE BRANCH.
//
// §8.3 of `docs/gun-parity-divergences.md` was rewritten on 2026-11-28 to say
// its premise was false: that gun's signed cert bytes are always alphabetical,
// so the lossy path is harmless. That rewrite was itself WRONG, because it
// measured one gun configuration and generalised to "gun".
//
// The measured truth: gun has TWO `JSON.stringifyAsync` implementations and
// which one exists at `SEA.sign` time decides the signed byte order.
//
//   * `gun/sea/shim.js` installs a plain fallback as `JSON.stringifyAsync ||=`.
//     Plain `JSON.stringify` preserves INSERTION order.
//   * `gun/lib/yson.js` OVERRIDES it with a deep key sort (`Object.keys(data)
//     .sort()` at `lib/yson.js:199`). `gun/index.js` pulls yson in; the browser
//     bundle `gun.js` does NOT (measured: `grep -c 'Object.keys(data).sort' gun.js`
//     -> 0, and both `JSON.stringifyAsync` assignments in it are the plain `||`
//     fallback).
//
// So a Node peer signs ALPHABETICAL bytes and a browser peer signs
// INSERTION-ORDERED bytes, and both are genuine gun. Measured over the identical
// `{c,e,r,w,rb,wb}` cert shape:
//
//   yson  (Node)    : {"c":"*","e":…,"r":"r1","rb":"b1","w":"w1","wb":"b2"}
//   plain (browser) : {"c":"*","e":…,"r":"r1","w":"w1","rb":"b1","wb":"b2"}
//   bytes_differ    : true
//
// ## Why this decides §8.3
//
// `verify_sync`'s object branch re-serialises `m` through `serde_json`, whose
// `BTreeMap` is ALPHABETICAL. So `verify_certificate` (the lossy path
// `verify_trust` calls) reproduces the yson byte order exactly and CANNOT
// reproduce the browser byte order. `verify_certificate_raw` verifies the
// received text literally and reproduces BOTH.
//
// ⇒ On a browser-origin certificate the lossy path is genuinely broken, and the
// "fix" §8.3 proposed -- call `verify_sync_raw` -- is not a stylistic
// preference, it is the difference between accepting and rejecting a real gun
// peer.
//
// ⚠️ DIRECTION H DID NOT CATCH THIS because its probe helper `envelopeText`
// hashes via `shim.stringify` (see `tests/wire-live/sea_parity_probe.mjs`),
// which is the SORTED implementation. H's `m_text` was therefore always
// alphabetical regardless of which gun configuration emitted it, so H could
// only ever exercise the yson branch. The fixture below carries both byte
// strings captured from real gun (`gen_cert_sign_order.mjs`), which is what
// makes the distinction measurable at all.

/// The two real-gun certificates captured by `gen_cert_sign_order.mjs`.
struct CertSignOrderFixture {
    yson_m: String,
    yson_s: String,
    plain_m: String,
    plain_s: String,
    pub_key: String,
}

fn load_cert_sign_order_fixture() -> CertSignOrderFixture {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wire-live/fixtures/cert_sign_order.json"),
    )
    .expect("fixtures/cert_sign_order.json (run tests/wire-live/gen_cert_sign_order.mjs)");
    let v: Value = serde_json::from_str(&raw).expect("cert_sign_order.json parses");
    CertSignOrderFixture {
        yson_m: v["yson"]["m_text"]
            .as_str()
            .expect("yson.m_text")
            .to_string(),
        yson_s: v["yson"]["s"].as_str().expect("yson.s").to_string(),
        plain_m: v["plain"]["m_text"]
            .as_str()
            .expect("plain.m_text")
            .to_string(),
        plain_s: v["plain"]["s"].as_str().expect("plain.s").to_string(),
        pub_key: v["pub"].as_str().expect("pub").to_string(),
    }
}

/// Feeds one real-gun certificate text to BOTH of BEAM's verifiers and reports
/// the pair of verdicts.
fn cert_verdicts(m_text: &str, s_b64: &str, pub_key: &str) -> (bool, bool) {
    // `verify_trust`'s path: parse into a Value, then verify the LOSSY way.
    let parsed: Value = serde_json::from_str(m_text).expect("cert text parses");
    let envelope = json!({ "m": parsed, "s": s_b64 });
    let lossy = verify_certificate(&envelope, pub_key).is_ok();
    // The faithful path: the bytes as received.
    let raw = verify_certificate_raw(m_text, s_b64, pub_key).is_ok();
    (lossy, raw)
}

/// Non-`#[ignore]`d on purpose: it consumes a COMMITTED fixture and needs no
/// Node at test time, so it belongs in the ordinary gate.
///
/// ⚠️ FALSIFIER (predicted BEFORE running, per the brief): reverting the
/// `verify_sync` object branch to verify `serde_json::to_string` is already the
/// behaviour -- so instead the mutation is to make the object branch byte-literal
/// (`verify_bytes(m_json)`). That must flip the yson case to match the plain
/// case: predicted **1 RED** (`lossy_yson` becomes false) and the other three
/// verdicts unchanged.
#[test]
fn direction_i_lossy_verifier_is_alphabetical_only_raw_is_faithful() {
    let f = load_cert_sign_order_fixture();

    // ---- fixture power: the two byte strings must GENUINELY differ ---------
    //
    // Without this the whole test is vacuous: if both were alphabetical there
    // would be nothing for the two verifiers to disagree about.
    assert_ne!(
        f.yson_m, f.plain_m,
        "fixture is INERT: both certs carry identical bytes, so no verifier can \
         distinguish them. Re-run gen_cert_sign_order.mjs against a gun whose \
         JSON.stringifyAsync differs between the two modes."
    );
    assert!(
        f.yson_m.contains("\"rb\""),
        "fixture is INERT: the yson cert lacks `rb`, so the shape is not the \
         full {{c,e,r,w,rb,wb}} this test is about. m={}",
        f.yson_m
    );

    let (yson_lossy, yson_raw) = cert_verdicts(&f.yson_m, &f.yson_s, &f.pub_key);
    let (plain_lossy, plain_raw) = cert_verdicts(&f.plain_m, &f.plain_s, &f.pub_key);

    // ---- the two verifiers' verdicts, stated as the measurement -----------
    //
    // RAW is faithful by construction: it must accept BOTH, because both are
    // real gun certificates over the bytes they were signed with.
    assert!(
        yson_raw,
        "raw verifier rejects a real gun (yson) certificate. m={}",
        f.yson_m
    );
    assert!(
        plain_raw,
        "raw verifier rejects a real gun (plain/browser) certificate. m={}",
        f.plain_m
    );

    // LOSSY re-serialises through serde_json's BTreeMap, i.e. ALPHABETICAL.
    // The yson cert was signed alphabetically -> reproduced exactly -> accepted.
    assert!(
        yson_lossy,
        "lossy verifier rejects the ALPHABETICAL (yson/Node) gun cert. This is \
         the case §8.3's first rewrite claimed always passes; if this ever goes \
         red the re-serialisation has changed. m={}",
        f.yson_m
    );
    // The plain cert was signed in INSERTION order -> NOT reproducible by an
    // alphabetical re-serialisation -> rejected.
    assert!(
        !plain_lossy,
        "lossy verifier ACCEPTED an INSERTION-ORDERED (plain/browser) gun cert. \
         That would mean serde_json is reproducing insertion order, which would \
         itself be a finding worth investigating -- re-derive §8.3 before \
         trusting anything downstream. m={}",
        f.plain_m
    );

    // ---- the conclusion, as an assertion rather than prose ----------------
    //
    // This is the sentence §8.3 must now carry: the lossy path is NOT
    // order-insensitive; it is alphabetical-only, and that is exactly the
    // browser peer's byte order.
    assert_eq!(
        (yson_lossy, plain_lossy),
        (true, false),
        "the lossy path's behaviour changed: it is no longer alphabetical-only. \
         §8.3 and the verify_trust call site must be re-derived."
    );
}
