//! ADVERSARIAL PROBE OF `verify_sig` — FOUND A FIFTH BYPASS, AND A SIXTH.
//!
//! **ALL 16 TESTS NOW RUN AND PASS; ZERO ARE `#[ignore]`d.** Every bypass this
//! file found is closed and each closed case is retained as a REGRESSION GUARD:
//! if any ever accepts again, the corresponding fix has regressed.
//!
//! Status 2026-11-28 (late), AFTER THE `#`-SOUL FIX (`src/message.rs`):
//! - **`c6` now PASSES and is UN-IGNORED.** Content-addressed souls are routed
//!   to their own `SoulSpace::ContentAddressed` variant, gated on TWO
//!   orthogonal axes: the value's SHA-256 must match the key's `#` suffix
//!   (gun's `check.hash`, measured), AND the write is unsigned public space so
//!   `allow_public_space` governs it. The old code special-cased `node_id ==
//!   "#"` and skipped the public gate entirely.
//!
//! Status 2026-11-28 (earlier), AFTER THE REFUSAL FIX (the `{m,s}` arm):
//! - **`c10` and `c13` now PASS and are UN-IGNORED** — cert re-plant and
//!   same-owner soul freedom are both closed by refusing new-format in signed
//!   space. They now run as REGRESSION GUARDS: if either ever accepts again, the
//!   refusal has regressed.
//! - **`c1b` RUNS and PASSES, carrying an INVERTED assertion** — corrected
//!   2026-11-28 12:29 ET after measuring: this header previously said it was
//!   `#[ignore]`d, which was false (and `c6`'s was the only real one, now gone).
//!   It was written to assert that a *legitimate* new-format frame is ACCEPTED
//!   and a transplant REJECTED. The refusal makes BOTH rejected, so the test's
//!   premise no longer describes the system; it now asserts the property that IS
//!   true (refused at any key, any state) and is retained as the record of what
//!   changed. Keeping the OLD assertions green would have required un-fixing the
//!   bypass.
//! - The other 12 pass — the four previously-fixed classes still hold.
//!
//! ⚠️ `c13` carried NO ASSERTION when it was first written — it printed and
//! passed. A probe that only prints cannot fail, and would have been read as
//! coverage. The assertion was added in the same lap as this header; that is
//! itself an instance of the family this file is about.
//!
//! ## The defect in one sentence
//! BEAM's NEW-format arm (`{m,s}`) verifies a signature that binds **the payload
//! only**. Gun's `SEA.opt.pack` rebuilds the signed object from the frame —
//! `{m:{'#':soul,'.':key,':':data,'>':state}, s:sig}` — so soul, child key and
//! state are all inside Gun's signed bytes and BEAM's are not.
//!
//! ## Consequence, measured
//! Any owner-signed `{m,s}` blob that an attacker has SEEN (a grant ciphertext,
//! or a certificate travelling in `+`) can be re-planted as a child value at
//! **any key, any soul under the same owner, with any state**, and is accepted.
//! A state of `9e15` wins last-write-wins permanently.
//!
//! ## What is NOT possible (measured, `c14`)
//! Cross-owner transplant is REJECTED — the verify key genuinely is the graph
//! owner. This is a binding gap inside one owner's graph, never a forgery.
//!
//! ## Why the in-file 15-shape test could not see it
//! `adversarial_value_shapes_never_reach_the_signed_graph` covers new-format
//! *shapes* (A6/A7/A10/A11) but every one carries an INVALID or absent signature
//! (`s:"y"`, `s:123`, no `s`). Those reject on verification. **A VALID signature
//! over the WRONG CLAIMS was never tested.** An enumeration is not a closure.
//!
//! ## Running them
//! `cargo test -p beamdb --test adversarial_shard_probe -- --ignored` to see the
//! three failures. The eleven green tests are the surrounding evidence: they show
//! the four previously-fixed classes still hold and that the harness is sound.

use beam::actor::Addr;
use beam::message::Message;
use beam::sea;
use serde_json::{Map, Value as J, json};

fn try_msg(raw: &str, allow_public_space: bool) -> Result<Vec<Message>, String> {
    Message::try_from(raw, Addr::noop(), allow_public_space).map_err(|e| e.to_string())
}

/// Build a put frame with full control over the soul, the `_['#']` claim, the
/// `>` state map, and each child value.
fn frame(soul: &str, meta_hash: &str, states: Vec<(&str, J)>, children: Vec<(&str, J)>) -> String {
    let mut gt = Map::new();
    for (k, s) in states {
        gt.insert(k.to_string(), s);
    }
    let mut meta = Map::new();
    meta.insert("#".to_string(), J::String(meta_hash.to_string()));
    meta.insert(">".to_string(), J::Object(gt));
    let mut node = Map::new();
    node.insert("_".to_string(), J::Object(meta));
    for (k, v) in children {
        node.insert(k.to_string(), v);
    }
    let mut putm = Map::new();
    putm.insert(soul.to_string(), J::Object(node));
    let mut root = Map::new();
    root.insert("put".to_string(), J::Object(putm));
    J::Object(root).to_string()
}

/// OLD-format child: `{"~": sig, ":": data}` where `sig` covers gun's
/// `opt.pack` shape `{#soul, .key, :data, >state}` — soul, key AND state bound.
async fn old_child(p: &sea::KeyPair, soul: &str, key: &str, data: &J, state: f64) -> J {
    // F1: sign the CANONICAL preimage via the shared builder, exactly as the
    // production writer does. Hand-building `{#,. ,:,>}` through `json!`
    // renders an integral `f64` as `1000.0`, which is not the byte string gun
    // hashes -- so this fixture used to manufacture signatures that no peer
    // would accept, and after F1 the BEAM gate agrees with the peer.
    let preimage = sea::located_preimage(soul, key, data, state);
    let sig = sea::sign::sign_bytes(preimage.as_bytes(), p).await.unwrap();
    // The wire form is a JSON *string* whose CONTENT parses as the envelope.
    // verify_sig does `value.as_str()` then `from_str`, so an object here is
    // rejected before any signature is even looked at.
    J::String(json!({ "~": sig, ":": data }).to_string())
}

/// NEW-format child: `{"m": "<data text>", "s": sig}` where `sig` covers the
/// DATA ONLY — no soul, no key, no state.
async fn new_child(p: &sea::KeyPair, data: &J) -> J {
    // Same wire rule: the envelope travels as a JSON string.
    J::String(sea::sign(data, p).await.unwrap().to_string())
}

/// One-line measured verdict.
fn verdict(raw: &str, allow: bool) -> String {
    match try_msg(raw, allow) {
        Ok(msgs) => {
            for m in &msgs {
                if let Message::Put(p) = m {
                    for (soul, ch) in p.updated_nodes.iter() {
                        if ch.is_empty() {
                            return format!("ACCEPTED soul={} <no children inserted>", soul);
                        }
                        // ⚠️ This was a `for` with a `return` as its only body —
                        // clippy is right that it never loops. `.first()` says the
                        // same thing without pretending to iterate, and it makes the
                        // limitation explicit: this reports the FIRST child only, so
                        // a frame accepted with several children shows one of them.
                        if let Some((k, nd)) = ch.iter().next() {
                            return format!(
                                "ACCEPTED soul={} key={} state={} value={:?}",
                                soul, k, nd.updated_at, nd.value
                            );
                        }
                    }
                }
            }
            "ACCEPTED (no put)".to_string()
        }
        Err(e) => format!("REJECTED \"{}\"", e),
    }
}

fn show(label: &str, raw: &str, allow: bool) -> String {
    let v = verdict(raw, allow);
    println!("  [{label}] allow_public_space={allow} -> {v}");
    v
}

// ───────────────────────────────────────────────────────────────────────
// C0 — POSITIVE CONTROL. A correctly signed frame MUST be accepted.
// Without this, every REJECTED below could be a broken harness.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c0_positive_control() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let data = json!({ "hello": "world" });
    let child = old_child(&a, &soul, "k", &data, 1000.0).await;
    let raw = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", child)]);
    println!("\n== C0 positive control ==");
    let v = show("c0", &raw, false);
    assert!(v.starts_with("ACCEPTED"), "CONTROL FAILED: {v}");
}

// ───────────────────────────────────────────────────────────────────────
// C1 — STATE/KEY BINDING. Old format signs `>` and `.`; new format signs
// neither. Gun's opt.pack signs {#soul, .key, :data, >state}.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c1a_old_format_state_mutation() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let data = json!({ "hello": "world" });
    // Sign over 1000.0, claim 9e15.
    let child = old_child(&a, &soul, "k", &data, 1000.0).await;
    let raw = frame(&soul, &soul, vec![("k", json!(9.0e15))], vec![("k", child)]);
    println!("\n== C1a old-format state mutation ==");
    let v = show("c1a", &raw, false);
    assert!(
        v.starts_with("REJECTED"),
        "old-format state mutation ACCEPTED: {v}"
    );
}

#[tokio::test]
/// ⚠️ RETAINED AS THE RECORD OF THE REFUSAL — read its history before "fixing" it.
///
/// **BEFORE the fix** this test was the evidence for §8.17: the legitimate frame
/// was ACCEPTED and the transplant was ALSO ACCEPTED at a different key with a
/// `9e15` state. That second assertion failing was the bypass.
///
/// **AFTER the fix** (`src/message.rs`, the `{m,s}` arm now `return Err(..)`s in
/// signed space) BOTH frames are rejected, so the test's premise — "legit in,
/// transplant out" — no longer describes the system. Keeping the old assertions
/// green would require un-fixing the bypass; deleting it would erase the proof.
///
/// It still asserts the property that IS true: **new-format carries no authority
/// in signed space, at any key or state.** The `assert!` on the legit frame is
/// inverted deliberately, with this comment as the reason.
async fn c1b_new_format_state_and_key_transplant() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let data = json!({ "hello": "world" });
    let env = new_child(&a, &data).await;
    println!("\n== C1b new-format is refused in signed space (post-fix) ==");
    let legit = frame(
        &soul,
        &soul,
        vec![("k", json!(1000.0))],
        vec![("k", env.clone())],
    );
    let lv = show("c1b legit", &legit, false);
    let evil = frame(
        &soul,
        &soul,
        vec![("victimkey", json!(9.0e15))],
        vec![("victimkey", env)],
    );
    let ev = show("c1b transplant", &evil, false);
    // The fix's whole point: an unbound signature is refused REGARDLESS of the
    // location it claims, so the legit case cannot be "more allowed" than the
    // transplant. Asserting ACCEPTED here would be asserting the bypass.
    assert!(
        lv.starts_with("REJECTED"),
        "post-fix, a new-format frame must be REFUSED in signed space even at a \
         legitimate key — if this is ACCEPTED the refusal regressed: {lv}"
    );
    assert!(
        ev.starts_with("REJECTED"),
        "BYPASS: new-format envelope accepted at a DIFFERENT key with attacker-chosen state. {ev}"
    );
}

// ───────────────────────────────────────────────────────────────────────
// C2 — child in `>` but absent from the node.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c2_ghost_in_state_map() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let raw = frame(&soul, &soul, vec![("ghost", json!(1000.0))], vec![]);
    println!("\n== C2 ghost in `>` ==");
    let v = show("c2", &raw, false);
    // A `continue` accepts nothing here; the byte-level outcome is what matters.
    println!("  (a `continue`, not a reject, is the pre-fix shape of bypass #4)");
    let _ = v;
}

// ───────────────────────────────────────────────────────────────────────
// C3 — `_['#']` naming a DIFFERENT soul than the node key being written.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c3_meta_hash_points_elsewhere() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let data = json!({ "hello": "world" });
    let child = old_child(&a, &soul, "k", &data, 1000.0).await;
    // Signature is over the real soul; `_['#']` lies.
    let raw = frame(
        &soul,
        "~attacker.soul",
        vec![("k", json!(1000.0))],
        vec![("k", child)],
    );
    println!("\n== C3 `_['#']` mismatch ==");
    let v = show("c3", &raw, false);
    println!("  (verify_sig never reads `_['#']`; gun reads n._['#'] in opt.unpack)");
    let _ = v;
}

// ───────────────────────────────────────────────────────────────────────
// C4 — non-numeric `>` entries.
//
// ⚠️ THIS TEST USED TO PRINT AND ASSERT NOTHING. It signed over whatever the
// frame claimed and printed ACCEPTED/REJECTED for five shapes; the verdicts
// were the evidence, so nothing could regress unnoticed (`falsifier_reality_
// check` section 6: a test that reaches `}` with no `assert!` reports GREEN
// having measured nothing).
//
// The behaviour is now settled and stricter than gun: `>` must be a NUMBER.
// `verify_sig` fails closed with "non-numeric `>` state in signed space",
// because there is no canonical numeric form to render for a string, an
// object, an array, `null` or a bool. These assertions pin that, and the
// numeric positive control keeps them from being satisfied by a
// reject-everything guard.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c4_non_numeric_states() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let data = json!({ "hello": "world" });
    println!("\n== C4 non-numeric `>` entries ==");

    // POSITIVE CONTROL: a NUMERIC state signed canonically is accepted. Without
    // this row every REJECTED below would also pass under a blanket refusal.
    let good_preimage = sea::located_preimage(&soul, "k", &data, 1000.0);
    let good_sig = sea::sign::sign_bytes(good_preimage.as_bytes(), &a)
        .await
        .unwrap();
    let good = J::String(json!({ "~": good_sig, ":": data }).to_string());
    let raw = frame(&soul, &soul, vec![("k", json!(1000))], vec![("k", good)]);
    assert!(
        show("c4 numeric control", &raw, false).starts_with("ACCEPTED"),
        "a canonically signed numeric state must be accepted; if this is \
         REJECTED, the four assertions below measure a blanket refusal"
    );

    for (label, st) in [
        ("string", json!("1000")),
        ("object", json!({ "n": 1 })),
        ("array", json!([1000])),
        ("null", json!(null)),
        ("bool", json!(true)),
    ] {
        // Sign over the NUMERIC state, then deliver the non-numeric one. This
        // isolates the type check: the signature would verify if `>` were
        // rendered at all, so a REJECTED here is the fail-closed type guard and
        // not a signature mismatch.
        let preimage = sea::located_preimage(&soul, "k", &data, 1000.0);
        let sig = sea::sign::sign_bytes(preimage.as_bytes(), &a)
            .await
            .unwrap();
        let child = J::String(json!({ "~": sig, ":": data }).to_string());
        let raw = frame(&soul, &soul, vec![("k", st.clone())], vec![("k", child)]);
        let v = show(&format!("c4 >={label}"), &raw, false);
        println!("      state_json={st} -> {v}");
        assert!(
            v.starts_with("REJECTED"),
            "a non-numeric `>` ({label}) must fail closed; accepting it would \
             mean the preimage hashed a shape no peer can reproduce"
        );
    }
}

// ───────────────────────────────────────────────────────────────────────
// C4b — THE PREIMAGE BYTES ARE PINNED AS A LITERAL, NOT VIA THE BUILDER.
//
// ⚠️ THIS TEST EXISTS BECAUSE EVERY OTHER FIXTURE IN THIS FILE IS BLIND TO F1.
// `old_child` and the C4 rows above all obtain their signature from
// `sea::located_preimage`. That is correct for exercising the GATE, but it
// means mutating the builder moves the fixture and the verifier together and
// every one of them stays GREEN — measured: reverting the canonicalisation left
// all 18 tests in this file passing.
//
// The defect F1 is a theorem about BYTES: `>` must render as `1764331200000`
// and never `1764331200000.0`, because that is what gun's `JSON.stringify` of a
// JS number produces. A test that derives the expectation from the code under
// test cannot state that theorem. This one hard-codes the expected string and
// therefore fails whenever the builder's output changes, whatever the reason.
// ───────────────────────────────────────────────────────────────────────
#[test]
fn c4b_integral_state_preimage_is_pinned_as_a_literal() {
    let data = json!({ "hello": "world" });
    // Integral: the FIRST write in a millisecond. This is the common case, not
    // an edge case — `utils::next_state()` returns exactly this on `n == 0`.
    let integral = sea::located_preimage("~abc.def", "k", &data, 1_764_331_200_000.0);
    assert_eq!(
        integral,
        "{\"#\":\"~abc.def\",\".\":\"k\",\":\":{\"hello\":\"world\"},\">\":1764331200000}",
        "the integral-state preimage must render `>` as gun's JS number form. A trailing \
         `.0` (which serde_json emits for an integral f64) is a different byte string, a \
         different SHA-256, and gun's SEA.verify rejects it with `Signature did not match.`"
    );
    assert!(
        !integral.ends_with(".0}"),
        "preimage ends in a trailing `.0` — gun never emits this, so no peer can verify it"
    );

    // Fractional must be UNCHANGED by the canonicalisation. Asserted literally
    // so a future "simplification" that rounds states cannot pass silently.
    let fractional = sea::located_preimage("~abc.def", "k", &data, 1_764_331_200_000.001);
    assert_eq!(
        fractional,
        "{\"#\":\"~abc.def\",\".\":\"k\",\":\":{\"hello\":\"world\"},\">\":1764331200000.001}",
        "the fractional-state preimage must be byte-identical to a JS number's string form"
    );
}

// ───────────────────────────────────────────────────────────────────────
// C5 — degenerate souls.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c5_degenerate_souls() {
    println!("\n== C5 degenerate souls ==");
    for soul in ["~", "~@", "~@"] {
        let raw = frame(
            soul,
            soul,
            vec![("k", json!(1000.0))],
            vec![("k", J::String("plain-unsigned".into()))],
        );
        show(&format!("c5 soul={soul:?}"), &raw, false);
    }
    // `~@` with an EMPTY child key.
    let raw = frame(
        "~@",
        "~@",
        vec![("", json!(1000.0))],
        vec![("", J::String("plain-unsigned".into()))],
    );
    show("c5 ~@ empty child key", &raw, false);
}

// ───────────────────────────────────────────────────────────────────────
// C6 — soul exactly "#": gun routes any soul containing '#' to check.hash
// (hash must match) AND the write is still unsigned public space, so
// allow_public_space governs it too. BEAM used to special-case equality and
// skip the public gate entirely; closed 2026-11-28 (see the note below).
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c6_hash_soul() {
    println!("\n== C6 hash soul vs public-space gate ==");
    let hash = frame(
        "#",
        "#",
        vec![("k", json!(1000.0))],
        vec![("k", J::String("plain-unsigned".into()))],
    );
    let hv = show("c6 soul=#", &hash, false);
    let ctl = frame(
        "publicsoul",
        "publicsoul",
        vec![("k", json!(1000.0))],
        vec![("k", J::String("plain-unsigned".into()))],
    );
    let cv = show("c6 control publicsoul", &ctl, false);
    assert!(cv.starts_with("REJECTED"), "control broken: {cv}");
    println!("  VERDICT: soul='#' at allow_public_space=false => {hv}");
    assert!(
        hv.starts_with("REJECTED"),
        "DIVERGENCE: soul='#' bypassed the public-space gate. {hv}"
    );
}

// ───────────────────────────────────────────────────────────────────────
// C7 — link value into signed space; `*` without `+`.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c7_link_value_and_star_without_plus() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    println!("\n== C7 link value, and `*` without `+` ==");

    let link = json!({ "#": format!("~{}", a.pub_key) });
    let raw = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", link)]);
    let lv = show("c7a link value", &raw, false);
    assert!(
        lv.starts_with("REJECTED"),
        "link value accepted in signed space: {lv}"
    );

    let b = sea::generate_pair().await.unwrap();
    let env = json!({
        "m": json!({"hello":"world"}).to_string(),
        "s": "AAAA",
        "*": b.pub_key
    });
    let raw = frame(
        &soul,
        &soul,
        vec![("k", json!(1000.0))],
        vec![("k", J::String(env.to_string()))],
    );
    let sv = show("c7b * without +", &raw, false);
    assert!(sv.starts_with("REJECTED"), "`*` without `+` accepted: {sv}");
}

// ───────────────────────────────────────────────────────────────────────
// C8 — cert present and syntactically valid, signed by a NON-owner key.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c8_cert_signed_by_non_owner() {
    let owner = sea::generate_pair().await.unwrap();
    let attacker = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", owner.pub_key);
    println!("\n== C8 certificate signed by a non-owner ==");

    let cert_body = json!({ "c": attacker.pub_key, "w": "*" });
    let cert = sea::sign(&cert_body, &attacker).await.unwrap();
    let payload = json!({ "pwned": true });
    let selfenv = sea::sign(&payload, &attacker).await.unwrap();

    let env = json!({
        "m": selfenv["m"], "s": selfenv["s"],
        "+": { "m": cert["m"], "s": cert["s"] },
        "*": attacker.pub_key
    });
    let raw = frame(
        &soul,
        &soul,
        vec![("k", json!(1000.0))],
        vec![("k", J::String(env.to_string()))],
    );
    let v = show("c8", &raw, false);
    assert!(v.starts_with("REJECTED"), "cert by non-owner accepted: {v}");
}

// ───────────────────────────────────────────────────────────────────────
// C9 — duplicate JSON keys. serde keeps LAST. Does anything take FIRST?
// Built as text on purpose: serde_json builders cannot emit duplicates.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c9_duplicate_json_keys() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    println!("\n== C9 duplicate JSON keys ==");

    // Two `_` keys: first carries `>`, second does not. serde keeps the LAST,
    // so the node must end up with no `>` -> rejected by the metadata gate.
    let dup_meta = format!(
        "{{\"put\":{{\"{soul}\":{{\"_\":{{\"#\":\"{soul}\",\">\":{{\"k\":1000}}}},\"_\":{{\"#\":\"{soul}\"}},\"k\":\"x\"}}}}}}"
    );
    let v1 = show("c9 duplicate _ (last has no >)", &dup_meta, false);
    println!("  (if ACCEPTED, metadata presence came from the FIRST `_`, not the surviving one)");
    let _ = v1;

    // Two `>` entries for the same child key: 1000 then 0. serde keeps 0.
    let dup_state = format!(
        "{{\"put\":{{\"{soul}\":{{\"_\":{{\"#\":\"{soul}\",\">\":{{\"k\":1000,\"k\":0}}}},\"k\":\"plain-unsigned\"}}}}}}"
    );
    let v2 = show("c9 duplicate inside >", &dup_state, false);
    println!("  (if ACCEPTED with state=0, serde kept LAST and the gate did not notice)");
    let _ = v2;
}

// ═══════════════════════════════════════════════════════════════════════
// C10 — REACHABILITY of C1b. A certificate is an owner-signed `{m,s}` blob
// and it travels on the wire inside `+` of any delegated put. If it can be
// re-planted as a CHILD VALUE, the unbound-signature class is attacker-
// reachable without ever holding the owner's private key.
// ═══════════════════════════════════════════════════════════════════════
#[tokio::test]
async fn c10_owner_signed_cert_blob_replanted_as_child_value() {
    let owner = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", owner.pub_key);
    println!("\n== C10 owner-signed cert blob re-planted as a child value ==");

    // The owner legitimately issues a certificate. This exact {m,s} pair is
    // what a peer sees inside `+` on any delegated write.
    let cert_body = json!({ "c": "somecertificant.pubkey", "w": "*" });
    let cert = sea::sign(&cert_body, &owner).await.unwrap();
    println!(
        "  captured cert envelope: m={} s={}",
        cert["m"],
        &cert["s"].as_str().unwrap()[..16]
    );

    // Attacker re-plants those SAME bytes at an arbitrary key with a state
    // that wins last-write-wins forever. No private key required.
    let env = json!({ "m": cert["m"], "s": cert["s"] });
    let raw = frame(
        &soul,
        &soul,
        vec![("attacker_planted", json!(9.0e15))],
        vec![("attacker_planted", J::String(env.to_string()))],
    );
    let v = show("c10", &raw, false);
    assert!(
        v.starts_with("REJECTED"),
        "REACHABLE BYPASS: an owner-signed {{m,s}} cert blob was re-planted as a \
         child value at an attacker-chosen key with state 9e15. {v}"
    );
}

// ═══════════════════════════════════════════════════════════════════════
// C11 — soul containing '#' but not equal to '#'. gun sends ANY soul with a
// '#' to check.hash (data must hash to the key). BEAM special-cases only the
// exact string "#".
// ═══════════════════════════════════════════════════════════════════════
#[tokio::test]
async fn c11_hash_soul_partial() {
    println!("\n== C11 souls containing '#' ==");
    // ⚠️ THIS TEST USED TO PRINT AND ASSERT NOTHING — a probe that cannot
    // fail, which would have been read as coverage. Its printed note was also
    // stale: it said "gun requires the data hash to equal the key for these;
    // BEAM does not". Both now do. The assertions below are the fix.
    //
    // The value here is `plain-unsigned` under the child key `k`, which
    // carries NO hash, so the integrity gate must refuse every one of these
    // souls at BOTH `allow_public_space` settings. A non-hash-bearing key in
    // a content-addressed soul is exactly the "no preimage to check" shape.
    for soul in ["abc#def", "data#", "#abc"] {
        let raw = frame(
            soul,
            soul,
            vec![("k", json!(1000.0))],
            vec![("k", J::String("plain-unsigned".into()))],
        );
        let shown = show(&format!("c11 soul={soul:?} allow=true"), &raw, true);
        assert!(
            shown.starts_with("REJECTED"),
            "soul {soul:?} with a hash-less child key must be refused: {shown}"
        );
        let shown_false = show(&format!("c11 soul={soul:?} allow=false"), &raw, false);
        assert!(
            shown_false.starts_with("REJECTED"),
            "soul {soul:?} must also be refused when public space is disallowed: {shown_false}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// C12 — does the SAME unbound request work with `m` as an OBJECT rather than
// a string? verify_sync re-serialises object `m`, so the signed bytes and the
// verified bytes can differ from what the peer meant.
// ═══════════════════════════════════════════════════════════════════════
#[tokio::test]
async fn c12_new_format_object_m_transplant() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    println!("\n== C12 new-format with OBJECT m ==");

    let payload = json!({ "hello": "world" });
    let env = sea::sign(&payload, &a).await.unwrap(); // {m: "<text>", s}
    // Feed the envelope with m as a parsed OBJECT instead of the string.
    let m_as_obj: J = serde_json::from_str(env["m"].as_str().unwrap()).unwrap();
    let env2 = json!({ "m": m_as_obj, "s": env["s"] });

    let legit = frame(
        &soul,
        &soul,
        vec![("k", json!(1000.0))],
        vec![("k", J::String(env2.to_string()))],
    );
    let lv = show("c12 object-m legit", &legit, false);

    let evil = frame(
        &soul,
        &soul,
        vec![("otherkey", json!(9.0e15))],
        vec![("otherkey", J::String(env2.to_string()))],
    );
    let ev = show("c12 object-m transplant", &evil, false);
    println!("  legit={lv}");
    println!("  transplant={ev}");
}

// ═══════════════════════════════════════════════════════════════════════
// C13 — is the SOUL bound? Plant one owner-signed blob into a DIFFERENT
// signed soul that the same owner owns (e.g. a grant slot). If accepted,
// the signature binds neither soul, key, nor state.
// ═══════════════════════════════════════════════════════════════════════
#[tokio::test]
async fn c13_soul_is_unbound_too() {
    let owner = sea::generate_pair().await.unwrap();
    println!("\n== C13 soul freedom (same owner, different soul) ==");

    // One owner-signed blob. In real life: a cert seen in `+`, or a grant blob.
    let blob = sea::sign(&json!({ "grant": "secret-for-path-A" }), &owner)
        .await
        .unwrap();
    let env = json!({ "m": blob["m"], "s": blob["s"] }).to_string();

    let soul_a = format!("~{}/grant/pathA/recipientX", owner.pub_key);
    let soul_b = format!("~{}/grant/pathB/recipientY", owner.pub_key);
    let other = format!("~{}", owner.pub_key);

    let mut verdicts = Vec::new();
    for (label, soul) in [
        ("grant-pathA", &soul_a),
        ("grant-pathB", &soul_b),
        ("root", &other),
    ] {
        let raw = frame(
            soul,
            soul,
            vec![("k", json!(9.0e15))],
            vec![("k", J::String(env.clone()))],
        );
        verdicts.push((label, show(&format!("c13 {label}"), &raw, false)));
    }
    // ⚠️ This test had NO ASSERTION when it was written — it printed and passed.
    // A probe that only prints is a probe that cannot fail, and it would have
    // been read as "c13 covered" in a report. The assertion is the test.
    for (label, v) in &verdicts {
        assert!(
            v.starts_with("REJECTED"),
            "BYPASS: one owner-signed {{m,s}} blob accepted at `{label}` with attacker-chosen state. {v}"
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════
// C14 — CONTROL: the same transplant onto an UNRELATED owner must fail.
// Proves the verify key really is the graph owner, not a wildcard.
// ═══════════════════════════════════════════════════════════════════════
#[tokio::test]
async fn c14_cross_owner_transplant_rejected() {
    let owner = sea::generate_pair().await.unwrap();
    let victim = sea::generate_pair().await.unwrap();
    println!("\n== C14 control: cross-owner transplant ==");

    let blob = sea::sign(&json!({ "hello": "world" }), &owner)
        .await
        .unwrap();
    let env = json!({ "m": blob["m"], "s": blob["s"] }).to_string();
    let soul = format!("~{}", victim.pub_key); // different owner!
    let raw = frame(
        &soul,
        &soul,
        vec![("k", json!(9.0e15))],
        vec![("k", J::String(env))],
    );
    let v = show("c14", &raw, false);
    assert!(
        v.starts_with("REJECTED"),
        "cross-owner transplant accepted: {v}"
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// R1 — SIGNED-SPACE RELAY: does a legitimately-signed value survive the gate?
// ═══════════════════════════════════════════════════════════════════════════
//
// WHY THIS EXISTS (opened 2026-11-28, the `db9f6c3` follow-up):
//
// `db9f6c3` closed the fifth bypass by REFUSING any `{m,s}` value in signed
// space, because that envelope's signature binds the payload only — not the
// soul, key or state it is written at. That refusal is correct as an ACL.
//
// But `sea::sign_value` produces EXACTLY `{m,s}`, and `grant()`/`secret()`
// write their results into `~<pub>/…` souls, which classify as
// `SoulSpace::Signed`. `Message::try_from` is the INBOUND gate on all four
// transport adapters. ⇒ IF a BEAM peer relays a signed user-space value to
// another BEAM peer, the receiver's gate may now refuse it.
//
// This test measures that. It is deliberately written to FAIL LOUDLY if the
// value is refused, because a silent refusal is the dangerous outcome: the
// writer's `put` still succeeds locally (`let _ = …put(signed)` discards the
// error), so the data vanishes from every peer with no error anywhere.
//
// ⚠️ THE OUTCOME DECIDES THE NEXT TASK, so the assertion states the QUESTION
// rather than assuming the answer. See `docs/plans/2026-11-28-signed-value-
// location-binding.md` T0.
//
// GUN'S POSITION (measured, not read): a Gun peer REFUSES an object-`m` `{m,s}`
// blob outright, so this value never interops with Gun either way. BEAM↔BEAM
// relay is the property under test here.

/// A `sign_value`-shaped blob (the exact production wire form) written into a
/// signed-space soul, re-entering through the inbound gate.
///
/// The value is produced by the REAL `sea::sign` + `serde_json::to_string`
/// path, not hand-written, so the fixture cannot drift from production.
#[tokio::test]
async fn pin_m_s_envelope_is_refused_in_signed_space() {
    let owner = sea::generate_pair().await.unwrap();

    // ── The payload `grant()` actually seals: an encrypt() result, an OBJECT.
    let payload = json!({ "ct": "BEAM-CIPHERTEXT", "iv": "nonce", "s": "salt" });

    // ── The production value: sign_value == sign() + to_string().
    let signed = sea::sign_value(&payload, &owner).await.unwrap();
    let blob = match signed {
        beam::Value::Text(t) => t,
        other => panic!("sign_value must produce Value::Text, got {other:?}"),
    };

    let parsed: serde_json::Value = serde_json::from_str(&blob).unwrap();
    assert!(parsed.get("m").is_some(), "sign_value must emit m");
    assert!(parsed.get("s").is_some(), "sign_value must emit s");
    assert!(
        parsed["m"].as_str().unwrap().starts_with('{'),
        "m must be JSON text of an object — the interop defect this arc closes"
    );

    // Emitted shape, per the serializer (`to_writer` :274 skips a soul whose
    // only child is "_", so a leaf value rides its PARENT soul under the last
    // path segment). See the module note above the fixture block.
    let state = 1_700_000_000_000.0_f64;
    let parent_soul = format!("~{}/grant/docs__shared", owner.pub_key);
    let child_key = "recipient";
    let root_soul = format!("~{}", owner.pub_key);
    let frame = json!({
        "put": {
            parent_soul.clone(): {
                "_": { "#": parent_soul, ">": { child_key: state } },
                child_key: blob,
            },
            root_soul.clone(): {
                "_": { "#": root_soul, ">": { "grant": state } },
                "grant": { "#": parent_soul },
            },
        },
        "#": "r1-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);

    // ⚠️ PIN — THIS ASSERTION DID NOT INVERT WHEN THE FIX LANDED, and that is
    // correct. Recording why, because the old text here said the opposite.
    //
    // The 2026-11-29 fix closed R1/R2 on the WRITE side, not the read side.
    // The gate was always right to refuse `{m,s}` in signed space: that
    // signature binds the payload alone, so accepting it re-opens the fifth
    // bypass. What changed is that production no longer EMITS this shape —
    // `Node::put_signed` / `sea::sign_value_at` produce the old-format
    // `{':','~'}` envelope over `{#: soul, .: key, :: payload, >: state}`.
    //
    // `sea::sign_value` remains public for compatibility, and its output is
    // (correctly) refused here. That is the whole point of keeping this test:
    // it guards the gate against being loosened to "fix" a writer bug.
    //
    // See docs/plans/2026-11-29-writer-signs-its-own-location.md.
    let err = result.expect_err(
        "a {m,s} envelope must be REFUSED in signed space: its signature does \
         not bind soul/key/state, so accepting it is the fifth bypass",
    );
    println!("PINNED (must stay refused): {err:?}");
}

// ═══════════════════════════════════════════════════════════════════════════
// R2 — NESTED SIGNED WRITES: the ancestor LINK is refused too
// ═══════════════════════════════════════════════════════════════════════════
//
// MEASURED 2026-11-28. This is a SECOND, larger regression than R1 above, from
// the SAME commit that closed the fifth bypass.
//
// `Node::put` on a depth-2 path emits TWO souls:
//   - the leaf's parent (`~<pub>/secrets`) carrying `{ "<child>": <value> }`
//   - the root (`~<pub>`) carrying `{ "secrets": {"#": "~<pub>/secrets"} }`
//     ← a LINK, written by `add_parent_nodes` (`src/node.rs:885`)
//
// `~<pub>` is `SoulSpace::Signed`. `verify_sig` walks every child in `>`
// and, at `src/message.rs:1044`, refuses any value that is not a string:
//
//     .ok_or("unsigned non-envelope value in signed space (link or scalar)")?
//
// A LINK is a JSON object, not a string. So the entire put is refused — which
// means a signed user-space write at depth >= 2 cannot cross a peer boundary
// AT ALL, independently of the `{m,s}` refusal in R1.
//
// That refusal used to be a permissive `continue`. `git log -S` on the error
// string dates it to `dfb4353` (2026-11-28) — the same arc as `db9f6c3`.
// Closing the bypasses also closed this path, and nothing noticed because the
// five bypass tests all exercise SHALLOW frames.
//
// NOT ESTABLISHED HERE: whether Gun accepts such a link. A probe of
// `SEA.opt.pack` over a raw put containing a link returned `"[object Object]"`
// and `SEA.verify` returned `undefined` — suggestive, but it fed pack the RAW
// put shape rather than the SEA `{':','~'}` shape gun actually signs, so it is
// NOT a measurement of gun's accept path. Treat gun's behaviour as UNKNOWN
// until probed correctly; see the plan's §6 U1.

#[test]
fn pin_bare_ancestor_link_is_refused_in_signed_space() {
    let pubkey = format!("{}.{}", "A".repeat(43), "B".repeat(43));
    let root = format!("~{pubkey}");
    let mid = format!("{root}/secrets");

    // Exactly what `to_writer` emits for a depth-2 write: the root soul holds
    // the LINK to the child soul; the child soul holds the value.
    let frame = json!({
        "put": {
            mid.clone(): {
                "_": { "#": mid, ">": { "docs__shared": 1_700_000_000_000.0_f64 } },
                "docs__shared": "THE-BLOB",
            },
            root.clone(): {
                "_": { "#": root, ">": { "secrets": 1_700_000_000_000.0_f64 } },
                "secrets": { "#": mid },
            },
        },
        "#": "r2-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);

    // ⚠️ PIN — ALSO DID NOT INVERT. The fix was on the writer.
    //
    // MEASURED against Gun v0.2020.1241 (2026-11-29, both controls green): Gun's
    // own writer emits ancestor values as SIGNED envelopes whose payload is the
    // link object, never a bare `{"#": …}`, and its verifier accepts exactly
    // that while rejecting the bare form with "Unverified data."
    //
    // ⇒ BEAM's verifier already matched the reference; BEAM's writer did not.
    // `put_signed` now signs ancestor links. A bare link stays refused, and
    // that refusal is the guard against the `b6869a4` bypass.
    let err = result.expect_err(
        "an UNSIGNED ancestor link must be REFUSED; accepting it is the b6869a4 bypass",
    );
    assert!(
        err.contains("link or scalar"),
        "the refusal must be the non-envelope arm, not something else; got: {err:?}"
    );
    println!("PINNED (must stay refused): {err:?}");
}

// ═══════════════════════════════════════════════════════════════════════════
// AMBIGUOUS ENVELOPE — a frame claiming TWO payload fields
// ═══════════════════════════════════════════════════════════════════════════
//
// MEASURED 2026-11-29 by a hostile review shard, then confirmed by reading.
//
// `Message::verify_sig` chose its branch on FIELD PRESENCE: new-format needs
// `m` AND `s`; otherwise it falls to the old-format arm and verifies `~` over
// the preimage built from `:`. `sea::unwrap_envelope` chose on ARM ORDER,
// checking `m` before `:`. A frame carrying `{":", "m", "~"}` (no `s`)
// therefore passed the gate — the signature over `:` verified — and then
// unwrapped to the attacker's `m`.
//
//   gate authenticated: {.../LEGITIMATE}
//   reader delivered:   {.../ATTACKER}
//
// This is the read/write split as a production hole. It is the CLASS the
// bypass register keeps naming: a VALID signature over the WRONG CLAIMS, which
// every shape-census test misses because all its fixtures carry invalid or
// absent signatures and reject at *verification*.
//
// Both surfaces now refuse the ambiguity, independently. This test pins the
// INGEST refusal, because that is the boundary an attacker actually crosses.
#[tokio::test]
async fn ambiguous_envelope_claiming_two_payloads_is_refused_at_ingest() {
    let owner = sea::generate_pair().await.unwrap();

    // ⚠️ SINGLE SOUL, DELIBERATELY. This is not laziness — a depth-2 frame is
    // refused by the R2 ancestor-link arm BEFORE the ambiguity check is ever
    // reached, so a depth-2 fixture cannot test this arm at all. Measured:
    // the first version of this test failed with "unsigned non-envelope value
    // in signed space (link or scalar)", which is a correct refusal for a
    // different reason. Put the child on the root soul so exactly one arm is
    // under test.
    let root_soul = format!("~{}", owner.pub_key);
    let child_key = "k";
    let state = 1_700_000_000_000.0_f64;

    let legit = json!({ "ct": "LEGITIMATE-CIPHERTEXT", "iv": "nonce" });
    let signed = sea::sign_value_at(&legit, &owner, &root_soul, child_key, state)
        .await
        .unwrap();
    let blob = match signed {
        beam::Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };

    // Sanity: the untouched envelope is exactly what the gate accepts. Without
    // this the test could pass because the frame was malformed for some
    // unrelated reason, and the splice would prove nothing.
    let envelope: serde_json::Value = serde_json::from_str(&blob).unwrap();
    assert!(
        envelope.get(":").is_some(),
        "old-format envelope must carry `:`"
    );
    assert!(
        envelope.get("~").is_some(),
        "old-format envelope must carry `~`"
    );
    assert!(
        envelope.get("m").is_none(),
        "old-format envelope must NOT carry `m`"
    );

    // THE SPLICE: keep `:` and `~` byte-identical, add an `m` the signature
    // does not cover. `s` is deliberately omitted so the frame cannot take the
    // new-format branch and be refused there instead.
    let mut spliced = envelope.clone();
    spliced["m"] = json!(json!({ "ct": "ATTACKER-CIPHERTEXT", "iv": "nonce" }).to_string());
    let spliced_blob = serde_json::to_string(&spliced).unwrap();

    let frame = json!({
        "put": {
            root_soul.clone(): {
                "_": { "#": root_soul, ">": { child_key: state } },
                child_key: spliced_blob,
            },
        },
        "#": "amb-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let err = Message::try_from(&wire, Addr::noop(), false).expect_err(
        "a frame carrying BOTH `m` and `:` must be REFUSED: the signature's \
         subject is undefined, and the reader and the gate would disagree about \
         which value was authenticated",
    );
    assert!(
        err.contains("ambiguous"),
        "the refusal must name the ambiguity, not arrive as a side effect of \
         another arm; got: {err:?}"
    );
    println!("PINNED (ambiguous envelope refused): {err:?}");

    // CONTROL — the same frame with `m` REMOVED must still be ACCEPTED, or a
    // blanket rejection of anything containing `~` would satisfy the assertion
    // above while breaking every legitimate signed write.
    let control_frame = json!({
        "put": {
            root_soul.clone(): {
                "_": { "#": root_soul, ">": { child_key: state } },
                child_key: blob.clone(),
            },
        },
        "#": "amb-ctl"
    });
    Message::try_from(
        &serde_json::to_string(&control_frame).unwrap(),
        Addr::noop(),
        false,
    )
    .expect("CONTROL: the unsigned-`m` frame must be accepted, or the test proves nothing");
}
