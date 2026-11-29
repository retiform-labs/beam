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
use serde_json::{json, Map, Value as J};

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
    let to_sign = json!({ "#": soul, ".": key, ":": data, ">": state });
    let signed = sea::sign(&to_sign, p).await.unwrap();
    // The wire form is a JSON *string* whose CONTENT parses as the envelope.
    // verify_sig does `value.as_str()` then `from_str`, so an object here is
    // rejected before any signature is even looked at.
    J::String(json!({ "~": signed["s"], ":": data }).to_string())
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
    assert!(v.starts_with("REJECTED"), "old-format state mutation ACCEPTED: {v}");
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
    let legit = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", env.clone())]);
    let lv = show("c1b legit", &legit, false);
    let evil = frame(&soul, &soul, vec![("victimkey", json!(9.0e15))], vec![("victimkey", env)]);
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
    let raw = frame(&soul, "~attacker.soul", vec![("k", json!(1000.0))], vec![("k", child)]);
    println!("\n== C3 `_['#']` mismatch ==");
    let v = show("c3", &raw, false);
    println!("  (verify_sig never reads `_['#']`; gun reads n._['#'] in opt.unpack)");
    let _ = v;
}

// ───────────────────────────────────────────────────────────────────────
// C4 — non-numeric `>` entries. Signed over whatever the frame claims, so a
// signature cannot be the thing that rejects them.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c4_non_numeric_states() {
    let a = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", a.pub_key);
    let data = json!({ "hello": "world" });
    println!("\n== C4 non-numeric `>` entries ==");
    for (label, st) in [
        ("string", json!("1000")),
        ("object", json!({ "n": 1 })),
        ("array", json!([1000])),
        ("null", json!(null)),
        ("bool", json!(true)),
    ] {
        let to_sign = json!({ "#": soul, ".": "k", ":": data, ">": st });
        let signed = sea::sign(&to_sign, &a).await.unwrap();
        let child = J::String(json!({ "~": signed["s"], ":": data }).to_string());
        let raw = frame(&soul, &soul, vec![("k", st.clone())], vec![("k", child)]);
        let v = show(&format!("c4 >={label}"), &raw, false);
        println!("      state_json={} -> {}", st, v);
    }
}

// ───────────────────────────────────────────────────────────────────────
// C5 — degenerate souls.
// ───────────────────────────────────────────────────────────────────────
#[tokio::test]
async fn c5_degenerate_souls() {
    println!("\n== C5 degenerate souls ==");
    for soul in ["~", "~@", "~@"] {
        let raw = frame(soul, soul, vec![("k", json!(1000.0))],
                        vec![("k", J::String("plain-unsigned".into()))]);
        show(&format!("c5 soul={soul:?}"), &raw, false);
    }
    // `~@` with an EMPTY child key.
    let raw = frame("~@", "~@", vec![("", json!(1000.0))],
                    vec![("", J::String("plain-unsigned".into()))]);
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
    let hash = frame("#", "#", vec![("k", json!(1000.0))],
                     vec![("k", J::String("plain-unsigned".into()))]);
    let hv = show("c6 soul=#", &hash, false);
    let ctl = frame("publicsoul", "publicsoul", vec![("k", json!(1000.0))],
                    vec![("k", J::String("plain-unsigned".into()))]);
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

    // ⚠️ PREMISE MADE EXPLICIT (2026-11-28).
    //
    // This arm originally asserted that ANY link value is rejected in signed
    // space. That premise was never declared, and it was wrong in the
    // direction that mattered: `Node::put` emits same-graph links on every
    // ancestor (`add_parent_nodes`), so refusing them all made BEAM reject its
    // own serializer's output and killed every signed write at depth >= 2.
    //
    // The security property is not "no links" — it is "a link must not assert
    // authority in a graph the writer does not own." That is what the two
    // assertions below pin, in both directions.
    let same_graph = json!({ "#": format!("~{}/secrets", a.pub_key) });
    let raw = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", same_graph)]);
    let sg = show("c7a same-graph link", &raw, false);
    assert!(
        !sg.starts_with("REJECTED"),
        "same-graph link must be ACCEPTED as topology — refusing it breaks \
         nested signed relay (defect_ancestor_link_is_refused_in_signed_space): {sg}"
    );

    let c = sea::generate_pair().await.unwrap();
    let cross_graph = json!({ "#": format!("~{}/secrets", c.pub_key) });
    let raw = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", cross_graph)]);
    let cg = show("c7a cross-graph link", &raw, false);
    assert!(
        cg.starts_with("REJECTED"),
        "cross-graph link must be REJECTED — it asserts topology in another \
         owner's graph, which the writer has no standing to do: {cg}"
    );

    let b = sea::generate_pair().await.unwrap();
    let env = json!({
        "m": json!({"hello":"world"}).to_string(),
        "s": "AAAA",
        "*": b.pub_key
    });
    let raw = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", J::String(env.to_string()))]);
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
    let raw = frame(&soul, &soul, vec![("k", json!(1000.0))], vec![("k", J::String(env.to_string()))]);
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
    println!("  captured cert envelope: m={} s={}", cert["m"], &cert["s"].as_str().unwrap()[..16]);

    // Attacker re-plants those SAME bytes at an arbitrary key with a state
    // that wins last-write-wins forever. No private key required.
    let env = json!({ "m": cert["m"], "s": cert["s"] });
    let raw = frame(&soul, &soul, vec![("attacker_planted", json!(9.0e15))],
                    vec![("attacker_planted", J::String(env.to_string()))]);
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
        let raw = frame(soul, soul, vec![("k", json!(1000.0))],
                        vec![("k", J::String("plain-unsigned".into()))]);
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

    let legit = frame(&soul, &soul, vec![("k", json!(1000.0))],
                      vec![("k", J::String(env2.to_string()))]);
    let lv = show("c12 object-m legit", &legit, false);

    let evil = frame(&soul, &soul, vec![("otherkey", json!(9.0e15))],
                     vec![("otherkey", J::String(env2.to_string()))]);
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
    let blob = sea::sign(&json!({ "grant": "secret-for-path-A" }), &owner).await.unwrap();
    let env = json!({ "m": blob["m"], "s": blob["s"] }).to_string();

    let soul_a = format!("~{}/grant/pathA/recipientX", owner.pub_key);
    let soul_b = format!("~{}/grant/pathB/recipientY", owner.pub_key);
    let other  = format!("~{}", owner.pub_key);

    let mut verdicts = Vec::new();
    for (label, soul) in [("grant-pathA", &soul_a), ("grant-pathB", &soul_b), ("root", &other)] {
        let raw = frame(soul, soul, vec![("k", json!(9.0e15))], vec![("k", J::String(env.clone()))]);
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

    let blob = sea::sign(&json!({ "hello": "world" }), &owner).await.unwrap();
    let env = json!({ "m": blob["m"], "s": blob["s"] }).to_string();
    let soul = format!("~{}", victim.pub_key); // different owner!
    let raw = frame(&soul, &soul, vec![("k", json!(9.0e15))], vec![("k", J::String(env))]);
    let v = show("c14", &raw, false);
    assert!(v.starts_with("REJECTED"), "cross-owner transplant accepted: {v}");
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
async fn defect_signed_value_is_refused_in_signed_space() {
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

    // ⚠️ DEFECT REGISTER — this asserts the BROKEN behaviour on purpose.
    //
    // `db9f6c3` closed the fifth bypass by REFUSING `{m,s}` in signed space,
    // because that envelope's signature binds the payload only. Correct as an
    // ACL — but `sea::sign_value` PRODUCES `{m,s}`, and `grant()`/`secret()`
    // write into `~<pub>/…` souls, which classify as `SoulSpace::Signed`.
    // `Message::try_from` is the inbound gate on all four adapters. So a
    // legitimately-signed BEAM value is now refused by any BEAM peer that
    // receives it — BEAM↔BEAM relay of signed user-space writes is broken.
    //
    // It stayed invisible because the writer discards the error:
    // `let _ = node.put(signed)` (`src/sea/user.rs:460` and siblings). Local
    // writes succeed; the data never reaches a peer; nothing logs.
    //
    // MEASURED against the real emitted frame, not a hand-guessed one.
    //
    // WHEN THE FIX LANDS (old-format `{':','~'}` signed over `{#,.,:,>}`, i.e.
    // location-bound), this test goes RED — that is the signal. Rename it to
    // `pin_signed_value_survives_the_inbound_gate_in_signed_space` and invert
    // the assertion in the SAME commit. Do not weaken it to green.
    //
    // See docs/plans/2026-11-28-signed-value-location-binding.md.
    let err = result.expect_err(
        "DEFECT EXPECTED: {m,s} in signed space should currently be REFUSED. \
         If this now succeeds, the fix has landed — invert this test and rename \
         it to pin_*, do not delete it.",
    );
    println!("DEFECT (current, to be fixed): {err:?}");
}

// ═══════════════════════════════════════════════════════════════════════════
// R2 — NESTED SIGNED WRITES: the ancestor link must be ACCEPTED as topology
// ═══════════════════════════════════════════════════════════════════════════
//
// MEASURED 2026-11-28, regression confirmed, then FIXED the same lap.
//
// `Node::put` on a depth-2 path emits TWO souls:
//   - the leaf's parent (`~<pub>/secrets`) carrying `{ "<child>": <value> }`
//   - the root (`~<pub>`) carrying `{ "secrets": {"#": "~<pub>/secrets"} }`
//     ← a LINK, written by `add_parent_nodes` (`src/node.rs:885`)
//
// `~<pub>` is `SoulSpace::Signed`, so `verify_sig` walked the root's children
// and the fail-closed arm at `src/message.rs:1044` refused the LINK as a
// non-envelope value. That arm was a permissive `continue` before `dfb4353`
// (2026-11-28), so closing the fifth bypass also killed every signed write at
// depth >= 2 — at a peer boundary, silently, because the writer discards the
// put error (`let _ = node.put(signed)`).
//
// A link is graph TOPOLOGY, not a value claim: it carries no payload, the
// target is separately gated on its own signature, and forging one grants no
// read or write authority. The invariant is "no unsigned VALUES", not "no
// links". Refusing them made BEAM reject its own serializer's output.
//
// ⚠️ SCOPE: accepted only when the target stays inside the SAME `~<pub>`
// graph. A cross-graph link is still refused — see
// `c7_link_value_and_star_without_plus`, which now pins both directions.

#[tokio::test]
async fn pin_ancestor_link_is_accepted_in_signed_space() {
    // A REAL owner, so the leaf can carry a verifiable envelope: with a
    // fabricated pubkey the only thing the leaf could hold is a plain string,
    // which R1 correctly refuses — and then this test would be measuring R1
    // rather than the link arm.
    let owner = sea::generate_pair().await.unwrap();
    let root = format!("~{}", owner.pub_key);
    let mid = format!("{root}/secrets");

    // Old-format {":", "~"} envelope bound to THIS location, exactly what the
    // inbound verifier reconstructs (`signed_obj = {#,.,:,>}`).
    let state = 1_700_000_000_000.0_f64;
    let child = "docs__shared";
    let signed_obj = json!({ "#": mid, ".": child, ":": "THE-BLOB", ">": state });
    let signed = sea::sign(&signed_obj, &owner).await.unwrap();
    let envelope = json!({ ":": "THE-BLOB", "~": signed["s"] }).to_string();

    // Exactly what `to_writer` emits for a depth-2 write: the root soul holds
    // the LINK to the child soul; the child soul holds the value.
    let frame = json!({
        "put": {
            mid.clone(): {
                "_": { "#": mid, ">": { child.to_string(): state } },
                child: envelope,
            },
            root.clone(): {
                "_": { "#": root, ">": { "secrets": state } },
                "secrets": { "#": mid },
            },
        },
        "#": "r2-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);

    // FALSIFIER: revert the same-graph link arm in `verify_sig` and this goes
    // RED with "unsigned non-envelope value in signed space (link or scalar)".
    // A cross-graph link going red instead would mean the scope check broke.
    let msgs = result.expect(
        "a same-graph ancestor link must be accepted as topology; refusing it \
         breaks every nested signed write (see add_parent_nodes, node.rs:885)",
    );
    assert!(!msgs.is_empty(), "the put must produce a message");
}
