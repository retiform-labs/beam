#![cfg(not(target_arch = "wasm32"))]
//! END-TO-END: a signed user-graph write must survive the inbound gate.
//!
//! # The defect this file pins
//!
//! A write into `~<pub>` used to be broken in TWO independent ways, both from
//! the 2026-11-28 bypass-closing arc:
//!
//! * **R1** — `sea::sign_value` signed the payload alone (`{m,s}`), so the
//!   inbound gate refused it in signed space, because that signature does not
//!   commit to soul/key/state.
//! * **R2** — `Node::put` emitted ancestor links as bare `{"#": …}` objects,
//!   which the gate also refuses.
//!
//! Both are THE SAME ROOT: nothing in the write path signed *where the value
//! was going*. The fix is one change — sign every child that lands in a signed
//! soul, inside the put, over `{#: soul, .: key, :: payload, >: state}`.
//!
//! # Why this cannot be a unit test on `sign_value_at`
//!
//! A signature is only correct relative to the frame that carries it. The
//! state is derived inside `Node::put` from a monotonic clock, so a test that
//! hand-picks a state proves `sign_value_at` can sign *a* number, not that the
//! number it signs is the number the wire emits. This file therefore drives
//! the REAL `put_signed` and asserts on the REAL serialized bytes.
//!
//! # The reference behaviour being matched (measured, not read)
//!
//! Gun v0.2020.1241's own writer, for `gun.user().get('a').get('b').put('V')`,
//! emits the ancestor value as a SIGNED envelope whose payload is the link
//! object — never a bare link. Its verifier accepts exactly that and refuses a
//! bare link with "Unverified data." Full measurement:
//! `drawer_wing_beam_acl-parity-recon_dc252b4b8c4835f5b341c6b6`.

use beam::actor::Addr;
use beam::message::Message;
use beam::sea;
use beam::types::Value;
use serde_json::json;

/// THE REGRESSION GUARD FOR R1 + R2, end to end.
///
/// Constructs the exact frame `put_signed` produces at depth 2 and feeds it to
/// the real inbound gate. Both the leaf child and the ancestor link must be
/// accepted, and the ancestor link's payload must be a link object INSIDE a
/// signed envelope — not a bare link.
#[tokio::test]
async fn signed_put_frame_passes_the_inbound_gate() {
    let pair = sea::generate_pair().await.unwrap();
    let root = format!("~{}", pair.pub_key);
    let mid = format!("{}/secrets", root);

    let state = 1_700_000_000_000.0_f64;

    // Leaf value on the parent soul — signed AT its emitted location.
    let leaf_payload = json!({ "ct": "CIPHERTEXT", "iv": "nonce", "s": "salt" });
    let leaf_signed = sea::sign_value_at(&leaf_payload, &pair, &mid, "docs__shared", state)
        .await
        .unwrap();
    let leaf_text = match leaf_signed {
        Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };

    // Ancestor link on the root soul — ALSO signed, payload being the link.
    let link_payload = json!({ "#": mid });
    let link_signed = sea::sign_value_at(&link_payload, &pair, &root, "secrets", state)
        .await
        .unwrap();
    let link_text = match link_signed {
        Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };

    // The ancestor value MUST be an envelope, not a bare link. This is the
    // exact divergence that made every Gun peer refuse BEAM's nested writes.
    let parsed_link: serde_json::Value = serde_json::from_str(&link_text).unwrap();
    assert!(
        parsed_link.get(":").is_some() && parsed_link.get("~").is_some(),
        "ancestor link must be a signed envelope {{':','~'}}, not a bare link; got {link_text}"
    );
    assert_eq!(
        parsed_link[":"],
        json!({ "#": mid }),
        "the signed payload must BE the link object"
    );

    let frame = json!({
        "put": {
            mid.clone(): {
                "_": { "#": mid, ">": { "docs__shared": state } },
                "docs__shared": leaf_text,
            },
            root.clone(): {
                "_": { "#": root, ">": { "secrets": state } },
                "secrets": link_text,
            },
        },
        "#": "signed-put-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);
    assert!(
        result.is_ok(),
        "a fully signed put must pass the inbound gate at allow_public_space=false; got {:?}",
        result.err()
    );

    // And the parsed values must survive as envelopes (they are stored raw;
    // unwrapping happens on the read path, not at the gate).
    let msgs = result.unwrap();
    let put = match &msgs[0] {
        Message::Put(p) => p,
        other => panic!("expected a Put, got {other:?}"),
    };
    let mid_children = put.updated_nodes.get(&mid).expect("mid soul present");
    assert!(
        matches!(
            mid_children.get("docs__shared").unwrap().value,
            Value::Text(_)
        ),
        "leaf must survive as the envelope text"
    );
}

/// A FULL DEPTH-3 put — three signed hops, TWO ancestor links — through the
/// real inbound gate.
///
/// The depth-2 test above proves the shape for a single ancestor. This one
/// proves the CHAIN: `~pub` -> `~pub/a` -> `~pub/a/b` -> the leaf at
/// `~pub/a/b/c`. Two ladder steps is where an off-by-one in path derivation
/// would hide, and it is the depth the plan named as an obligation.
///
/// Nothing here is derived from `Node::put_signed`'s internals: every envelope
/// is built by `sign_value_at` at the location it will travel to, so the test
/// asserts the same contract the writer must satisfy.
#[tokio::test]
async fn signed_put_frame_passes_the_inbound_gate_at_depth_3() {
    let pair = sea::generate_pair().await.unwrap();
    let root = format!("~{}", pair.pub_key);
    let lvl1 = format!("{}/a", root);
    let lvl2 = format!("{}/a/b", root);
    let state = 1_700_000_000_000.0_f64;

    let link_text = |target: String, at_soul: &str, key: &str, st: f64| {
        let payload = json!({ "#": target });
        let pair = pair.clone();
        let at_soul = at_soul.to_string();
        let key = key.to_string();
        async move {
            match sea::sign_value_at(&payload, &pair, &at_soul, &key, st)
                .await
                .unwrap()
            {
                Value::Text(t) => t,
                other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
            }
        }
    };

    // Two ancestor links, each signed AT the soul it is emitted on.
    let a_link = link_text(lvl1.clone(), &root, "a", state).await;
    let b_link = link_text(lvl2.clone(), &lvl1, "b", state).await;

    // The leaf, signed at its parent soul under the final path segment.
    let leaf_payload = json!({ "ct": "CIPHER", "iv": "nonce", "s": "salt" });
    let leaf_text = match sea::sign_value_at(&leaf_payload, &pair, &lvl2, "c", state)
        .await
        .unwrap()
    {
        Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };

    // EVERY ancestor must carry a signed envelope whose payload is the link.
    // A bare `{"#": …}` anywhere in this ladder is the R2 defect.
    for (name, text, expected) in [
        ("a", &a_link, &lvl1),
        ("b", &b_link, &lvl2),
    ] {
        let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
        assert!(
            parsed.get(":").is_some() && parsed.get("~").is_some(),
            "ancestor `{name}` must be a signed envelope {{':','~'}}, not a bare link; got {text}"
        );
        assert_eq!(
            parsed[":"],
            json!({ "#": expected }),
            "ancestor `{name}` payload must BE the link object"
        );
    }

    let frame = json!({
        "put": {
            root.clone(): {
                "_": { "#": root, ">": { "a": state } },
                "a": a_link,
            },
            lvl1.clone(): {
                "_": { "#": lvl1, ">": { "b": state } },
                "b": b_link,
            },
            lvl2.clone(): {
                "_": { "#": lvl2, ">": { "c": state } },
                "c": leaf_text,
            },
        },
        "#": "signed-put-depth-3"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);
    assert!(
        result.is_ok(),
        "a fully signed depth-3 put must pass the inbound gate at \
         allow_public_space=false; got {:?}",
        result.err()
    );

    let msgs = result.unwrap();
    let put = match &msgs[0] {
        Message::Put(p) => p,
        other => panic!("expected a Put, got {other:?}"),
    };
    // All THREE souls must survive the gate, or a hop was silently dropped.
    for soul in [&root, &lvl1, &lvl2] {
        assert!(
            put.updated_nodes.contains_key(soul),
            "soul `{soul}` was dropped by the gate — a signed depth-3 ladder \
             must carry all three hops"
        );
    }
}

/// An UNSIGNED ancestor link must still be refused.
///
/// This is the inverse of the fix and the guard against "admit same-graph
/// links", the design that was withdrawn because it shipped an auth bypass
/// (`b6869a4`, reverted `f86b263`). If this ever passes, the gate has been
/// loosened and any peer can write topology into any graph, unauthenticated.
#[tokio::test]
async fn unsigned_ancestor_link_is_still_refused() {
    let pubkey = format!("{}.{}", "A".repeat(43), "B".repeat(43));
    let root = format!("~{pubkey}");
    let mid = format!("{root}/secrets");

    let frame = json!({
        "put": {
            mid.clone(): {
                "_": { "#": mid, ">": { "k": 1_700_000_000_000.0_f64 } },
                "k": "VALUE",
            },
            root.clone(): {
                "_": { "#": root, ">": { "secrets": 1_700_000_000_000.0_f64 } },
                "secrets": { "#": mid },
            },
        },
        "#": "unsigned-link-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);
    let err = result.expect_err(
        "an UNSIGNED ancestor link must be refused; accepting it is the b6869a4 bypass",
    );
    assert!(
        err.contains("link or scalar"),
        "refusal must be the non-envelope arm; got {err:?}"
    );
}

/// A signed link transplanted from another graph must be refused.
///
/// The envelope binds `{#: soul, .: key, …}`, so a signature minted for
/// `~victim/alice` cannot be replayed at `~victim/bob`. This is the property
/// that made the whole arc worth doing.
#[tokio::test]
async fn signed_link_from_another_location_is_refused() {
    let victim = sea::generate_pair().await.unwrap();
    let attacker = sea::generate_pair().await.unwrap();

    let root = format!("~{}", victim.pub_key);
    let state = 1_700_000_000_000.0_f64;

    // The attacker signs a link for the victim's soul at key "alice".
    let stolen = sea::sign_value_at(
        &json!({ "#": format!("{root}/alice") }),
        &attacker,
        &root,
        "alice",
        state,
    )
    .await
    .unwrap();
    let stolen_text = match stolen {
        Value::Text(t) => t,
        other => panic!("expected text, got {other:?}"),
    };

    // Replay it at key "bob" in the victim's root.
    let frame = json!({
        "put": {
            root.clone(): {
                "_": { "#": root, ">": { "bob": state } },
                "bob": stolen_text,
            },
        },
        "#": "transplant-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();

    let result = Message::try_from(&wire, Addr::noop(), false);
    assert!(
        result.is_err(),
        "a signature bound to another key/soul/signer must not authorize this write"
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// F1 — an INTEGRAL state round-trips through the real writer and the real gate
// ═══════════════════════════════════════════════════════════════════════════
//
// `sign_value_at` is the single production signing entry point
// (`Node::put_inner` -> `put_signed_json` -> here), and the tests above all use
// a state of `1_700_000_000_000.0` -- which happens to be integral, so they
// already exercise F1 by construction. This test exists to make that explicit
// rather than incidental, because the defect is invisible whenever the state
// happens to be fractional.
//
// Three things are asserted, and each is a different claim:
//
//   1. The preimage carries `>` as `1700000000000`, with no `.0`. That is the
//      byte form a real gun peer hashes.
//   2. The emitted frame VERIFIES through `Message::try_from` -- the same gate a
//      peer's frame passes through.
//   3. The wire itself still spells the state as serde does. The wire format
//      was deliberately NOT changed, so this pins the boundary: the fix is in
//      the PREIMAGE only, and a future "tidy-up" that starts writing the
//      canonical form onto the wire has changed the protocol and must say so.
#[tokio::test]
async fn f1_integral_state_round_trips_through_writer_and_gate() {
    let pair = sea::generate_pair().await.unwrap();
    let soul = format!("~{}", pair.pub_key);
    let payload = json!({ "hello": "world" });
    let state = 1_700_000_000_000.0_f64;

    // (1) the preimage, byte-for-byte.
    let preimage = beam::sea::located_preimage(&soul, "k", &payload, state);
    assert!(
        preimage.ends_with(r##"">":1700000000000}"##),
        "the `>` segment must render without `.0`; got: {preimage}"
    );
    assert!(
        !preimage.contains(".0}"),
        "a trailing `.0` is the F1 defect; got: {preimage}"
    );

    // (2) the writer's own output verifies through the gate.
    let signed = sea::sign_value_at(&payload, &pair, &soul, "k", state)
        .await
        .expect("sign_value_at");
    let text = match signed {
        Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };
    let frame = json!({
        "put": {
            soul.clone(): {
                "_": { "#": soul, ">": { "k": state } },
                "k": text,
            },
        },
        "#": "f1-integral-msg"
    });
    let wire = serde_json::to_string(&frame).unwrap();
    Message::try_from(&wire, Addr::noop(), false)
        .expect("the writer's own integral-state frame must pass the gate");

    // (3) the WIRE spelling is unchanged -- serde still writes `...000.0`.
    assert!(
        wire.contains("1700000000000.0"),
        "the wire format must be UNCHANGED by this fix (zero compatibility risk); \
         if the canonical form has leaked onto the wire, the protocol changed. wire: {wire}"
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// THE DECISIVE TEST — a REAL `User::grant()` frame through the REAL gate
// ═══════════════════════════════════════════════════════════════════════════
//
// Everything above hand-builds its frames from `sign_value_at`. That proves the
// SIGNER is correct — it does NOT prove the WRITER calls it. The red-team
// shard's finding on `c3bb520` was exactly that gap: "the mechanism is
// correct, the wiring is absent," and every test in the file stayed green
// because none of them drove a production write path.
//
// This test closes the gap the only way that generalises: install a SPY
// storage adapter, drive `User::grant()` — the real public API a user calls —
// capture the `Put` the router actually emits, serialise it with the
// production `Put::to_string`, and feed those bytes to the production inbound
// gate `Message::try_from`. If the wiring ever regresses (a call site drops
// back to `put`/`sign_value`), this goes RED at the layer that matters.

use beam::actor::{Actor, ActorContext};
use beam::message::Put;
use beam::types::NodeData;
use std::sync::{Arc, Mutex};

/// A storage adapter that records every emitted `Put` and acks it, so a
/// production write path can be driven to completion and then inspected.
///
/// It deliberately does NOT store anything: the point under test is the WIRE
/// bytes, not persistence. Acking keeps `put()` from hanging on its ack
/// timeout.
#[derive(Clone)]
struct SpyStorage {
    captured: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl Actor for SpyStorage {
    async fn handle(&mut self, message: Arc<Message>, ctx: &ActorContext) {
        let Message::Put(put) = &*message else { return };

        // Record the production serialisation — the exact bytes a peer
        // receives. `Put::to_string` is the same method the network
        // adapters use.
        self.captured.lock().unwrap().push(put.to_string());

        // Ack so the writer's `put()` resolves. Mirrors `MemoryStorage`'s
        // sentinel convention (`_ack` child on the originating addr).
        // Mirror `MemoryStorage::send_put_ack`: a `Children` map holding the
        // `_ack` sentinel, wrapped under the `_ack` node id and acked back to
        // the originating addr. `Put::new_from_kv` builds the outer map (which
        // is the arena-backed type) so this test needs no internal crate.
        let mut ack_children = beam::types::Children::default();
        ack_children.insert(
            "_ack".to_string(),
            NodeData {
                value: Value::Text("true".to_string()),
                updated_at: 1.0,
            },
        );
        let mut ack = Put::new_from_kv(
            beam::sentinel::ACK.to_string(),
            ack_children,
            ctx.addr.clone(),
        );
        ack.in_response_to = Some(put.id.clone());
        let _ = put.from.send(Message::Put(ack));
    }
}

#[tokio::test]
async fn real_user_grant_frame_passes_the_inbound_gate() {
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let spy = SpyStorage {
        captured: captured.clone(),
    };

    let mut node = beam::Node::new_with_config(
        Default::default(),
        vec![Box::new(spy) as Box<dyn Actor>],
        vec![],
    );

    // Drive the REAL production write path.
    let alice = sea::User::create("spy_alice", "pw", &mut node)
        .await
        .expect("create alice");
    let bob = sea::User::create("spy_bob", "pw", &mut node)
        .await
        .expect("create bob");

    let bob_pair = bob.pair();
    let bob_epub = bob_pair.epub_key.clone().expect("bob has epub");

    captured.lock().unwrap().clear(); // only care about the grant frame

    alice
        .grant(&bob_pair.pub_key, &bob_epub, "docs/shared", &mut node)
        .await
        .expect("grant must succeed");

    let frames = captured.lock().unwrap().clone();
    assert!(
        !frames.is_empty(),
        "the grant must emit at least one frame; an empty capture means the \
         spy never saw a Put, so this test measured nothing"
    );

    // Every frame the grant produced must pass the inbound gate. A single
    // refusal is the R1/R2 regression the red team found on c3bb520.
    let mut checked = 0usize;
    for wire in &frames {
        match Message::try_from(wire, Addr::noop(), false) {
            Ok(_) => checked += 1,
            Err(e) => panic!(
                "production grant frame was REFUSED by the inbound gate: {e}\n\
                 frame: {wire}\n\n\
                 This is the unwired-writer regression: the write path emitted \
                 a shape the gate refuses (R1 {{m,s}}, or R2 bare ancestor link)."
            ),
        }
    }
    assert!(checked > 0, "no frame was actually checked");

    // And at least one frame must carry an old-format envelope — proving the
    // gate accepted it because the writer BOUND the location, not because it
    // was an unsigned write that passes vacuously.
    //
    // ⚠️ A substring search for `"~"` is the WRONG instrument here: the
    // envelope travels as a JSON *string*, so the wire bytes contain the
    // escaped form `\"~\"`, not `"~"`. Parsing the frame and looking at the
    // actual value is both correct and stronger — it cannot be fooled by a
    // `~` appearing inside a soul name.
    let mut signed_envelopes = 0usize;
    for wire in &frames {
        let parsed: serde_json::Value = serde_json::from_str(wire).expect("frame is JSON");
        let Some(put) = parsed.get("put").and_then(|p| p.as_object()) else {
            continue;
        };
        for (_soul, node) in put {
            let Some(node) = node.as_object() else {
                continue;
            };
            for (key, value) in node {
                if key == "_" {
                    continue;
                }
                // A signed child is a STRING whose content parses as an
                // envelope carrying both `:` (payload) and `~` (signature).
                let Some(text) = value.as_str() else { continue };
                let Ok(env) = serde_json::from_str::<serde_json::Value>(text) else {
                    continue;
                };
                if env.get(":").is_some() && env.get("~").is_some() {
                    signed_envelopes += 1;
                }
            }
        }
    }
    assert!(
        signed_envelopes > 0,
        "no child in any emitted frame was an old-format {{':','~'}} envelope; \
         the grant should bind every child to its location, and a vacuous pass \
         is not evidence of correct wiring.\nframes: {frames:#?}"
    );

    // The ancestor links must ALSO be signed envelopes, not bare `{#}` objects
    // — that is R2 specifically, and it is the larger of the two regressions.
    let mut unsigned_links = Vec::new();
    for wire in &frames {
        let parsed: serde_json::Value = serde_json::from_str(wire).expect("frame is JSON");
        let Some(put) = parsed.get("put").and_then(|p| p.as_object()) else {
            continue;
        };
        for (soul, node) in put {
            let Some(node) = node.as_object() else {
                continue;
            };
            for (key, value) in node {
                if key == "_" {
                    continue;
                }
                if value.get("#").is_some() {
                    unsigned_links.push(format!("{soul}.{key} = {value}"));
                }
            }
        }
    }
    assert!(
        unsigned_links.is_empty(),
        "found BARE ancestor links in the emitted frames; the gate refuses these \
         (R2) and every Gun peer does too.\n{unsigned_links:#?}"
    );
}

/// THE WRITER PRODUCES A SIGNED ANCESTOR LADDER — proven through the real
/// `put_signed` chain, not by hand-building envelopes.
///
/// ⚠️ READ THE DEPTH CAREFULLY, because an earlier version of this doc claimed
/// "depth 3, TWO ancestor links" and the measurement disagrees. `to_writer`
/// drops any soul whose only child is `_`, so a leaf written on `~pub/a/b`
/// travels on ITS PARENT soul under the key `b`. Measured on this exact call
/// chain: `node.get(~pub).get("a").get("b").put_signed(...)` emits **2 souls
/// and 1 ancestor link** — one signed hop, not two. Reaching two ancestor hops
/// needs `.get("a").get("b").get("c")`, and that is the separate gate test
/// above. The claim proven HERE is the wiring: the writer signs what it emits
/// and the boundary accepts it.
///
/// The depth-3 gate test above proves the INBOUND GATE accepts a signed ladder
/// someone constructed by hand. That is necessary and not sufficient: it says
/// nothing about whether the production writer EMITS one. This test drives
/// `node.get("a").get("b").put_signed(...)` — the exact chain a caller writes —
/// into a spy adapter, captures the real `Put::to_string` bytes, and feeds those
/// bytes to the production gate.
///
/// The distinction is `built_is_a_claim_about_a_layer_name_the_layer`: a
/// mechanism that exists and is uncalled is indistinguishable, from inside a
/// green suite, from a mechanism that works. The first version of this test
/// called `put_signed_json` on a FLAT node, emitted no ancestor at all, and
/// failed on its own "saw an envelope" assertion — which is the assertion
/// earning its keep.
#[tokio::test]
async fn put_signed_emits_a_depth_3_ladder_the_gate_accepts() {
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let spy = SpyStorage {
        captured: captured.clone(),
    };

    let mut node = beam::Node::new_with_config(
        Default::default(),
        vec![Box::new(spy) as Box<dyn Actor>],
        vec![],
    );

    let alice = sea::User::create("depth3_alice", "pw", &mut node)
        .await
        .expect("create alice");
    let pair = alice.pair();

    captured.lock().unwrap().clear(); // only the depth-3 write matters

    // THE REAL CALLER PATH: address the user's OWN graph first (`~<pub>`),
    // then walk two levels. A bare `node.get("a")` lands in PUBLIC space and is
    // refused — which is what the first version of this test discovered, and it
    // is why the soul path matters as much as the depth.
    let user_root = format!("~{}", pair.pub_key);
    node.get(&user_root)
        .get("a")
        .get("b")
        .put_signed(Value::Text("LEAF".into()), &pair)
        .await
        .expect("depth-3 put must not error");

    let frames = captured.lock().unwrap().clone();
    assert!(
        !frames.is_empty(),
        "put_signed must emit at least one frame; an empty capture means the \
         spy never saw a Put and this test measured nothing"
    );

    // The writer's OWN bytes must pass the production gate. A single refusal
    // is the R1/R2 regression.
    let mut checked = 0usize;
    for wire in &frames {
        match Message::try_from(wire, Addr::noop(), false) {
            Ok(_) => checked += 1,
            Err(e) => panic!(
                "put_signed emitted a frame the inbound gate REFUSES: {e}\n\
                 frame: {wire}"
            ),
        }
    }
    assert_eq!(
        checked,
        frames.len(),
        "every captured frame must have been checked"
    );

    // The ladder must be built the way the plan requires: ancestor links appear
    // as signed ENVELOPES, never as bare `{"#": ...}`. This is the R2 defect
    // stated as an assertion.
    let mut saw_envelope = false;
    let mut bare_links: Vec<String> = Vec::new();
    for wire in &frames {
        let parsed: serde_json::Value = serde_json::from_str(wire).unwrap();
        let Some(put) = parsed.get("put") else { continue };
        for (soul, node_val) in put.as_object().unwrap() {
            let Some(children) = node_val.as_object() else {
                continue;
            };
            for (key, child) in children {
                if key == "_" {
                    continue;
                }
                // A bare link can arrive as an OBJECT or as JSON TEXT in a
                // string. Checking only the object form (the original bug)
                // let a string-encoded `{"#": ...}` pass undetected: the
                // `as_str` branch parsed it, found no envelope fields, and
                // silently discarded it. Both shapes are checked now.
                if child.get("#").is_some() {
                    bare_links.push(format!("{soul}/{key} = {child} (object)"));
                } else if let Some(text) = child.as_str() {
                    if let Ok(inner) = serde_json::from_str::<serde_json::Value>(text) {
                        if inner.get(":").is_some() && inner.get("~").is_some() {
                            saw_envelope = true;
                        } else if inner.get("#").is_some() {
                            bare_links.push(format!("{soul}/{key} = {inner} (string-encoded)"));
                        }
                    }
                }
            }
        }
    }
    assert!(
        bare_links.is_empty(),
        "the writer emitted BARE links (the R2 defect): {bare_links:?}"
    );
    assert!(
        saw_envelope,
        "the writer must emit at least one signed `{{':','~'}}` envelope; a run \
         with none means the chain produced no ancestor hop at all"
    );

    // PIN THE MEASURED SHAPE. Not "the depth I assumed" — the depth this call
    // chain actually produces. If ancestor propagation changes, this number
    // moves and the test says so, instead of quietly accepting a shallower
    // emission (which is exactly what a surviving mutation exposed: removing
    // `add_parent_nodes` collapsed the frame to one soul and every assertion
    // here still passed).
    let total_souls: usize = frames
        .iter()
        .map(|w| {
            serde_json::from_str::<serde_json::Value>(w)
                .ok()
                .and_then(|v| v.get("put").and_then(|p| p.as_object()).map(|o| o.len()))
                .unwrap_or(0)
        })
        .sum();
    assert_eq!(
        total_souls, 2,
        "this call chain must emit 2 souls (leaf on `~pub/a`, its link on `~pub`); \
         {total_souls} means ancestor propagation changed shape"
    );
}
