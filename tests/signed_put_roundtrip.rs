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
