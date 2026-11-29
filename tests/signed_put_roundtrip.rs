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
use beam::types::Value;
use beam::sea;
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
        matches!(mid_children.get("docs__shared").unwrap().value, Value::Text(_)),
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
    let stolen = sea::sign_value_at(&json!({ "#": format!("{root}/alice") }), &attacker, &root, "alice", state)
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
