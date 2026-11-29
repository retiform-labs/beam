//! THE GATE AND THE READERS MUST AGREE ABOUT WHICH FIELD IS THE PAYLOAD.
//!
//! `sea::unwrap_envelope`, `sea::user::verify_trust` and `sea::user::accept_grant`
//! each decide independently which field carries the payload, and each decided by
//! a DIFFERENT rule (arm order, `(Some(:), None)`, `:`&&`~` first). The gate
//! (`Message::try_from`) decided by field presence.
//!
//! That divergence was a real defect: a frame carrying both `m` and `:` passed
//! the gate — the signature over `:` verified — and `unwrap_envelope` returned
//! `m`. One value authenticated, a different one delivered.
//!
//! **This file tests the property the individual unit tests cannot:** that the
//! gate and the reader AGREE, on the same input, about which field is the
//! payload. A test on each surface alone proves each surface is self-consistent;
//! only a test that holds both to the same input proves they are consistent with
//! each other. That is the `builder`/`parser` lesson.
//!
//! ⚠️ HONEST SCOPE, because this distinction is the whole point: the
//! clean-envelope test below is a CONTROL, not the bug-catcher. On a well-formed
//! `{":","~"}` envelope the buggy code also agreed, so it would have passed
//! before the fix. The test that catches this class is
//! `gate_and_reader_agree_on_the_ambiguous_shape` — it requires BOTH surfaces to
//! reach the same verdict on the input that used to split them. Narrow the gate
//! and it goes red; loosen the reader and it goes red. Neither of the two
//! per-surface tests can see the other half.

use beam::actor::Addr;
use beam::message::Message;
use beam::sea;
use beam::types::Value;
use serde_json::json;

/// A frame carrying an old-format envelope over `child_key` on the root soul.
///
/// Shaped deliberately with a SINGLE soul. At depth 2 the ancestor-link refusal
/// fires first, so a deeper fixture cannot reach the envelope arms at all and
/// would appear to pass while testing nothing.
fn single_soul_frame(owner_pub: &str, child_key: &str, child_value: serde_json::Value) -> String {
    let root_soul = format!("~{}", owner_pub);
    let state = 1_700_000_000_000.0_f64;
    serde_json::to_string(&json!({
        "put": {
            root_soul.clone(): {
                "_": { "#": root_soul, ">": { child_key: state } },
                child_key: child_value,
            },
        },
        "#": "pair-msg"
    }))
    .unwrap()
}

/// Return the child value of the single soul in the parsed frame, as a string.
fn child_text(msgs: &[Message], soul: &str, key: &str) -> String {
    let put = msgs
        .iter()
        .find_map(|m| match m {
            Message::Put(p) => Some(p),
            _ => None,
        })
        .expect("the accepted frame must contain a Put");
    let children = put
        .updated_nodes
        .get(soul)
        .unwrap_or_else(|| panic!("soul {soul} absent from the accepted frame"));
    match &children
        .get(key)
        .unwrap_or_else(|| panic!("key {key} absent from soul {soul}"))
        .value
    {
        Value::Text(t) => t.clone(),
        other => panic!("expected a Text child, got {other:?}"),
    }
}

/// THE PAIR PROPERTY: for a value the gate ACCEPTS, the reader returns exactly
/// the payload the signature covers — never a sibling field.
#[tokio::test]
async fn accepted_old_format_envelope_delivers_the_signed_payload_to_the_reader() {
    let owner = sea::generate_pair().await.unwrap();
    let root_soul = format!("~{}", owner.pub_key);
    let child_key = "k";

    let payload = json!({ "ct": "THE-SIGNED-CIPHERTEXT", "iv": "nonce" });
    let signed = sea::sign_value_at(
        &payload,
        &owner,
        &root_soul,
        child_key,
        1_700_000_000_000.0_f64,
    )
    .await
    .unwrap();
    let blob = match signed {
        Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };

    let frame = single_soul_frame(&owner.pub_key, child_key, json!(blob));
    let msgs = Message::try_from(&frame, Addr::noop(), false)
        .expect("the writer's own output must pass the gate — this is the control");

    // What the gate let through, byte for byte.
    let delivered_by_gate = child_text(&msgs, &root_soul, child_key);

    // What the reader hands the caller.
    let delivered_by_reader = sea::unwrap_envelope(&delivered_by_gate)
        .expect("the reader must unwrap what the gate accepted");

    assert_eq!(
        delivered_by_reader, payload,
        "PAIR DISAGREEMENT: the gate accepted a value whose payload is {payload}, \
         but the reader delivered {delivered_by_reader}. A reader is returning \
         something the signature does not cover."
    );
}

/// ⭐ THE TEST THAT CATCHES THIS CLASS: both surfaces must reach the SAME verdict
/// on the shape that used to split them.
///
/// The original defect was not "the reader is wrong" or "the gate is wrong" — it
/// was that they DISAGREED. Each surface was internally reasonable. So the
/// property to pin is agreement, and it has to be asserted over both halves at
/// once:
///
///   gate accepts  ⇒ the reader must deliver the payload the signature covers
///   gate refuses  ⇒ the reader must also refuse (nothing unreadable gets stored)
///   reader refuses ⇒ the gate must also refuse (nothing unauthenticated gets stored)
///
/// A one-sided test passes while the other side rots. Measured: this fails if
/// the reader's ambiguity guard is removed (gate refuses, reader returns `m`) and
/// it fails if a permissive branch is added to the gate (gate accepts, reader
/// refuses).
#[tokio::test]
async fn gate_and_reader_agree_on_the_ambiguous_shape() {
    let owner = sea::generate_pair().await.unwrap();
    let root_soul = format!("~{}", owner.pub_key);
    let child_key = "k";
    let state = 1_700_000_000_000.0_f64;

    let legit = json!({ "ct": "LEGITIMATE", "iv": "n" });
    let attacker = json!({ "ct": "ATTACKER", "iv": "n" });

    // A genuine owner-signed envelope, with an attacker payload spliced in under
    // `m`. `:` and `~` stay byte-identical, so the signature still verifies over
    // the legitimate value.
    let signed = sea::sign_value_at(&legit, &owner, &root_soul, child_key, state)
        .await
        .unwrap();
    let blob = match signed {
        Value::Text(t) => t,
        other => panic!("sign_value_at must produce Value::Text, got {other:?}"),
    };
    let mut envelope: serde_json::Value = serde_json::from_str(&blob).unwrap();
    assert!(envelope.get(":").is_some() && envelope.get("~").is_some());
    assert!(
        envelope.get("m").is_none(),
        "control: a clean envelope has no `m`"
    );
    envelope["m"] = json!(attacker.to_string());
    let spliced = envelope.to_string();

    let frame = single_soul_frame(&owner.pub_key, child_key, json!(spliced));
    let gate = Message::try_from(&frame, Addr::noop(), false);
    let reader = sea::unwrap_envelope(&spliced);

    match (gate, reader) {
        (Err(gate_err), Err(_)) => {
            // The expected state: both refuse. Nothing is stored, so nothing can
            // be misread. Print the reason so a future change is visible.
            println!("both refuse (correct). gate: {gate_err}");
        }
        (Err(gate_err), Ok(delivered)) => panic!(
            "SPLIT: the gate refused ({gate_err}) but the reader delivered \
             {delivered}. A value the gate rejects must not unwrap to a payload."
        ),
        (Ok(_), Err(reader_err)) => panic!(
            "SPLIT: the gate ACCEPTED the spliced envelope but the reader \
             refused it ({reader_err}). That stores a value no reader can open."
        ),
        (Ok(msgs), Ok(delivered)) => {
            // Both accept: then the reader MUST have delivered the payload the
            // gate let through, never the spliced sibling.
            let gated = child_text_opt(&msgs, &root_soul, child_key)
                .unwrap_or_else(|| panic!("gate accepted but no child was stored"));
            let gated_payload = sea::unwrap_envelope(&gated).unwrap_or(json!(null));
            panic!(
                "SPLIT: both accepted. gate stored {gated}, reader given {spliced} \
                 returned {delivered}, gated payload unwraps to {gated_payload}. \
                 If these two payloads differ, one value was authenticated and a \
                 different one delivered."
            );
        }
    }
}

/// Like [`child_text`] but returns `None` instead of panicking, for the arm that
/// needs to REPORT a disagreement rather than assert absence.
fn child_text_opt(msgs: &[Message], soul: &str, key: &str) -> Option<String> {
    let put = msgs.iter().find_map(|m| match m {
        Message::Put(p) => Some(p),
        _ => None,
    })?;
    match &put.updated_nodes.get(soul)?.get(key)?.value {
        Value::Text(t) => Some(t.clone()),
        _ => None,
    }
}

/// A refusal that fires on legitimate data is also a defect. This is the control
/// for the whole file: everything the production writer emits must round-trip.
#[tokio::test]
async fn production_envelope_shapes_all_unwrap_cleanly() {
    let owner = sea::generate_pair().await.unwrap();
    let root_soul = format!("~{}", owner.pub_key);

    // 1. The current writer: old-format located envelope.
    let payload = json!({ "ct": "CT", "iv": "IV" });
    let located = sea::sign_value_at(&payload, &owner, &root_soul, "k", 1_700_000_000_000.0)
        .await
        .unwrap();
    if let Value::Text(t) = located {
        assert_eq!(
            sea::unwrap_envelope(&t).expect("located envelope must unwrap"),
            payload
        );
    } else {
        panic!("sign_value_at must produce Value::Text");
    }

    // 2. Plain user data carrying no envelope fields at all.
    let plain = json!({ "name": "alice", "score": 7 });
    assert_eq!(
        sea::unwrap_envelope(&plain.to_string()).expect("plain data must pass through"),
        plain
    );
}
