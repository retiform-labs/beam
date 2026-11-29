//! Last-write-wins resolution for BEAM's storage merge paths.
//!
//! Every storage adapter that merges an incoming [`Put`][crate::message::Put]
//! into existing children has to answer one question per child:
//!
//! > existing `NodeData` and incoming `NodeData` disagree — which one survives?
//!
//! Before this module, thirteen predicate lines across seven adapters answered
//! that question three different ways: ten preferred the **incoming** value on
//! an equal timestamp, **persy** preferred the **existing** value, and only the
//! router's HAM pre-filter did what Gun.js does — compare the two values
//! lexicographically by their wire encoding. Incoming-wins and existing-wins
//! are both arbitrary: they resolve a tie by arrival order, so the same set of
//! puts applied in two different orders can leave two peers holding different
//! final states. Divergence is the one outcome a CRDT must never produce.
//!
//! This module makes the answer a single pure function that every adapter
//! calls, so there is exactly one semantic in the tree and no call site can
//! drift from it.
//!
//! # The rule
//!
//! 1. **Different timestamps → the greater `updated_at` wins.** Strictly
//!    greater on either side decides immediately; value content is irrelevant.
//! 2. **Equal timestamps → the lexicographically greater wire encoding wins.**
//!    This is Gun.js's rule (`ham()` in `src/root.js`: `JSON.stringify(val) <=
//!    JSON.stringify(known)` drops the incoming value), and it is reproduced
//!    byte-for-byte by [`crate::message::gun_wire_json_cmp`], which serializes
//!    through the same encoder BEAM puts on the wire — so the tie-break cannot
//!    disagree with what peers see.
//! 3. **Equal timestamps and equal encodings → keep the existing value.** The
//!    two writes are indistinguishable, so the choice cannot be observed;
//!    keeping the incumbent is the stable one (it makes re-applying the same
//!    put a no-op rather than a rewrite of identical bytes).
//!
//! # Totality
//!
//! [`Value`] has exactly five variants — `Null`, `Bit`, `Number`, `Text`,
//! `Link` — and every one of them has a defined wire encoding, so comparing
//! any two values is total. There are no panics and no `unwrap` on shape:
//! a hostile frame cannot produce a `Value` outside this enum, because the
//! enum is the parse bottleneck (`Value::from_json_ref` drops anything that
//! is not one of the five).
//!
//! The one shape worth naming explicitly: a `{"#": …}` link object becomes
//! [`Value::Link`] and encodes as `{"#":"soul"}`, so it sorts against a bare
//! string by that full encoding — a link whose encoding begins `{` compares
//! below any string that begins with a quote, which is exactly what Gun does
//! with the same two `JSON.stringify` outputs.

use crate::types::{NodeData, Value};

/// The outcome of resolving a conflict between an existing child and an
/// incoming child at the same key.
///
/// An enum rather than a `bool` because it is read at thirteen call sites:
/// `Keep`/`Replace` states the decision in the review diff without the reader
/// having to reconstruct what `true` meant at that particular site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LwwOutcome {
    /// The existing child stays. The incoming write is discarded.
    Keep,
    /// The incoming child overwrites the existing one.
    Replace,
}

impl LwwOutcome {
    /// Convenience for `matches!(outcome, LwwOutcome::Replace)` at call sites
    /// that want a plain boolean.
    pub fn is_replace(self) -> bool {
        matches!(self, LwwOutcome::Replace)
    }
}

/// Resolves one conflict: given an existing child and an incoming child at the
/// same key, which one survives?
///
/// See the [module docs](self) for the rule and its Gun.js provenance.
///
/// # Examples
///
/// ```
/// use beam::lww::{resolve, LwwOutcome};
/// use beam::types::{NodeData, Value};
///
/// let older = NodeData { value: Value::Text("z".into()), updated_at: 1.0 };
/// let newer = NodeData { value: Value::Text("a".into()), updated_at: 2.0 };
/// // A strictly newer timestamp wins regardless of the values.
/// assert_eq!(resolve(&older, &newer), LwwOutcome::Replace);
/// ```
pub fn resolve(existing: &NodeData, incoming: &NodeData) -> LwwOutcome {
    resolve_values(
        &existing.value,
        existing.updated_at,
        &incoming.value,
        incoming.updated_at,
    )
}

/// [`resolve`] at the value/timestamp level, taking the four fields by
/// reference.
///
/// Exists so call sites that already hold a `(Value, f64)` pair — the router's
/// HAM cache, which stores `(f64, Value)` — can resolve without first
/// materialising two `NodeData`s (and, on the hot path, without cloning the
/// cached value). The rule is identical to [`resolve`]; that function is a
/// thin wrapper over this one, so there is still exactly one implementation.
pub fn resolve_values(
    existing_value: &Value,
    existing_at: f64,
    incoming_value: &Value,
    incoming_at: f64,
) -> LwwOutcome {
    use std::cmp::Ordering;

    match incoming_at.partial_cmp(&existing_at) {
        // Incoming is strictly newer → it wins, whatever it holds.
        Some(Ordering::Greater) => LwwOutcome::Replace,
        // Incoming is strictly older → the incumbent stands.
        Some(Ordering::Less) => LwwOutcome::Keep,
        // Equal timestamps → Gun.js's lexicographic wire comparison.
        // `Greater` means the incoming encoding sorts above the incumbent's,
        // which is the only case Gun's `<=` test lets through.
        Some(Ordering::Equal) => {
            match crate::message::gun_wire_json_cmp(incoming_value, existing_value) {
                Ordering::Greater => LwwOutcome::Replace,
                // Equal encodings are indistinguishable — stay stable.
                Ordering::Less | Ordering::Equal => LwwOutcome::Keep,
            }
        }
        // `partial_cmp` returns `None` only when a side is NaN. `NodeData`
        // documents finite timestamps, but a hostile frame could carry NaN
        // through `f64` parsing, and a panic here would take down the actor.
        // Treat an incomparable timestamp as "no evidence the incoming write
        // is newer" — the incumbent stands. Equal-and-stable is the safe
        // reading, and it is the same branch as a tie.
        None => LwwOutcome::Keep,
    }
}

/// `true` when the incoming child should overwrite the existing one.
///
/// Thin wrapper over [`resolve`] for call sites that only need the boolean.
pub fn should_replace(existing: &NodeData, incoming: &NodeData) -> bool {
    resolve(existing, incoming).is_replace()
}

/// Returns `true` when `node_id` names an internal control node rather than a
/// user graph node, i.e. it begins with `_`.
///
/// The storage sentinels ([`crate::sentinel::ACK`], [`crate::sentinel::ERR`])
/// and the `_flushed` flush marker all travel through the Put pipeline as
/// **node ids**. Persisting one would materialise protocol machinery as user
/// data — a `_ack` node in the graph that no client ever wrote and every
/// `map()` on the root could surface. Adapters that own a persistent store
/// must drop these before writing.
///
/// Empty ids are *not* control keys; they are malformed and handled by each
/// adapter's own emptiness rules.
pub fn is_control_node_id(node_id: &str) -> bool {
    !node_id.is_empty() && node_id.starts_with('_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nd(v: Value, ts: f64) -> NodeData {
        NodeData {
            value: v,
            updated_at: ts,
        }
    }

    fn text(s: &str, ts: f64) -> NodeData {
        nd(Value::Text(s.to_string()), ts)
    }

    // ── Unit: the equal-timestamp tie-break ──────────────────────────────

    #[test]
    fn equal_timestamp_incoming_greater_replaces() {
        // "b" > "a" lexicographically, so the incoming value wins the tie.
        let existing = text("a", 5.0);
        let incoming = text("b", 5.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Replace);
    }

    #[test]
    fn equal_timestamp_incoming_smaller_keeps() {
        // "a" < "b", so the incumbent stands.
        let existing = text("b", 5.0);
        let incoming = text("a", 5.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
    }

    #[test]
    fn equal_timestamp_equal_value_keeps_and_is_stable() {
        // Identical timestamp and identical encoding: the two writes are
        // indistinguishable, so either answer is unobservable. We keep the
        // incumbent, which makes the decision stable under re-application:
        // resolve(a, a) is idempotent and never rewrites identical bytes.
        let existing = text("same", 7.0);
        let incoming = text("same", 7.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
        // And it is symmetric — no ordering of identical writes can flip it.
        assert_eq!(resolve(&incoming, &existing), LwwOutcome::Keep);
    }

    // ── Regression: timestamps dominate, as they always have ─────────────

    #[test]
    fn strictly_greater_timestamp_always_wins_regardless_of_value() {
        // The incoming write is newer but lexicographically SMALLER. Under the
        // old incoming-wins rule this replaced; under a naive lexicographic
        // rule it would be dropped. Timestamp precedence must hold: newer wins.
        let existing = text("z", 10.0);
        let incoming = text("a", 11.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Replace);
    }

    #[test]
    fn strictly_older_timestamp_always_loses_regardless_of_value() {
        // The incoming write is older but lexicographically GREATER — it must
        // still lose. This is the direction the equal-timestamp tie-break must
        // never leak into.
        let existing = text("a", 20.0);
        let incoming = text("z", 19.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
    }

    // ── Adversarial: every Value variant is comparable, none panics ──────

    #[test]
    fn adversarial_null_vs_text_is_total() {
        let existing = nd(Value::Null, 3.0);
        let incoming = text("x", 3.0);
        // `null` encodes as "null" and a string as "\"x\"". Byte-wise the
        // string opens with '"' (0x22) and null with 'n' (0x6e), so NULL sorts
        // ABOVE every string — the incoming text is the smaller encoding and
        // loses the tie. (Measured, not assumed: the first version of this
        // test asserted the opposite and the code was right.)
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
        // And the inverse compares without panicking either.
        let _ = resolve(&incoming, &existing);
    }

    #[test]
    fn adversarial_number_vs_text_is_total() {
        let existing = nd(Value::Number(42.0), 3.0);
        let incoming = text("z", 3.0);
        // "42" vs "\"z\"": '4' (0x34) > '"' (0x22), so the number sorts above.
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
        let _ = resolve(&incoming, &existing);
    }

    #[test]
    fn adversarial_link_object_vs_text_is_total() {
        // A {"#":…} link object parses to Value::Link and encodes as
        // {"#":"soul"}, which begins '{' (0x7b) — above every text encoding's
        // leading '"' (0x22).
        let existing = text("a", 3.0);
        let incoming = nd(Value::Link("other/soul".to_string()), 3.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Replace);
        let _ = resolve(&incoming, &existing);
    }

    #[test]
    fn adversarial_bool_vs_null_is_total() {
        let existing = nd(Value::Bit(true), 3.0);
        let incoming = nd(Value::Null, 3.0);
        // "true" vs "null": 't' > 'n', so true sorts above null.
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
        let _ = resolve(&incoming, &existing);
    }

    #[test]
    fn adversarial_nan_timestamp_does_not_panic() {
        // f64::NAN makes partial_cmp return None. A hostile frame could carry
        // it; the actor must not go down. The incumbent stands.
        let existing = text("a", f64::NAN);
        let incoming = text("z", 5.0);
        assert_eq!(resolve(&existing, &incoming), LwwOutcome::Keep);
        let incoming_nan = text("z", f64::NAN);
        assert_eq!(resolve(&existing, &incoming_nan), LwwOutcome::Keep);
    }

    // ── ⭐ THE CONVERGENCE FALSIFIER ──────────────────────────────────────
    //
    // The property that makes this a falsifier rather than a smoke test:
    // apply the SAME two writes in BOTH orders and the final state must be
    // IDENTICAL. Under incoming-wins one ordering flips the result; under
    // existing-wins the other ordering does. Only a value-based tie-break
    // gives order-independence.

    /// Applies `incoming` to `state` through the same rule the adapters use,
    /// returning the new state. Mirrors the merge loop exactly.
    fn apply(state: Option<NodeData>, incoming: NodeData) -> Option<NodeData> {
        match state {
            None => Some(incoming),
            Some(existing) => {
                if should_replace(&existing, &incoming) {
                    Some(incoming)
                } else {
                    Some(existing)
                }
            }
        }
    }

    #[test]
    fn convergence_equal_timestamp_both_orders_agree() {
        // Two conflicting writes, same timestamp, values "a" and "b".
        let a = text("a", 100.0);
        let b = text("b", 100.0);

        // Order 1: a then b
        let forward = apply(apply(None, a.clone()), b.clone());
        // Order 2: b then a
        let reverse = apply(apply(None, b.clone()), a.clone());

        assert_eq!(
            forward, reverse,
            "same two puts in both orders must converge; \
             got forward={forward:?} reverse={reverse:?} \
             (incoming-wins and existing-wins both fail this)"
        );
        // And the converged value is the lexicographically greater one.
        assert_eq!(forward.unwrap().value, Value::Text("b".to_string()));
    }

    #[test]
    fn convergence_three_writes_all_orderings_agree() {
        // A stronger statement: three same-timestamp writes in all six
        // orderings must land on the same maximum. Order-independence is not
        // just pairwise.
        let w1 = text("m", 7.0);
        let w2 = text("c", 7.0);
        let w3 = text("z", 7.0);
        let perms: [[NodeData; 3]; 6] = [
            [w1.clone(), w2.clone(), w3.clone()],
            [w1.clone(), w3.clone(), w2.clone()],
            [w2.clone(), w1.clone(), w3.clone()],
            [w2.clone(), w3.clone(), w1.clone()],
            [w3.clone(), w1.clone(), w2.clone()],
            [w3.clone(), w2.clone(), w1.clone()],
        ];
        let expected = Some(w3.clone());
        for (i, order) in perms.iter().enumerate() {
            let mut state = None;
            for w in order {
                state = apply(state, w.clone());
            }
            assert_eq!(state, expected, "permutation {i} did not converge to max");
        }
    }

    #[test]
    fn convergence_mixed_timestamps_both_orders_agree() {
        // Different timestamps must also converge — the newer one wins in
        // either arrival order.
        let older = text("z", 50.0);
        let newer = text("a", 60.0);
        let forward = apply(apply(None, older.clone()), newer.clone());
        let reverse = apply(apply(None, newer.clone()), older.clone());
        assert_eq!(forward, reverse);
        assert_eq!(forward.unwrap().value, Value::Text("a".to_string()));
    }

    // ── The control-node predicate ───────────────────────────────────────

    #[test]
    fn control_node_ids_are_underscore_prefixed() {
        assert!(is_control_node_id("_ack"));
        assert!(is_control_node_id("_err"));
        assert!(is_control_node_id("_flushed"));
        assert!(is_control_node_id("__beam_replay_complete__"));
        assert!(is_control_node_id("_"));
    }

    #[test]
    fn user_node_ids_are_not_control() {
        assert!(!is_control_node_id("chat"));
        assert!(!is_control_node_id("user/a"));
        assert!(!is_control_node_id("~pubkey/graph"));
        assert!(!is_control_node_id("a_b")); // underscore not at position 0
        assert!(!is_control_node_id("")); // empty is malformed, not control
    }

    // ── REACHABILITY: is the adapter guard actually reachable? ───────────
    //
    // The adapter guard checks a NODE ID beginning with '_'. `from_put_obj`
    // also has an underscore filter — but it skips the CHILD KEY "_" inside
    // a node's data (Gun's value-encoding convention), NOT a node id. These
    // are different filters on different fields, so a wire Put CAN carry a
    // '_'-prefixed soul all the way to an adapter.
    //
    // This test is the proof rather than the assertion: it feeds a real wire
    // frame through `Message::try_from` and checks what survives into
    // `updated_nodes`. If the message layer already dropped it, the adapter
    // guard would be dead code and must not be added.

    #[test]
    fn underscore_prefixed_soul_survives_wire_parsing() {
        use crate::message::Message;

        // A Put for a soul named "_evil" carrying one child "x".
        let wire = r#"{"put":{"_evil":{"x":"boom","_":{">":{"x":1234}}}},"id":"1"}"#;
        // `try_from` takes (str, from-addr, allow_public_space) and returns a
        // BATCH of messages; this frame is a single Put.
        let msgs = Message::try_from(wire, crate::actor::Addr::noop(), true)
            .expect("wire frame must parse");
        let put = match msgs.as_slice() {
            [Message::Put(put)] => put,
            other => panic!("expected exactly one Put, got {} messages", other.len()),
        };

        assert!(
            put.updated_nodes.contains_key("_evil"),
            "a '_'-prefixed SOUL must survive wire parsing into updated_nodes; \
             if this ever fails, the adapter guard has become dead code \
             (souls present: {:?})",
            put.updated_nodes.keys().collect::<Vec<_>>()
        );
        // And the message layer's own filter is on the CHILD KEY "_", not the
        // soul — the child "x" is present, and the metadata child was dropped.
        let children = &put.updated_nodes["_evil"];
        assert!(children.contains_key("x"), "the payload child must survive");
        assert!(
            !children.contains_key("_"),
            "the '_' metadata CHILD must be dropped by from_put_obj"
        );
    }
}
