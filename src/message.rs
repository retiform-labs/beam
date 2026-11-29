#![allow(clippy::inherent_to_string)] // to_string methods are Gun.js wire-format serialization, not Display
use crate::ack::AckPolicy;
use crate::actor::Addr;
use crate::types::{Children, NodeData, Value};
use crate::utils::FxHashSet;
use crate::utils::random_string;
use arena_btreemap::BTreeMap;
use base64::prelude::*;
use bytes::Bytes;
use java_utils::HashCode;
use log::{debug, error};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Value as JsonValue, json};
use std::io::Write;
use std::sync::{Arc, OnceLock};

// ─── JSON writing helpers ──────────────────────────────────────────
// These helpers write JSON directly into a reusable `Vec<u8>` buffer,
// eliminating the intermediate `serde_json::Value` tree (BTreeMap alloc)
// and the `String` allocation from `to_string()`. After warmup, the
// buffer's capacity is reused — zero allocations per message.
//
// Output is compact JSON (no whitespace), matching `serde_json::Value::to_string()`.

/// Writes a JSON-escaped string (including surrounding quotes) into `buf`.
///
/// Escapes per RFC 8259: `"`, `\`, control characters (`\n`, `\r`, `\t`,
/// `\u00XX`). Non-ASCII UTF-8 passes through unescaped (serde_json default).
fn write_json_str(buf: &mut Vec<u8>, s: &str) {
    buf.push(b'"');
    for c in s.chars() {
        match c {
            '"' => buf.extend_from_slice(b"\\\""),
            '\\' => buf.extend_from_slice(b"\\\\"),
            '\n' => buf.extend_from_slice(b"\\n"),
            '\r' => buf.extend_from_slice(b"\\r"),
            '\t' => buf.extend_from_slice(b"\\t"),
            c if c.is_control() => {
                write!(buf, "\\u{:04x}", c as u32).unwrap();
            }
            c => buf.extend_from_slice(c.encode_utf8(&mut [0u8; 4]).as_bytes()),
        }
    }
    buf.push(b'"');
}

/// Writes a BEAM [`Value`] as JSON into `buf`, matching the output of
/// `serde_json::Value::from(value)` followed by serialization.
///
/// - `Null` → `null`
/// - `Bit(true)` → `true`, `Bit(false)` → `false`
/// - `Number(n)` → f64 via `serde_json::to_writer` (ryu formatter)
/// - `Text(s)` → JSON string
/// - `Link(soul)` → `{"#":"soul"}`
pub(crate) fn write_json_value(buf: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => buf.extend_from_slice(b"null"),
        Value::Bit(true) => buf.extend_from_slice(b"true"),
        Value::Bit(false) => buf.extend_from_slice(b"false"),
        Value::Number(n) => {
            // serde_json uses ryu for float formatting — matches Value::to_string()
            serde_json::to_writer(buf, n).unwrap();
        }
        Value::Text(s) => write_json_str(buf, s),
        Value::Link(soul) => {
            buf.extend_from_slice(b"{\"#\":");
            write_json_str(buf, soul);
            buf.push(b'}');
        }
    }
}

/// Compares two Values exactly as Gun.js HAM does.
///
/// Gun.js resolves an equal-timestamp conflict with L(val) <= L(known), where
/// L is JSON.stringify - a lexicographic comparison of the two values
/// serialized form, NOT incumbent-wins. This reproduces it with the same wire
/// encoder BEAM uses for relay, so the tie-break cannot drift from what peers
/// see. Less or Equal => the incoming value loses (drop it).
pub(crate) fn gun_wire_json_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    let (mut ba, mut bb) = (Vec::new(), Vec::new());
    write_json_value(&mut ba, a);
    write_json_value(&mut bb, b);
    ba.cmp(&bb)
}

#[derive(Clone, Debug)]
pub struct Get {
    pub id: String,
    pub from: Addr,
    pub recipients: Option<FxHashSet<String>>,
    pub node_id: String,
    pub checksum: Option<i32>,
    pub child_key: Option<String>,
}
impl Get {
    pub fn new(node_id: String, child_key: Option<String>, from: Addr) -> Self {
        Self {
            id: random_string(8),
            from,
            recipients: None,
            node_id,
            child_key,
            checksum: None,
        }
    }

    /// Serializes to Gun.js wire format into a reusable buffer.
    ///
    /// Writes compact JSON directly, avoiding the intermediate `Value` tree.
    /// After warmup, the buffer capacity is reused — zero allocations.
    pub fn to_writer(&self, buf: &mut Vec<u8>) {
        buf.clear();
        buf.extend_from_slice(b"{\"get\":{\"#\":");
        write_json_str(buf, &self.node_id);
        buf.push(b'}');
        if let Some(child_key) = &self.child_key {
            buf.extend_from_slice(b",\".\":");
            write_json_str(buf, child_key);
            buf.push(b'}');
        } else {
            // Close the get object
            // Already closed above
        }
        // Reconstruct properly: {"get":{"#":"nodeId"},"#":"id"}
        // Let me redo this...
        buf.clear();
        buf.extend_from_slice(b"{\"get\":{\"#\":");
        write_json_str(buf, &self.node_id);
        if let Some(child_key) = &self.child_key {
            buf.extend_from_slice(b",\".\":");
            write_json_str(buf, child_key);
        }
        buf.extend_from_slice(b"},\"#\":");
        write_json_str(buf, &self.id);
        buf.push(b'}');
    }

    /// Serializes to Gun.js wire format as a `String`.
    ///
    /// Convenience wrapper around [`to_writer`].
    pub fn to_string(&self) -> String {
        let mut buf = Vec::with_capacity(64);
        self.to_writer(&mut buf);
        String::from_utf8(buf).expect("wire format is valid UTF-8")
    }
}

#[derive(Debug)]
pub struct Put {
    pub id: String,
    pub from: Addr,
    pub recipients: Option<FxHashSet<String>>,
    pub in_response_to: Option<String>,
    pub updated_nodes: Arc<BTreeMap<String, Children>>,
    pub checksum: Option<i32>,
    /// DAM peer-hop list
    pub peer_hop_list: Option<FxHashSet<String>>,
    /// Cached wire-format bytes, populated on first serialization for relay.
    ///
    /// Mirrors Gun.js's `meta.raw` (`src/mesh.js`): serialize once, reuse
    /// for all peers. Behind [`OnceLock`] for lock-free interior
    /// mutability within `Arc<Put>`. The first [`Put::to_writer`] (or
    /// `Put::get_or_serialize`) call populates this; subsequent calls
    /// return the cached bytes without re-serializing.
    ///
    /// Reset to empty on [`Clone`] — each clone is a distinct message
    /// with potentially different fields (e.g. `peer_hop_list`).
    raw: OnceLock<Bytes>,
}

impl Clone for Put {
    fn clone(&self) -> Self {
        Put {
            id: self.id.clone(),
            from: self.from.clone(),
            recipients: self.recipients.clone(),
            in_response_to: self.in_response_to.clone(),
            updated_nodes: Arc::clone(&self.updated_nodes),
            checksum: self.checksum,
            peer_hop_list: self.peer_hop_list.clone(),
            raw: OnceLock::new(),
        }
    }
}
impl Put {
    pub fn new(
        updated_nodes: BTreeMap<String, Children>,
        in_response_to: Option<String>,
        from: Addr,
    ) -> Self {
        Self {
            id: random_string(8),
            from,
            recipients: None,
            in_response_to,
            updated_nodes: Arc::new(updated_nodes),
            checksum: None,
            peer_hop_list: None,
            raw: OnceLock::new(),
        }
    }

    pub fn new_from_kv(key: String, children: Children, from: Addr) -> Self {
        let mut updated_nodes = BTreeMap::default();
        updated_nodes.insert(key, children);
        Put::new(updated_nodes, None, from)
    }

    /// Creates a filtered copy of this Put with only the specified
    /// `updated_nodes`.
    ///
    /// Used by per-key HAM filtering ([`crate::router::HamFilterResult`])
    /// when a Put contains a mix of stale and new keys. The filtered Put
    /// retains all metadata (id, from, recipients, etc.) but replaces
    /// `updated_nodes` with only the new entries.
    ///
    /// The checksum is reset to `None` — it will be recomputed on
    /// serialization since the `put` sub-object has changed.
    pub fn with_updated_nodes(&self, updated_nodes: Arc<BTreeMap<String, Children>>) -> Put {
        Put {
            id: self.id.clone(),
            from: self.from.clone(),
            recipients: self.recipients.clone(),
            in_response_to: self.in_response_to.clone(),
            updated_nodes,
            checksum: None, // recompute — put sub-object changed
            peer_hop_list: self.peer_hop_list.clone(),
            raw: OnceLock::new(),
        }
    }

    /// Serializes to Gun.js wire format into a reusable buffer.
    ///
    /// Writes compact JSON directly into `buf`, avoiding the intermediate
    /// `serde_json::Value` tree (3 allocations per message in the old
    /// `to_string()`). After warmup, the buffer capacity is reused —
    /// zero allocations per message.
    ///
    /// The checksum (`##`) is computed via Java's `String.hashCode()` on
    /// the serialized `put` sub-object, matching Gun.js semantics. If
    /// `self.checksum` is already set (incoming wire messages), it is
    /// used directly.
    ///
    /// # Panics
    ///
    /// Will not panic — all writes to `Vec<u8>` are infallible.
    /// `serde_json::to_writer` returns `Result` but `Vec<u8>` never errors.
    pub fn to_writer(&self, buf: &mut Vec<u8>) {
        buf.clear();

        // ── Write the `put` sub-object ──
        // We write it directly into buf, noting the byte range so we can
        // compute the Java hashCode on the slice for the checksum.
        buf.extend_from_slice(b"{\"put\":");
        let put_start = buf.len();

        buf.push(b'{');
        let mut first_node = true;
        for (node_id, children) in self.updated_nodes.iter() {
            // Skip BEAM-internal souls that should not appear on the wire:
            // - "" (empty root pointer) — Gun.js doesn't use a root soul
            // - Souls whose only child is "_" — these are BEAM's internal
            //   leaf-value encoding (soul-value nodes where the node's own
            //   value is stored under the "_" key). Gun.js stores values as
            //   fields on the parent soul, not as separate nodes. The parent
            //   soul (which DOES have non-"_" children) is serialized normally.
            //
            // Note: souls containing "/" are valid in Gun.js (e.g.,
            // "~user/profile") and must NOT be filtered out by "/" alone.
            if node_id.is_empty() {
                continue;
            }
            if children.len() == 1 && children.contains_key("_") {
                continue;
            }
            if !first_node {
                buf.push(b',');
            }
            first_node = false;

            // "nodeId": { "_": { "#": "nodeId", ">": { ... } }, "key": value, ... }
            write_json_str(buf, node_id);
            buf.extend_from_slice(b":{\"_\":{\"#\":");
            write_json_str(buf, node_id);
            buf.extend_from_slice(b",\">\":{");

            let mut first_child = true;
            for (k, v) in children.iter() {
                if !first_child {
                    buf.push(b',');
                }
                first_child = false;
                write_json_str(buf, k);
                buf.push(b':');
                // Timestamps are f64 — use serde_json for ryu formatting
                serde_json::to_writer(&mut *buf, &v.updated_at).unwrap();
            }

            buf.extend_from_slice(b"}}");
            // Child values (flattened into the node object)
            for (k, v) in children.iter() {
                buf.push(b',');
                write_json_str(buf, k);
                buf.push(b':');
                write_json_value(buf, &v.value);
            }
            buf.push(b'}');
        }
        buf.push(b'}');

        let put_end = buf.len();

        // ── Compute checksum ──
        // Java's String.hashCode() on the put sub-object JSON.
        // If checksum is already set (incoming wire message), use it.
        let checksum = match &self.checksum {
            Some(s) => *s,
            None => {
                let put_str = std::str::from_utf8(&buf[put_start..put_end]).unwrap();
                put_str.hash_code()
            }
        };

        // ── Write remaining outer fields ──
        buf.extend_from_slice(b",\"#\":");
        write_json_str(buf, &self.id);

        if let Some(ref in_response_to) = self.in_response_to {
            buf.extend_from_slice(b",\"@\":");
            write_json_str(buf, in_response_to);
        }

        buf.extend_from_slice(b",\"##\":");
        serde_json::to_writer(&mut *buf, &checksum).unwrap();

        if let Some(ref hops) = self.peer_hop_list {
            if !hops.is_empty() {
                let peers = hops.iter().cloned().collect::<Vec<_>>().join(",");
                buf.extend_from_slice(b",\"><\":");
                write_json_str(buf, &peers);
            }
        }

        buf.push(b'}');
    }

    /// Returns cached wire-format bytes, serializing on first call.
    ///
    /// Mirrors Gun.js's `meta.raw` pattern (`src/mesh.js`): the first
    /// call serializes the Put to JSON and stores the result in
    /// [`Put::raw`] (a [`OnceLock`]). Subsequent calls return the
    /// cached [`Bytes`] without re-serializing — a cheap refcount bump.
    ///
    /// This is the primary serialization entry point for the relay path.
    /// When a Put is relayed to N peers via `Arc::clone`, all N WsConn
    /// actors share the same `OnceLock` — only the first serializes.
    ///
    /// For non-relay paths (incoming messages, storage acks), use
    /// [`to_writer`](Self::to_writer) directly — those Puts are not
    /// shared across multiple consumers.
    pub fn get_or_serialize(&self) -> Bytes {
        if let Some(cached) = self.raw.get() {
            return cached.clone();
        }
        let mut buf = Vec::with_capacity(256);
        self.to_writer(&mut buf);
        let bytes = Bytes::from(buf);
        // Best-effort populate — if another thread won the race,
        // `set` returns Err and we just use our local copy.
        let _ = self.raw.set(bytes.clone());
        bytes
    }

    /// Serializes to Gun.js wire format as a `String`.
    ///
    /// Convenience wrapper around [`to_writer`]. Allocates a new `String`
    /// each call — prefer `to_writer` with a reusable buffer for hot paths.
    pub fn to_string(&self) -> String {
        let mut buf = Vec::with_capacity(256);
        self.to_writer(&mut buf);
        // The buffer contains valid UTF-8 — all writes produce valid JSON
        String::from_utf8(buf).expect("wire format is valid UTF-8")
    }
}

#[derive(Clone, Debug)]
pub struct BatchPut {
    pub id: String,
    pub puts: Vec<Put>,
    pub from: Addr,
    /// If set, this BatchPut is a reply to a previous ack request — storage
    /// sends it back to the originating node with the original BatchPut.id
    /// in this field, mirroring Put::in_response_to for the single-put case.
    pub in_response_to: Option<String>,
}

impl BatchPut {
    pub fn new(puts: Vec<Put>, from: Addr) -> Self {
        Self {
            id: random_string(8),
            puts,
            from,
            in_response_to: None,
        }
    }

    /// Convert to a JSON array of individual Put messages.
    /// BatchPut is an internal optimization; on the wire it
    /// materializes as the constituent puts.
    pub fn to_writer(&self, buf: &mut Vec<u8>) {
        buf.clear();
        buf.push(b'[');
        let mut first = true;
        for put in &self.puts {
            if !first {
                buf.push(b',');
            }
            first = false;
            put.to_writer(buf);
        }
        buf.push(b']');
    }

    /// Serializes to Gun.js wire format as a `String`.
    ///
    /// Convenience wrapper around [`to_writer`].
    pub fn to_string(&self) -> String {
        let mut buf = Vec::with_capacity(512);
        self.to_writer(&mut buf);
        String::from_utf8(buf).expect("wire format is valid UTF-8")
    }
}

#[derive(Clone, Debug)]
pub struct Flush {
    pub id: String,
    pub from: Addr,
    pub node_id: Option<String>,
}

impl Flush {
    pub fn new(from: Addr, node_id: Option<String>) -> Self {
        Self {
            id: random_string(8),
            from,
            node_id,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RtcSignal {
    pub id: String,
    pub from: Addr,
    pub to: Option<String>,
    pub offer: Option<String>,
    pub answer: Option<String>,
    pub candidate: Option<String>,
    /// The UDP socket address of the sender, so the receiver can add it as a
    /// remote ICE candidate for loopback and direct connections.
    pub local_addr: Option<String>,
}

impl RtcSignal {
    /// Serializes to Gun.js wire format into a reusable buffer.
    pub fn to_writer(&self, buf: &mut Vec<u8>) {
        buf.clear();
        buf.extend_from_slice(b"{\"dam\":\"rtc\",\"id\":");
        write_json_str(buf, &self.id);
        buf.extend_from_slice(b",\"#\":");
        write_json_str(buf, &self.id);
        if let Some(to) = &self.to {
            buf.extend_from_slice(b",\"to\":");
            write_json_str(buf, to);
        }
        if let Some(offer) = &self.offer {
            buf.extend_from_slice(b",\"offer\":");
            write_json_str(buf, offer);
        }
        if let Some(answer) = &self.answer {
            buf.extend_from_slice(b",\"answer\":");
            write_json_str(buf, answer);
        }
        if let Some(candidate) = &self.candidate {
            buf.extend_from_slice(b",\"candidate\":");
            write_json_str(buf, candidate);
        }
        if let Some(local_addr) = &self.local_addr {
            buf.extend_from_slice(b",\"local_addr\":");
            write_json_str(buf, local_addr);
        }
        buf.push(b'}');
    }

    /// Serializes to Gun.js wire format as a `String`.
    ///
    /// Convenience wrapper around [`to_writer`].
    pub fn to_string(&self) -> String {
        let mut buf = Vec::with_capacity(128);
        self.to_writer(&mut buf);
        String::from_utf8(buf).expect("wire format is valid UTF-8")
    }
}

#[derive(Clone, Debug)]
pub enum Message {
    // TODO: NetworkMessage and InternalMessage
    Get(Get),
    Put(Put),
    BatchPut(BatchPut),
    Flush(Flush),
    Hi {
        from: Addr,
        peer_id: String,
        /// Gun.js dam: "?" handshake support.
        /// - `None`: legacy `dam: "hi"` or initial `dam: "?"` with no `@`.
        ///   For `dam: "?"`, Router should respond with an ack.
        /// - `Some(msg_id)`: this IS an ack response (incoming had `@` field).
        ///   Router should NOT respond. The value is the `@` field content.
        is_ack: Option<String>,
        /// The incoming message's `#` ID. Used by the Router to build the
        /// ack response's `@` field. Only relevant for initial `dam: "?"`.
        msg_id: String,
    },
    RtcSignal(RtcSignal),
    /// Periodic self-tick fired by the cleanup reaper spawned in
    /// [`crate::router::Router::pre_start`].
    ///
    /// Not part of the wire protocol — purely internal. Routes back to the
    /// Router's own `handle()` to evict expired [`crate::router::QuorumEntry`]s
    /// with full `&mut self` access.
    CheckQuorumTimeouts,

    /// Internal message: registers a put as a quorum-tracked write.
    ///
    /// Sent by [`crate::Node::put_quorum`] immediately after the Put,
    /// before fan-out. The Router uses this to create a `QuorumEntry`
    /// keyed on `put_id`, so it can count subsequent peer acks and
    /// signal back when the policy is met.
    ///
    /// Purely router-internal — never serialized to wire. Peers do not
    /// receive this message; they only see the regular `Put`.
    RegisterQuorum {
        /// The id of the Put this registration tracks.
        put_id: String,
        /// The originating Node's actor address — receives the
        /// `__quorum_met__` sentinel reply when quorum is satisfied.
        requester: Addr,
        /// The policy controlling how many acks are required.
        policy: AckPolicy,
    },
}

// ─── Signed-space classification: a faithful port of gun's `SEA.opt.pub` ──
//
// Gun's rule for "does this soul belong to a public key's graph?" is NOT
// "does the soul start with `~`". Verbatim, `gun/sea/index.js:205-216`:
//
//     var pubcut = /[^\w_-]/; // anything not alphanumeric or _ -
//     SEA.opt.pub = function(s){
//       if(!s){ return }
//       s = s.split('~');
//       if(!s || !(s = s[1])){ return }
//       s = s.split(pubcut).slice(0,2);
//       if(!s || 2 != s.length){ return }
//       if('@' === (s[0]||'')[0]){ return }
//       s = s.slice(0,2).join('.');
//       return s;
//     }
//
// Three consequences that BEAM did not implement, all MEASURED against
// gun v0.2020.1241 rather than inferred:
//
//   1. The test is ANY `~` in the soul, not the FIRST CHARACTER.
//      `abc~def.ghi` is signed space claiming `def.ghi`; BEAM called it
//      public space and never verified it. Under the production default
//      `allow_public_space: true` (src/node.rs:129) an unsigned put there
//      was ACCEPTED — an authentication bypass.
//   2. The segment after the first `~` must yield EXACTLY TWO dot-joined
//      parts. `abc~def` (no dot) is therefore NOT signed space, and
//      `abc~def.g.extra` claims only `def.g` (the tail is discarded).
//   3. The `'@' === s[0][0]` guard is DEAD CODE in gun and is ported
//      verbatim-but-inert below: `@` is itself a `pubcut` character, so
//      `s[0]` can never begin with it. Gun handles the `~@` alias
//      registry by ROUTING (`sea/index.js:51-56`), before this function
//      is ever called. See `SoulSpace` for how BEAM distinguishes them.
//
// `\w` in JS is `[A-Za-z0-9_]`, so `pubcut` is any byte that is not
// alphanumeric, `_`, or `-`.

/// The public key a soul claims, per gun's `SEA.opt.pub`.
///
/// Returns `Some(pubkey)` when the soul is signed space, `None` otherwise.
/// The pubkey is the first two `pubcut`-delimited parts of the segment after
/// the FIRST `~`, dot-joined.
///
/// This is byte-for-byte the semantics of gun v0.2020.1241's
/// `SEA.opt.pub`, which is why the unit table in this module's tests is
/// transcribed from a real measurement of that function rather than reasoned
/// about. `tests/sea_cross_impl_parity.rs` asserts the two agree, directly.
///
/// NOT a `~@` classifier: gun dispatches `~@` before calling this, and the
/// `'@'` guard inside it is unreachable. Use [`soul_space`] for the full
/// dispatch, and **do not** call this function to decide whether a `~@`
/// soul is signed space.
pub fn claimed_pubkey(soul: &str) -> Option<String> {
    // `if(!s){ return }` — empty soul claims nothing.
    if soul.is_empty() {
        return None;
    }
    // `s = s.split('~'); if(!s || !(s = s[1])){ return }`
    //
    // `.nth(1)` on the split iterator is `s[1]`: the segment after the FIRST
    // `~`. `"~~a.b"` yields `"~a.b"` here, which then fails the two-part
    // test below — matching gun, which measured `undefined` on it.
    let after_tilde = soul.split('~').nth(1)?;
    if after_tilde.is_empty() {
        return None;
    }
    // `s = s.split(pubcut).slice(0,2)`
    //
    // `split` in JS produces up to the first two parts the caller keeps;
    // `.take(2)` is the same slice for our purposes because we only need to
    // know whether at least two parts exist and what they are.
    let parts: Vec<&str> = after_tilde
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .take(2)
        .collect();
    // `if(!s || 2 != s.length){ return }`
    if parts.len() != 2 {
        return None;
    }
    // `if('@' === (s[0]||'')[0]){ return }` — ported verbatim.
    //
    // UNREACHABLE, exactly as in gun: `@` is a `pubcut` character, so it can
    // never survive the split above and `parts[0]` can never start with it.
    // Kept so the port is line-for-line auditable against the source; a
    // reader comparing the two functions sees no missing branch.
    if parts[0].starts_with('@') {
        return None;
    }
    // `s = s.slice(0,2).join('.')`
    //
    // An empty first part is NOT filtered here because gun does not filter
    // it: measured `"~.abc"` -> `".abc"` and `"~@alias"` -> `".alias"`.
    Some(format!("{}.{}", parts[0], parts[1]))
}

/// Which verification regime a soul falls under.
///
/// Gun's dispatch order (`gun/sea/index.js:51-66`) is the authority:
///
/// ```text
/// soul == "~@"                    -> check.alias   (validate self-link)
/// soul[0..2] == "~@"              -> check.pubs    (validate self-link)
/// SEA.opt.pub(soul) is truthy     -> check.pub     (signature + cert)
/// soul contains '#'               -> check.hash    (hash preimage)
/// otherwise                       -> check.any
/// ```
///
/// BEAM models the signature-bearing case ([`SoulSpace::Signed`]) and the
/// alias-registry cases ([`SoulSpace::AliasRegistry`] /
/// [`SoulSpace::PublicKeyList`]) as distinct variants because they need
/// different gates. The remaining gun branches (`#` content-addressing and
/// plain public space) are modelled as [`SoulSpace::Public`], which is where
/// BEAM's `allow_public_space` policy applies.
///
/// ⚠️ The FIRST `~@` test is on the EXACT soul `"~@"`, not a prefix; the
/// second is a prefix test. That asymmetry is gun's, and it is load-bearing:
/// `"~@"` alone is the alias index node, `"~@alice"` is one alias's public
/// key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoulSpace {
    /// `soul == "~@"` — the alias index. Gun's `check.alias`.
    AliasRegistry,
    /// `soul` starts with `"~@"` (and is not exactly `"~@"`) — an alias's
    /// public-key list. Gun's `check.pubs`.
    PublicKeyList,
    /// `SEA.opt.pub(soul)` claims a public key — a user graph. Gun's
    /// `check.pub`. The `String` is the claimed pubkey.
    Signed(String),
    /// The soul contains `#` but claims no public key — content-addressed
    /// immutable data. Gun's `check.hash`, which VERIFIES the value's SHA-256
    /// against the key's `#` suffix before accepting.
    ///
    /// This is NOT a signature check and confers no authorisation: anyone can
    /// compute a hash of arbitrary content. It is an INTEGRITY gate, so it is
    /// orthogonal to `allow_public_space` — both apply.
    ContentAddressed,
    /// Neither of the above — plain public space. Gun's `check.any`, which
    /// imposes no metadata, value or signature requirement. BEAM applies
    /// `allow_public_space` here.
    Public,
}

/// Classify a soul using gun's own dispatch order.
///
/// This is the ONE place the "is this soul signed space?" question is
/// answered for the incoming-put gate. It is deliberately a pure function of
/// the soul string: gun's decision is too (its alias checks read the *value*,
/// but the *routing* is soul-only), so the gate needs no I/O and no store
/// read.
pub fn soul_space(soul: &str) -> SoulSpace {
    if soul == "~@" {
        return SoulSpace::AliasRegistry;
    }
    if soul.starts_with("~@") {
        return SoulSpace::PublicKeyList;
    }
    if let Some(pk) = claimed_pubkey(soul) {
        return SoulSpace::Signed(pk);
    }
    // `if(0 <= soul.indexOf('#'))` — gun's FIFTH branch, and it sits AFTER
    // the `SEA.opt.pub` test (`sea/index.js:57-60`), so a soul that is both
    // signed and hash-bearing is signed space. Measured: a `~pub#x` soul put
    // is refused `"Unverified data."`, i.e. `check.pub` ran, not `check.hash`.
    if soul.contains('#') {
        return SoulSpace::ContentAddressed;
    }
    SoulSpace::Public
}

impl Message {
    /// Serializes to Gun.js wire format into a reusable buffer.
    ///
    /// Dispatches to the variant's `to_writer` method. For `Message::Put`,
    /// checks the [`Put::raw`] cache first — if populated (by a prior
    /// `Put::get_or_serialize` call), the cached bytes are written directly
    /// without re-serializing. This mirrors Gun.js's `meta.raw` reuse.
    ///
    /// Internal messages (`CheckQuorumTimeouts`, `RegisterQuorum`) are never
    /// serialized to wire — they produce sentinel strings for backwards
    /// compatibility.
    ///
    /// After warmup, the buffer capacity is reused — zero allocations.
    pub fn to_writer(&self, buf: &mut Vec<u8>) {
        match self {
            Message::Put(put) => {
                if let Some(cached) = put.raw.get() {
                    buf.clear();
                    buf.extend_from_slice(cached);
                } else {
                    put.to_writer(buf);
                }
            }
            Message::Get(get) => get.to_writer(buf),
            Message::BatchPut(batch) => batch.to_writer(buf),
            Message::Flush(flush) => {
                buf.clear();
                buf.extend_from_slice(b"{\"dam\":\"flush\",\"#\":");
                write_json_str(buf, &flush.id);
                buf.push(b'}');
            }
            Message::Hi {
                from: _,
                peer_id,
                is_ack,
                msg_id: _,
            } => {
                buf.clear();
                match is_ack {
                    Some(ack_id) => {
                        // dam: "?" ack response — completing the Gun.js PID exchange.
                        // `ack_id` is the incoming message's `#` that we're acking.
                        buf.extend_from_slice(b"{\"dam\":\"?\",\"pid\":");
                        write_json_str(buf, peer_id);
                        buf.extend_from_slice(b",\"@\":");
                        write_json_str(buf, ack_id);
                        buf.extend_from_slice(b",\"#\":");
                        write_json_str(buf, &crate::utils::random_string(8));
                        buf.push(b'}');
                    }
                    None => {
                        // Initial dam: "?" with our PID — Gun.js will ack with dam: "?" + "@"
                        buf.extend_from_slice(b"{\"dam\":\"?\",\"pid\":");
                        write_json_str(buf, peer_id);
                        buf.extend_from_slice(b",\"#\":");
                        write_json_str(buf, &crate::utils::random_string(8));
                        buf.push(b'}');
                    }
                }
            }
            Message::RtcSignal(rtc) => rtc.to_writer(buf),
            Message::CheckQuorumTimeouts => {
                buf.clear();
                buf.extend_from_slice(b"_tick_quorum");
            }
            Message::RegisterQuorum { put_id, .. } => {
                debug!(
                    "internal RegisterQuorum({}) should not reach to_writer",
                    put_id
                );
                buf.clear();
            }
        }
    }

    /// Serializes to Gun.js wire format as a `String`.
    ///
    /// Convenience wrapper around [`to_writer`]. Allocates a new `String`
    /// each call — prefer `to_writer` with a reusable buffer for hot paths.
    pub fn to_string(&self) -> String {
        let mut buf = Vec::with_capacity(256);
        self.to_writer(&mut buf);
        String::from_utf8(buf).expect("wire format is valid UTF-8")
    }

    pub fn get_id(&self) -> String {
        match self {
            Message::Get(get) => get.id.clone(),
            Message::Put(put) => put.id.clone(),
            Message::BatchPut(batch) => batch.id.clone(),
            Message::Flush(flush) => flush.id.clone(),
            Message::Hi {
                from: _, peer_id, ..
            } => peer_id.to_string(),
            Message::RtcSignal(rtc) => rtc.id.clone(),
            Message::CheckQuorumTimeouts => "_tick_quorum".to_string(),
            Message::RegisterQuorum { put_id, .. } => put_id.clone(),
        }
    }

    pub fn is_from(&self, addr: &Addr) -> bool {
        match self {
            Message::Get(get) => get.from == *addr,
            Message::Put(put) => put.from == *addr,
            Message::BatchPut(batch) => batch.from == *addr,
            Message::Flush(flush) => flush.from == *addr,
            Message::Hi { from, .. } => *from == *addr,
            Message::RtcSignal(rtc) => rtc.from == *addr,
            Message::CheckQuorumTimeouts => false,
            Message::RegisterQuorum { requester, .. } => *requester == *addr,
        }
    }

    pub fn from(&self) -> Addr {
        match self {
            Message::Get(get) => get.from.clone(),
            Message::Put(put) => put.from.clone(),
            Message::BatchPut(batch) => batch.from.clone(),
            Message::Flush(flush) => flush.from.clone(),
            Message::Hi { .. } => Addr::noop(),
            Message::RtcSignal(rtc) => rtc.from.clone(),
            Message::CheckQuorumTimeouts => Addr::noop(),
            Message::RegisterQuorum { requester, .. } => requester.clone(),
        }
    }

    fn verify_sig(
        node_id: &str,
        node_data: &serde_json::Map<String, JsonValue>,
    ) -> Result<(), &'static str> {
        // A NODE WITH NO `_`/`>` IS REJECTED IN EVERY NON-PUBLIC SPACE.
        //
        // This used to `return Ok(())` — "there are no signed values to
        // verify" — justified by a comment claiming *"Gun.js tolerates missing
        // metadata in relay messages."* **That claim was false**, and it was
        // the last hole in this path.
        //
        // Read from `gun.js` (v0.2020.1241, the vendored copy) at the graph
        // layer that runs BEFORE SEA ever sees a put:
        //
        //     :335  if(!(tmp = node._)){ err = ERR+cut(soul)+"no meta." } else
        //     :337  if(!(states = tmp['>'])){ err = ERR+cut(soul)+"no state." }
        //     :350  if(u === state){ err = ERR+cut(key)+"on"+cut(soul)+"no state."; break }
        //
        // Gun errors the WHOLE MESSAGE on a missing `_`, errors it again on a
        // missing `>`, and errors per-key when a child has no state of its own.
        // It does not tolerate any of it.
        //
        // Why the permissive early return was a real bypass and not just a
        // leniency: absent metadata made `verify_sig` return `Ok(())`, which
        // left `is_public_space = false` (so the `allow_public_space` arm could
        // never fire) while nothing was verified. The unsigned child was then
        // inserted at `updated_at: 0.0`, passed `ham_filter` (`cached None =>
        // not stale`), and `memory_storage` inserted it (`None => true`).
        // MEASURED end-to-end: both `{"put":{"~abc.def":{"evil":"x"}}}` and
        // `{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{}},"evil":"x"}}}` were
        // ACCEPTED by `Message::try_from(..., allow_public_space=false)`.
        //
        // Damage was bounded to CREATE-ONLY: the 0.0 state cannot overwrite an
        // existing child (`LwwOutcome::Keep` on `Ordering::Less`). It could
        // still forge any child key that did not yet exist in a victim's graph,
        // which is exactly what the ACL exists to prevent.
        //
        // ⚠️ Every existing fixture in this file carried `_` and `>`, which is
        // why the hole was invisible: `grep -c '"put": {"[^"]*": {"[^_]'` found
        // zero. A test for the metadata-less shape is now present.
        let timestamps = match node_data
            .get("_")
            .and_then(|m| m.get(">"))
            .and_then(|t| t.as_object())
        {
            Some(t) => t,
            None => return Err("missing `_`/`>` node metadata in non-public space"),
        };

        // THE OTHER DIRECTION, and it is a separate defect from the one above:
        // a child present in the node but ABSENT from `>`.
        //
        // The verification loop below walks `timestamps`, so a child that was
        // never given a state is never visited by it — while `from_put_obj`
        // inserts every non-`_` child regardless, defaulting it to `0.0`. Gun
        // refuses this per-key (`:350`, `u === state` => "no state."), so the
        // two implementations disagreed about a frame that carries a genuine
        // signature for one child and an unstated sibling beside it.
        //
        // Fail closed here rather than at the insertion site so the rejection
        // is attributable to verification and not to value conversion.
        for child_key in node_data.keys() {
            if child_key == "_" {
                continue;
            }
            if !timestamps.contains_key(child_key) {
                return Err("child absent from `>` state map in non-public space");
            }
        }

        // The graph owner's claimed key, derived exactly as gun derives it
        // (`SEA.opt.pub` -> `claimed_pubkey`), computed ONCE per node.
        //
        // ⚠️ The previous code was `&first_seg[1..]` — "drop the first byte".
        // For the soul `abc~def.ghi` that yields `bc~def.ghi`: NOT the owner
        // key. Every write-certificate comparison downstream of it (the cert
        // is verified against the graph owner, never the putter) was
        // therefore comparing against a key no peer would ever issue a cert
        // under. Deriving through `soul_space` fixes that as a side effect of
        // fixing the classification.
        // ⚠️ `None` for the alias-registry family, NOT an early `return`.
        //
        // Gun's `check.alias` / `check.pubs` route to their own validators,
        // which check a SELF-LINK rather than a signature, so no graph-owner
        // key exists for them. The previous code did
        //
        //     if first_seg.starts_with("~@") { return Ok(()) }
        //
        // from INSIDE the per-child-key loop. That `return` did two things:
        // it accepted the current child (intended) and it ABORTED verification
        // of every remaining child of the same node (never intended). It was
        // also, since the check is a function of the NODE id and not the child,
        // structurally a node-level `return` written in a per-child position —
        // so adding any per-child alias gate later would have been dead code
        // for every child after the first.
        //
        // The skip is now per-child (`continue` below), so each sibling is
        // evaluated on its own.
        //
        // ⚠️ POLICY GAP, REPORTED AND NOT IMPLEMENTED: BEAM accepts ANY
        // **VALUE** in a `~@` soul once `_`/`>` is present, while gun rejects
        // one that is not the self-link `{'#': '~<pub>'}` ("Alias not same!",
        // measured for both `check.alias` and `check.pubs`).
        //
        // Read the axis carefully, because two statements about `~@` in this
        // file look contradictory and are not:
        //   • the METADATA gate ABOVE applies to every soul including `~@`,
        //     so a `~@` frame with no `_`/`>` IS rejected (pinned by
        //     `alias_soul_without_metadata_is_rejected`);
        //   • the VALUE is unchecked here because the `continue` below skips
        //     signature verification for this family (pinned by
        //     `alias_soul_accepts_a_non_self_link_value`).
        // Two different axes: presence of metadata vs shape of the value.
        //
        // Closing the value gate alone would break BEAM-to-BEAM alias relay,
        // because BEAM writes a JSON text blob rather than a link
        // (`user.rs:52-56`). Writer, reader and gate move together — see
        // `docs/gun-parity-divergences.md` §8.14.
        let owner_key: Option<String> = match soul_space(node_id) {
            SoulSpace::Signed(pk) => Some(pk),
            SoulSpace::AliasRegistry | SoulSpace::PublicKeyList => None,
            // Defensive: `verify_sig` is only called from the gate, which
            // dispatches these elsewhere. Fail closed rather than panic if
            // that ever stops being true. A content-addressed soul carries no
            // signature to verify — its gate is `verify_content_hash`.
            SoulSpace::ContentAddressed => {
                return Err("verify_sig called for content-addressed space");
            }
            SoulSpace::Public => return Err("verify_sig called for public space"),
        };

        for (child_key, timestamp) in timestamps.iter() {
            let value = match node_data.get(child_key) {
                Some(v) => v,
                None => continue, // child in > but not in node — skip
            };

            // Alias-registry family: no signature to check for THIS child.
            // `continue` rather than `return` so the remaining siblings of
            // this node are still walked (see the note on `owner_key` above).
            let Some(owner_key) = owner_key.as_deref() else {
                continue;
            };

            // ⚠️ FAIL CLOSED ON NON-ENVELOPE VALUES — this used to be a
            // `continue`, and that `continue` was the SECOND half of the
            // authentication bypass.
            //
            // Reclassifying the soul (the gate above) only routes
            // `abc~<victimpub>` into `verify_sig`. If `verify_sig` then skips
            // every value that is not a SEA envelope, the write is still
            // accepted and the bypass survives the "fix". Measured directly:
            // with only the classification changed, BEAM accepted
            // `{"put":{"~abc.def":{…,"k":"plain-unsigned"}}, …}` even at
            // `allow_public_space=false` — i.e. in TRUE signed space, not just
            // the content-tilde case.
            //
            // Gun rejects all of it (`sea/index.js:184`, `no("Unverified
            // data.")`). MEASURED against v0.2020.1241, in signed space:
            //
            //   plain string   -> "Unverified data."
            //   link {#:…}     -> "Unverified data."
            //   number 42      -> "Unverified data."
            //   key != "pub"   -> "Unverified data."
            //
            // with exactly ONE exception, also measured, which is why the
            // `pub` arm below exists: gun's `check.pub` short-circuits when
            // the child key is `pub` AND the soul is EXACTLY `~<pub>` AND the
            // value IS that key (`sea/index.js:128-131`):
            //
            //     if ('pub' === key && '~' + pub === soul) {
            //       if (val === pub) return eve.to.next(msg)
            //       return no("Account not same!") }
            //
            // A real login sends that bare, unsigned. Everything else must
            // verify — including a `pub` child in ANY other signed soul.
            // MEASURED against v0.2020.1241: `abc~def.ghi/pub = "def.ghi"`
            // -> "Unverified data." (rejected). The soul-shape condition is
            // therefore load-bearing, not decoration; without it BEAM would
            // accept a bare `pub` in a soul gun requires a signature for.
            if child_key == "pub" && node_id.strip_prefix('~') == Some(owner_key) {
                if value.as_str() == Some(owner_key) {
                    // The account's own id, stated bare. Signed space's one
                    // legitimate non-envelope value.
                    continue;
                }
                // A mismatched `pub` is rejected by gun with its own message
                // ("Account not same!") — measured. Same verdict, and the
                // distinct message keeps the failure legible.
                return Err("account key does not match the graph owner");
            }

            // From here a value MUST be a verifiable envelope. Any shape that
            // is not one is a signed-space write we cannot authenticate.
            let text = value
                .as_str()
                .ok_or("unsigned non-envelope value in signed space (link or scalar)")?;

            let json: JsonValue = serde_json::from_str(text)
                .map_err(|_| "unsigned non-envelope value in signed space (unparseable)")?;
            let signature_obj = json
                .as_object()
                .ok_or("unsigned non-envelope value in signed space (not an object)")?;

            // The graph owner's key — see the `owner_key` derivation above.
            let key = owner_key;

            // ─── WRITE-CERTIFICATE GATE ────────────────────────────────
            //
            // This is the ONLY place the `+` (certificate) and `*` (putter
            // pubkey) fields are read. It must run HERE — after `key` is
            // derived and BEFORE the format dispatch below — for two reasons:
            //
            // 1. `*` changes WHICH KEY the payload must verify under (gun
            //    does `SEA.verify(packed, raw['*'] || pub, …)`). A gate in
            //    either format arm would run after one of the payload
            //    verifications had already used the wrong key.
            // 2. A gate placed in the old-format arm is BYPASSABLE: a hostile
            //    peer sends a top-level `{m,s,"+":cert,"*":putter}`, which
            //    matches the new-format discriminator, verifies, and
            //    `continue`s — the old arm is never reached.
            //
            // The certificate is verified against the GRAPH OWNER (`key`),
            // never against the putter: it is not covered by the put's own
            // signature (`signed_obj` is {#,.,:,>} only), so a valid put
            // signature says nothing about it.
            //
            // A second borrow-parse of the retained `text` recovers the RAW
            // bytes of the certificate's `m`. Parsing the already-parsed
            // `signature_obj` instead would re-serialise it and reorder the
            // keys, which breaks the signature — `serde_json` here is built
            // with `raw_value` for exactly this.
            #[derive(serde::Deserialize)]
            struct CertEnv<'a> {
                m: &'a serde_json::value::RawValue,
                s: &'a str,
            }
            #[derive(serde::Deserialize)]
            struct BlobEnv<'a> {
                #[serde(rename = "+")]
                plus: Option<CertEnv<'a>>,
                #[serde(rename = "*")]
                star: Option<&'a str>,
            }

            // FAIL CLOSED on a malformed envelope. Defaulting to "no `*`"
            // would be the permissive direction: a peer could send
            // `{"*": 42, …}` signed by the OWNER and have it accepted as an
            // undelegated write, where gun fails it by verifying against the
            // number. Anything that reaches here is already known to be a
            // JSON object, so the only way this parse fails is a wrong-typed
            // `+` or `*` — which is exactly the case to refuse.
            let blob: BlobEnv<'_> =
                serde_json::from_str(text).map_err(|_| "malformed certificate envelope")?;
            let putter = blob.star.filter(|s| !s.is_empty());

            // The key the payload must verify under: the putter's when the
            // write is delegated, otherwise the graph owner's.
            let verify_key = match putter {
                Some(p) => p,
                None => key,
            };
            if verify_key.is_empty() {
                return Err("empty owner or putter key");
            }

            if let Some(putter) = putter {
                // `*` WITHOUT `+` IS REJECTED IN BEAM, deliberately.
                //
                // Gun accepts it (sea/index.js:186 falls through to
                // `eve.to.next(msg)` with no certificate at all), which lets
                // any peer self-sign into any `~owner` graph merely by
                // claiming a putter key — defeating the entire ACL. Closing
                // this is a documented divergence; gun's actual behaviour is
                // pinned by `cert_missing_plus_gun_accepts`.
                let cert_env = blob
                    .plus
                    .as_ref()
                    .ok_or("delegated write ('*' present) without a certificate ('+')")?;

                // ⚠️ SIGNATURE ONLY — deliberately NOT `verify_certificate_raw`.
                //
                // `verify_certificate_raw` also enforces the certificate's `e`
                // claim against the WALL CLOCK. At this gate that would be a
                // second, non-deterministic expiry decision: two peers with
                // skewed clocks would disagree about the same replicated put,
                // which is exactly what taking `put_state` is meant to prevent.
                //
                // Expiry belongs to `check_cert` alone, which compares `e`
                // against the put's own write state (`gun/sea/index.js:99`).
                // One decision, deterministic, identical on every peer.
                let payload = crate::sea::verify_sync_raw(cert_env.m.get(), cert_env.s, key)
                    .map_err(|_| "certificate did not verify under the graph owner")?;

                let cert =
                    crate::sea::parse_certificate(&payload).map_err(|_| "malformed certificate")?;

                let put_state = timestamp.as_f64().unwrap_or(0.0);
                crate::sea::check_cert(
                    &cert,
                    putter,
                    crate::sea::path_of(node_id),
                    child_key,
                    put_state,
                )
                .map_err(|_| "certificate check failed")?;
            }

            // NEW FORMAT: {m: message, s: signature}
            //
            // ⛔ REFUSED IN SIGNED SPACE — this was the FIFTH authentication
            // bypass (`docs/gun-parity-divergences.md` §8.17) and the refusal is
            // the fix, because the defect is unfixable any other way.
            //
            // The `{m,s}` signature covers `m` — THE PAYLOAD ALONE. Soul, child
            // key and `>` state live in the put frame and are OUTSIDE the signed
            // bytes, so an owner-signed blob that an attacker has SEEN can be
            // re-planted at a different child key, in a different soul under the
            // same owner, with an attacker-chosen state. A state of `9e15` wins
            // last-write-wins permanently (`lww::resolve_values` -> `Replace` on
            // `Greater`). Measured accepted before this fix; see
            // `tests/adversarial_shard_probe.rs`, cases `c1b`, `c10`, `c13`.
            //
            // ⚠️ WHY REFUSAL AND NOT "VERIFY THE CHAIN" — because there is
            // nothing to verify. A signature that does not commit to the
            // location cannot be made to commit to it; you cannot bind an
            // unbound signature after the fact. The old-format `{: ,~}` path
            // below DOES bind `{#,.,:,>}`, and that is the only shape on this
            // stack whose signature covers where the value is going.
            //
            // ⚠️ AND WHY REFUSAL IS NOT A GUN COMPATIBILITY BREAK, measured
            // against a live Gun v0.2020.1241 peer: Gun's own new-format path
            // (`SEA.opt.pack` -> guard at `sea/index.js:223` -> `fall_verify`)
            // also binds the payload only, so Gun is not stricter here. For
            // BEAM's actual blob shape — `m` = JSON text of an OBJECT — Gun
            // REJECTS outright anyway, because `fall_verify` hashes
            // `TextEncoder().encode(S.parse(m))` and an object coerces to
            // `"[object Object]"`. So BEAM refusing these loses no Gun interop
            // it actually had; it closes a hole the reference shares.
            // Full measured record: the calibrated probe matrix in
            // docs/gun-parity-divergences.md §8.17.
            //
            // ⚠️ THE REAL FIX IS UPSTREAM: `sign_value` must sign the LOCATION
            // too (old-format shape, as `cert_put` already does). That is a
            // protocol change across 4 production call sites and is NOT done
            // here — this refusal stops the acceptance in the meantime.
            // ⚠️ AMBIGUOUS ENVELOPES ARE REFUSED AT INGEST, not resolved later.
            //
            // A frame carrying BOTH `m` and `:` was ACCEPTED by the arm order
            // below: `m` without `s` is not the new-format shape, so the frame
            // fell through to the old-format arm, which verified `~` over the
            // preimage built from `:` and returned Ok. The reader
            // (`sea::unwrap_envelope`) preferred `m` — so the gate authenticated
            // one value and the reader delivered the other. MEASURED as a
            // splice: a genuine owner-signed envelope with an attacker payload
            // added under `m` passed this boundary and unwrapped to the
            // attacker's value.
            //
            // Refusing the ambiguity here means a reader bug cannot become a
            // data loss even if one is introduced later: the frame never enters
            // the store. Defence in depth, and the two surfaces now agree by
            // construction that exactly one field is the payload.
            if signature_obj.contains_key("m") && signature_obj.contains_key(":") {
                return Err(
                    "ambiguous envelope: signed-space value carries both `m` and `:`, \
                     so the signature's subject is undefined",
                );
            }

            if signature_obj.contains_key("m") && signature_obj.contains_key("s") {
                // Verify first, so a caller sending garbage gets the more
                // specific error and existing tests that probe signature
                // validity keep their meaning.
                if let Err(e) = crate::sea::verify_sync(&json, verify_key) {
                    error!("invalid new-format sig for {}: {:?}", node_id, e);
                    return Err("could not verify new-format signature");
                }
                return Err(
                    "new-format {m,s} signature does not bind soul/key/state and is \
                     refused in signed space (see gun-parity-divergences §8.17); \
                     use the {':', '~'} envelope, whose signature covers {#,.,:,>}",
                );
            }

            // OLD FORMAT: {: signed_data, ~: signature}
            //
            // ⚠️ THIS WAS A `continue`, AND IT WAS THE THIRD HALF OF THE SAME
            // AUTHENTICATION BYPASS. "It's not a signed envelope, just relay
            // data" is true in PUBLIC space and false here: everything in this
            // loop is a signed-space child that `>` claims was written.
            //
            // The shape it let through is narrow and survives every guard
            // above it: a child value that IS a string (so `as_str` passes),
            // DOES parse as JSON (so `from_str` passes), IS an object (so
            // `as_object` passes), but carries neither `{m,s}` nor `{: ,~}`.
            // Terse example, verified ACCEPTED before this fix:
            //
            //   {"put":{"~<owner>":{"_":{"#":"~<owner>",">":{"k":1000}},
            //                       "k":"{\"pwned\":true}"}}}
            //
            // Gun rejects it: `SEA.pack` finds no `~` in the parsed metadata
            // and hands the raw put to `SEA.verify`, which hashes `json.m`
            // (undefined) and throws, surfacing as `no("Unverified data.")` at
            // `sea/index.js:176`. ⚠️ DERIVED BY READING two layers of v0.2020.
            // 1239 — Gun was NOT executed for this shape. The BEAM side WAS
            // measured.
            //
            // Found by a recon shard that read the guards around this branch
            // and noticed the enumerated fail-closed list (plain string, link,
            // number, key!="pub", unparseable, not-an-object) omitted the
            // string-encoded-object shape. That is the durable lesson: a
            // fail-closed block lists what was MEASURED, and a class is never
            // exhausted by an enumeration of its members.
            if !signature_obj.contains_key(":") && !signature_obj.contains_key("~") {
                return Err(
                    "signed-space value parsed as an object with no envelope fields \
                     (neither {m,s} nor {: ,~})",
                );
            }

            let signed_data = signature_obj
                .get(":")
                .ok_or("no signed data (:) in signature json")?;

            // ⚠️ F1: `>` MUST be rendered by the SAME rule the writer used.
            //
            // `timestamp` is a `&serde_json::Value` carrying the frame's own
            // spelling, and hashing it verbatim reproduced whatever arrived.
            // That was faithful and still wrong in one direction: BEAM's writer
            // signed `1764331200000.0` (serde's f64 render) while gun -- and
            // every gun peer -- signs `1764331200000` (JS's). A real gun peer
            // therefore refused every integral-state BEAM write, and BEAM's own
            // gate agreed with BEAM's writer, so the disagreement was invisible
            // from inside.
            //
            // Both sides now go through `sea::located_preimage`, which renders
            // `>` in gun's ECMA-262 form. That means a frame spelled either
            // `1764331200000.0` or `1764331200000` verifies against the same
            // signature -- they are the same f64 -- while a DIFFERENT number
            // still fails, because the digest still covers the value.
            //
            // NOTE this is NOT the `unwrap_or(0.0)` hazard documented further
            // up for `put_state`/cert expiry: there, a missing timestamp
            // silently meant "expiry never fires". Here a frame without `>` in
            // `_` already returned `Err("missing \`_\`/\`>\` node metadata in
            // non-public space")` above, so reaching this line with a
            // non-numeric `>` means the frame is malformed. Fail closed and
            // name it; never substitute 0.0.
            let state = timestamp
                .as_f64()
                .ok_or("non-numeric `>` state in signed space")?;
            let preimage = crate::sea::located_preimage(node_id, child_key, signed_data, state);

            let signature = signature_obj
                .get("~")
                .ok_or("no signature (~) in signature json")?;
            let signature = signature
                .as_str()
                .ok_or("signature (~) in signature json was not a string")?;
            // Signature is base64 STANDARD encoded (decoded in verification block below)

            // Parse public key from x.y base64url coordinates
            let mut split = verify_key.split(".");
            let x_b64 = split
                .next()
                .ok_or("invalid key string: must be in format x.y")?;
            let y_b64 = split
                .next()
                .ok_or("invalid key string: must be in format x.y")?;

            let x = BASE64_URL_SAFE_NO_PAD
                .decode(x_b64)
                .or(Err("invalid public key: x coordinate not valid base64"))?;
            let y = BASE64_URL_SAFE_NO_PAD
                .decode(y_b64)
                .or(Err("invalid public key: y coordinate not valid base64"))?;

            // Reconstruct uncompressed public key (0x04 || x || y) for p256
            let mut pub_bytes: Vec<u8> = Vec::with_capacity(65);
            pub_bytes.push(0x04);
            pub_bytes.extend_from_slice(&x);
            pub_bytes.extend_from_slice(&y);

            let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes)
                .map_err(|_| "invalid public key: failed to parse P-256 key")?;

            // Decode signature (raw bytes, 64 bytes for P-256 = r || s)
            let sig_bytes = BASE64_STANDARD
                .decode(signature)
                .or(Err("signature was not valid base64"))?;
            if sig_bytes.len() != 64 {
                return Err("invalid signature length for P-256");
            }
            let signature = Signature::from_slice(&sig_bytes)
                .map_err(|_| "invalid signature: failed to parse")?;

            // Verify — p256 Verifier does internal SHA-256 hashing (ES256 semantics)
            // Gun.js double-hashes: SHA256(SHA256(message)) via WebCrypto ECDSA
            // sign({hash: 'SHA-256'}, key, SHA256(message)) hashes the hash again.
            // We replicate this by pre-hashing, then passing the hash to p256's
            // verify() which hashes it internally — producing SHA256(SHA256(message)).
            use sha2::{Digest, Sha256};
            let hash = Sha256::digest(preimage.as_bytes());
            match verifying_key.verify(&hash, &signature) {
                Ok(_) => continue,
                Err(_) => {
                    error!("could not verify signature of {}", preimage);
                    return Err("could not verify signature");
                }
            }
        }
        Ok(())
    }

    /// ECMAScript `String(f64)` — the exact number formatting gun's
    /// `SEA.work` hashes.
    ///
    /// Rust's `f64::to_string` and JS's `String(n)` agree for ordinary
    /// magnitudes but DIVERGE at the extremes: `1e21` renders as
    /// `"1000000000000000000000"` in Rust and `"1e+21"` in JS; `1e-7` as
    /// `"0.0000001"` vs `"1e-7"`. Using `to_string` here would compute a
    /// different digest than the sender for those values and FALSE-REJECT
    /// legitimate gun traffic — strictly worse than the hole being closed.
    ///
    /// This implements ECMA-262 §7.1.12.1 (the Number::toString algorithm)
    /// over Rust's shortest-round-trip `{:e}` digits. Verified against node
    /// 22.22.2 for 18 boundary values including `1e21`, `5e-324`, `-0`,
    /// `1e-7`, `1e-6`, `1e20`, and `f64::MAX`; see
    /// `js_number_string_matches_ecmascript`.
    pub(crate) fn js_number_string(x: f64) -> String {
        if x.is_nan() {
            return "NaN".to_string();
        }
        if x.is_infinite() {
            return if x > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
        }
        // ECMA: both +0 and -0 stringify to "0".
        if x == 0.0 {
            return "0".to_string();
        }
        let neg = x < 0.0;
        let a = x.abs();
        // Shortest round-trip significand + decimal exponent.
        let sci = format!("{:e}", a);
        let (mant, exp) = match sci.split_once('e') {
            Some(v) => v,
            None => return x.to_string(), // unreachable; `{:e}` always emits `e`
        };
        let exp: i32 = match exp.parse() {
            Ok(v) => v,
            Err(_) => return x.to_string(),
        };
        let digits: String = mant.chars().filter(|c| *c != '.').collect();
        if digits.is_empty() {
            return x.to_string();
        }
        let k = digits.len() as i32;
        let n = exp + 1;
        let body = if k <= n && n <= 21 {
            // Integer with trailing zeros: 42 -> "42", 1e20 -> "1" + 20 zeros.
            format!("{}{}", digits, "0".repeat((n - k) as usize))
        } else if 0 < n && n <= 21 {
            // Decimal point inside the digits: 1.5, 123.456.
            format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
        } else if -6 < n && n <= 0 {
            // Leading "0." plus zeros: 0.1, 0.000001.
            format!("0.{}{}", "0".repeat((-n) as usize), digits)
        } else {
            // Exponential form, e.g. 1e+21, 1e-7, 1.2345e+300.
            let e = n - 1;
            let sign = if e >= 0 { '+' } else { '-' };
            if k == 1 {
                format!("{}e{}{}", digits, sign, e.abs())
            } else {
                format!("{}.{}e{}{}", &digits[..1], &digits[1..], sign, e.abs())
            }
        };
        if neg { format!("-{}", body) } else { body }
    }

    /// The byte string gun's `SEA.work` feeds to SHA-256 for a given value.
    ///
    /// Measured against gun v0.2020.1241 rather than read: strings hash their
    /// RAW content (no surrounding quotes), numbers/booleans/null hash their
    /// `String()` form, and objects/arrays hash their `JSON.stringify` form.
    fn content_hash_input(value: &Value) -> String {
        match value {
            // A string's preimage is its raw content, NOT the JSON-quoted form.
            // Measured: `"hello-content"` on the wire hashes as
            // `sha256("hello-content")`, while `sha256("\"hello-content\"")`
            // is REFUSED by gun's `check.hash`.
            Value::Text(t) => t.clone(),
            Value::Number(n) => Self::js_number_string(*n),
            Value::Bit(b) => b.to_string(),
            Value::Null => "null".to_string(),
            // A soul relation is a JSON object on the wire: {"#":soul}.
            Value::Link(soul) => json!({ "#": soul }).to_string(),
        }
    }

    /// Verify one content-addressed child against the hash carried by its key.
    ///
    /// Gun's `check.hash` (`sea/index.js:60-69`) computes `SEA.work(val)` —
    /// SHA-256, base64 — and compares it to the LAST `#`-delimited segment of
    /// the key. It ALSO accepts the same digest in hex, converting the key's
    /// suffix to bytes and then base64 before comparing (`hexToBase64`).
    /// Both branches are measured: a base64 suffix and a hex suffix are each
    /// ACCEPTED when they encode the value's digest, and a wrong digest in
    /// either is REJECTED with `"Data hash not same as hash!"`.
    ///
    /// This is an INTEGRITY check, not an authorisation check: any peer can
    /// compute a digest of arbitrary content. It therefore does NOT consult
    /// `allow_public_space`; the two gates are orthogonal and both apply.
    fn verify_content_hash(
        node_id: &str,
        child_key: &str,
        value: &Value,
    ) -> Result<(), &'static str> {
        use sha2::{Digest, Sha256};

        // `key.split('#').slice(-1)[0]` — the segment after the LAST `#`.
        let claimed = match child_key.rsplit('#').next() {
            Some(v) => v,
            None => return Err("content-addressed key carries no hash"),
        };
        if claimed.is_empty() {
            return Err("content-addressed key carries an empty hash");
        }

        let input = Self::content_hash_input(value);
        let digest = Sha256::digest(input.as_bytes());
        let b64 = BASE64_STANDARD.encode(digest);

        if claimed == b64 {
            return Ok(());
        }
        // Gun's hex fallback: interpret the claimed suffix as hex, then
        // re-encode those bytes as base64 and compare to the computed digest.
        if let Some(decoded) = Self::decode_hex(claimed) {
            if decoded.len() == digest.len() && BASE64_STANDARD.encode(&decoded) == b64 {
                return Ok(());
            }
        }

        debug!(
            "content hash mismatch on soul {} child {} (claimed {}, computed {})",
            node_id, child_key, claimed, b64
        );
        Err("Data hash not same as hash!")
    }

    /// Minimal strict hex decoder — gun's `hexToBase64` equivalent.
    ///
    /// Strict rather than lenient: an odd length or any non-hex character
    /// returns `None` so the caller falls through to the base64 comparison
    /// instead of silently decoding a truncated digest.
    fn decode_hex(s: &str) -> Option<Vec<u8>> {
        if s.is_empty() || !s.len().is_multiple_of(2) {
            return None;
        }
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let nibble = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        for pair in bytes.chunks(2) {
            let hi = nibble(pair[0])?;
            let lo = nibble(pair[1])?;
            out.push((hi << 4) | lo);
        }
        Some(out)
    }

    fn from_put_obj(
        json: &JsonValue,
        json_str: &str,
        msg_id: String,
        from: Addr,
        allow_public_space: bool,
    ) -> Result<Self, &'static str> {
        let obj = json
            .get("put")
            .unwrap()
            .as_object()
            .ok_or("invalid message: msg.put was not an object")?;
        let in_response_to = match json.get("@") {
            Some(in_response_to) => match in_response_to.as_str() {
                Some(in_response_to) => Some(in_response_to.to_string()),
                _ => {
                    return Err("message @ field was not a string");
                }
            },
            _ => None,
        };
        let checksum = match json.get("##") {
            Some(checksum) => checksum.as_i64().map(|checksum| checksum as i32),
            _ => None,
        };
        let peer_hop_list: Option<FxHashSet<String>> = match json.get("><") {
            Some(hops) => match hops.as_str() {
                Some(s) => {
                    let set: FxHashSet<String> = s
                        .split(",")
                        .map(|x| x.to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                    if set.is_empty() { None } else { Some(set) }
                }
                _ => None,
            },
            _ => None,
        };
        let mut updated_nodes = BTreeMap::<String, Children>::new();
        for (node_id, node_data) in obj.iter() {
            let node_data = node_data
                .as_object()
                .ok_or("put node data was not an object")?;

            // Gun.js treats the `_` metadata as optional — some relay
            // messages omit it entirely. Use an empty map as fallback
            // so children without timestamp entries default to 0.0.
            let empty_map = serde_json::Map::new();
            let updated_at_times = node_data
                .get("_")
                .and_then(|m| m.get(">"))
                .and_then(|t| t.as_object())
                .unwrap_or(&empty_map);

            // ─── SIGNED-SPACE GATE ──────────────────────────────────────
            //
            // Which regime this soul falls under is decided by [`soul_space`],
            // a faithful port of gun's `SEA.opt.pub` and its dispatch order.
            //
            // ⚠️ THIS WAS `first_letter == '~'` AND THAT WAS AN
            // AUTHENTICATION BYPASS. Gun's test is ANY `~` in the soul, not
            // the first character: it splits on `~` and takes segment [1].
            // So `abc~<victimpub>` is signed space to every gun peer, while
            // BEAM classified it as public space and never verified a byte of
            // it. Under the production default `allow_public_space: true`
            // (src/node.rs:129) an unsigned put there was ACCEPTED — an
            // attacker could mint `abc~<victimpub>` and write data a gun peer
            // refuses. Measured both directions; see
            // `tests/sea_cross_impl_parity.rs::soul_prefix_*`.
            //
            // BLAST RADIUS, and it is bounded by construction: this path
            // validates INCOMING WIRE MESSAGES (`Message::try_from` ->
            // `from_put_obj`, reached from every transport adapter). It does
            // NOT re-verify data already on disk on read. So the change
            // affects what new puts are accepted, not what already exists.
            let mut is_public_space = true;
            match soul_space(node_id) {
                // Gun routes these to `check.alias` / `check.pubs`, which
                // VALIDATE a self-link rather than requiring a signature.
                // That gate is TASK 2 (documented divergence, not this
                // commit); for now they behave as before.
                SoulSpace::AliasRegistry | SoulSpace::PublicKeyList => {
                    if let Err(e) = Self::verify_sig(node_id, node_data) {
                        error!("invalid sig: {} for msg {}", e, json_str);
                        return Err(e);
                    }
                    is_public_space = false;
                }
                SoulSpace::Signed(_pk) => {
                    if let Err(e) = Self::verify_sig(node_id, node_data) {
                        error!("invalid sig: {} for msg {}", e, json_str);
                        return Err(e);
                    }
                    is_public_space = false;
                    debug!("valid sig");
                }
                // Content-addressed souls carry no signature — they are
                // UNSIGNED public space that happens to be hash-gated. Leave
                // `is_public_space` true so `allow_public_space` applies to
                // them exactly as it does to any other public write.
                SoulSpace::Public | SoulSpace::ContentAddressed => {}
            }

            let mut children = Children::default();
            for (child_key, child_val) in node_data.iter() {
                if child_key == "_" {
                    continue;
                }
                // Default to 0.0 when timestamp is missing — Gun.js
                // tolerates absent `>` entries for relay messages.
                let updated_at = updated_at_times
                    .get(child_key)
                    .and_then(|t| t.as_f64())
                    .unwrap_or(0.0);
                let value = match Value::from_json_ref(child_val) {
                    Ok(v) => v,
                    Err(e) => {
                        // Skip values we can't convert rather than rejecting
                        // the entire Put — Gun.js is lenient with relay data.
                        debug!("skipping unconvertible value for key {}: {}", child_key, e);
                        continue;
                    }
                };

                // ── CONTENT-ADDRESSED CHILDREN: TWO ORTHOGONAL GATES ──
                //
                // A soul containing `#` is gun's fifth dispatch branch
                // (`check.hash`, `sea/index.js:60-69`). It is gated on two
                // independent axes and BOTH apply:
                //
                //  1. INTEGRITY — the value's SHA-256 must equal the hash
                //     carried by the child key. This is NOT authorisation:
                //     any peer can hash arbitrary content, so passing it
                //     proves only that the bytes are what the key claims.
                //  2. AUTHORISATION — a content-addressed soul is unsigned
                //     public space, so `allow_public_space` governs it too.
                //
                // ⚠️ THE PREVIOUS CODE SKIPPED BOTH, justified by a comment
                // claiming "Gun.js relays these without verification at the
                // transport layer". MEASURED FALSE against v0.2020.1241: a
                // wrong hash is refused `"Data hash not same as hash!"`, and a
                // key carrying NO hash at all is refused the same way. That
                // same comment's parenthetical records that an earlier
                // attempt was abandoned over a base64-vs-hex mismatch rather
                // than fixed — this closes it properly, accepting both forms.
                //
                // Skipping the authorisation half was worse: it let an
                // unsigned write land in a node configured to refuse ALL
                // public-space writes, provided the writer computed any
                // well-formed hash. See `c6` in
                // `tests/adversarial_shard_probe.rs`, red until this landed.
                if matches!(soul_space(node_id), SoulSpace::ContentAddressed) {
                    Self::verify_content_hash(node_id, child_key, &value)?;
                }

                if is_public_space && !allow_public_space {
                    return Err("public space writes not allowed (allow_public_space == false)");
                }

                children.insert(child_key.to_string(), NodeData { updated_at, value });
            }
            updated_nodes.insert(node_id.to_string(), children);
        }
        let put = Put {
            id: msg_id,
            from,
            recipients: None,
            in_response_to,
            updated_nodes: Arc::new(updated_nodes),
            checksum,
            peer_hop_list,
            raw: OnceLock::new(),
        };
        Ok(Message::Put(put))
    }

    fn from_get_obj(json: &JsonValue, msg_id: String, from: Addr) -> Result<Self, &'static str> {
        /* TODO: other types of child_key selectors than equality.

        node.get({'.': {'<': cursor, '-': true}, '%': 20 * 1000}).once().map().on((value, key) => { ...

        '*' wildcard selector

         */

        let get = json.get("get").unwrap();
        let node_id = match get["#"].as_str() {
            Some(str) => str,
            _ => {
                return Err("no node id (#) found in get message");
            }
        };
        let checksum = match json.get("##") {
            Some(checksum) => checksum.as_i64().map(|checksum| checksum as i32),
            _ => None,
        };
        let child_key = match get.get(".") {
            Some(child_key) => match child_key.as_str() {
                Some(child_key) => Some(child_key.to_string()),
                _ => return Err("get child_key . was not a string"),
            },
            _ => None,
        };
        debug!("get node_id {}", node_id);
        let msg_id = msg_id.replace("\"", "");
        let get = Get {
            id: msg_id,
            from,
            recipients: None,
            node_id: node_id.to_string(),
            child_key,
            checksum,
        };
        Ok(Message::Get(get))
    }

    pub fn from_json_obj(
        json: &JsonValue,
        json_str: &str,
        from: Addr,
        allow_public_space: bool,
    ) -> Result<Self, &'static str> {
        let obj = match json.as_object() {
            Some(obj) => obj,
            _ => {
                return Err("not a json object");
            }
        };
        // Gun.js accepts any string as a message ID and generates one if
        // missing via String.random(9). BEAM follows the same convention for
        // wire compatibility. Enable `strict-msg-id` feature for validation.
        let msg_id = match obj.get("#").and_then(|v| v.as_str()) {
            Some(str) if !str.is_empty() => str.to_string(),
            _ => crate::utils::random_string(9),
        };
        #[cfg(feature = "strict-msg-id")]
        {
            if msg_id.len() > 32 {
                return Err("msg id too long (> 32)");
            }
            if !msg_id.chars().all(char::is_alphanumeric) {
                return Err("msg_id must be alphanumeric");
            }
        }
        if obj.contains_key("put") {
            Self::from_put_obj(json, json_str, msg_id, from, allow_public_space)
        } else if obj.contains_key("get") {
            Self::from_get_obj(json, msg_id, from)
        } else if let Some(dam) = obj.get("dam").and_then(|d| d.as_str()) {
            if dam == "rtc" {
                let to = obj
                    .get("to")
                    .and_then(|t| t.as_str().map(|s| s.to_string()));
                let offer = obj
                    .get("offer")
                    .and_then(|o| o.as_str().map(|s| s.to_string()));
                let answer = obj
                    .get("answer")
                    .and_then(|a| a.as_str().map(|s| s.to_string()));
                let candidate = obj
                    .get("candidate")
                    .and_then(|c| c.as_str().map(|s| s.to_string()));
                let local_addr = obj
                    .get("local_addr")
                    .and_then(|l| l.as_str().map(|s| s.to_string()));
                Ok(Message::RtcSignal(RtcSignal {
                    id: msg_id,
                    from,
                    to,
                    offer,
                    answer,
                    candidate,
                    local_addr,
                }))
            } else {
                // dam: "?" (Gun.js PID exchange) or dam: "hi" (legacy).
                // For dam: "?": extract `pid` field. The `@` field (if present)
                // means this is an ack response — no reply needed.
                // If `@` is absent, store the incoming `#` as the ack target
                // so the Router can respond with dam: "?" + our pid + "@".
                // For dam: "hi": use `#` as peer_id (backwards compat).
                let dam_type = dam;
                let (peer_id, is_ack) = if dam_type == "?" {
                    let pid = obj
                        .get("pid")
                        .and_then(|p| p.as_str())
                        .unwrap_or("")
                        .to_string();
                    if let Some(ack) = obj.get("@").and_then(|a| a.as_str()) {
                        // This IS an ack response — @ field present, don't reply
                        (pid, Some(ack.to_string()))
                    } else {
                        // Initial contact — no @ field. Router should respond.
                        (pid, None)
                    }
                } else {
                    (msg_id.clone(), None)
                };
                Ok(Message::Hi {
                    from,
                    peer_id,
                    is_ack,
                    msg_id,
                })
            }
        } else {
            Err("Unrecognized message")
        }
    }

    /// Parse a JSON string into `serde_json::Value` using the fastest
    /// available parser for the target platform.
    ///
    /// On x86_64 native: uses `simd-json` (SSE4.2/AVX2 SIMD instructions)
    /// for ~2-4x faster parsing. On WASM/ARM: falls back to `serde_json`.
    ///
    /// simd-json requires mutable access to the input buffer (it modifies
    /// the string in-place for SIMD alignment), so we make one owned copy.
    /// This allocation is negligible compared to the JSON tree that gets
    /// built regardless.
    #[cfg(target_arch = "x86_64")]
    fn parse_json(s: &str) -> Result<JsonValue, &'static str> {
        // simd-json requires mutable bytes (modifies buffer in-place for
        // SIMD alignment). Use from_slice with a mutable byte buffer.
        let mut bytes = s.as_bytes().to_vec();
        simd_json::from_slice(&mut bytes).map_err(|_| "Failed to parse message as JSON")
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn parse_json(s: &str) -> Result<JsonValue, &'static str> {
        serde_json::from_str(s).map_err(|_| "Failed to parse message as JSON")
    }

    pub fn try_from(s: &str, from: Addr, allow_public_space: bool) -> Result<Vec<Self>, &str> {
        let json: JsonValue = Self::parse_json(s)?;

        if let Some(arr) = json.as_array() {
            let mut vec = Vec::<Self>::new();
            for msg in arr {
                // Serialize individual array elements for error logging.
                // This is cheaper than cloning the entire input string for
                // every message — only allocated when the array has >1 msg.
                let msg_str = serde_json::to_string(msg).unwrap_or_default();
                vec.push(Self::from_json_obj(
                    msg,
                    &msg_str,
                    from.clone(),
                    allow_public_space,
                )?);
            }
            Ok(vec)
        } else {
            Self::from_json_obj(&json, s, from, allow_public_space).map(|msg| vec![msg])
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::actor::Addr;
    use crate::message::Message;

    #[test]
    fn public_space_write_allowed() {
        Message::try_from(r##"
        [
          {
            "put": {
              "something": {
                "_": {
                  "#": "something",
                  ">": {
                    "else": 1653465227430
                  }
                },
                "else": "{\"sig\":\"aSEA{\\\"m\\\":{\\\"text\\\":\\\"test post\\\",\\\"time\\\":\\\"2022-05-25T07:53:47.424Z\\\",\\\"type\\\":\\\"post\\\",\\\"author\\\":{\\\"keyID\\\":\\\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\\\"}},\\\"s\\\":\\\"WttDQegXyXILtB1nhNq7Jn69MZ0JD/b1LQrIybQ9UuHn86KvKXg9Lg7+ESmeqSQNaQy7KYvfBEEKbd/ClagQOQ==\\\"}\",\"pubKey\":\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\"}"
              }
            },
            "#": "yvd2vk4338i"
          }
        ]
        "##, Addr::noop(), true).unwrap();
    }

    #[test]
    fn public_space_write_disallowed() {
        let res = Message::try_from(
            r##"
        [
          {
            "put": {
              "something": {
                "_": {
                  "#": "something",
                  ">": {
                    "else": 1653465227430
                  }
                },
                "else": "{\"sig\":\"aSEA{\\\"m\\\":{\\\"text\\\":\\\"test post\\\",\\\"time\\\":\\\"2022-05-25T07:53:47.424Z\\\",\\\"type\\\":\\\"post\\\",\\\"author\\\":{\\\"keyID\\\":\\\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\\\"}},\\\"s\\\":\\\"WttDQegXyXILtB1nhNq7Jn69MZ0JD/b1LQrIybQ9UuHn86KvKXg9Lg7+ESmeqSQNaQy7KYvfBEEKbd/ClagQOQ==\\\"}\",\"pubKey\":\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\"}"
              }
            },
            "#": "yvd2vk4338i"
          }
        ]
        "##,
            Addr::noop(),
            false,
        );
        assert!(res.is_err());
    }

    /// A content-addressed child whose key carries the value's REAL hash is
    /// accepted.
    ///
    /// ⚠️ The `allow_public_space` argument is `true` HERE ON PURPOSE. A `#`
    /// soul is UNSIGNED public space, so that flag governs it — this test
    /// exercises the INTEGRITY gate (does the hash match?), not the
    /// authorisation gate. It previously passed `false`, which only worked
    /// because the old code skipped the public-space check for `#` souls
    /// entirely (the c6 bypass). Asserting the hash property at `true` keeps
    /// the test's actual intent and stops it silently depending on a hole.
    #[test]
    fn valid_content_addressed_data() {
        Message::try_from(r##"
        [
          {
            "put": {
              "#": {
                "_": {
                  "#": "#",
                  ">": {
                    "rkHfUdMssQ8Ln9LtiuPTb/ntNxR6HZiVdVsn9DdnKZs=": 1653465227430
                  }
                },
                "rkHfUdMssQ8Ln9LtiuPTb/ntNxR6HZiVdVsn9DdnKZs=": "{\"sig\":\"aSEA{\\\"m\\\":{\\\"text\\\":\\\"test post\\\",\\\"time\\\":\\\"2022-05-25T07:53:47.424Z\\\",\\\"type\\\":\\\"post\\\",\\\"author\\\":{\\\"keyID\\\":\\\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\\\"}},\\\"s\\\":\\\"WttDQegXyXILtB1nhNq7Jn69MZ0JD/b1LQrIybQ9UuHn86KvKXg9Lg7+ESmeqSQNaQy7KYvfBEEKbd/ClagQOQ==\\\"}\",\"pubKey\":\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\"}"
              }
            },
            "#": "yvd2vk4338i"
          }
        ]
        "##, Addr::noop(), true).unwrap();
    }

    #[test]
    fn invalid_content_addressed_data() {
        let res = Message::try_from(
            r##"
        [
          {
            "put": {
              "#": {
                "_": {
                  "#": "#",
                  ">": {
                    "rkHfUdMssQ8Ln9LtiuPTb/ntNxR6HZiVdVsn9DdnKZs=": 1653465227430
                  }
                },
                "rkHfUdMssQ8Ln9LtiuPTb/ntNxR6HZiVdVsn9DdnKZs=": "{\"sig\":\"aSEA{\\\"m\\\":{\\\"text\\\":\\\"invalid test post\\\",\\\"time\\\":\\\"2022-05-25T07:53:47.424Z\\\",\\\"type\\\":\\\"post\\\",\\\"author\\\":{\\\"keyID\\\":\\\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\\\"}},\\\"s\\\":\\\"WttDQegXyXILtB1nhNq7Jn69MZ0JD/b1LQrIybQ9UuHn86KvKXg9Lg7+ESmeqSQNaQy7KYvfBEEKbd/ClagQOQ==\\\"}\",\"pubKey\":\"U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM.UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U\"}"
              }
            },
            "#": "yvd2vk4338i"
          }
        ]
        "##,
            Addr::noop(),
            false,
        );
        // ⚠️ THIS TEST'S EXPECTATION WAS BACKWARDS, AND ITS JUSTIFICATION WAS
        // MEASURED FALSE. It used to assert `is_ok()` with the comment
        // "Content-hash verification now happens at the storage layer ...
        // (matching Gun.js behavior)". Executed against gun v0.2020.1241 it
        // does NOT match: `check.hash` (`sea/index.js:60-69`) hashes the
        // value and refuses a mismatched key with `"Data hash not same as
        // hash!"`. The fixture below says "invalid test post" while its key
        // is the hash of "test post", so gun rejects it and so does BEAM now.
        // The test's own NAME ("invalid") was right; only its assertion was
        // wrong. Re-aimed at the property that actually holds.
        assert!(res.is_err(), "a non-matching content hash must be refused");
    }

    #[test]
    fn valid_user_signed_data() {
        Message::try_from(r##"
        {
          "put": {
            "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8": {
              "_": {
                "#": "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8",
                ">": {
                  "profile": 1653463165115
                }
              },
              "profile": "{\":\":{\"#\":\"~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile\"},\"~\":\"JW+tFHHVBaY+zm/uzUoGVlogvXXQIA3vFNT0f0uX6tnnPGrRevDWzEmnVYy+ChxS6AJi5THiPyOc2HorIIM5wg==\"}"
            },
            "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile": {
              "_": {
                ">": {
                  "name": 1653463165115
                },
                "#": "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile"
              },
              "name": "{\":\":\"Arja Koriseva\",\"~\":\"KCq2D/T0mMenizxiVMso8FO5JIv9ZJLA0Q67DFa9qssPSKCmmieC1Nl5+nRpOX29C6A2/kLaJgphN/X7kUQjww==\"}"
            }
          },
          "#": "issWkzotF"
        }
        "##, Addr::noop(), false).unwrap();
    }

    #[test]
    fn invalid_user_signed_data() {
        let res = Message::try_from(
            r##"
        {
          "put": {
            "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8": {
              "_": {
                "#": "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8",
                ">": {
                  "profile": 1653463165115
                }
              },
              "profile": "{\":\":{\"#\":\"~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile\"},\"~\":\"JW+tFHHVBaY+zm/uzUoGVlogvXXQIA3vFNT0f0uX6tnnPGrRevDWzEmnVYy+ChxS6AJi5THiPyOc2HorIIM5wg==\"}"
            },
            "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile": {
              "_": {
                ">": {
                  "name": 1653463165115
                },
                "#": "~BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8/profile"
              },
              "name": "{\":\":\"Fake Arja Koriseva\",\"~\":\"KCq2D/T0mMenizxiVMso8FO5JIv9ZJLA0Q67DFa9qssPSKCmmieC1Nl5+nRpOX29C6A2/kLaJgphN/X7kUQjww==\"}"
            }
          },
          "#": "issWkzotF"
        }
        "##,
            Addr::noop(),
            false,
        );
        assert!(res.is_err());
    }

    #[test]
    fn alias_registry_accepted_unsigned() {
        // ~@alias is the public alias registry — unsigned lookup data.
        // verify_sig should skip validation and return Ok immediately.
        let res = Message::try_from(
            r##"
        {
          "put": {
            "~@alice": {
              "_": {
                "#": "~@alice",
                ">": {
                  "pub": 1716460800000
                }
              },
              "pub": "{\"pub\":\"BjxYTmcODm__M52FmMX_grHcafW0WiHpJUtVRCgEsZY._QiIs4tK22hebiZjGovtp3cHo1pAfYxoRODS_jyudA8\",\"epub\":\"UtCpoyYTG7JJTitZVJhSpxXtD0eHE45iT2Zj--P_n-U.U2CjHOxXiF7Giyjr_V5Mb2VoyWnRJCyFqEuwObn3pdM\"}"
            }
          },
          "#": "aliasmsg01"
        }
        "##,
            Addr::noop(),
            false,
        );
        assert!(
            res.is_ok(),
            "~@alias registry should be accepted without sig verification"
        );
    }

    // ── Sprint 1: Serialized Message Caching ──────────────────────

    use crate::message::{Get, Put};
    use crate::types::{Children, NodeData, Value};
    use arena_btreemap::BTreeMap;

    /// Build a Put with a single soul/key/value for cache tests.
    fn make_test_put() -> Put {
        let mut children = Children::default();
        children.insert(
            "key".to_string(),
            NodeData {
                value: Value::Text("hello".to_string()),
                updated_at: 1000.0,
            },
        );
        let mut nodes = BTreeMap::default();
        nodes.insert("soul1".to_string(), children);
        Put::new(nodes, None, Addr::noop())
    }

    #[test]
    fn raw_cache_starts_empty() {
        let put = make_test_put();
        assert!(put.raw.get().is_none(), "raw cache must start as None");
    }

    #[test]
    fn raw_cache_resets_on_clone() {
        let put = make_test_put();
        // Populate cache
        let _bytes = put.get_or_serialize();
        assert!(
            put.raw.get().is_some(),
            "cache must be populated after get_or_serialize"
        );

        // Clone — cache should reset
        let cloned = put.clone();
        assert!(
            cloned.raw.get().is_none(),
            "cache must reset to None on clone"
        );
    }

    #[test]
    fn get_or_serialize_populates_cache() {
        let put = make_test_put();
        // First call serializes and populates cache
        let bytes1 = put.get_or_serialize();
        assert!(!bytes1.is_empty(), "serialized bytes must not be empty");
        assert!(
            put.raw.get().is_some(),
            "cache must be populated after first call"
        );

        // Second call returns cached bytes — same content
        let bytes2 = put.get_or_serialize();
        assert_eq!(
            bytes1.as_ref(),
            bytes2.as_ref(),
            "cached bytes must match first serialization"
        );
    }

    #[test]
    fn message_to_writer_uses_put_cache() {
        let put = make_test_put();
        let msg = Message::Put(put);

        // Serialize via Message::to_writer (populates cache via Put path)
        let mut buf1 = Vec::new();
        msg.to_writer(&mut buf1);

        // Serialize again — should use cache, same output
        let mut buf2 = Vec::new();
        msg.to_writer(&mut buf2);

        assert_eq!(
            buf1, buf2,
            "second to_writer must produce identical bytes via cache"
        );
    }

    #[test]
    fn non_put_messages_bypass_cache() {
        // Get messages don't have a cache — verify to_writer still works
        let get = Get::new("test_soul".to_string(), None, Addr::noop());
        let msg = Message::Get(get);

        let mut buf1 = Vec::new();
        msg.to_writer(&mut buf1);

        let mut buf2 = Vec::new();
        msg.to_writer(&mut buf2);

        assert_eq!(buf1, buf2, "non-Put messages must serialize identically");
    }

    #[test]
    fn cached_bytes_match_direct_serialization() {
        let put = make_test_put();
        let msg = Message::Put(put);

        // Direct serialization (populates cache)
        let mut direct_buf = Vec::new();
        msg.to_writer(&mut direct_buf);
        let direct = String::from_utf8(direct_buf).unwrap();

        // get_or_serialize should return same bytes
        if let Message::Put(ref put) = msg {
            let cached = put.get_or_serialize();
            let cached_str = String::from_utf8(cached.to_vec()).unwrap();
            assert_eq!(
                direct, cached_str,
                "cached bytes must match direct serialization"
            );
        }
    }

    // ── Sprint 3: Batched WebSocket Frames ─────────────────────────

    #[test]
    fn try_from_parses_json_array_of_messages() {
        // Verify that the receive side correctly parses a JSON array
        // of Gun.js messages — this is what a peer receives when BEAM
        // sends batched WS frames (Sprint 3 send-side optimization).
        let array_json = r##"[
          {
            "put": {
              "soul1": {
                "_": { "#": "soul1", ">": { "key": 1000.0 } },
                "key": "hello"
              }
            },
            "#": "msg001"
          },
          {
            "put": {
              "soul2": {
                "_": { "#": "soul2", ">": { "key": 2000.0 } },
                "key": "world"
              }
            },
            "#": "msg002"
          }
        ]"##;
        let messages = Message::try_from(array_json, Addr::noop(), true).unwrap();
        assert_eq!(
            messages.len(),
            2,
            "array of 2 messages must parse to 2 Messages"
        );
    }

    #[test]
    fn try_from_single_message_still_works() {
        // Single message (not array) must still parse correctly —
        // backwards compatibility with non-batched peers.
        let single_json = r##"{
          "put": {
            "soul1": {
              "_": { "#": "soul1", ">": { "key": 1000.0 } },
              "key": "hello"
            }
          },
          "#": "msg001"
        }"##;
        let messages = Message::try_from(single_json, Addr::noop(), true).unwrap();
        assert_eq!(messages.len(), 1, "single message must parse to 1 Message");
    }

    #[test]
    fn batched_frame_roundtrip() {
        // End-to-end: serialize 2 Puts, pack as array, parse back.
        let put1 = make_test_put();
        let put2 = {
            let mut children = Children::default();
            children.insert(
                "key2".to_string(),
                NodeData {
                    value: Value::Text("world".to_string()),
                    updated_at: 2000.0,
                },
            );
            let mut nodes = BTreeMap::default();
            nodes.insert("soul2".to_string(), children);
            Put::new(nodes, None, Addr::noop())
        };

        // Serialize each put and pack as JSON array
        let mut buf1 = Vec::new();
        put1.to_writer(&mut buf1);
        let mut buf2 = Vec::new();
        put2.to_writer(&mut buf2);

        let mut array_frame = Vec::new();
        array_frame.push(b'[');
        array_frame.extend_from_slice(&buf1);
        array_frame.push(b',');
        array_frame.extend_from_slice(&buf2);
        array_frame.push(b']');

        let array_str = String::from_utf8(array_frame).unwrap();

        // Parse back — should get 2 messages
        let messages = Message::try_from(&array_str, Addr::noop(), true).unwrap();
        assert_eq!(
            messages.len(),
            2,
            "batched frame must roundtrip to 2 messages"
        );
    }

    #[test]
    fn cached_bytes_work_in_batched_frame() {
        // Verify that cached serialization (Sprint 1) produces bytes
        // that are valid inside a JSON array frame (Sprint 3).
        let put = make_test_put();
        let cached = put.get_or_serialize();

        // Build a simple array: [cached_bytes]
        let mut array = Vec::new();
        array.push(b'[');
        array.extend_from_slice(&cached);
        array.push(b']');

        let array_str = String::from_utf8(array).unwrap();
        let messages = Message::try_from(&array_str, Addr::noop(), true).unwrap();
        assert_eq!(
            messages.len(),
            1,
            "cached bytes in array must parse correctly"
        );
    }
    // ─── T2: the write-certificate gate, end to end ───────────────────────
    //
    // These run a real cert-bearing put through `Message::try_from`, i.e.
    // through `from_put_obj`'s per-node loop, and assert the whole put is
    // rejected or accepted. A `Err` from `verify_sig` propagates out of the
    // loop, so a partially verified put cannot land.
    //
    // ⚠️ CLOSES A REAL COVERAGE GAP: before this, `tests/wire/fixtures/` held
    // zero files containing `~` or `":"`, and no test asserted a `~`-soul
    // write at all.

    use serde_json::json;

    /// Build a `~owner/soul` put carrying `payload` under `child_key`, with
    /// the old-format `{: , ~}` envelope signed by `signer`, and optionally a
    /// certificate and/or a putter key.
    ///
    /// This mirrors the wire shape a real Gun peer produces: the cert `+` and
    /// putter `*` are siblings of `:`/`~` INSIDE the per-key value *string*.
    async fn cert_put(
        signer: &crate::sea::KeyPair,
        soul: &str,
        child_key: &str,
        payload: serde_json::Value,
        state: f64,
        cert: Option<serde_json::Value>,
        putter: Option<&str>,
    ) -> String {
        // F1: sign the SHARED canonical preimage, not a serde object. A real
        // gun peer hashes `>` as a JS number, so an integral state renders
        // `1000`, never `1000.0`. Hand-building the object here gave every
        // caller of this helper a signature no gun peer -- and, after F1, no
        // BEAM gate -- would accept. This is a `#[cfg(test)]` FIXTURE, not
        // cert verification logic: fix the fixture, leave the gate alone.
        let preimage = crate::sea::located_preimage(soul, child_key, &payload, state);
        let sig = crate::sea::sign::sign_bytes(preimage.as_bytes(), signer)
            .await
            .unwrap();

        let mut envelope = serde_json::Map::new();
        envelope.insert(":".into(), payload.clone());
        envelope.insert("~".into(), json!(sig));
        if let Some(c) = cert {
            envelope.insert("+".into(), c);
        }
        if let Some(p) = putter {
            envelope.insert("*".into(), json!(p));
        }

        let value_string = serde_json::to_string(&serde_json::Value::Object(envelope)).unwrap();

        let message = json!({
            "put": {
                soul: {
                    "_": { "#": soul, ">": { child_key: state } },
                    child_key: value_string,
                }
            },
            "#": "gate-test-msg",
        });
        serde_json::to_string(&message).unwrap()
    }

    /// A certificate object signed by the GRAPH OWNER.
    async fn cert_signed_by(
        owner: &crate::sea::KeyPair,
        certificants: serde_json::Value,
        policy: serde_json::Value,
        expiry: Option<f64>,
    ) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("c".into(), certificants);
        obj.insert("w".into(), policy);
        if let Some(e) = expiry {
            obj.insert("e".into(), json!(e));
        }
        crate::sea::sign::sign(&serde_json::Value::Object(obj), owner)
            .await
            .unwrap()
    }

    /// A valid certificate-bearing put is ACCEPTED and stored.
    ///
    /// Without this arm the rejection tests below would be satisfied by a gate
    /// that rejects everything.
    #[tokio::test]
    async fn cert_gate_accepts_a_valid_delegated_write() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let delegate = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        let cert = cert_signed_by(
            &owner,
            json!(delegate.pub_key.clone()),
            json!({"*": "shared/"}),
            None,
        )
        .await;

        let msg = cert_put(
            &delegate,
            &soul,
            "thing",
            json!("hello"),
            1000.0,
            Some(cert),
            Some(&delegate.pub_key),
        )
        .await;

        let parsed = Message::try_from(&msg, Addr::noop(), true)
            .expect("a valid delegated write must be accepted");
        assert_eq!(parsed.len(), 1);
        match &parsed[0] {
            Message::Put(put) => {
                assert!(
                    put.updated_nodes.contains_key(&soul),
                    "the accepted put carries the soul"
                );
            }
            _ => panic!("expected a Put"),
        }
    }

    /// A delegated write with NO certificate (`*` without `+`) is REJECTED.
    ///
    /// ⚠️ DIVERGENCE: gun ACCEPTS this (sea/index.js:186 falls through to
    /// `eve.to.next(msg)`), which lets any peer self-sign into any `~owner`
    /// graph by merely claiming a putter key — the ACL defeated entirely.
    /// BEAM closes the hole. Gun's behaviour is pinned by
    /// `cert_missing_plus_gun_accepts`.
    #[tokio::test]
    async fn cert_missing_plus_is_rejected() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let attacker = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        let msg = cert_put(
            &attacker,
            &soul,
            "thing",
            json!("pwned"),
            1000.0,
            None,                    // no certificate
            Some(&attacker.pub_key), // but claims to be the putter
        )
        .await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "'*' without '+' must be rejected — gun accepts it, BEAM does not"
        );
    }

    /// Gun's side of that divergence, pinned by reading Gun's OWN SOURCE.
    ///
    /// ⚠️ THE FIRST VERSION OF THIS TEST WAS INERT AND IT LIED IN ITS OWN
    /// COMMENT. It built `json!({})`, asserted that an empty JSON object has
    /// no `"+"` key, and then two doc comments elsewhere in this file claimed
    /// Gun's behaviour `"is pinned by cert_missing_plus_gun_accepts"`. It never
    /// read Gun, never executed Gun, and could not fail — a tautology wearing
    /// a parity test's name (`falsifier_reality_check` §③ "true by
    /// construction is not an acceptance condition").
    ///
    /// Found by the recon shard that checked what the test actually asserts
    /// rather than trusting the comment that cited it. The lesson is about
    /// CITATION, not about Gun: a test name in a doc comment is a claim, and
    /// `grep` for the name does not verify the claim the name is supposed to
    /// carry.
    ///
    /// This version reads the vendored checkout and asserts on the real
    /// guard, skipping (not silently passing) if the file is absent.
    #[test]
    fn cert_missing_plus_gun_accepts() {
        let gun_sea = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/wire-live/node_modules/gun/sea/index.js");
        let Ok(src) = std::fs::read_to_string(&gun_sea) else {
            eprintln!("SKIP: {} not present", gun_sea.display());
            return;
        };

        // The certificate branch's entry condition. Gun requires `+`, `+['m']`,
        // `+['s']` AND `*` together before it will check a certificate.
        assert!(
            src.contains("raw['+'] && raw['+']['m'] && raw['+']['s'] && raw['*']"),
            "gun's certificate guard changed — re-read sea/index.js and update \
             this test rather than deleting it"
        );

        // The fall-through that forwards an un-certified put, and the ONLY
        // reason BEAM's rejection of '*' without '+' is stricter than Gun.
        assert!(
            src.contains("msg.put['='] = data"),
            "gun's no-certificate fall-through is gone — the D16 divergence \
             may no longer exist and BEAM's stricter rule would need re-arguing"
        );
    }

    /// A write with `*` but no certificate is rejected even when the payload
    /// is signed by the OWNER — the hole is not closed by payload authenticity.
    #[tokio::test]
    async fn cert_missing_plus_rejected_even_when_owner_signed() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        let msg = cert_put(
            &owner, // signed by the owner itself
            &soul,
            "thing",
            json!("hello"),
            1000.0,
            None,
            Some(&owner.pub_key),
        )
        .await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "a claimed '*' without '+' is refused regardless of who signed"
        );
    }

    /// A certificate signed by someone other than the graph owner is rejected.
    #[tokio::test]
    async fn cert_wrong_authority_is_rejected_end_to_end() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let imposter = crate::sea::generate_pair().await.unwrap();
        let delegate = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        // The certificate is signed by the IMPOSTER, not the owner.
        let cert = cert_signed_by(
            &imposter,
            json!(delegate.pub_key.clone()),
            json!({"*": "shared/"}),
            None,
        )
        .await;

        let msg = cert_put(
            &delegate,
            &soul,
            "thing",
            json!("hello"),
            1000.0,
            Some(cert),
            Some(&delegate.pub_key),
        )
        .await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "the certificate must verify against the GRAPH OWNER"
        );
    }

    /// A putter not named in `c` is rejected.
    #[tokio::test]
    async fn cert_not_certificated_is_rejected_end_to_end() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let delegate = crate::sea::generate_pair().await.unwrap();
        let stranger = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        // Certificate names `delegate`, but `stranger` writes.
        let cert = cert_signed_by(
            &owner,
            json!(delegate.pub_key.clone()),
            json!({"*": "shared/"}),
            None,
        )
        .await;

        let msg = cert_put(
            &stranger,
            &soul,
            "thing",
            json!("hello"),
            1000.0,
            Some(cert),
            Some(&stranger.pub_key),
        )
        .await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "a stranger must not be certified by someone else's certificate"
        );
    }

    /// A write outside the certificate's policy is rejected.
    #[tokio::test]
    async fn cert_no_matching_policy_is_rejected_end_to_end() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let delegate = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/other", owner.pub_key);

        // Policy admits `shared/` only; the soul is `~owner/other`.
        let cert = cert_signed_by(
            &owner,
            json!(delegate.pub_key.clone()),
            json!({"*": "shared/"}),
            None,
        )
        .await;

        let msg = cert_put(
            &delegate,
            &soul,
            "thing",
            json!("hello"),
            1000.0,
            Some(cert),
            Some(&delegate.pub_key),
        )
        .await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "a write outside the certificate's policy must be refused"
        );
    }

    /// A certificate expired relative to the PUT STATE is rejected, and a
    /// live one is accepted — the same certificate, two write states.
    #[tokio::test]
    async fn cert_expired_against_put_state_is_rejected_end_to_end() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let delegate = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        let cert = cert_signed_by(
            &owner,
            json!(delegate.pub_key.clone()),
            json!({"*": "shared/"}),
            Some(2000.0),
        )
        .await;

        // Control: a write state BEFORE the expiry is accepted.
        let live = cert_put(
            &delegate,
            &soul,
            "thing",
            json!("hello"),
            1500.0,
            Some(cert.clone()),
            Some(&delegate.pub_key),
        )
        .await;
        assert!(
            Message::try_from(&live, Addr::noop(), true).is_ok(),
            "control arm: a live certificate must be accepted"
        );

        // The same certificate with a later write state is rejected.
        let stale = cert_put(
            &delegate,
            &soul,
            "thing",
            json!("hello"),
            2500.0,
            Some(cert),
            Some(&delegate.pub_key),
        )
        .await;
        assert!(
            Message::try_from(&stale, Addr::noop(), true).is_err(),
            "a put state past the expiry must be refused"
        );
    }

    /// The payload must verify under the PUTTER's key, not the owner's, when
    /// `*` is present — the second half of the "`*` changes the verify key"
    /// requirement.
    #[tokio::test]
    async fn putter_key_mismatch_is_rejected() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let delegate = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        let cert = cert_signed_by(
            &owner,
            json!(delegate.pub_key.clone()),
            json!({"*": "shared/"}),
            None,
        )
        .await;

        // Payload signed by the OWNER, but `*` claims the DELEGATE.
        let msg = cert_put(
            &owner, // wrong signer for this claim
            &soul,
            "thing",
            json!("hello"),
            1000.0,
            Some(cert),
            Some(&delegate.pub_key),
        )
        .await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "with '*' present the payload must verify under the putter's key"
        );
    }

    /// An undelegated write still verifies under the owner's key — the gate
    /// must not have broken the ordinary path.
    #[tokio::test]
    async fn undelegated_owner_write_still_accepted() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        let msg = cert_put(&owner, &soul, "thing", json!("hello"), 1000.0, None, None).await;

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_ok(),
            "an ordinary owner-signed write must be unaffected by the gate"
        );
    }

    /// A wrong-typed `*` fails the envelope parse and is refused, rather than
    /// defaulting to "no putter" (the permissive direction).
    #[tokio::test]
    async fn malformed_star_is_rejected() {
        let owner = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}/shared", owner.pub_key);

        // Hand-build an envelope whose `*` is a number.
        // ⚠️ F1: sign the CANONICAL preimage, not a serde-rendered object.
        // A location signature must cover `>` in gun's ECMA-262 spelling or no
        // gun peer (and, post-F1, no BEAM gate) will accept it. This fixture
        // used to hand-build the object through `json!`, which renders an
        // integral `f64` as `1000.0`.
        let preimage = crate::sea::located_preimage(&soul, "thing", &json!("hello"), 1000.0);
        let sig = crate::sea::sign::sign_bytes(preimage.as_bytes(), &owner)
            .await
            .unwrap();
        let envelope = json!({
            ":": json!("hello"),
            "~": sig,
            "*": 42,
        });
        let value_string = serde_json::to_string(&envelope).unwrap();
        let message = json!({
            "put": {
                soul.clone(): {
                    "_": { "#": soul.clone(), ">": { "thing": 1000.0 } },
                    "thing": value_string,
                }
            },
            "#": "gate-test-malformed",
        });
        let msg = serde_json::to_string(&message).unwrap();

        assert!(
            Message::try_from(&msg, Addr::noop(), true).is_err(),
            "a non-string '*' is malformed and must fail closed"
        );
    }

    // ─── Signed-space classification vs. gun's `SEA.opt.pub` ──────────────
    //
    // Every row of `claimed_pubkey`'s table below was MEASURED by running
    // gun v0.2020.1241's `SEA.opt.pub` on the same string, not reasoned
    // about. The measurement script and its raw output are recorded in the
    // arc drawer; `tests/sea_cross_impl_parity.rs::soul_prefix_verdicts_match_gun`
    // re-proves the agreement against the live vendored copy, which is the
    // assertion that actually holds this table honest.

    use super::{SoulSpace, claimed_pubkey, soul_space};
    use base64::Engine as _;
    use base64::prelude::BASE64_STANDARD;

    /// `claimed_pubkey` must return exactly what gun's `SEA.opt.pub` returns.
    ///
    /// Each expectation is the verbatim result printed by the Node probe.
    #[test]
    fn claimed_pubkey_matches_gun_opt_pub() {
        // (soul, gun's actual return value)
        let table: &[(&str, Option<&str>)] = &[
            // ── The bypass itself ──
            ("abc~def.ghi", Some("def.ghi")),
            ("a~b.c~d.e", Some("b.c")),
            // ── Ordinary signed space ──
            ("~abc.def", Some("abc.def")),
            ("~abc.def/child", Some("abc.def")),
            ("abc~abc.def", Some("abc.def")),
            ("V~abc.def", Some("abc.def")),
            // ── Two parts only; the tail is discarded ──
            ("abc~def.g.extra", Some("def.g")),
            ("abc~def.ghi.jkl", Some("def.ghi")),
            // ── pubcut does not split on `_` or `-` ──
            ("abc~def-ghi.jkl", Some("def-ghi.jkl")),
            ("abc~def_ghi.jkl", Some("def_ghi.jkl")),
            // ── Empty parts are NOT filtered (gun does not filter them) ──
            ("~.abc", Some(".abc")),
            ("~abc.", Some("abc.")),
            // ── `~@` reaches this function in gun and returns a dotted,
            //    NOT none. Gun never asks it, because routing happens first
            //    (`soul_space` does the routing). Recorded so the port's
            //    fidelity is auditable and the dead `@` guard is explained.
            ("~@alias", Some(".alias")),
            ("~@alias.pub", Some(".alias")),
            ("~@", Some(".")),
            // ── NOT signed space ──
            ("abc~def", None), // only ONE part after the ~
            ("~", None),       // segment [1] is absent
            ("", None),        // empty soul
            ("~~a.b", None),   // segment [1] is "~a.b" -> still one part
            ("~a", None),      // one part, no dot
            ("plainpublicsoul", None),
            ("a", None),
        ];
        for (soul, want) in table {
            assert_eq!(
                claimed_pubkey(soul).as_deref(),
                *want,
                "claimed_pubkey({soul:?}) must match gun's SEA.opt.pub"
            );
        }
    }

    /// Gun's DISPATCH order, which is what the gate actually uses.
    ///
    /// `claimed_pubkey` alone is NOT the classifier: gun checks `~@` routing
    /// before it ever calls `SEA.opt.pub`, so `~@alias` is an alias node and
    /// not signed space for the signature gate — even though `SEA.opt.pub`
    /// would happily return `".alias"` for it.
    #[test]
    fn soul_space_follows_gun_dispatch_order() {
        assert_eq!(soul_space("~@"), SoulSpace::AliasRegistry);
        assert_eq!(soul_space("~@alice"), SoulSpace::PublicKeyList);
        assert_eq!(soul_space("~@alice.pub"), SoulSpace::PublicKeyList);

        assert_eq!(
            soul_space("~abc.def"),
            SoulSpace::Signed("abc.def".to_string())
        );
        assert_eq!(
            soul_space("abc~def.ghi"),
            SoulSpace::Signed("def.ghi".to_string()),
            "a content-tilde soul IS signed space to gun"
        );
        assert_eq!(
            soul_space("~abc.def/child"),
            SoulSpace::Signed("abc.def".to_string())
        );

        for public in [
            "plainpublicsoul",
            "abc~def", // one part after ~
            "~a",      // one part
            "~~a.b",   // segment[1] = "~a.b", one part
            "~",       // nothing after ~
            "",
        ] {
            assert_eq!(soul_space(public), SoulSpace::Public, "soul {public:?}");
        }
    }

    // ─── Content-addressed integrity (gun's `check.hash`) ─────────────────
    //
    // Every expectation below was MEASURED against gun v0.2020.1241
    // (npm tarball, `gun.js` md5 `db548064752ad5bfad44fc698c0f5fbb`), not read
    // from source. The probe is `/tmp/wp/hashsoul.mjs` + `_hashsem.mjs` +
    // `_hashnum.mjs`; see `docs/gun-parity-divergences.md` §8.18.

    /// The ECMAScript number formatter must match node's `String(n)` exactly.
    ///
    /// This is not cosmetic: gun hashes `String(value)` for numeric children,
    /// so any divergence computes a different digest than the sender and
    /// FALSE-REJECTS legitimate traffic. The two runtimes genuinely differ
    /// for extreme magnitudes, which is why a hand-rolled formatter exists
    /// instead of `f64::to_string`.
    ///
    /// The `(input, expected)` pairs are verbatim output of
    /// `node -e 'for (const v of [...]) console.log(String(v))'` on node
    /// 22.22.2. Verified as a set: all 18 rows matched.
    #[test]
    fn js_number_string_matches_ecmascript() {
        let table: &[(f64, &str)] = &[
            (42.0, "42"),
            (1.5, "1.5"),
            (0.1, "0.1"),
            (1e20, "100000000000000000000"),
            // ⚠️ THE DIVERGENCE THAT MOTIVATED THIS FUNCTION:
            // Rust's `(1e21f64).to_string()` is "1000000000000000000000";
            // JS gives exponential form once the exponent reaches 21.
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            // Rust: "0.0000001". JS switches to exponential below 1e-6.
            (1e-7, "1e-7"),
            (1234567890123456789.0, "1234567890123456800"),
            (-0.5, "-0.5"),
            // ECMA: BOTH signed zeros stringify as "0".
            (0.0, "0"),
            (-0.0, "0"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (5e-324, "5e-324"),
            (123456789012345678.0, "123456789012345680"),
            (2.2250738585072014e-308, "2.2250738585072014e-308"),
            (1e-5, "0.00001"),
            (123.456, "123.456"),
            (-1.5e-7, "-1.5e-7"),
        ];
        for (input, want) in table {
            assert_eq!(
                Message::js_number_string(*input),
                *want,
                "js_number_string({input:e}) must match ECMAScript String()"
            );
        }
        // Non-finite values, which JSON cannot carry but gun's String() can.
        assert_eq!(Message::js_number_string(f64::NAN), "NaN");
        assert_eq!(Message::js_number_string(f64::INFINITY), "Infinity");
        assert_eq!(Message::js_number_string(f64::NEG_INFINITY), "-Infinity");
    }

    /// Each `Value` variant maps to the byte string gun actually hashes.
    ///
    /// Measured shape: a string hashes its RAW content (a JSON-quoted
    /// preimage is refused), scalars hash their `String()` form, and a soul
    /// relation hashes `JSON.stringify({"#":soul})`.
    #[test]
    fn content_hash_input_matches_measured_gun_preimage() {
        assert_eq!(
            Message::content_hash_input(&Value::Text("hello-content".into())),
            "hello-content",
            "a string must hash raw, with no surrounding quotes"
        );
        assert_eq!(Message::content_hash_input(&Value::Number(42.0)), "42");
        assert_eq!(Message::content_hash_input(&Value::Number(1.5)), "1.5");
        assert_eq!(Message::content_hash_input(&Value::Number(1e21)), "1e+21");
        assert_eq!(Message::content_hash_input(&Value::Bit(true)), "true");
        assert_eq!(Message::content_hash_input(&Value::Bit(false)), "false");
        assert_eq!(Message::content_hash_input(&Value::Null), "null");
        assert_eq!(
            Message::content_hash_input(&Value::Link("target-soul".into())),
            r##"{"#":"target-soul"}"##,
            "a link hashes its JSON object form, measured ACCEPTED by gun"
        );
    }

    /// Round-trip: a key built from the real digest of a real value verifies,
    /// in BOTH encodings gun accepts (base64 and hex).
    #[test]
    fn verify_content_hash_accepts_both_gun_encodings() {
        use sha2::{Digest, Sha256};
        let value = Value::Text("hello-content".into());
        let digest = Sha256::digest(b"hello-content");
        let b64 = BASE64_STANDARD.encode(digest);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

        // Measured: gun ACCEPTS both. Base64 is the primary comparison; hex is
        // its `hexToBase64` fallback branch.
        assert!(Message::verify_content_hash("#", &format!("k#{b64}"), &value).is_ok());
        assert!(
            Message::verify_content_hash("#", &format!("k#{hex}"), &value).is_ok(),
            "gun's hex fallback must be accepted, not just base64"
        );
        // Uppercase hex too — the decoder is case-insensitive, as gun's is.
        assert!(
            Message::verify_content_hash("#", &format!("k#{}", hex.to_uppercase()), &value).is_ok()
        );

        // The preimage that must NOT verify: the JSON-quoted form. Measured:
        // gun refuses it. This pins that the raw form above is not an accident.
        let quoted_digest = Sha256::digest(br#""hello-content""#);
        let quoted_b64 = BASE64_STANDARD.encode(quoted_digest);
        assert!(
            Message::verify_content_hash("#", &format!("k#{quoted_b64}"), &value).is_err(),
            "the JSON-quoted preimage must NOT be accepted"
        );
        assert_ne!(b64, quoted_b64, "the two preimages must genuinely differ");
    }

    /// ⚔️ ADVERSARIAL: every forgery shape a hostile peer could try must be
    /// refused, and the control (a correct hash) must be accepted in the SAME
    /// run — an all-red result would be the harness announcing itself.
    #[test]
    fn verify_content_hash_refuses_forgeries() {
        use sha2::{Digest, Sha256};
        let value = Value::Text("legitimate".into());
        let good = BASE64_STANDARD.encode(Sha256::digest(b"legitimate"));

        // CONTROL: the genuine article must pass, or nothing below means
        // anything (a gate that refuses everything also "refuses forgeries").
        assert!(
            Message::verify_content_hash("#", &format!("k#{good}"), &value).is_ok(),
            "control broken: the genuine hash must verify"
        );

        // 1. A hash of a DIFFERENT value.
        let other = BASE64_STANDARD.encode(Sha256::digest(b"something else"));
        assert!(Message::verify_content_hash("#", &format!("k#{other}"), &value).is_err());

        // 2. No hash in the key at all. Measured: gun refuses this too
        //    ("Data hash not same as hash!") — it compares against the whole
        //    key when there is no `#` to split on.
        assert!(Message::verify_content_hash("#", "no-hash-here", &value).is_err());

        // 3. An EMPTY hash suffix ("k#").
        assert!(Message::verify_content_hash("#", "k#", &value).is_err());

        // 4. A truncated digest — the classic "close enough" attempt.
        assert!(Message::verify_content_hash("#", &format!("k#{}", &good[..20]), &value).is_err());

        // 5. Odd-length hex: must not panic on the chunking, must not pass.
        assert!(Message::verify_content_hash("#", "k#abc", &value).is_err());

        // 6. Non-hex characters in a would-be hex suffix.
        assert!(Message::verify_content_hash("#", "k#zzzz", &value).is_err());

        // 7. A hex string of the WRONG digest (right encoding, wrong bytes).
        let wrong_hex: String = Sha256::digest(b"other")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(Message::verify_content_hash("#", &format!("k#{wrong_hex}"), &value).is_err());

        // 8. Uppercase base64 is a DIFFERENT string, so it must not match by
        //    accident of a case-insensitive comparison — base64 is compared
        //    exactly, only HEX is case-insensitive.
        assert!(
            Message::verify_content_hash("#", &format!("k#{}", good.to_uppercase()), &value)
                .is_err()
                || good.to_uppercase() == good
        );
    }

    /// A `#` soul routes to `ContentAddressed`, and a soul that is BOTH signed
    /// and hash-bearing stays SIGNED — gun's `SEA.opt.pub` test runs first.
    ///
    /// Measured: a `~pub#x` put is refused `"Unverified data."`, i.e.
    /// `check.pub` ran rather than `check.hash`.
    #[test]
    fn soul_space_routes_hash_after_signed() {
        assert_eq!(soul_space("#"), SoulSpace::ContentAddressed);
        assert_eq!(soul_space("abc#deadbeef"), SoulSpace::ContentAddressed);
        assert_eq!(soul_space("a#b#c"), SoulSpace::ContentAddressed);
        // Precedence: signed wins over hash-bearing.
        assert_eq!(
            soul_space("~abc.def#x"),
            SoulSpace::Signed("abc.def".to_string()),
            "gun tests SEA.opt.pub BEFORE soul.indexOf('#')"
        );
        // And the alias branches still win over everything.
        assert_eq!(soul_space("~@"), SoulSpace::AliasRegistry);
        assert_eq!(soul_space("~@alice#x"), SoulSpace::PublicKeyList);
    }

    /// ⭐ THE BYPASS, END TO END. A `#` soul must be governed by
    /// `allow_public_space` like any other unsigned public write — it used to
    /// skip that gate entirely, so an unsigned write landed in a node
    /// configured to refuse ALL public-space writes.
    ///
    /// The control matters as much as the assertion: at `true` the same frame
    /// must still be accepted, so the fix narrows the hole rather than
    /// disabling content-addressed data.
    #[test]
    fn content_addressed_soul_is_gated_by_allow_public_space() {
        use sha2::{Digest, Sha256};
        let payload = "measured-payload";
        let h = BASE64_STANDARD.encode(Sha256::digest(payload.as_bytes()));
        let frame = format!(
            r##"{{"put":{{"#":{{"_":{{"#":"#",">":{{"k#{h}":1700000000000}}}},"k#{h}":"{payload}"}}}},"#":"ca01"}}"##
        );

        // allow_public_space = false -> REFUSED (the c6 bypass, closed).
        let denied = Message::try_from(frame.as_str(), Addr::noop(), false);
        assert!(
            denied.is_err(),
            "an unsigned content-addressed write must be refused when public space is disallowed"
        );

        // allow_public_space = true -> ACCEPTED (the gate narrows, not closes).
        let allowed = Message::try_from(frame.as_str(), Addr::noop(), true);
        assert!(
            allowed.is_ok(),
            "the same write must still be accepted when public space is allowed"
        );

        // And a WRONG hash is refused at BOTH settings — integrity is
        // independent of authorisation.
        let bad = frame.replace(payload, "tampered-payload");
        assert!(Message::try_from(bad.as_str(), Addr::noop(), true).is_err());
        assert!(Message::try_from(bad.as_str(), Addr::noop(), false).is_err());
    }

    // ─── The bypass, end to end through `Message::try_from` ───────────────

    /// ⭐ THE SECURITY REGRESSION TEST.
    ///
    /// An unsigned plain value in a CONTENT-TILDE soul must be rejected, and
    /// it must be rejected at BOTH `allow_public_space` settings. Before the
    /// fix this was accepted at `allow_public_space=true` (the production
    /// default, `src/node.rs:129`) because BEAM classified the soul as public
    /// space and never looked at the value.
    ///
    /// ⚠️ The `allow_public_space=false` arm is the one that proves the gate
    /// is doing the work rather than the public-space policy: at `false` the
    /// old code rejected the write for the WRONG reason ("public space writes
    /// not allowed"), so a test that only checked `false` would have gone
    /// green on the broken code.
    #[test]
    fn unsigned_put_into_content_tilde_soul_is_rejected() {
        let msg = r##"{"put": {"abc~def.ghi": {"_": {"#": "abc~def.ghi", ">": {"k": 1700000000000}}, "k": "plain-unsigned"}}, "#": "bypass001"}"##;

        for aps in [true, false] {
            let res = Message::try_from(msg, Addr::noop(), aps);
            assert!(
                res.is_err(),
                "unsigned put into a content-tilde soul MUST be rejected \
                 (allow_public_space={aps}); it is signed space to gun"
            );
        }
    }

    /// The same bypass in a TRUE `~`-prefixed soul.
    ///
    /// This was ALSO accepted before the fix, and it is the case that proves
    /// the non-envelope `continue` was half the defect: classification alone
    /// would have routed this into `verify_sig`, which then skipped the
    /// value. It is rejected now for the same reason as the content-tilde
    /// case.
    #[test]
    fn unsigned_plain_value_into_tilde_soul_is_rejected() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {"k": 1700000000000}}, "k": "plain-unsigned"}}, "#": "bypass002"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "signed space must not accept an unsigned scalar"
        );
    }

    /// Adversarial: a link value in signed space. Gun rejects it too
    /// (measured: "Unverified data."). A link is legitimate in PUBLIC space,
    /// which is why this is scoped to signed souls only.
    #[test]
    fn unsigned_link_into_tilde_soul_is_rejected() {
        let msg = r##"{"put": {"abc~def.ghi": {"_": {"#": "abc~def.ghi", ">": {"k": 1700000000000}}, "k": {"#": "other"}}}, "#": "bypass003"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), true).is_err(),
            "an unsigned LINK in signed space must be rejected"
        );
    }

    /// A number in signed space — the third non-envelope shape.
    #[test]
    fn unsigned_number_into_tilde_soul_is_rejected() {
        let msg = r##"{"put": {"abc~def.ghi": {"_": {"#": "abc~def.ghi", ">": {"k": 1700000000000}}, "k": 42}}, "#": "bypass004"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), true).is_err(),
            "an unsigned NUMBER in signed space must be rejected"
        );
    }

    /// The `pub` exception: gun accepts `key == "pub"` when the value IS the
    /// node's own claimed key. A real login depends on this, so the fail-
    /// closed change must not break it.
    #[test]
    fn bare_pub_key_equal_to_owner_is_accepted() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {"pub": 1700000000000}}, "pub": "abc.def"}}, "#": "pubok001"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_ok(),
            "the account's own bare pub key must still be accepted"
        );
    }

    // ─── The `~@` alias-registry skip: per-child, not per-node ─────────────

    /// The alias skip must evaluate EVERY child, not bail on the first.
    ///
    /// ⚠️ HONEST NOTE ON WHAT THIS TEST DOES AND DOES NOT PROVE. The
    /// `return -> continue` change is **behaviourally neutral today**, and
    /// this test was written expecting it not to be. Reason: the alias
    /// decision is a function of the NODE id (`soul_space(node_id)`), not of
    /// the child key, so the old per-node `return` inside the per-child loop
    /// skipped every child just as the new `continue` does. Measured
    /// directly: a `~@alice` node with two children retains both under either
    /// shape, because neither child ever reaches a failing check.
    ///
    /// What this test therefore pins is the STRUCTURAL property that makes
    /// any future per-child alias gate possible: no child's verdict silently
    /// depends on its position in the iteration. It would fail if the skip
    /// ever became conditional on the current child while still `return`ing
    /// — e.g. someone adding `if child_key == "pub" { return Ok(()) }` in
    /// this loop.
    #[test]
    fn alias_registry_skips_each_child_individually() {
        let msg = r##"{"put": {"~@alice": {"_": {"#": "~@alice", ">": {"a": 1700000000000, "b": 1700000000001}}, "a": "not-a-link", "b": {"#": "also-not-a-self-link"}}}, "#": "aliasmulti"}"##;
        let msgs = Message::try_from(msg, Addr::noop(), false)
            .expect("alias registry data is accepted without a signature");
        let mut children = 0usize;
        for m in &msgs {
            if let Message::Put(p) = m {
                for (_, ch) in p.updated_nodes.iter() {
                    children = ch.len();
                }
            }
        }
        assert_eq!(
            children, 2,
            "a ~@ node's children must ALL be retained; a per-node early \
             return would drop the siblings after the first"
        );
    }

    /// A `~@` soul must not let a SIGNED-space failure leak into it, and a
    /// signed soul must still fail closed on its own children even when a
    /// sibling-shaped alias node precedes it in the same put.
    #[test]
    fn alias_node_does_not_mask_a_signed_node_in_the_same_put() {
        let msg = r##"{"put": {"~@alice": {"_": {"#": "~@alice", ">": {"a": 1700000000000}}, "a": "not-a-link"}, "~abc.def": {"_": {"#": "~abc.def", ">": {"k": 1700000000000}}, "k": "plain-unsigned"}}, "#": "mixed001"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "an alias node earlier in the put must not stop the signed node's \
             unsigned value from being rejected"
        );
    }

    /// ...and a mismatched bare `pub` is rejected. Gun: "Account not same!".
    #[test]
    fn bare_pub_key_not_equal_to_owner_is_rejected() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {"pub": 1700000000000}}, "pub": "someone.else"}}, "#": "pubbad001"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "a bare pub key that is not the owner's must be rejected"
        );
    }

    /// The bare-`pub` exception is gated on the soul being EXACTLY `~<pub>`.
    ///
    /// Gun, `sea/index.js:128-131`:
    ///     if ('pub' === key && '~' + pub === soul) { ... }
    ///
    /// MEASURED against v0.2020.1241: `abc~def.ghi/pub = "def.ghi"` is
    /// rejected with "Unverified data." — the second `~` segment makes the
    /// soul signed space, but it is not the account's own graph, so the
    /// exception does not apply and a full envelope is required.
    ///
    /// This test exists because `bare_pub_key_equal_to_owner_is_accepted`
    /// uses `~abc.def`, which satisfies the soul-shape condition too. A
    /// guard without this sibling would be free to widen and stay green —
    /// the fixture could not separate the two designs.
    #[test]
    fn bare_pub_child_in_non_owner_signed_soul_is_rejected() {
        let msg = r##"{"put": {"abc~def.ghi": {"_": {"#": "abc~def.ghi", ">": {"pub": 1700000000000}}, "pub": "def.ghi"}}, "#": "pubmid001"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "a bare pub child is only accepted in the soul `~<pub>` itself; \
             in any other signed soul it must be a full envelope"
        );
    }

    // ─── METADATA IS MANDATORY IN NON-PUBLIC SPACE ────────────────────────
    //
    // These three close the last hole on the verification path, and they were
    // written because NO FIXTURE IN THIS FILE OMITTED `_`/`>` — the shape that
    // bypassed everything was the one shape nobody had typed.
    //
    // Gun's authority, `gun.js` v0.2020.1241 at the graph layer that runs
    // before SEA sees the put:
    //     :335  if(!(tmp = node._)){ err = ...+"no meta." }
    //     :337  if(!(states = tmp['>'])){ err = ...+"no state." }
    //     :350  if(u === state){ err = ...+"no state."; break }
    // It errors the whole message, then errors per-child. It tolerates neither.

    /// A node with no `_` at all must not reach storage in signed space.
    ///
    /// Before the fix this returned `Ok(())` from `verify_sig`, leaving
    /// `is_public_space = false` so the `allow_public_space` arm could not
    /// fire, while nothing had been verified. The child was then inserted at
    /// `updated_at: 0.0`. Create-only, but a forged child key is a forged
    /// child key.
    #[test]
    fn node_without_metadata_is_rejected_in_signed_space() {
        let msg = r##"{"put": {"~abc.def": {"evil": "plain-unsigned"}}, "#": "nometa01"}"##;
        for aps in [true, false] {
            assert!(
                Message::try_from(msg, Addr::noop(), aps).is_err(),
                "a signed-space node with no `_` must be rejected \
                 (allow_public_space={aps})"
            );
        }
    }

    /// `_` present but `>` empty: the same hole one level down.
    ///
    /// The verification loop walks `>`, so an empty state map visits zero
    /// children while `from_put_obj` inserts every non-`_` child regardless.
    #[test]
    fn node_with_empty_state_map_is_rejected_in_signed_space() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {}}, "evil": "plain-unsigned"}}, "#": "emptymeta01"}"##;
        for aps in [true, false] {
            assert!(
                Message::try_from(msg, Addr::noop(), aps).is_err(),
                "a signed-space node whose child has no state must be rejected \
                 (allow_public_space={aps})"
            );
        }
    }

    /// # ADVERSARIAL — fifteen shapes, each an attempt to reach the signed
    /// graph without a verified envelope.
    ///
    /// Written as an ATTACK rather than a review, because a checklist finds
    /// what I thought of and an attack finds what I did not. Every case below
    /// is a value shape that survives at least one of the guards; the test
    /// asserts each is rejected AND prints the reason, so a shape that starts
    /// being refused for the WRONG reason is visible in the output rather than
    /// hidden behind a bare `is_err()`.
    ///
    /// The reason strings matter: refusing everything with one message would
    /// pass this test while destroying the ability to tell a signature failure
    /// from a shape rejection. `A6`/`A10`/`A11`/`A13` are the ones that reach
    /// the new branch, so they are the regression net for §8.13 specifically.
    ///
    /// ⚠️ What this test does NOT establish: that no sixteenth shape exists.
    /// It establishes that these fifteen do not, and names the mechanism each
    /// dies on.
    fn t(name: &str, msg: &str) -> (bool, String) {
        let r = Message::try_from(msg, Addr::noop(), false);
        (r.is_err(), format!("{name}: {:?}", r.as_ref().err()))
    }

    /// An unauthenticated link must NEVER be accepted into a graph.
    ///
    /// ⚠️ THIS PIN EXISTS BECAUSE A FIX I WROTE ON 2026-11-28 OPENED THIS HOLE.
    ///
    /// To repair the nested-relay regression (`dfb4353` refuses ancestor links,
    /// so every signed write at depth >= 2 dies at a peer boundary) I added an
    /// arm accepting a `Value::Link` when its target stayed inside the same
    /// `~<pub>` graph. That reasoning was WRONG, and this probe proved it in
    /// one call: a link carries no signature, so "same graph" is a claim the
    /// ATTACKER makes.
    ///
    ///     {"put":{"~victim.pub":{"_":{"#":"~victim.pub",">":{"secrets":1000}},
    ///                            "secrets":{"#":"~victim.pub/hijacked"}}},"#":"x"}
    ///
    /// was ACCEPTED at `allow_public_space=false` with no envelope anywhere in
    /// the message — an unauthenticated write into a victim's graph, which is
    /// precisely what `dfb4353` and `db9f6c3` closed. The arm was reverted.
    ///
    /// A correct link fix must derive the graph owner from a VERIFIED ENVELOPE
    /// in the SAME put — authenticate first, then admit structure, which means
    /// two passes over the node rather than an arm inside the one existing
    /// loop. See docs/plans/2026-11-28-signed-value-location-binding.md §4.
    #[test]
    fn unauthenticated_same_graph_link_is_never_accepted() {
        let msg = r##"{"put":{"~victim.pub":{"_":{"#":"~victim.pub",">":{"secrets":1000}},"secrets":{"#":"~victim.pub/hijacked"}}},"#":"x"}"##;
        let r = Message::try_from(msg, Addr::noop(), false);
        assert!(
            r.is_err(),
            "*** AUTH BYPASS: an unauthenticated same-graph link was accepted ***"
        );
    }

    #[test]
    fn adversarial_value_shapes_never_reach_the_signed_graph() {
        let out = vec![
            // A1: `_` is present but `>` is a STRING not an object
            t(
                "A1 >is-string",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":"nope"},"k":"x"}},"#":"a1"}"##,
            ),
            // A2: `_` is a string
            t(
                "A2 _is-string",
                r##"{"put":{"~abc.def":{"_":"nope","k":"x"}},"#":"a2"}"##,
            ),
            // A3: node is an ARRAY not an object
            t(
                "A3 node-is-array",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"x"}},"#":"a3"}"##,
            ),
            // A4: value is a string that parses to an ARRAY (not object)
            t(
                "A4 value-array",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"[1,2,3]"}},"#":"a4"}"##,
            ),
            // A5: value is a string that parses to a NUMBER
            t(
                "A5 value-number",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"42"}},"#":"a5"}"##,
            ),
            // A6: value parses to object with only "m" (no "s")
            t(
                "A6 m-no-s",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"{\"m\":\"x\"}"}},"#":"a6"}"##,
            ),
            // A7: value parses to object with "s" as non-string
            t(
                "A7 s-not-str",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"{\"m\":{\"a\":1},\"s\":123}"}},"#":"a7"}"##,
            ),
            // A8: value parses to object with ":" only (no "~")
            t(
                "A8 colon-no-tilde",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"{\":\":\"x\"}"}},"#":"a8"}"##,
            ),
            // A9: `>` names the key but node value is a LINK object (not string)
            t(
                "A9 value-link",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":{"#":"~abc.def"}}},"#":"a9"}"##,
            ),
            // A10: `>` names a key, node has TWO children (one envelope-free)
            t(
                "A10 two-kids",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1,"j":2}},"k":"{\"m\":\"x\",\"s\":\"y\"}","j":"{}"}},"#":"a10"}"##,
            ),
            // A11: nested object deeper
            t(
                "A11 nested",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":"{\"a\":{\"m\":\"x\",\"s\":\"y\"}}"}},"#":"a11"}"##,
            ),
            // A12: `_` present, `>` empty object, but child named "" (empty key)
            t(
                "A12 empty-key",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"":1}},"":"x"}},"#":"a12"}"##,
            ),
            // A13: uppercase/tilde confusion -> "~ABC.DEF" soul
            t(
                "A13 uppercase",
                r##"{"put":{"~ABC.DEF":{"_":{"#":"~ABC.DEF",">":{"k":1}},"k":"{}"}},"#":"a13"}"##,
            ),
            // A14: null value
            t(
                "A14 null",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":null}},"#":"a14"}"##,
            ),
            // A15: bool value
            t(
                "A15 bool",
                r##"{"put":{"~abc.def":{"_":{"#":"~abc.def",">":{"k":1}},"k":true}},"#":"a15"}"##,
            ),
        ];

        for (it_is_err, s) in &out {
            eprintln!(
                "{}{}",
                if *it_is_err {
                    "REJECTED "
                } else {
                    "*** ACCEPTED *** "
                },
                s
            );
        }
        for (it_is_err, s) in &out {
            assert!(
                *it_is_err,
                "adversarial shape reached the signed graph: {s}"
            );
        }
    }

    /// The alias registry still requires `_`/`>`. The metadata gate runs
    /// BEFORE `owner_key` is derived, so it applies to `~@` souls even though
    /// their children are then skipped by signature verification.
    ///
    /// This is the half of the alias story that IS closed. It exists because
    /// two statements in this file looked contradictory — a "POLICY GAP" note
    /// saying `~@` accepts anything, and the metadata gate above it — and they
    /// are in fact about different axes. Pinning both makes that legible
    /// instead of leaving the next reader to guess.
    #[test]
    fn alias_soul_without_metadata_is_rejected() {
        let msg = r##"{"put": {"~@bob": {"~abc.def": "whatever"}}, "#": "aliasp01"}"##;
        let err = Message::try_from(msg, Addr::noop(), false)
            .expect_err("an alias-soul frame with no `_`/`>` must be rejected");
        let text = format!("{:?}", err);
        assert!(
            text.contains("missing") && text.contains("metadata"),
            "rejected for the metadata reason, not incidentally: {text}"
        );
    }

    /// ⚠️ THE OPEN HALF, PINNED AS A DECISION RATHER THAN AN ACCIDENT.
    ///
    /// BEAM accepts ANY value in a `~@` soul once `_`/`>` is present, while Gun
    /// rejects anything that is not the self-link `{'#': '~<pub>'}`
    /// (`sea/index.js:83-87`, `"Alias not same!"`).
    ///
    /// This is MORE PERMISSIVE than Gun, deliberately and only for now: closing
    /// it in the inbound direction alone would make BEAM refuse to relay the
    /// alias shape it currently WRITES (`src/sea/user.rs:52-56`), breaking
    /// BEAM-to-BEAM alias relay, which works today. The writer, reader and gate
    /// must move together, and that needs a signed-put path this tree does not
    /// have (`Node::put` at `src/node.rs:1039` passes `None` for the signature).
    ///
    /// ⚠️ If this test ever fails because the gate was CLOSED, do not delete it
    /// — invert it and update `docs/gun-parity-divergences.md` §8.14 in the same
    /// commit. A test that pins a permissive divergence is the only thing that
    /// stops the divergence being forgotten or silently tightened.
    #[test]
    fn alias_soul_accepts_a_non_self_link_value() {
        let msg = r##"{"put": {"~@bob": {"_": {"#": "~@bob", ">": {"~abc.def": 1000}}, "~abc.def": "notalink"}}, "#": "aliasp02"}"##;
        let r = Message::try_from(msg, Addr::noop(), false);
        assert!(
            r.is_ok(),
            "BEAM currently accepts a non-self-link alias value (see §8.14). \
             If this now rejects, the gate was closed — invert this test and \
             update the register in the same commit."
        );
    }

    /// 🔴 A string whose content parses to an object, carrying NO envelope
    /// fields, must be rejected in signed space.
    ///
    /// This shape passes every guard above it — `as_str` succeeds, `from_str`
    /// succeeds, `as_object` succeeds — and the old-format branch's `continue`
    /// then accepted it. MEASURED as an `Ok` before the fix; the literal
    /// fixture below is the exact one used to prove it.
    ///
    /// The value is attacker-controlled: the inner object is entirely the
    /// sender's choice, and it lands in a signed graph with no signature, no
    /// certificate, and no `>` entry beyond the one the sender supplied.
    #[test]
    fn string_encoded_object_in_signed_space_is_rejected() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {"k": 1700000000000}}, "k": "{\"foo\":\"bar\"}"}}, "#": "objbypass01"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "a string that parses to an object with no envelope fields must \
             not be accepted into signed space"
        );
    }

    // ════════════════════════════════════════════════════════════════════
    // F1 REGRESSION — the wire spelling of `>` is not the signed spelling
    // ════════════════════════════════════════════════════════════════════
    //
    // The wire format was deliberately NOT changed: `to_writer` still emits
    // serde's f64 render, so peers already holding `1764331200000.0` frames
    // keep working and nothing about the bytes on the wire moved. What moved
    // is the preimage, which now renders `>` in gun's ECMA-262 form.
    //
    // The consequence to pin: a frame whose `_`/`>` spells the state
    // `1764331200000.0` and a frame that spells it `1764331200000` are the
    // SAME NUMBER, so both must verify against ONE signature made over the
    // canonical form. Before this fix they verified against different
    // preimages -- i.e. the same logical value had two valid signatures, and
    // BEAM's writer produced the one gun would not accept.

    /// Build a gate frame carrying an ARBITRARY wire spelling of `>`.
    ///
    /// `spelling` is injected verbatim into `_`/`>`, which is exactly where
    /// serde's f64 render and JS's differ. The signature is made over the
    /// CANONICAL preimage, as the production writer does.
    async fn f1_frame_with_wire_spelling(
        pair: &crate::sea::KeyPair,
        soul: &str,
        child_key: &str,
        payload: serde_json::Value,
        state: f64,
        spelling: &str,
    ) -> String {
        let preimage = crate::sea::located_preimage(soul, child_key, &payload, state);
        let sig = crate::sea::sign::sign_bytes(preimage.as_bytes(), pair)
            .await
            .expect("sign the canonical preimage");
        // The wire value is a JSON *STRING* whose content parses as the
        // envelope: `verify_sig` does `value.as_str()` then `from_str`. Emitting
        // the object bare fails at "as_str", before any signature is looked at.
        let envelope =
            serde_json::to_string(&serde_json::json!({ ":": payload, "~": sig }).to_string())
                .expect("quote the envelope");
        // Built by concatenation, not `format!`: the frame is JSON, so `format!`
        // would require doubling every brace and the result is unreadable.
        [
            "{\"put\": {\"",
            soul,
            "\": {\"_\": {\"#\": \"",
            soul,
            "\", \">\": {\"",
            child_key,
            "\": ",
            spelling,
            "}}, \"",
            child_key,
            "\": ",
            &envelope,
            "}}, \"#\": \"f1-regression\"}",
        ]
        .concat()
    }

    /// BOTH wire spellings of the same integral state must verify.
    ///
    /// This is the regression the fix must establish: the signature covers the
    /// VALUE, not the incidental byte form a particular serializer chose.
    #[tokio::test]
    async fn integral_state_verifies_under_both_wire_spellings() {
        let pair = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}", pair.pub_key);
        let state = 1_764_331_200_000.0_f64;

        for spelling in ["1764331200000.0", "1764331200000"] {
            let msg =
                f1_frame_with_wire_spelling(&pair, &soul, "k", json!("HELLO"), state, spelling)
                    .await;
            let res = Message::try_from(&msg, Addr::noop(), false);
            assert!(
                res.is_ok(),
                "wire `>` spelled `{spelling}` must verify: it is the same f64 as the \
                 canonical form. If only one spelling passes, the verifier is still \
                 hashing the arrived bytes instead of the canonical value.\
                 \n frame: {msg}\n err: {:?}",
                res.err()
            );
        }
    }

    /// A fractional state must verify under its own spelling (control).
    ///
    /// Without this, the test above could be satisfied by a verifier that
    /// accepts ANYTHING -- the classic "reject-everything patch wearing an
    /// authentication fix's name" in reverse.
    #[tokio::test]
    async fn fractional_state_still_verifies() {
        let pair = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}", pair.pub_key);
        let msg = f1_frame_with_wire_spelling(
            &pair,
            &soul,
            "k",
            json!("HELLO"),
            1_764_331_200_000.001,
            "1764331200000.001",
        )
        .await;
        let res = Message::try_from(&msg, Addr::noop(), false);
        assert!(
            res.is_ok(),
            "fractional states agreed before the fix and must keep agreeing\n err: {:?}\n frame: {}",
            res.err(),
            msg
        );
    }

    /// ⚠️ THE GUARD THAT CANONICALISING DID NOT OPEN A REPLAY WINDOW.
    ///
    /// A frame whose wire `>` is a DIFFERENT number from the signed one must
    /// still be REFUSED. Canonicalising the render collapses `.0` vs no-`.0`
    /// because they are one value; it must NOT collapse `…000` into `…001`.
    /// If this test ever passes, the fix has made state malleable and a
    /// captured signature can be replayed at a later timestamp.
    #[tokio::test]
    async fn a_different_state_is_still_refused() {
        let pair = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}", pair.pub_key);
        // Signed over `…200000`, delivered claiming `…200001`.
        let msg = f1_frame_with_wire_spelling(
            &pair,
            &soul,
            "k",
            json!("HELLO"),
            1_764_331_200_000.0,
            "1764331200001",
        )
        .await;
        let err = Message::try_from(&msg, Addr::noop(), false)
            .expect_err("a wire `>` that differs from the signed state must be REFUSED");
        // ⚠️ A bare `is_err()` is not evidence of the property: a frame that
        // merely fails to PARSE would satisfy it. Assert the refusal came from
        // SIGNATURE VERIFICATION, which is the only path that distinguishes
        // `…200000` from `…200001`.
        assert!(
            err.to_lowercase().contains("verif"),
            "the refusal must come from signature verification, not from a parse \
             or envelope-shape failure; got: {err}"
        );
    }

    /// A non-numeric `>` must fail closed, never be hashed verbatim.
    ///
    /// Before F1 the verifier hashed whatever arrived, so `">":"abc"` was
    /// faithfully reproduced and (with a matching signature) accepted. That is
    /// now an explicit error: there is no canonical numeric form to render.
    /// Reported as a behaviour change in the lap record.
    #[tokio::test]
    async fn non_numeric_state_fails_closed() {
        let pair = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}", pair.pub_key);
        let payload = json!("HELLO");
        // Sign over a numeric state, then deliver a STRING in its place.
        let preimage = crate::sea::located_preimage(&soul, "k", &payload, 1_764_331_200_000.0);
        let sig = crate::sea::sign::sign_bytes(preimage.as_bytes(), &pair)
            .await
            .unwrap();
        let envelope =
            serde_json::to_string(&serde_json::json!({ ":": payload, "~": sig }).to_string())
                .expect("quote the envelope");
        let msg = [
            "{\"put\": {\"",
            soul.as_str(),
            "\": {\"_\": {\"#\": \"",
            soul.as_str(),
            "\", \">\": {\"k\": \"1764331200000\"}}, \"k\": ",
            envelope.as_str(),
            "}}, \"#\": \"f1-nonnum\"}",
        ]
        .concat();
        let err =
            Message::try_from(&msg, Addr::noop(), false).expect_err("a string `>` must be refused");
        assert!(
            err.contains("non-numeric"),
            "the refusal must NAME the cause; got: {err}"
        );
    }

    /// The same shape with an arbitrary attacker-chosen payload, to prove the
    /// rejection is on the SHAPE and not on any particular content.
    #[test]
    fn attacker_controlled_string_object_is_rejected() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {"evil": 1700000000000}}, "evil": "{\"pwned\":true,\"admin\":true}"}}, "#": "objbypass02"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "attacker-controlled string content must not enter a signed graph \
             just because it parses as a JSON object"
        );
    }

    /// ⚠️ THE POSITIVE CONTROL, and it is the half that makes the two tests
    /// above mean anything. Without it, a `return Err` that rejected EVERY
    /// string value would pass both of them — the fix would be a
    /// reject-everything patch wearing an authentication fix's name.
    ///
    /// A genuinely signed value still verifies. `sign_value` produces the
    /// NEW-format `{m,s}` envelope; the point here is only that a real
    /// envelope is still accepted after the old-format branch learned to
    /// reject non-envelopes.
    #[tokio::test]
    async fn genuine_signed_envelope_is_still_accepted() {
        let pair = crate::sea::generate_pair().await.unwrap();
        let soul = format!("~{}", pair.pub_key);
        // Reuse the proven old-format builder: `{":", "~"}` envelope, no cert,
        // no putter claim. If this frame were rejected the fix would be a
        // blanket refusal rather than an authentication fix.
        let msg = cert_put(&pair, &soul, "k", json!("hello"), 1000.0, None, None).await;
        assert!(
            Message::try_from(&msg, Addr::noop(), false).is_ok(),
            "the fix must not reject a genuine signed envelope"
        );
    }

    /// A child that has NO entry in `>` must be rejected even when `>` itself
    /// is present and non-empty.
    ///
    /// ⚠️ **THE FIXTURE IS THE WHOLE TEST HERE, and the first version got it
    /// wrong.** It put a plain-string sibling beside the forged key, and a
    /// plain string in signed space is rejected by the *pre-existing*
    /// non-envelope guard — so the test passed in the reverted state for a
    /// reason that had nothing to do with the property it names. Found by
    /// running the falsifier and getting 2 reds where 3 were predicted
    /// (`falsifier_reality_check` §⑫: a fixture that can fail for two reasons
    /// names neither).
    ///
    /// This fixture discriminates: `>` names a key that does not exist in the
    /// node, so the verification loop visits zero children and finds nothing
    /// wrong. Only the per-child sweep can catch `evil`, and only if the sweep
    /// exists. Verified both ways — ACCEPTED when the sweep is disabled.
    #[test]
    fn unstated_sibling_beside_a_stated_child_is_rejected() {
        let msg = r##"{"put": {"~abc.def": {"_": {"#": "~abc.def", ">": {"stated_but_absent": 1700000000000}}, "evil": "forged"}}, "#": "mixedsib01"}"##;
        assert!(
            Message::try_from(msg, Addr::noop(), false).is_err(),
            "a child with no entry in `>` must be rejected even when `>` is \
             present and non-empty — gun: `no state.`"
        );
    }

    /// THE OTHER DIRECTION — public space must be UNCHANGED.
    ///
    /// The three tests above are only correct if they did not make BEAM
    /// stricter than Gun everywhere. Gun's `check.any` runs for a soul that
    /// claims no pubkey, and it imposes no metadata requirement. Without this
    /// control, a blanket rejection would pass all three and break every
    /// legitimate public write.
    #[test]
    fn metadata_less_public_write_is_still_accepted() {
        let msg = r##"{"put": {"plain/soul": {"foo": "bar"}}, "#": "pubspace01"}"##;
        Message::try_from(msg, Addr::noop(), true)
            .expect("a public-space write with no metadata must still be accepted");
    }
}
