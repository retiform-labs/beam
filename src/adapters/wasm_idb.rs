//! IndexedDB storage adapter — persistent browser storage for BEAM.
//!
//! This is the browser counterpart to [`RedbStorage`](crate::adapters::RedbStorage).
//! It uses the browser's IndexedDB API via `web-sys` to persist graph data
//! across page reloads.
//!
//! # Architecture
//!
//! - **Object store**: `beam_data` — key-value store where key = soul (node ID),
//!   value = serialized `Children` (postcard, base64-encoded)
//! - **Database name**: `beam` (configurable via [`WasmIdbStorage::with_name`])
//! - **Schema version**: 1
//!
//! # Async Pattern
//!
//! IndexedDB is inherently callback-based in the browser. This adapter uses
//! `wasm_bindgen` closures to handle request callbacks. Each operation:
//!
//! 1. Creates a transaction + object store
//! 2. Creates a request (get/put)
//! 3. Registers success/error closures on the request
//! 4. Closures are leaked to the JS heap (same pattern as WasmWsConn)
//!
//! # Conflict Resolution
//!
//! Same as MemoryStorage: last-write-wins per child, using `updated_at`
//! timestamps. On `Get`, data is read from IndexedDB and merged with any
//! in-memory cache. On `Put`, data is written through to IndexedDB.

use crate::actor::{Actor, ActorContext};
use crate::message::{BatchPut, Get, Message, Put};
use crate::types::*;
use crate::utils::{FxHashMap, FxHashSet};
use arena_btreemap::BTreeMap;
use async_trait::async_trait;
use base64::Engine as _;
use log::{error, info, warn};
use std::sync::Arc;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{IdbDatabase, IdbRequest, IdbTransactionMode, IdbVersionChangeEvent};

/// IndexedDB storage adapter for browser/WASM.
///
/// Persists graph data to the browser's IndexedDB. Each soul (node ID) is
/// stored as a key-value entry in the `beam_data` object store. Values are
/// serialized as postcard bytes (base64-encoded for IDB string storage).
///
/// Created with [`WasmIdbStorage::new`] and registered as an actor via
/// [`ActorContext::start_actor`].
pub struct WasmIdbStorage {
    /// The open IndexedDB database handle.
    db: Option<IdbDatabase>,
    /// In-memory write cache for fast reads of recently written data.
    /// IndexedDB reads are async; the cache provides synchronous reads
    /// for data that was recently written.
    cache: Arc<parking_lot::RwLock<FxHashMap<String, Children>>>,
    /// Database name (default: "beam").
    db_name: String,
    /// Object store name (default: "beam_data").
    store_name: String,
    /// Flag to track if DB initialization is in progress.
    db_ready: bool,
}

impl Default for WasmIdbStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmIdbStorage {
    /// Creates a new IndexedDB storage adapter.
    ///
    /// The database is opened asynchronously. Until it's ready, reads fall
    /// back to the in-memory cache and writes are buffered.
    pub fn new() -> Self {
        Self {
            db: None,
            cache: Arc::new(parking_lot::RwLock::new(FxHashMap::default())),
            db_name: "beam".to_string(),
            store_name: "beam_data".to_string(),
            db_ready: false,
        }
    }

    /// Creates a new adapter with a custom database name.
    pub fn with_name(db_name: &str) -> Self {
        Self {
            db: None,
            cache: Arc::new(parking_lot::RwLock::new(FxHashMap::default())),
            db_name: db_name.to_string(),
            store_name: "beam_data".to_string(),
            db_ready: false,
        }
    }

    /// Asynchronously opens the database and calls the callback when ready.
    ///
    /// Uses the standard wasm-bindgen closure pattern.
    fn open_db_async(&mut self, on_ready: Box<dyn FnOnce(IdbDatabase)>) {
        let window = match web_sys::window() {
            Some(w) => w,
            None => {
                error!("WasmIdbStorage: no window available");
                return;
            }
        };
        let idb = match window.indexed_db() {
            Ok(Some(idb)) => idb,
            _ => {
                error!("WasmIdbStorage: no IndexedDB available");
                return;
            }
        };
        let request = match idb.open_with_u32(&self.db_name, 1) {
            Ok(r) => r,
            Err(e) => {
                error!("WasmIdbStorage: open error: {:?}", e);
                return;
            }
        };

        let store_name = self.store_name.clone();
        let onupgradeneeded: Closure<dyn FnMut(IdbVersionChangeEvent)> =
            Closure::new(move |event: IdbVersionChangeEvent| {
                let request: IdbRequest = event.target().unwrap().unchecked_into();
                if let Ok(db_result) = request.result() {
                    let db: IdbDatabase = db_result.unchecked_into();
                    let _ = db.create_object_store(&store_name);
                    info!("WasmIdbStorage: created object store");
                }
            });
        request.set_onupgradeneeded(Some(onupgradeneeded.as_ref().unchecked_ref()));
        onupgradeneeded.forget();

        let mut on_ready_opt = Some(on_ready);
        let on_ready_wrapped: Closure<dyn FnMut(JsValue)> = Closure::new(move |_event: JsValue| {
            let event: web_sys::Event = _event.unchecked_into();
            let target = event.target().unwrap();
            let request: IdbRequest = target.unchecked_into();
            match request.result() {
                Ok(db_result) => {
                    let db: IdbDatabase = db_result.unchecked_into();
                    info!("WasmIdbStorage: database opened");
                    if let Some(cb) = on_ready_opt.take() {
                        cb(db);
                    }
                }
                Err(e) => {
                    error!("WasmIdbStorage: open success callback error: {:?}", e);
                }
            }
        });
        request.set_onsuccess(Some(on_ready_wrapped.as_ref().unchecked_ref()));
        on_ready_wrapped.forget();

        let onerror: Closure<dyn FnMut(JsValue)> = Closure::new(move |event: JsValue| {
            error!("WasmIdbStorage: database open error: {:?}", event);
        });
        request.set_onerror(Some(onerror.as_ref().unchecked_ref()));
        onerror.forget();
    }

    /// Serializes Children to postcard bytes for IndexedDB storage.
    ///
    /// Uses the same postcard wire format as the Node.js fs and OPFS adapters
    /// for cross-format consistency. Data is stored as a base64-encoded string
    /// because IndexedDB string keys are more portable across browsers.
    fn serialize_children(children: &Children) -> String {
        // Convert BTreeMap<String, NodeData> to a serializable format
        let map: FxHashMap<String, (Value, f64)> = children
            .iter()
            .map(|(k, v)| (k.clone(), (v.value.clone(), v.updated_at)))
            .collect();
        let bytes = postcard::to_allocvec(&map).unwrap_or_default();
        // Encode as base64 for safe string storage in IndexedDB
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    }

    /// Deserializes Children from a postcard-encoded base64 string.
    ///
    /// Falls back to JSON deserialization for backward compatibility with
    /// databases created before the postcard migration.
    fn deserialize_children(stored: &str) -> Children {
        if stored.is_empty() {
            return BTreeMap::default();
        }

        // Try postcard (base64-encoded) first
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(stored) {
            if let Ok(map) = postcard::from_bytes::<FxHashMap<String, (Value, f64)>>(&bytes) {
                return map
                    .into_iter()
                    .map(|(k, (value, updated_at))| (k, NodeData { value, updated_at }))
                    .collect();
            }
        }

        // Fallback: try JSON for backward compatibility with old IDB databases
        match serde_json::from_str::<FxHashMap<String, (Value, f64)>>(stored) {
            Ok(map) => map
                .into_iter()
                .map(|(k, (value, updated_at))| (k, NodeData { value, updated_at }))
                .collect(),
            Err(e) => {
                warn!("WasmIdbStorage: deserialize error: {}", e);
                BTreeMap::default()
            }
        }
    }

    /// Handles a Get request by checking the cache first, then IndexedDB.
    fn handle_get(&self, get: Get, ctx: &ActorContext) {
        // Check cache first (fast path)
        if let Some(children) = self.cache.read().get(&get.node_id).cloned() {
            self.reply_get(&get, children, ctx);
            return;
        }

        // Cache miss: try IndexedDB
        let db = match &self.db {
            Some(db) => db,
            None => {
                // DB not ready, reply with empty
                self.reply_get_empty(&get, ctx);
                return;
            }
        };

        let node_id = get.node_id.clone();
        let from = get.from.clone();
        let get_id = get.id.clone();
        let child_key = get.child_key.clone();
        let my_addr = ctx.addr.clone();
        let cache = self.cache.clone();

        let tx = match db
            .transaction_with_str_and_mode(&self.store_name, IdbTransactionMode::Readonly)
        {
            Ok(tx) => tx,
            Err(e) => {
                error!("WasmIdbStorage: transaction error: {:?}", e);
                self.reply_get_empty(&get, ctx);
                return;
            }
        };
        let store = match tx.object_store(&self.store_name) {
            Ok(s) => s,
            Err(e) => {
                error!("WasmIdbStorage: object store error: {:?}", e);
                self.reply_get_empty(&get, ctx);
                return;
            }
        };
        let request = match store.get(&JsValue::from_str(&node_id)) {
            Ok(r) => r,
            Err(e) => {
                error!("WasmIdbStorage: get request error: {:?}", e);
                self.reply_get_empty(&get, ctx);
                return;
            }
        };

        let onsuccess: Closure<dyn FnMut(JsValue)> = Closure::new(move |event: JsValue| {
            let event: web_sys::Event = event.unchecked_into();
            let target = event.target().unwrap();
            let request: IdbRequest = target.unchecked_into();
            match request.result() {
                Ok(result) => {
                    if result.is_null() || result.is_undefined() {
                        // Key not found
                        let mut reply_with_nodes = BTreeMap::default();
                        reply_with_nodes.insert(node_id.clone(), BTreeMap::default());
                        let put = Put::new(reply_with_nodes, Some(get_id.clone()), my_addr.clone());
                        let _ = from.send(Message::Put(put));
                        return;
                    }
                    let stored = result.as_string().unwrap_or_default();
                    let children = WasmIdbStorage::deserialize_children(&stored);
                    // Cache the result
                    cache.write().insert(node_id.clone(), children.clone());
                    // Reply
                    let reply_with_children = match &child_key {
                        Some(ck) => match children.get(ck) {
                            Some(cv) => {
                                let mut r = BTreeMap::default();
                                r.insert(ck.clone(), cv.clone());
                                r
                            }
                            None => return,
                        },
                        None => children.clone(),
                    };
                    let mut reply_with_nodes = BTreeMap::default();
                    reply_with_nodes.insert(node_id.clone(), reply_with_children);
                    let put = Put::new(reply_with_nodes, Some(get_id.clone()), my_addr.clone());
                    let _ = from.send(Message::Put(put));
                }
                Err(e) => {
                    error!("WasmIdbStorage: get result error: {:?}", e);
                }
            }
        });
        request.set_onsuccess(Some(onsuccess.as_ref().unchecked_ref()));
        onsuccess.forget();

        let onerror: Closure<dyn FnMut(JsValue)> = Closure::new(move |event: JsValue| {
            error!("WasmIdbStorage: get request error: {:?}", event);
        });
        request.set_onerror(Some(onerror.as_ref().unchecked_ref()));
        onerror.forget();
    }

    /// Replies to a Get with children data (from cache).
    fn reply_get(&self, get: &Get, children: Children, ctx: &ActorContext) {
        let reply_with_children = match &get.child_key {
            Some(ck) => match children.get(ck) {
                Some(cv) => {
                    let mut r = BTreeMap::default();
                    r.insert(ck.clone(), cv.clone());
                    r
                }
                None => return,
            },
            None => children,
        };
        let mut reply_with_nodes = BTreeMap::default();
        reply_with_nodes.insert(get.node_id.clone(), reply_with_children);
        #[allow(clippy::mutable_key_type)]
        let mut recipients = FxHashSet::default();
        recipients.insert(get.from.clone());
        let put = Put::new(reply_with_nodes, Some(get.id.clone()), ctx.addr.clone());
        let _ = get.from.send(Message::Put(put));
    }

    /// Replies to a Get with empty data (node not found).
    fn reply_get_empty(&self, get: &Get, ctx: &ActorContext) {
        let mut reply_with_nodes = BTreeMap::default();
        reply_with_nodes.insert(get.node_id.clone(), BTreeMap::default());
        let put = Put::new(reply_with_nodes, Some(get.id.clone()), ctx.addr.clone());
        let _ = get.from.send(Message::Put(put));
    }

    /// Handles a Put by writing to cache + IndexedDB (write-through).
    fn handle_put(&mut self, put: Put, ctx: &ActorContext) {
        // Apply to cache first (synchronous, fast path)
        for (node_id, update_data) in put.updated_nodes.iter().rev() {
            // Skip internal control keys (e.g. _ack, _err, _flushed).
            // These are protocol sentinels that travel as NODE IDS;
            // persisting one would materialise mesh machinery as
            // user data. Same guard as redb/fjall/persy.
            // See crate::lww::is_control_node_id.
            if crate::lww::is_control_node_id(node_id) {
                continue;
            }
            let mut write = self.cache.write();
            if let Some(children) = write.get_mut(node_id) {
                for (child_id, child_data) in update_data {
                    // Shared tie-break - newer timestamp wins; on a tie the
                    // lexicographically greater wire encoding wins. See crate::lww.
                    let replace = match children.get(child_id) {
                        Some(existing) => crate::lww::should_replace(existing, child_data),
                        None => true,
                    };
                    if replace {
                        children.insert(child_id.clone(), child_data.clone());
                    }
                }
            } else {
                write.insert(node_id.to_string(), update_data.clone());
            }
        }

        // Write through to IndexedDB (async, fire-and-forget)
        if let Some(db) = &self.db {
            for (node_id, update_data) in put.updated_nodes.iter() {
                // Skip control node ids here too. The cache loop above
                // already skips them, so for the adapters that read the
                // cache this would otherwise serialise an
                // `unwrap_or_default()` EMPTY node and materialise mesh
                // machinery on disk as user data. See
                // crate::lww::is_control_node_id.
                if crate::lww::is_control_node_id(node_id) {
                    continue;
                }
                let serialized = WasmIdbStorage::serialize_children(update_data);
                let tx = match db
                    .transaction_with_str_and_mode(&self.store_name, IdbTransactionMode::Readwrite)
                {
                    Ok(tx) => tx,
                    Err(e) => {
                        error!("WasmIdbStorage: put transaction error: {:?}", e);
                        continue;
                    }
                };
                let store = match tx.object_store(&self.store_name) {
                    Ok(s) => s,
                    Err(e) => {
                        error!("WasmIdbStorage: put object store error: {:?}", e);
                        continue;
                    }
                };
                let _ = store
                    .put_with_key(&JsValue::from_str(&serialized), &JsValue::from_str(node_id));
            }
        }

        // Send ack
        self.send_put_ack(&put, ctx);
    }

    /// Sends a put ack back to the originating node.
    fn send_put_ack(&self, put: &Put, ctx: &ActorContext) {
        let mut ack_children = BTreeMap::default();
        ack_children.insert(
            crate::sentinel::ACK.to_string(),
            NodeData {
                value: Value::Text("ok".to_string()),
                updated_at: web_time::SystemTime::now()
                    .duration_since(web_time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as f64,
            },
        );
        let mut nodes = BTreeMap::default();
        nodes.insert(crate::sentinel::ACK.to_string(), ack_children);
        let ack = Put::new(nodes, Some(put.id.clone()), ctx.addr.clone());
        let _ = put.from.send(Message::Put(ack));
    }

    /// Handles a BatchPut by applying each put and sending a single ack.
    fn handle_batch_put(&mut self, batch: BatchPut, ctx: &ActorContext) {
        for put in batch.puts.iter() {
            // Apply to cache
            for (node_id, update_data) in put.updated_nodes.iter().rev() {
                // Skip internal control keys (e.g. _ack, _err, _flushed).
                // These are protocol sentinels that travel as NODE IDS;
                // persisting one would materialise mesh machinery as
                // user data. Same guard as redb/fjall/persy.
                // See crate::lww::is_control_node_id.
                if crate::lww::is_control_node_id(node_id) {
                    continue;
                }
                let mut write = self.cache.write();
                if let Some(children) = write.get_mut(node_id) {
                    for (child_id, child_data) in update_data {
                        // Shared tie-break - newer timestamp wins; on a tie the
                        // lexicographically greater wire encoding wins. See crate::lww.
                        let replace = match children.get(child_id) {
                            Some(existing) => crate::lww::should_replace(existing, child_data),
                            None => true,
                        };
                        if replace {
                            children.insert(child_id.clone(), child_data.clone());
                        }
                    }
                } else {
                    write.insert(node_id.to_string(), update_data.clone());
                }
            }
        }

        // Write through to IndexedDB
        if let Some(db) = &self.db {
            for put in batch.puts.iter() {
                for (node_id, update_data) in put.updated_nodes.iter() {
                    // Skip control node ids here too. The cache loop above
                    // already skips them, so for the adapters that read the
                    // cache this would otherwise serialise an
                    // `unwrap_or_default()` EMPTY node and materialise mesh
                    // machinery on disk as user data. See
                    // crate::lww::is_control_node_id.
                    if crate::lww::is_control_node_id(node_id) {
                        continue;
                    }
                    let serialized = WasmIdbStorage::serialize_children(update_data);
                    let tx = match db.transaction_with_str_and_mode(
                        &self.store_name,
                        IdbTransactionMode::Readwrite,
                    ) {
                        Ok(tx) => tx,
                        Err(e) => {
                            error!("WasmIdbStorage: batch put tx error: {:?}", e);
                            continue;
                        }
                    };
                    let store = match tx.object_store(&self.store_name) {
                        Ok(s) => s,
                        Err(e) => {
                            error!("WasmIdbStorage: batch put store error: {:?}", e);
                            continue;
                        }
                    };
                    let _ = store
                        .put_with_key(&JsValue::from_str(&serialized), &JsValue::from_str(node_id));
                }
            }
        }

        // Send batch ack
        let mut ack_children = BTreeMap::default();
        ack_children.insert(
            crate::sentinel::ACK.to_string(),
            NodeData {
                value: Value::Text("ok".to_string()),
                updated_at: web_time::SystemTime::now()
                    .duration_since(web_time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as f64,
            },
        );
        let mut nodes = BTreeMap::default();
        nodes.insert(crate::sentinel::ACK.to_string(), ack_children);
        let ack = Put::new(nodes, Some(batch.id.clone()), ctx.addr.clone());
        let _ = batch.from.send(Message::Put(ack));
    }
}

#[async_trait]
impl Actor for WasmIdbStorage {
    async fn pre_start(&mut self, _ctx: &ActorContext) {
        info!("WasmIdbStorage adapter starting");

        // Open the database asynchronously. The db handle will be set
        // when the success callback fires.
        let db_handle: Arc<parking_lot::Mutex<Option<IdbDatabase>>> =
            Arc::new(parking_lot::Mutex::new(None));

        let db_handle_for_cb = db_handle.clone();
        let _self_cache = self.cache.clone();

        self.open_db_async(Box::new(move |db| {
            *db_handle_for_cb.lock() = Some(db);
            info!("WasmIdbStorage: database ready");
        }));

        // Poll for the db handle (the callback may fire synchronously
        // during open_db_async in some browsers)
        if let Some(db) = db_handle.lock().take() {
            self.db = Some(db);
            self.db_ready = true;
        }
        // If not ready yet, the callback will fire later. Puts will go to
        // cache, Gets will check cache first. DB will be available for
        // subsequent operations once the success callback completes.
    }

    async fn handle(&mut self, message: Arc<Message>, ctx: &ActorContext) {
        match &*message {
            Message::Get(get) => self.handle_get(get.clone(), ctx),
            Message::Put(put) => self.handle_put(put.clone(), ctx),
            Message::Flush(flush) => {
                // IndexedDB writes are flushed immediately (write-through).
                // Ack the barrier so callers don't hang.
                let mut ack = BTreeMap::default();
                ack.insert(
                    "_flushed".to_string(),
                    NodeData {
                        value: Value::Text("true".to_string()),
                        updated_at: web_time::SystemTime::now()
                            .duration_since(web_time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as f64,
                    },
                );
                let mut nodes = BTreeMap::default();
                nodes.insert(crate::sentinel::ACK.to_string(), ack);
                let put = Put::new(nodes, Some(flush.id.clone()), ctx.addr.clone());
                let _ = flush.from.send(Message::Put(put));
            }
            Message::BatchPut(batch) => self.handle_batch_put(batch.clone(), ctx),
            _ => {}
        }
    }
}

// Per-adapter LWW + control-node tests.
//
// These live in the adapter file rather than in `src/wasm_tests.rs` so they
// can reach the private `handle_put` and the private `cache`. They are
// `#[wasm_bindgen_test]`, not `#[test]`: a plain `#[test]` in this crate
// COMPILES for wasm32 but never EXECUTES -- the wasm test harness only runs
// bindgen-annotated tests (measured; `cargo test --target wasm32-unknown-unknown`
// reports "no tests to run" for plain `#[test]`).
//
// Run with:
//   CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//     cargo test --target wasm32-unknown-unknown --no-default-features --lib
//
// `WasmIdbStorage::new()` leaves `db: None`, so `handle_put`'s
// write-through branch is skipped entirely and the assertions observe the
// in-memory merge only -- no browser IndexedDB required. That is exactly the
// code path under test: the LWW tie-break and the `_`-prefix guard.
#[cfg(all(test, target_arch = "wasm32"))]
mod lww_tests {
    use super::*;
    use crate::actor::{ActorContext, Addr};
    use wasm_bindgen_test::*;

    fn data(v: &str, ts: f64) -> NodeData {
        NodeData {
            value: Value::Text(v.to_string()),
            updated_at: ts,
        }
    }

    fn tomb(ts: f64) -> NodeData {
        NodeData {
            value: Value::Null,
            updated_at: ts,
        }
    }

    fn put_of(node: &str, key: &str, child: NodeData) -> Put {
        let mut children = BTreeMap::default();
        children.insert(key.to_string(), child);
        let mut nodes = BTreeMap::default();
        nodes.insert(node.to_string(), children);
        Put::new(nodes, Some("t".to_string()), Addr::noop())
    }

    fn ctx() -> ActorContext {
        ActorContext::new("wasm-idb-test".to_string())
    }

    fn read(storage: &WasmIdbStorage, node: &str, key: &str) -> Option<NodeData> {
        storage
            .cache
            .read()
            .get(node)
            .and_then(|c| c.get(key).cloned())
    }

    /// * The convergence falsifier: same two equal-timestamp puts in both
    /// arrival orders must leave identical state. Under incoming-wins one
    /// order flips; under existing-wins the other does.
    #[wasm_bindgen_test]
    fn equal_timestamp_ties_converge_across_arrival_orders() {
        let c = ctx();

        let mut fwd = WasmIdbStorage::new();
        fwd.handle_put(put_of("n", "k", data("a", 42.0)), &c);
        fwd.handle_put(put_of("n", "k", data("b", 42.0)), &c);
        let f = read(&fwd, "n", "k").map(|n| n.value);

        let mut rev = WasmIdbStorage::new();
        rev.handle_put(put_of("n", "k", data("b", 42.0)), &c);
        rev.handle_put(put_of("n", "k", data("a", 42.0)), &c);
        let r = read(&rev, "n", "k").map(|n| n.value);

        assert_eq!(f, r, "wasm_idb must converge regardless of arrival order");
        assert_eq!(f, Some(Value::Text("b".to_string())));
    }

    /// Equal timestamps, incoming SMALLER keeps the incumbent -- the
    /// direction that fails under an incoming-wins rule.
    #[wasm_bindgen_test]
    fn equal_timestamp_incoming_smaller_keeps() {
        let c = ctx();
        let mut s = WasmIdbStorage::new();
        s.handle_put(put_of("n", "k", data("b", 5.0)), &c);
        s.handle_put(put_of("n", "k", data("a", 5.0)), &c);
        assert_eq!(
            read(&s, "n", "k").map(|n| n.value),
            Some(Value::Text("b".to_string()))
        );
    }

    /// ADVERSARIAL: a tombstone at an equal timestamp sorts above a quoted
    /// string and must overwrite it; the reverse order must not resurrect.
    #[wasm_bindgen_test]
    fn equal_timestamp_tombstone_overwrites_live_string() {
        let c = ctx();

        let mut live_then_tomb = WasmIdbStorage::new();
        live_then_tomb.handle_put(put_of("n", "k", data("live", 7.0)), &c);
        live_then_tomb.handle_put(put_of("n", "k", tomb(7.0)), &c);
        assert_eq!(
            read(&live_then_tomb, "n", "k").map(|n| n.value),
            Some(Value::Null),
            "a tombstone at equal state must overwrite a live string"
        );

        let mut tomb_then_live = WasmIdbStorage::new();
        tomb_then_live.handle_put(put_of("n", "k", tomb(7.0)), &c);
        tomb_then_live.handle_put(put_of("n", "k", data("live", 7.0)), &c);
        assert_eq!(
            read(&tomb_then_live, "n", "k").map(|n| n.value),
            Some(Value::Null),
            "a string sorts below null, so it cannot dislodge a tombstone"
        );
    }

    /// `_`-prefixed control souls must never enter the cache -- the read path
    /// for this adapter -- covering BOTH the single-put and batch-put handlers,
    /// each of which carries its own copy of the guard.
    ///
    /// SCOPE, STATED PRECISELY: with `new()` the backing store is not open
    /// (`db: None` / `db_ready: false`), so this asserts the MERGE and the
    /// READ PATH, not the persistence layer. It is not a vacuous test -- the
    /// cache genuinely holds the guard's decision and a regression that
    /// dropped it would put `_ack` in the cache -- but it says nothing about
    /// whether a sentinel could reach the store. That question is separate and
    /// reported separately as an untested surface.
    #[wasm_bindgen_test]
    fn underscore_control_nodes_are_not_persisted() {
        let c = ctx();
        let mut s = WasmIdbStorage::new();

        s.handle_put(put_of("_ack", "x", data("v", 1.0)), &c);
        s.handle_put(put_of("real", "x", data("v", 1.0)), &c);

        assert!(
            !s.cache.read().contains_key("_ack"),
            "the _ack sentinel must not be stored as a graph node"
        );
        assert!(
            s.cache.read().contains_key("real"),
            "ordinary user nodes must still be stored"
        );

        let batch = BatchPut::new(
            vec![
                put_of("_flushed", "x", data("v", 1.0)),
                put_of("real_batch", "x", data("v", 1.0)),
            ],
            Addr::noop(),
        );
        s.handle_batch_put(batch, &c);

        assert!(
            !s.cache.read().contains_key("_flushed"),
            "the _flushed sentinel must not be stored via the batch path"
        );
        assert!(
            s.cache.read().contains_key("real_batch"),
            "ordinary nodes must still land via the batch path"
        );
    }
}
