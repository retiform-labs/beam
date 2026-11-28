//! Mechanical census: EVERY `updated_nodes` iteration in the wasm
//! write-through adapters must carry the `_`-control-node guard.
//!
//! ## Why this test exists
//!
//! Each wasm adapter (`wasm_idb`, `wasm_opfs`, `wasm_node_fs`) handles a put
//! in two passes: a synchronous **cache** merge, then an asynchronous
//! **write-through** to the real store. Both passes iterate
//! `put.updated_nodes`, and both MUST skip `_`-prefixed control node ids
//! (`_ack`, `_err`, `_flushed`, …) — protocol sentinels that travel as node
//! ids. Persisting one materialises mesh machinery as user data.
//!
//! The cache pass had the guard for a long time; the write-through pass did
//! not, in **six** loops across the three files. For `wasm_idb` the effect was
//! a spurious persisted node; for `wasm_opfs`/`wasm_node_fs` it was worse —
//! those loops read the cache back and `serialize_children` it, so an
//! unguarded iteration wrote an `unwrap_or_default()` **empty** node to disk
//! under a sentinel's name.
//!
//! ## Why a source scan rather than a unit test
//!
//! The adapter modules are `#[cfg(target_arch = "wasm32")]`, so no native test
//! can call `handle_put`. And the state that distinguishes the two designs is
//! the *store*, which needs a real IndexedDB/OPFS/fs surface. The property we
//! can and must pin natively is simply: **no unguarded iteration exists in the
//! source.** A future loop added without the guard then fails here, at
//! `cargo test`, on every platform — which is the whole point of a mechanical
//! check over a remembered instruction.
//!
//! ## Falsifier
//!
//! Deleting any single guard line must fail this test, naming the file and the
//! line of the loop that lost it.

use std::fs;
use std::path::Path;

/// The three wasm write-through adapters, relative to the crate root.
const ADAPTERS: [&str; 3] = [
    "src/adapters/wasm_idb.rs",
    "src/adapters/wasm_opfs.rs",
    "src/adapters/wasm_node_fs.rs",
];

/// How far below a loop header the guard may legitimately sit.
///
/// The guard is placed first in the body, but a comment block precedes it in
/// some sites, so allow a small window rather than requiring line 1.
const GUARD_WINDOW: usize = 12;

#[test]
fn every_updated_nodes_loop_skips_control_node_ids() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut failures: Vec<String> = Vec::new();
    let mut total_loops = 0usize;

    for rel in ADAPTERS {
        let path = Path::new(root).join(rel);
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let lines: Vec<&str> = src.lines().collect();

        for (idx, line) in lines.iter().enumerate() {
            // Only ITERATION sites. A `.iter().rev()` in the cache pass counts
            // too — the guard is required there as well.
            if !line.contains("updated_nodes.iter()") {
                continue;
            }
            total_loops += 1;

            let end = (idx + GUARD_WINDOW).min(lines.len());
            let window = &lines[idx..end];
            let guarded = window
                .iter()
                .any(|l| l.contains("is_control_node_id(node_id)"));

            if !guarded {
                failures.push(format!(
                    "{}:{} — loop over `updated_nodes` has no \
                     `is_control_node_id(node_id)` guard within {GUARD_WINDOW} lines:\n    {}",
                    rel,
                    idx + 1,
                    line.trim()
                ));
            }
        }
    }

    assert!(
        total_loops >= 12,
        "expected at least 12 `updated_nodes` iterations across the wasm adapters \
         (4 per file: cache single, cache batch, write-through single, \
         write-through batch); found {total_loops}. If loops were legitimately \
         removed, update this floor deliberately rather than deleting the test."
    );

    assert!(
        failures.is_empty(),
        "control-node guard census FAILED for {} loop(s):\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// The census must actually be able to fail.
///
/// A source scan that matches nothing is green for the wrong reason. This test
/// pins the two halves of the instrument: the needle it looks for, and the
/// simple count of loops it expects to examine. If this passes and the census
/// above passes, the scan saw real code.
#[test]
fn census_instrument_is_live() {
    let root = env!("CARGO_MANIFEST_DIR");
    let src = fs::read_to_string(Path::new(root).join("src/adapters/wasm_idb.rs"))
        .expect("wasm_idb.rs must exist");

    assert!(
        src.contains("updated_nodes.iter()"),
        "the census needle `updated_nodes.iter()` must appear in wasm_idb.rs — \
         if this fails the adapter was restructured and the census needs updating"
    );
    assert!(
        src.contains("is_control_node_id(node_id)"),
        "the guard line must appear in wasm_idb.rs — if this fails the census is \
         asserting on a file that no longer has the construct it checks for"
    );

    // Guard against the classic vacuous instrument: confirm we are reading the
    // real file and not an empty string from a path that silently resolved.
    assert!(
        src.len() > 10_000,
        "wasm_idb.rs is implausibly small ({} bytes) — the census may be reading \
         the wrong file",
        src.len()
    );
}
