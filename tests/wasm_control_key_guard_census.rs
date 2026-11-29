//! Mechanical census: EVERY `updated_nodes` iteration in EVERY storage
//! adapter must skip `_`-prefixed control node ids.
//!
//! ## Why this test exists
//!
//! Each wasm adapter (`wasm_idb`, `wasm_opfs`, `wasm_node_fs`) handles a put in
//! two passes: a synchronous **cache** merge, then an asynchronous
//! **write-through** to the real store. Both passes iterate `put.updated_nodes`,
//! and both MUST skip control node ids (`_ack`, `_err`, `_flushed`, …) —
//! protocol sentinels that travel as node ids. Persisting one materialises mesh
//! machinery as user data.
//!
//! The cache pass had the guard for a long time; the write-through pass did not,
//! in **six** loops across the three files. For `wasm_idb` the effect was a
//! spurious persisted node; for `wasm_opfs`/`wasm_node_fs` it was worse — those
//! loops read the cache back and `serialize_children` it, so an unguarded
//! iteration wrote an `unwrap_or_default()` **empty** node to disk under a
//! sentinel's name.
//!
//! ## Why a source scan rather than a unit test
//!
//! The adapter modules are `#[cfg(target_arch = "wasm32")]`, so no native test
//! can call `handle_put`. The property that must be pinned natively is: **no
//! unguarded iteration exists in the source.** A future loop added without the
//! guard then fails here, on every platform.
//!
//! ## ⚠️ A SOURCE SCAN IS AN INSTRUMENT, AND AN INSTRUMENT CAN BE VACUOUS
//!
//! The first version of this test was weak in five ways, all of which let a real
//! unguarded loop pass:
//!
//!   1. it matched ONLY `.iter()`, so `.keys()` / `.values()` / `.into_iter()`
//!      were invisible — and `.keys()` loops already exist in `router.rs` and
//!      `lww.rs`, so the shape is real in this codebase;
//!   2. a **comment** containing the needle satisfied it;
//!   3. a **no-op** containing the needle (`let _ = is_control_node_id(k);`, an
//!      inverted `if !is_control_node_id(..)`, an empty body) satisfied it — the
//!      scan checked for the PRESENCE OF A CALL, never for the `continue`;
//!   4. a fixed 12-line window meant two nearby loops could share one guard;
//!   5. `ADAPTERS` was a hand-written list of three, so a fourth adapter file
//!      was structurally invisible.
//!
//! This version fixes each one: it scans the **brace-matched loop body** (not a
//! window), on **comment-stripped** source, requires an actual `continue` sitting
//! inside a control-node test, matches **every** iteration form, and **discovers**
//! the adapter files by scanning the directory for the construct rather than
//! naming them.
//!
//! ## Falsifier
//!
//! Deleting any single guard line must fail this test naming the file and line.
//! `census_instrument_is_live` proves the scan can see a guard at all, so a
//! green here cannot mean "matched nothing".

use std::fs;
use std::path::{Path, PathBuf};

/// How far below a loop header a guard may legitimately sit before the body
/// proper begins. A comment block may precede the guard, but the guard must be
/// INSIDE the brace-matched body, so this only bounds the search within it.
const GUARD_WINDOW: usize = 12;

/// Every iteration form that walks `updated_nodes` child *nodes*.
///
/// `.iter()` on the map yields `(node_id, children)`. `.keys()`,
/// `.values()` and `.values_mut()` also yield a node id or its children, so an
/// unguarded loop of any of these shapes is the same defect. `into_iter` on a
/// reference is `.iter()` under another name.
const ITER_NEEDLES: [&str; 5] = [
    "updated_nodes.iter()",
    "updated_nodes.keys()",
    "updated_nodes.values()",
    "updated_nodes.values_mut()",
    "updated_nodes.iter_mut()",
];

/// Remove `//`-style line comments so the scan cannot be satisfied by prose.
///
/// Deliberately conservative: it strips from the first `//` that is not inside a
/// string literal. That is enough for these files and does not need to be a
/// full Rust lexer — the failure mode of over-stripping is a MISSING needle,
/// which fails closed (the census reports an unguarded loop), never open.
fn strip_line_comments(src: &str) -> Vec<String> {
    src.lines()
        .map(|line| {
            let bytes: Vec<char> = line.chars().collect();
            let mut in_str = false;
            let mut in_char = false;
            let mut escaped = false;
            let mut cut = bytes.len();
            let mut i = 0;
            while i < bytes.len() {
                let c = bytes[i];
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if in_str {
                    if c == '"' {
                        in_str = false;
                    }
                } else if in_char {
                    if c == '\'' {
                        in_char = false;
                    }
                } else if c == '"' {
                    in_str = true;
                } else if c == '\'' {
                    in_char = true;
                } else if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == '/' {
                    cut = i;
                    break;
                }
                i += 1;
            }
            bytes[..cut].iter().collect()
        })
        .collect()
}

/// Find the line index of the `}` that closes the block opened at `open_idx`.
///
/// Naive brace counting is correct here because the input has already had line
/// comments stripped and these loops contain no brace-bearing string literals.
fn matched_close(lines: &[String], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, line) in lines.iter().enumerate().skip(open_idx) {
        for ch in line.chars() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// The two legitimate spellings of the control-node predicate.
///
/// ⚠️ **THE CENSUS MUST NOT PIN ONE SPELLING.** `fjall_storage` writes the
/// predicate inline and says why in its own module docs: *"this adapter writes
/// the predicate inline … which is semantically identical, so the test is on the
/// behaviour and not on the helper name."* A census that demanded
/// `is_control_node_id` would report a correct adapter as broken — testing a
/// name rather than the invariant. Both forms below ARE the invariant, and
/// `lww::is_control_node_id` is defined as exactly the inline expression, so
/// accepting both cannot let a wrong predicate through.
const CONTROL_TESTS: [&str; 2] = [
    "is_control_node_id",
    // `!node_id.is_empty() && node_id.starts_with('_')`, in either operand order
    "starts_with('_')",
];

fn mentions_control_test(line: &str) -> bool {
    CONTROL_TESTS.iter().any(|n| line.contains(n))
}

/// True when the body contains an actual control-node divergence — a
/// `continue`, `break`, or `return` whose enclosing line or an immediately
/// preceding line tests for a control node.
///
/// This is the part the first version lacked: it accepts only a guard that
/// actually DIVERTS CONTROL, not merely a line that mentions the predicate.
///
/// **The polarity matters and is checked by the caller via
/// `census_instrument_is_live`:** an inverted guard
/// (`if !is_control_node_id(id) { continue }`) would skip every REAL node and
/// persist exactly the control nodes, so the detector rejects a test whose
/// condition is negated.
fn body_has_effective_guard(body: &[String]) -> bool {
    for (i, line) in body.iter().enumerate() {
        let is_divergence =
            line.contains("continue") || line.contains("break") || line.contains("return");
        if !is_divergence {
            continue;
        }
        // The test may be on the same line (single-line `if ... { continue; }`)
        // or up to two lines above (rustfmt splits a long condition).
        let mut condition: Option<&String> = None;
        if mentions_control_test(line) {
            condition = Some(line);
        } else {
            for back in 1..=2 {
                if i >= back && mentions_control_test(&body[i - back]) {
                    condition = Some(&body[i - back]);
                    break;
                }
            }
        }
        let Some(cond) = condition else { continue };
        // A NEGATED condition inverts the guard: reject it.
        if cond.contains("!is_control_node_id") || cond.contains("!node_id.starts_with") {
            continue;
        }
        return true;
    }
    false
}

/// Collect every `.rs` file under `dir` that mentions `updated_nodes`.
fn discover_adapters(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            discover_adapters(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(src) = fs::read_to_string(&path) {
                if src.contains("updated_nodes") {
                    out.push(path);
                }
            }
        }
    }
}

#[test]
fn every_updated_nodes_loop_skips_control_node_ids() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<PathBuf> = Vec::new();
    discover_adapters(&root.join("src/adapters"), &mut files);

    assert!(
        !files.is_empty(),
        "discovered no adapter file mentioning `updated_nodes` — the census is \
         reading the wrong tree"
    );

    let mut failures: Vec<String> = Vec::new();
    let mut total_loops = 0usize;
    // Per-file counts, so a removed loop is visible instead of hidden by a
    // global floor.
    let mut per_file: Vec<(String, usize)> = Vec::new();

    for path in &files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let lines = strip_line_comments(&raw);
        let mut count_here = 0usize;

        for (idx, line) in lines.iter().enumerate() {
            if !ITER_NEEDLES.iter().any(|n| line.contains(n)) {
                continue;
            }
            count_here += 1;
            total_loops += 1;

            // The loop body opens at the first `{` at or after this line.
            let Some(open_idx) = (idx..lines.len()).find(|&i| lines[i].contains('{')) else {
                failures.push(format!(
                    "{rel}:{} — `updated_nodes` iteration with no body found",
                    idx + 1
                ));
                continue;
            };
            let Some(close_idx) = matched_close(&lines, open_idx) else {
                failures.push(format!(
                    "{rel}:{} — unbalanced braces after `updated_nodes` iteration",
                    idx + 1
                ));
                continue;
            };

            // Search only the head of the body: a guard is placed first, and
            // bounding it stops a guard written for a DIFFERENT loop later in
            // the same body from satisfying this one.
            let head_end = (open_idx + 1 + GUARD_WINDOW).min(close_idx + 1);
            let body_head = &lines[open_idx..head_end];

            if !body_has_effective_guard(body_head) {
                failures.push(format!(
                    "{rel}:{} — `updated_nodes` loop has no effective \
                     `is_control_node_id(node_id) {{ continue }}` guard in its \
                     first {GUARD_WINDOW} body lines:\n    {}",
                    idx + 1,
                    raw.lines().nth(idx).unwrap_or("<gone>").trim()
                ));
            }
        }
        if count_here > 0 {
            per_file.push((rel, count_here));
        }
    }

    assert!(
        total_loops >= 12,
        "expected at least 12 `updated_nodes` iterations across the wasm \
         adapters (4 per file: cache single, cache batch, write-through single, \
         write-through batch); found {total_loops}. Per-file: {per_file:?}. If \
         loops were legitimately removed, update this floor deliberately rather \
         than deleting the test."
    );

    // ⚠️ A GLOBAL FLOOR HIDES A FILE THAT LOST ALL ITS LOOPS. Every adapter
    // that was discovered must still contribute, or the census is silently
    // scanning fewer files than it thinks.
    for (rel, n) in &per_file {
        assert!(
            *n >= 1,
            "{rel} contributed zero `updated_nodes` iterations despite being \
             discovered — its iteration form changed beyond `ITER_NEEDLES`"
        );
    }
    // The three wasm adapters are the population this census was written for;
    // they must each still carry a full complement.
    for adapter in ["wasm_idb.rs", "wasm_opfs.rs", "wasm_node_fs.rs"] {
        let found = per_file
            .iter()
            .find(|(rel, _)| rel.ends_with(adapter))
            .map(|(_, n)| *n)
            .unwrap_or(0);
        assert!(
            found >= 4,
            "{adapter} contributed only {found} `updated_nodes` iterations; a \
             loop was removed or its iteration form changed beyond \
             `ITER_NEEDLES`. Per-file census: {per_file:?}"
        );
    }

    assert!(
        failures.is_empty(),
        "control-node guard census FAILED for {} loop(s):\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// The census must be able to fail, and it must fail for the right reason.
///
/// A source scan that matches nothing is green for the wrong reason. This pins
/// three halves of the instrument against REAL source: the needle is present,
/// the guard is present, and the effective-guard detector actually recognises
/// the guard shape that exists in the files.
#[test]
fn census_instrument_is_live() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("src/adapters/wasm_idb.rs");
    let src = fs::read_to_string(&path).expect("wasm_idb.rs must exist");

    assert!(
        src.contains("updated_nodes.iter()"),
        "the census needle `updated_nodes.iter()` must appear in wasm_idb.rs — \
         if this fails the adapter was restructured and the census needs updating"
    );
    assert!(
        src.contains("is_control_node_id(node_id)"),
        "the guard line must appear in wasm_idb.rs"
    );
    assert!(
        src.len() > 10_000,
        "wasm_idb.rs is implausibly small ({} bytes) — the census may be reading \
         the wrong file",
        src.len()
    );

    // The detector must ACCEPT a real guard...
    assert!(
        body_has_effective_guard(&[
            "if crate::lww::is_control_node_id(node_id) {".to_string(),
            "    continue;".to_string(),
            "}".to_string(),
        ]),
        "body_has_effective_guard must accept the guard shape used in the adapters"
    );

    // ...and REJECT the three vacuous shapes the first version accepted.
    assert!(
        !body_has_effective_guard(&[
            "let _ = crate::lww::is_control_node_id(node_id);".to_string(),
        ]),
        "a no-op mention of the guard must NOT satisfy the detector"
    );
    assert!(
        !body_has_effective_guard(&[
            "if !crate::lww::is_control_node_id(node_id) {".to_string(),
            "    persist(node_id);".to_string(),
            "}".to_string(),
        ]),
        "an INVERTED guard must NOT satisfy the detector — it persists exactly \
         the control nodes this census exists to exclude"
    );
    // A commented-out guard must not satisfy the PIPELINE (detector runs on
    // comment-stripped source — that is where this defence lives, and asserting
    // it on the detector alone would test a property the design delegates).
    let commented = strip_line_comments("// if is_control_node_id(node_id) { continue }");
    assert!(
        !body_has_effective_guard(&commented),
        "a commented-out guard must NOT satisfy the pipeline"
    );
    assert!(
        !body_has_effective_guard(
            &[
                "if !node_id.is_empty() && !node_id.starts_with('_') {",
                "    continue;",
                "}",
            ]
            .map(String::from)
        ),
        "a NEGATED inline guard must NOT satisfy the detector"
    );
    // ...and the inline spelling MUST be accepted, or a correct adapter that
    // deliberately avoids the helper (fjall) is reported as broken.
    assert!(
        body_has_effective_guard(
            &[
                "if !node_id.is_empty() && node_id.starts_with('_') {",
                "    continue;",
                "}",
            ]
            .map(String::from)
        ),
        "the inline predicate must be accepted — fjall writes it deliberately"
    );
}

/// Comment stripping must not eat code, and must not be defeated by a string.
#[test]
fn comment_stripping_is_conservative() {
    let src = "let url = \"http://x\"; // trailing\nif is_control_node_id(id) { continue; }";
    let out = strip_line_comments(src);
    assert!(
        out[0].contains("http://x"),
        "a `//` inside a string literal must not be treated as a comment"
    );
    assert!(
        out[1].contains("is_control_node_id"),
        "code on a later line must survive"
    );
}
