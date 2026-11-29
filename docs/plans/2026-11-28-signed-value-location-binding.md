# PLAN — Signed user-space values: bind the LOCATION, converge on Gun's envelope

**Opened:** 2026-11-28 ~20:55 ET · **Author:** Guan (CSO) · **Authority:** Commander's Intent
**Base:** BEAM `master` @ `17e8fe9`, `AHEAD=0`, tree clean (one untracked probe, `tests/wire-live/_m_s_envelope_parity.mjs`).
**Status:** RECON COMPLETE, PLAN FORMING, TASK 0 (REGRESSION CHECK) IS THE FIRST ACTION.

---

## 0. GOAL / DEFINITION OF DONE

`sign_value`'s successor produces a value that:
1. a **real Gun peer accepts and stores** (today it refuses BEAM's blobs outright),
2. **binds soul + child key + state** (today the signature binds the payload only),
3. **relays BEAM↔BEAM** (this is the property I may have broken at `db9f6c3`), and
4. is covered by unit + adversarial + regression + e2e tests, with docs.

**Verifiably complete when:** a live-Gun probe stores a BEAM-produced grant blob, a transplant of that same blob to a different soul/key/state is REFUSED by both Gun and BEAM, and a two-peer BEAM test relays one signed value end to end.

---

## 1. WHAT RECON MEASURED THIS SESSION (not carried)

| # | Fact | Instrument |
|---|---|---|
| 1 | `sign_value` (`src/sea/mod.rs:371`) calls `sign()` (`src/sea/sign.rs:76`), which does `m = serde_json::to_string(&data)` at `:82` ⇒ `m` is **object-JSON-text** whenever `data` is an object. | read |
| 2 | `SEA.sign({#,.,:,>})` with a **nested-object** payload returns a SEA string, and `SEA.verify` round-trips it **intact** — nested object preserved, **no `[object Object]`**. | **EXECUTED** on gun v0.2020.1241 |
| 3 | `SEA.sign` default returns a **`SEA{…}` STRING** — `.s` is `undefined` unless `{raw:true}` is passed. A probe that reads `.s` off the default gets `undefined` and mints an unsigned frame. | **EXECUTED** this session |
| 4 | `cert_put` (`src/message.rs:2318`, inside `#[cfg(test)]` since `:1841`) already builds exactly the right envelope: signs `{#,.,:,>}`, emits `{":": payload, "~": sig}`. | read |
| 5 | The **inbound** old-format path (`src/message.rs:1246-1290`) already reconstructs `{#, ., :, >}` from the frame and verifies it. The read side exists. | read |
| 6 | `try_from` is **INBOUND ONLY** (4 adapter sites). Outbound puts serialise independently ⇒ an inbound refusal does **not** stop a local write, but **does** stop a peer receiving it. | read |
| 7 | `db9f6c3` changed the `{m,s}` arm from `continue` (accept-after-verify) to `return Err` (refuse). `sign_value` produces `{m,s}`. **⇒ peer relay of signed user-space writes is plausibly refused since `db9f6c3`.** | `git show db9f6c3^:src/message.rs` |
| 8 | `grant()`/`secret()` write with `let _ = secret_node.put(signed)` — **the error is discarded**, so a refused relay is silent. | read |
| 9 | Read path unwraps `{m,s}` at **three** sites (`user.rs:440`, `:676`, `:937`), each with an `else { outer }` fallback. Migrating the write format touches all three. | read |
| 10 | `node.user()` is `pub fn` on `Node` (`user.rs:296`) — **public library API**, advertised in the README. Zero internal callers ≠ dead code. `examples/user_auth.rs` consumes it. | read + grep EXIT=1 outside `src/sea/` |
| 11 | ⚠️ **FALSIFIED, corrected this lap.** `self_record` (`node.rs:850`) does put the value at the node's own `uid` under `_` — **but `to_writer` (`message.rs:274`) SKIPS any soul whose only child is `_`.** So a leaf value never travels in its own soul: `add_parent_nodes` (`node.rs:885`) writes it **verbatim onto the PARENT soul** under the last path segment, and grandparents receive a `Value::Link`. ⇒ the emitted location is `{parent_soul, path_segment, state}`. `cert_put` in the accepted-value tests builds exactly this shape. | read + falsified by its own fixture |
| 12 | `Node::put` computes `updated_at = next_state()` **internally** (`node.rs:1043`) ⇒ a signer cannot know the state before calling `put`. | read |

| 13 | **⚠️ A SECOND, LARGER REGRESSION — measured this lap and registered as `defect_ancestor_link_is_refused_in_signed_space`.** `verify_sig` fails closed on ANY non-string value (`message.rs:1044`, `"unsigned non-envelope value in signed space (link or scalar)"`). A nested `Node::put` puts a `Value::Link` on the root soul, and the root is `SoulSpace::Signed`. ⇒ **every signed write at depth ≥ 2 is refused, independently of `{m,s}`.** `git log -S` dates that arm to `dfb4353` — **today, the same arc.** | read + measured |
| 14 | Both refusals therefore break **BEAM↔BEAM relay of nested signed writes**, and the five bypass tests never caught it because they all use SHALLOW frames. | measured |
| 15 | Gun's own `SEA.opt.pack` (`sea/index.js:219-227`) returns early via `opt.check(d)` for an already-parsed object, so a link reaches `SEA.verify` unverifiable. **What a live Gun peer does with a link in `~pub` space remains UNMEASURED** — four client probes hung on `user.create` (SEA handshake) and were abandoned rather than forced. | attempted, NOT a measurement |

### ⚠️ NAMED UNKNOWNS — do not fill these with a guess
- **U1. Does BEAM's per-node `uid` equal the soul a Gun peer would use for the same logical path?** BEAM gives every node its own uid and links from the parent; Gun stores user space under one `~pub` soul with nested keys. **This is the deepest unknown and it gates whether full Gun interop is even reachable for nested signed writes.** NOT MEASURED.
- **U2. Whether the relay regression (fact 7) actually reproduces end-to-end.** Hypothesis from code, **not measured**. Task 0 measures it.
- **U3. Whether existing stored data in `{m,s}` format must remain readable forever** (back-compat surface). Not established — no migration story exists.
- **U4. `~@` alias interop** — out of scope here, separate defect (Gun requires a self-link, BEAM writes a JSON blob; writer and gate are coupled).

---

## 2. PRIORITY ORDERING AND WHY

**Task 0 first, because it is about MY OWN work and it is cheap.** If `db9f6c3` broke BEAM↔BEAM relay of signed values, that is a regression I introduced, and it outranks every new feature. Measuring it costs one test; assuming it costs a wrong plan.

**Then the fix direction, chosen by measurement not preference:** converge on the `{':','~'}` envelope, because (a) fact 2 proves it carries objects correctly, (b) `cert_put` already implements it, (c) the inbound verifier already binds location on that path, and (d) it dissolves the object-`m` interop defect at the same time. **The old ruling ("reconstruct pack's shape and verify that") stays WITHDRAWN.**

**What I will NOT do:** ship a protocol change that swaps one interop defect for another. If U1 shows BEAM's soul model cannot match Gun's for nested signed writes, the honest output is a documented divergence plus the regression fix — not a half-migration.

---

## 3. TASKS (ordered, with dependencies)

### T0 — MEASURE the regression (no dependencies) ⚠️ BLOCKING
Write one integration test: two BEAM nodes on a relay; write a `sign_value`-produced blob into a `~owner/…` nested node on A; assert B receives it.
**Instrument:** a new `tests/` case that runs **serially** (`-j 1 --test-threads=1`; the wire_live suite spawns relays and has a known concurrency artifact).
**Outcome A** (relays fine): the `{m,s}` refusal only stops *inbound hostile* frames; a signed value that BEAM relays never re-enters `try_from`. Regression hypothesis FALSIFIED ⇒ record it and proceed to T1.
**Outcome B** (does not relay): **regression CONFIRMED.** Then T0b becomes the priority: restore a sanctioned path (see §4 option R2) before any migration.
**Verification:** the test is red before the fix and green after, and its name states the property.

### T0b — ONLY IF T0 = B: restore relay without reopening the bypass
The bypass was: an `{m,s}` blob **whose location is not bound** can be replanted. Refusing it closed the hole and also closed legitimate relay. Options are in §4 (R1/R2/R3). **Do not pick until T0 reports.**

### T1 — a signing API that knows the location and the state
Add `Node::put_sealed(value | signer closure)`-style internal that computes `updated_at` **first**, then signs `{soul: own uid, key: "_", state: updated_at}`, then writes — so the signature covers exactly what the frame will claim. (Fact 12 is why this must live on `Node`, not in `sea::sign_value`.)
**Tests:** unit (state is in the signed bytes), regression (`next_state()` monotonicity preserved).

### T2 — migrate the four write sites + three read sites
`user.rs:460/475/520/571` write; `user.rs:440/676/937` read. **Both directions, one commit, or the format is half-changed.**
**Tests:** existing `grant`/`secret` round-trip tests must pass **unchanged** where they assert behaviour; new adversarial test that a transplanted old-format blob is REFUSED.

### T3 — stop discarding the write error
`let _ = secret_node.put(signed)` at `:460` and siblings ⇒ propagate. **A silent failure here is how a refused relay stays invisible.**

### T4 — live-Gun acceptance probe (the interop claim, executed)
A committed `.mjs` probe: mint a BEAM-shaped sealed value with a real keypair, put it at a pristine stock relay, assert it **is stored** and that a transplant is **refused**. This is the instrument for fact 2 and the honest proof that the interop defect is closed.

### T5 — docs
New §8.19 in `docs/gun-parity-divergences.md`: the object-`m` defect, the measured round-trip, the migration, and **U1 stated as a named limit** if still unresolved.

### T6 — full gate (all legs, serialised where the suite requires it)
native · wire_live · xparity · wire-mirror · wasm-pack · Playwright · clippy · wasm build · `--features persy,fjall`.
**Rules:** `-j 4`; `--no-fail-fast`; never two builds at once; run `wire_live` serially.

### T7 — load and execute the `completion-gate` skill (final step, not a feature)

---

## 4. THE REGRESSION OPTIONS (choose by measurement, state the tradeoff)

- **R1 — keep the refusal, require old format everywhere.** Cleanest ACL story. Costs: BEAM↔BEAM relay of any `{m,s}` value dies, including legacy data. **Only acceptable if T0=A (nothing legitimate relays).**
- **R2 — accept `{m,s}` ONLY when its location is corroborated**, e.g. when the value was produced by this node and re-enters as an echo, or when a companion field carries the location. Risk: invents a mechanism Gun does not have; may be unimplementable offline (violates ruling D7 if it needs a store read).
- **R3 — accept `{m,s}` in signed space but mark the record as `unbound`**, so the write lands and the ACL can refuse it at a higher layer. **Weakest security posture; named only so it is visibly rejected rather than silently chosen.**
**Recommendation: R1 if T0=A; if T0=B, R2 or a scoped R1 (old format for new writes, `{m,s}` accepted read-only for legacy) — decided on T0's measurement, not now.**

### T0 RESULT — **OUTCOME B, measured, twice** (R1 and R2 both confirmed)
Both regressions are now registered as `defect_*` tests that assert the broken behaviour, so neither can fall off the record.

### THE TWO FIXES, and what each may and may not claim

**R1 — location-bound envelope.** `sign_value` must emit `{':': payload, '~': sig}` where the signature covers `{#, ., :, >}`. Requires the signer to know `{parent_soul, path_segment, state}`, which `Node::put` derives internally (`next_state()` at `node.rs:1043`) ⇒ **the signing has to move into (or be driven by) the put path.** This is the plan's T1.
**What it may claim:** a Gun peer accepts the old-format envelope with an object payload — **MEASURED** (`SEA.sign({#,.,:,>})` round-trips a nested object intact).

**R2 — accept same-graph links.** `verify_sig` should accept a `Value::Link` when the target stays inside the **same `~<pub>` graph**, and keep refusing a cross-owner link. A link is graph topology, not a value claim: it carries no payload, and the soul it points at is separately gated. Without this, BEAM refuses its own serializer's output (builder/parser round-trip, rule 72).
**What it may claim:** BEAM↔BEAM relay works and the ACL invariant ("no unsigned VALUES") holds. **It must NOT be described as Gun parity** — Gun's link behaviour is U1, unmeasured.

### 🔴 THE FIRST R2 ATTEMPT WAS WRONG AND WAS REVERTED (`b6869a4` → `f86b263`)

**I shipped the link arm, ran the suite, then asked whether my own fix was safe — and it was not.** One probe:

```
{"put":{"~victim.pub":{"_":{"#":"~victim.pub",">":{"secrets":1000}},
                       "secrets":{"#":"~victim.pub/hijacked"}}},"#":"x"}
```

…was **ACCEPTED** at `allow_public_space=false` with **no signed envelope anywhere in the message**. Any peer could write topology into any graph.

**The reasoning failed at its first step.** I argued *"a link is topology, not a value claim, so it needs no signature."* True of what a link MEANS; false about what it can DO. Asserting a link inside `~<pub>` **changes that graph**, and "same graph" is a claim **the attacker makes about their own message**. Comparing the link's target string to the soul's owner key authenticates nothing — both strings came from the same unverified frame.

**⇒ THE CORRECT SHAPE (this is the actual T1b design, do not re-improve it):** derive the graph owner from a **VERIFIED ENVELOPE in the same put**, i.e. authenticate first and only then accept structure. That means verification and insertion become two passes over the node: pass 1 verifies every envelope and collects the authenticated owner; pass 2 admits links whose target matches that *authenticated* owner. **A one-pass loop cannot do it, which is why the arm was impossible to make safe in place.**

**What the failed attempt bought:** `unauthenticated_same_graph_link_is_never_accepted` — a permanent pin against re-introducing it, plus the knowledge that this fix is a restructure rather than an insertion.

**State: R2 remains OPEN, `defect_ancestor_link_is_refused_in_signed_space` still asserts the broken behaviour, and the tree at `f86b263` is green (642/0/44/26 — baseline 640 plus the two new tests).**

**⛔ NEITHER FIX MAY BE SHIPPED ALONE.** With R1 fixed and R2 broken the write still cannot cross a peer; with R2 fixed and R1 broken the envelope is still unbound and refused. They are one deliverable.

---

## 5. RISKS AND MITIGATIONS
- **Breaking a public API** (`node.user()`): keep `sign_value`'s signature or deprecate with a migration note; never silently change a published surface's meaning.
- **Format half-migration**: T2 is one commit across 7 sites; a green suite is checked by a test that asserts the *property* (location binding), not the format name.
- **Falsifier theatre**: before trusting any green, state what value the test returns under the fixed AND reverted design. Commit first, falsify in `git worktree`.
- **Relay flake**: `wire_live` needs `-j 1 --test-threads=1`; 2/8 fail under default parallelism for a spawn reason unrelated to code.
- **Concurrent builds**: one cargo build at a time; check `pgrep -c rustc` first.

## 6. WHAT THIS PLAN DOES NOT ESTABLISH
- **U1 (soul-model parity)** may make full Gun interop for *nested signed writes* unreachable without a larger design change. If so, the deliverable is a documented, measured divergence — not a claim of interop.
- **No migration** of already-stored `{m,s}` values is proposed. If legacy readability is required it is a separate task with its own plan.
- **`~@` alias interop** is untouched.
- **Peer-side enforcement** is never observed by any test here; every measurement is the writer's or a peer's `check.pub` on its own node.
