# BEAM Changelog

All notable changes to BEAM are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.19.4] - 2026-12-05

### Changed
- `homepage` now points at https://retiform.dev instead of the GitHub repository, so the npm page links to our own site.

## [0.19.3] — 2026-11-29 — SEA Signed-Space Hardening

Security release. A signed-space verification review closed a series of
authentication bypasses and two named write-path regressions, and made BEAM's
SEA legible to a real Gun.js peer.

### Gun.js SEA — full cryptographic and certificate parity

This release closes the gap between BEAM's SEA and what Gun.js actually puts
on the wire. Every change was validated by executing real
Gun.js v0.2020.1241 (`tests/wire-live/node_modules/gun`, vendored) rather
than by reasoning about its source: `tests/sea_cross_impl_parity.rs` signs
and verifies in both directions and fails if the two implementations ever
disagree.

#### Fixed — futures are now `Send`

- **`User::trust`, `User::grant` and `User::secret` held a `std::sync::RwLock`
  read guard across at least one `.await`.** A std guard is not `Send`, so all
  three futures were non-`Send` — which means they could not be driven from
  `tokio::spawn`, `join!` across a task boundary, or any executor that requires
  `Send`. The defect was hidden file-wide by
  `#![allow(clippy::await_holding_lock)]`, whose own comment read *"Refactor in
  SEA review pass"*. Each site now clones the `KeyPair` out of a scoped guard and
  drops it before the first await, matching what `recall` already did; the
  file-level allow is gone, so clippy polices this class again. No behaviour
  change.

#### Fixed — cryptographic parity

- **Signature hash depth.** BEAM signed the raw message; Gun.js signs
  `SHA256(SHA256(message))` (its `sha()` pre-hashes, then WebCrypto's ECDSA
  hashes again). Neither implementation could verify the other's signatures.
  **The 0.9.0 "Crypto consolidation" entry below claims these semantics were
  "preserved" — they were not; this is the fix for that regression, not a
  break.**
- **Signature encoding.** Gun.js emits the signature as **standard padded
  base64**; BEAM used URL-safe-no-pad, so a genuine Gun signature could not
  even be decoded. BEAM now signs standard-padded and verifies leniently
  (standard first, URL-safe fallback, exactly 64 bytes asserted). Public
  keys are unchanged and must remain base64url — Gun derives `x.y` from a
  JWK export.
- **`m` as an object.** `SEA.certify` signs a JSON *object*, not a string.
  BEAM's verifier required a string and rejected every real certificate.
  `m` is now verified over the exact received bytes.
- **Ciphertext encoding, and the key derived from it.** Three separate defects
  on one path, each fatal on its own. `ct`/`iv`/`s` were emitted **URL-safe**, so
  no Gun peer could decrypt a BEAM envelope (*"Could not decrypt"*); the AES key
  was derived with `from_utf8_lossy` where Gun uses **Latin-1**, so on essentially
  every random salt the two sides computed different keys; and decryption
  **panicked** via `Nonce::from_slice` on any 15-byte peer nonce rather than
  returning an error. BEAM now emits Gun's base64 alphabet and accepts both on
  read.
- **The auth passphrase proof.** `SEA.work` is the AES passphrase over the auth
  blob, and BEAM disagreed with Gun on both of its inputs: the proof was emitted
  URL-safe-unpadded, and the salt was handed to PBKDF2 as raw bytes where Gun
  passes it through **Latin-1 → UTF-8**. On a random 9-byte salt that meant
  essentially every proof differed, so `auth()` against a Gun-written record
  failed and a BEAM-written auth blob would not open for Gun.
- **The grant signature was never checked on the read path.** `accept_grant`
  kept `m` and **discarded `s` without verifying it** — a grep for any verify
  call in `user.rs` returned zero hits, so none of the three signatures
  `grant()` produces was checked when the grant was accepted. Now verified
  before the payload is decrypted, so a forged grant fails to open at all
  rather than opening and being trusted.

#### Fixed — certificate interoperability

- **Issuance.** Gun collapses a single certificant to a **bare string** and
  a wildcard list to `"*"`; BEAM always emitted an array, which Gun's
  membership test reads as "certifies nobody." BEAM now emits Gun's shape.
- **Consumption.** BEAM's `is_certified` read arrays only and so rejected
  every genuine Gun certificate. It now accepts bare string, bare `"*"`,
  array member, and array `"*"`.
- **Legacy certificates keep verifying.** Array-formed `c` from earlier BEAM
  versions still parses and certifies.

#### Added — the write-certificate ACL

Enforced in `verify_sig`, the one point where the soul, the raw value, the
envelope and the certificate are simultaneously present:

- `sea::lex` — a faithful port of the `String.match` that actually runs in
  Node (installed by `src/shim.js`, *not* `Gun.text`, which does not exist).
  A bare-string policy is exact-only; `*` is a prefix operator, object-key
  only, crossing `/`; a lone `<` is an inclusive upper bound.
- `sea::policy` — Gun's four-disjunct path/key evaluation plus the `+`
  routing rule.
- `sea::certify::check_cert` — certificants, write policy, and expiry
  evaluated against the **put's own write state**, not the wall clock, so
  two peers cannot disagree about the same replicated put.
- `docs/gun-parity-divergences.md` — every deliberate divergence, with the
  upstream line, the measurement, and whether a test pins it.

#### Fixed — data integrity

- **LWW tie-break.** Three different semantics existed across thirteen
  adapter sites: incoming-wins (10 sites), existing-wins (**persy only**,
  the sole inverter), and lexicographic (the router, the only Gun-compatible
  one). Two peers holding identical data could converge on different final
  states. One pure `lww::resolve` now serves every adapter.
- **`_`-prefixed souls** were persisted as user data by the memory and all
  three WASM adapters. Now skipped, with reachability proven.
- **`encode_path` non-injectivity.** `/` → `__` has no escape, so `a__b` and
  `a/b` collided on one node key. `__` is now rejected at the boundary with
  a dedicated error. **If paths ever become peer-supplied this must become a
  real injective encoding.**
- **Grant backups were encrypted to a key their reader never derives** — the
  owner could never decrypt their own backup. The writer now matches the
  reader and the sibling `secret()` path. **Backups written before this
  release are unrecoverable; that is deliberate and pinned by a test.**

#### Changed — CI

- The test job ran with default features only, so every test gated behind
  `persy` or `fjall` was never *compiled*. Two steps now run them pinned to
  `--features persy,fjall` — deliberately not `--all-features`, which would
  also enable `strict-msg-id` and reject the message-id fixtures that encode
  Gun.js wire behaviour.
- **A `wasm` job now exists.** There was none, and that is how a compile-time
  `Send` assertion shipped correct-on-native and broken-on-wasm with every CI
  job green: `Send` is a native-only property (wasm32 is single-threaded,
  `spawn_local` wants `!Send`, and `tokio_with_wasm::time::Timeout` is not
  `Send`). The job runs `cargo build --target wasm32-unknown-unknown --tests`
  — a *build*, because the failure was in a `--tests` target that
  `cargo build -p X` never compiles — plus `wasm-pack test --node` and the
  control-node guard census.

#### Fixed — WASM

- **The bare-`pub` exception was gated on the child key only.** Gun
  short-circuits an unsigned `pub` child only when
  `'pub' === key && '~' + pub === soul` (`sea/index.js:128-131`). Without the
  soul-shape condition BEAM accepted a bare `pub` in *any* signed soul.
  Measured against Gun v0.2020.1241: `abc~def.ghi/pub = "def.ghi"` is rejected
  with `Unverified data.` Pinned by
  `bare_pub_child_in_non_owner_signed_soul_is_rejected`, whose fixture uses
  `abc~def.ghi` precisely because the existing `~abc.def` test cannot
  discriminate.
- **Six wasm write-through loops did not skip `_` control node ids.** Each
  adapter handles a put in two passes — a synchronous cache merge and an
  asynchronous write-through — and only the cache pass carried the guard. For
  `wasm_opfs` and `wasm_node_fs` the consequence was worse than a stray node:
  those loops read the cache back and serialise it, so an unguarded iteration
  wrote an *empty* node to disk under a sentinel's name. All 12 loops across
  the three adapters are now guarded, pinned natively by
  `tests/wasm_control_key_guard_census.rs` — a source scan, because the
  adapters are `cfg(target_arch = "wasm32")` and no native test can call
  `handle_put`.
- **`public_user_futures_are_send` is now `cfg`-gated to non-wasm targets.**
  The assertion is correct where `Send` is required and wrong where it is
  actively forbidden.

#### Fixed — browser test harness

- **The Playwright suite was silently running against the wrong server.** Port
  8080 is held on the dev host by `ferroxide`, the Proton mail bridge, which
  answers `ERR_INVALID_AUTH_CREDENTIALS`. With `reuseExistingServer: true`
  Playwright adopted it, and all five specs failed at `page.goto` with an auth
  error that reads like a broken page rather than a port collision. Moved to
  8137 and set `reuseExistingServer: false`: a test server that borrows
  whatever already owns the port is not the server under test.
- **Chromium pin updated 1148 → 1234.** Build 1148 is no longer obtainable;
  Playwright 1.62.1 resolves 1234. The pin still selects a *full* chromium
  build, never the `chrome-headless-shell` that silently kills pages running
  wasm async runtimes.

#### Security — FIXED: signed space was decided by the first character

- **A second authentication bypass in the same classification code.**
  `soul_space()` treated a soul as signed only when `~` was the **first
  character**, so `abc~<victimpub>` classified as public space and was never
  verified at all. A peer could therefore mint honestly-signed values under soul
  names a Gun implementation resolves as belonging to somebody else.
  Signed space is now **any soul containing `~`**, which is what Gun does.
- **And the fail-closed half, in the same commit.** Once classification was
  correct, values that had been reaching the permissive path — a plain string, a
  link, a number — had nothing to verify and were still being admitted. True
  signed space now refuses every non-envelope value outright, with a distinct
  message for each shape it can be (link or scalar, unparseable, not an object)
  so the failure names what was actually wrong.
- **The writer, not the gate, is what makes depth-2 writes work.** An ancestor
  link is now emitted as a *signed envelope whose payload is the link*, which is
  the shape Gun's own writer produces and its verifier accepts. Refusing bare
  links and admitting signed links are the same policy seen from two sides; see
  *"The stronger fix landed in this release"* under the `{m,s}` entry below.
- **Both are pinned**, including a public-space control so a reject-everything
  patch cannot pass.

#### Security — FIXED: metadata-less frames were accepted into signed space

- **An authentication bypass, pre-existing, closed 2026-11-28.** `verify_sig`
  returned `Ok(())` whenever a node carried no `_`/`>` metadata, on a comment
  claiming *"Gun.js tolerates missing metadata in relay messages."* That claim
  is false: `gun.js` (v0.2020.1241) errors the whole message at `:335`
  (`no meta.`) and `:337` (`no state.`), and errors per key at `:350`
  (`no state.`). It tolerates none of it.
  Because `verify_sig` returned Ok, `is_public_space` stayed `false`, so the
  only rejection arm could not fire while nothing was verified. The unsigned
  child was inserted at `updated_at: 0.0`, passed `ham_filter` (`cached None ⇒
  not stale`), and was inserted by `memory_storage` (`None ⇒ true`).
  **MEASURED before the fix, at `allow_public_space = false`:** both
  `{"put":{"~abc.def":{"evil":"plain-unsigned"}}}` and its `"_":{">":{}}`
  variant were ACCEPTED. **Damage was create-only** — a `0.0` state cannot
  overwrite an existing child — but forging a child key that does not yet exist
  is exactly what the ACL exists to prevent.
- **The per-child form, fixed in the same change.** A child present in the node
  but absent from `>` was never visited by the verification loop (it walks
  `timestamps`) while `from_put_obj` inserted it regardless. Gun refuses it per
  key; BEAM now does too.
- **Why it was invisible:** every fixture in the file carried `_` and `>` — the
  bypassing shape was the one shape nobody had typed. Four tests now cover it,
  including a **public-space control** (`metadata_less_public_write_is_still_accepted`)
  so a blanket rejection cannot pass in their place.

#### Security — FIXED: a frame could carry two payload fields, and the reader delivered the one the gate did not authenticate

`Message::verify_sig` branches on field presence — the new-format arm needs `m`
**and** `s`, everything else falls to the old-format arm and verifies `~` over the
preimage built from `:`. `sea::unwrap_envelope` branched on **arm order**,
checking `m` first.

So a frame carrying `{":", "~", "m"}` with **no `s`** satisfied the gate (the
signature over `:` verified) and then unwrapped to `m`:

```
gate authenticated: {"ct":"LEGITIMATE-CIPHERTEXT", …}
reader delivered:   {"ct":"ATTACKER-CIPHERTEXT", …}
```

Authenticating one value and delivering another is a read/write split. The
realistic exposure is a relay serving the envelope to a reader with nothing to
compare against; a same-location replay at the same `>` is dropped by LWW, so it
is not a universal overwrite. Remote exploitability was not measured.

**Both surfaces now refuse the ambiguity independently** — `unwrap_envelope`
before either arm, `verify_sig` before the new-format branch — so the frame never
enters the store and a future reader bug cannot become a data loss.

Two further self-contradictions in the same helper, fixed together: a `~` with no
payload returned **the envelope itself**, the exact outcome the helper's own doc
comment says it exists to prevent; and a lone `:` key in ordinary user data was
silently unwrapped to one of its own members.

Why all fifteen existing adversarial shapes missed this: every one carries an
invalid or absent signature and rejects at *verification*. **A valid signature
over the wrong claims was never tried.** A shape census is not a semantics census.

**The class was wider than the first fix.** A second hostile review found that
*three* surfaces independently decide which field is the payload, and only one had
been hardened. `sea::user::verify_trust` resolved it by its own rule and had no
guard at all; `sea::user::accept_grant` agreed only by coincidence of arm order.
Both are guarded now. They cannot share the helper — it parses the payload, while
`verify_trust` needs the inner bytes verbatim because re-serialising reorders keys
and would invalidate every certificate — so **agreement is tested rather than
inherited.**

That test gap mattered more than any single surface: nothing held the gate and a
reader to the same input, so each was proven self-consistent against its own
fixture and both stood green. `tests/envelope_pair_agreement.rs` matches over all
four (gate, reader) outcome pairs and is **falsified in both directions
separately** — remove the reader guard and it reports the gate refusing while the
reader delivers the attacker's payload; remove the gate guard and it reports the
gate accepting what the reader rejects.

Found by hostile review shards briefed to attack the work rather than review it.
See `docs/gun-parity-divergences.md` §8.20.

#### Security — FIXED: integral-state writes signed a `>` that no Gun peer could verify

Gun.js rebuilds the signed preimage's `>` entry as a **JavaScript number** and
stringifies it, so an integral millisecond state renders as `1764331200000`.
`serde_json` renders the same value as `1764331200000.0`. Different bytes, a
different SHA-256, and Gun's `SEA.verify` throws `Signature did not match.`

This was **not** an edge case. `utils::next_state()` returns the raw millisecond
on its first call within any millisecond, so integral states are the common case
for every write. The defect was invisible from inside BEAM because the writer and
the verifier were canonicalised together — both spelled `.0`, so both agreed.

`sea::located_preimage` is now the single byte-builder used by **both**
`sign_value_at` and `Message::verify_sig`, and it renders `>` through the
existing ECMA-262 `js_number_string` (already node-verified against Gun on
eighteen boundary values). `sea::sign_bytes` is the shared signing core, so
`SHA256(SHA256(m))` still lives in exactly one function.

**The wire format is untouched** — `to_writer` continues to emit `.0`, so this
change carries zero wire-compatibility risk; it corrects only the bytes that get
signed and checked.

Validated by executing Gun v0.2020.1241 rather than by reading it:

| case | result |
|---|---|
| control — Gun signs, Gun verifies, integral state | **ACCEPTED** |
| BEAM signing `">":1764331200000.0` | **REFUSED** — `Signature did not match.` |
| BEAM signing the fractional state | **ACCEPTED** |

Falsified in a worktree after the commit: reverting only the writer's
canonicalisation turns the lib suite red on exactly the canonicalisation tests —
**including `valid_user_signed_data`, a pre-existing golden frame of real Gun
data that is green before and after and red only under the mutation**. That is
the independent witness, not our own fixture.

- **Regression guard worth naming:** every fixture in
  `tests/adversarial_shard_probe.rs` obtained its signature from
  `sea::located_preimage`, so reverting the builder moved the fixture and the
  verifier **together** and all eighteen tests stayed green. An adversarial suite
  that derives its expectation from the code under test cannot be adversarial
  about that code. `c4b_integral_state_preimage_is_pinned_as_a_literal` hard-codes
  the expected byte string and is verified red under the mutation and green at
  HEAD.

#### Security — FIXED: the new-format `{m,s}` signature never bound soul, key or state

The fifth shape in the same bypass class, and the first one found by **attacking**
the verifier rather than reviewing it — a recon shard was briefed to find a sixth
bypass or establish with evidence that it could not, and produced this in 22
minutes. The fifteen existing adversarial shapes could not see it because every
one of them carried an **invalid or absent** signature, and those reject on
*verification*. **A valid signature over the wrong claims was never tried. A
shape census is not a semantics census.**

- **The defect.** The `{m,s}` arm verified a signature over `m` — the payload
  alone. Soul, child key and `>` state live in the put frame, **outside the
  signed bytes**. An owner-signed blob that an attacker had SEEN could therefore
  be re-planted at a different child key, in any soul under the same owner, at
  any state. `9e15` wins last-write-wins permanently
  (`lww::resolve_values` → `Replace` on `Greater`).
- **MEASURED as accepted** before the fix: a cert blob re-planted as a child
  value, and the same blob into `grant/pathA`, `grant/pathB` and root.
- **The fix is a REFUSAL, and that is not laziness.** A signature that does not
  commit to the location cannot be made to commit to it — there is no
  after-the-fact binding available. The old-format `{: ,~}` envelope signs
  `{#,.,:,>}` and is the only shape on this stack whose signature covers where
  the value is going, so signed space now refuses `{m,s}` and names that
  envelope in the error.
- **Measured cost: none.** `wire_live` (BEAM↔Gun) 8/8, cross-impl parity 17/17,
  cross-backend mesh — all green. Nothing legitimate was writing new-format into
  signed space; only the hole was.
- **⚠️ And it is not a Gun compatibility break — measured, not assumed.** Gun's
  own new-format path also binds the payload only: its `pack()` returns the frame
  untouched because the rebuild is guarded at `sea/index.js:223` by a `~` check
  that `{m,s}` fails. For BEAM's actual blob shape (`m` = JSON text of an object)
  Gun **rejects outright** anyway — `fall_verify` hashes
  `TextEncoder().encode(S.parse(m))` and an object coerces to
  `"[object Object]"`. So BEAM refusing these loses no Gun interop it had.
- **⚠️ This corrected a false claim of my own.** The first write-up of §8.17
  asserted Gun's behaviour **from reading its source** and was wrong — the guard
  defeating it sits three lines above the branch quoted. Executing a live Gun
  peer falsified it in one probe. **A quoted code block is not an execution.**
- **Falsified after the commit**: reverting the refusal to `continue` in a
  worktree fails exactly `c1b`, `c10` and `c13`, and every green stays green for
  a nameable reason (`c0`/`c1a` are old-format, `c12` fails on the object-leaf
  rule, `c14` is the cross-owner control).
- **Tests:** `c10` and `c13` were the bypass register and now PASS, un-ignored as
  regression guards. `c1b`'s old premise ("legit accepted, transplant rejected")
  no longer describes the system, so it now asserts the property that IS true —
  new-format is refused at **any** key, so the legitimate case cannot be less
  rejected than the transplant. **`c6` (a soul of exactly `#`) was a separate
  classification defect and is now CLOSED.** BEAM special-cased a node whose id
  was exactly `#` and skipped **both** gates, so an unsigned write landed in a
  node configured to refuse all public-space writes — on a false claim that Gun
  relays these unverified, when Gun's `check.hash` refuses a hash mismatch.
  Content-addressed souls now carry their own classification, reached after the
  signed test, and are verified against the hash preimage *and* gated on public
  space. Recorded here so the two are not conflated; the mechanism is
  `docs/gun-parity-divergences.md` §8.18.
- **The stronger fix landed in this release.** All five production write sites
  in `src/sea/user.rs` (`trust` · `secret` create · `grant` recipient · `grant`
  owner backup · `secret` write) route through
  `Node::put_signed_json(local, wire, pair)`, which signs
  `{#: soul, .: key, :: payload, >: state}` — the location and the state.
  `sign_value` remains as an orphan whose `{m,s}` output is refused in signed
  space; retiring or completing it is a BEAM-to-BEAM wire-format change and is
  not part of this release.

#### Security — FIXED: a string encoding an object was accepted into signed space

The fourth shape in the same bypass class, found the same day, one value over.
A child value that **is a string**, **does parse as JSON**, **is an object**,
but carries **neither `{m,s}` nor `{: ,~}`** reached a `continue` commented
*"it's not a signed envelope, just relay data"* — a sentence true in public
space and false inside a loop that only ever runs for a `>`-claimed child of a
signed soul.

- **MEASURED as accepted** before the fix, including with an attacker-chosen
  inner payload (`"{\"pwned\":true,\"admin\":true}"`).
- Gun rejects the shape: `SEA.pack` finds no `~` in the parsed metadata, hands
  the raw put to `SEA.verify`, which hashes `json.m` (undefined) and throws,
  surfacing as `no("Unverified data.")`. ⚠️ Gun's side is **derived by reading**
  two layers, not executed; the BEAM side was measured.
- **Why five earlier passes missed it:** the fail-closed block directly above
  enumerates what was measured as closed — plain string, link, number,
  `key != "pub"`, unparseable, not-an-object. It reads as a complete account of
  the class and is a complete account of six **members** of it. An enumeration
  is not a closure.
- Three tests: the literal fixture, an arbitrary-payload variant (proving the
  rejection is on the SHAPE, not the content), and **a positive control**
  (`genuine_signed_envelope_is_still_accepted`) without which a
  reject-every-string patch would pass both.

- `~@` **alias divergence pinned in both directions**, and a reachability
  correction that raises its severity: `Node::user()` is **public**
  (`src/sea/user.rs:297`) and `UserBuilder::create`/`auth` are public, so any
  downstream consumer of `beamdb` can write an alias today — an earlier record
  claiming "zero production callers" was wrong. BEAM writes a JSON text blob at
  `~@`/`<alias>`; Gun writes a `{'#': '~<pub>'}` link at `~@<alias>`. **Every
  alias BEAM writes is refused by every Gun peer** (`"Alias not same!"`). Not
  fixed here by choice: the writer, reader and gate must move together and
  `Node::put` does not sign, so a gate-only fix would break BEAM↔BEAM alias
  relay, which works today. See `docs/gun-parity-divergences.md` §8.14.
- `wb` **divergence pinned in both directions**, including the asymmetry that
  `certify()` copies `wb` into the signed bytes while `parse_certificate`
  discards it — so a BEAM-issued certificate carries a signed block-list BEAM's
  own verifier ignores. A `wb`-only cert IS refused, but for `MissingWritePolicy`
  rather than because of the block; a test asserting only `is_err` would have
  implied the block was enforced.

- `SECURITY.md` now states what the certificate ACL enforces, what it does
  **not** (no global rejection — the ceiling is per-peer), and the known
  unfixed gaps.
- **Not implemented, on purpose:** `wb` (Gun marks it intent-to-deprecate,
  and it is the only I/O in the check), read policies (`r` parsed and
  ignored), revocation, and key rotation.

#### Fixed — the signerless write paths warned about nothing

`put` is not the only way a value reaches the wire. `put_quorum` and
`batch_put` build their own `updated_nodes` and call `Put::new` directly, so
the signing transform in `put_inner` never sees them — and until now they
emitted unsigned values into `~<pub>` **with no diagnostic at all**.

That failure is worth shouting about because it is invisible from the caller's
side: the frame is well-formed, the local store commits it, and the ack
reports success — yet every Gun peer refuses it with *"Unverified data."*, so
the value silently never crosses a peer boundary.

- **All three signerless paths now route through one helper**,
  `Node::warn_unsigned_signed_souls`, which logs one `error!` per signed soul
  and returns a count. `put` previously had this loop inline; hoisting it means
  a fourth write path cannot be added silently.
- **Logged, not refused — deliberately, and for the same reason as `put`.**
  Public-space writes are legitimate on these paths and a caller may be writing
  a graph it holds no key for. The defect being guarded against is not "an
  unsigned write happened"; it is "an unsigned write happened and nobody could
  tell."
- **The warning must not fire on public souls.** A gate that cries wolf on
  every ordinary write gets skimmed, and then the one that matters is skimmed
  too. Two tests pin the contract in both directions: two signed souls out of
  four warn, and an all-public set warns zero times. The count is returned
  rather than only logged precisely because a log line cannot be asserted.
- **Reachability, stated honestly:** neither `put_quorum` nor `batch_put` has a
  production caller in this crate today (tests and doc examples only). This is
  the same unsigned-write class that R1/R2 closed on the main path, made loud
  so it cannot reappear unnoticed once a caller does arrive.

#### Fixed — a HAM-dropped put hung the caller for thirty seconds

A put that HAM judged stale never reached the adapter fan-out, and the drop path
returned before emitting an ack. The caller therefore sat on the full 30 s
`pending_puts` ceiling and then failed with a spurious *"put timed out"* — for a
put that had been handled correctly and deliberately discarded.

- The drop now acks, so a stale put resolves immediately instead of timing out.
- **The staleness rule itself was wrong.** BEAM compared `updated_at <=
  cached_at`; Gun's rule is the lexicographic equal-state comparison at
  `root.js:134`. On equal states the two disagree about which value is stale,
  which is precisely the case a conflict resolver exists to settle.

#### Fixed — quorum and batch writes were invisible to their own node

`put_quorum` and `batch_put` called `add_parent_nodes` and nothing else, so a
write through either path was **visible to every ancestor while invisible to the
node that owns the value** — `map()` on that node replayed nothing. Both now
persist the leaf's own record, as `put` does.

- **Why the existing test missed it:** it asserted through `once()`, which reads
  `on()` — the subscription path, not `map()`. The value really was reachable
  through one and absent through the other, and only one of them was tested.

#### Fixed — stale install instructions in the README (both registries)

The README ships inside the crate and inside the npm tarball, so these were
registry-visible defects: dependency examples pinned `0.18`/`0.16` instead of the
line being released, the WASM binary was described as `~419KB` when the shipped
artifact is 729KB, and the install note called the npm package `beamdb` when the
live name is `@retiform/beamdb`. Added the `npm install` line the JavaScript API
section had always lacked.

#### Fixed — four dependency warnings in the published lockfile

`cargo package` warns about yanked crates in `Cargo.lock`, and `Cargo.lock`
ships inside the `.crate`. Four warnings were live in the publish set:

| crate | was | now | advisory |
|---|---|---|---|
| `chacha20` | 0.10.1 | **0.10.2** | yanked |
| `wnaf` | 0.14.0 | **0.14.1** | yanked |
| `rustix` | 1.1.4 | **1.1.6** | RUSTSEC-2026-0486, unsound — xattr functions mark unwritten bytes as initialized on a zero-length buffer |
| `pin-utils` | 0.1.0 | **0.1.1** | RUSTSEC-2026-0441, unmaintained |

All four are patch bumps and every one was resolved by cargo as "latest Rust
1.87 compatible", so the MSRV floor does not move. Three of the four are now
clean. **`pin-utils` is not, and cannot be: RUSTSEC-2026-0441 is a
whole-crate *unmaintained* advisory, so no version fixes it.** It reaches
`beamdb` only through `stun` → `webrtc-util` → `nix`, which is behind the
non-default `webrtc` feature, so no default build or default test run links it.
Recorded as a known, scoped, accepted warning rather than silently carried.

`wnaf` sits on the `p256` → `primeorder` ECDSA path and `rustix` was reachable
from `fjall` → `tempfile` — the same paths this release's own advisories were
on, which is why none of these were left as footnotes.

#### Breaking

- **Minimum supported Rust version raised from 1.85 to 1.87.** This is not a
  preference: `cargo audit` flagged three vulnerabilities on the ECDSA signing
  path, and the patched floor for `crypto-bigint` (0.7.6) itself requires Rust
  1.87, so no version of the fixed code builds on 1.85. The advisories are
  RUSTSEC-2026-0387 (`crypto-bigint`, timing variability in operations intended
  to be constant-time), RUSTSEC-2026-0385 (`ctutils`, non-constant-time mask
  generation and `u128` comparisons) and RUSTSEC-2026-0592 (`url`, stack
  overflow in `Url::origin()` on nested `blob:` URLs); a fourth,
  RUSTSEC-2026-0386 (`tokio`, `AsyncFd` I/O safety), was cleared in the same
  pass. Anyone building BEAM on a toolchain older than 1.87 will need to
  upgrade. `cargo deny check` reports advisories, bans, licenses and sources
  all clean.
- Signatures and certificates produced by BEAM before this release do not
  verify, and never verified under Gun.js either. Wire data signed by a
  genuine Gun.js peer now verifies for the first time.

### Future Work — Absence Signaling (NACK)

- **Documented limitation:** BEAM has no protocol-level "not found" (NACK) signal.
  `Node::once()` therefore returns `None` after a bounded wait (Gun.js-parity
  behavior — Gun's own `once()` is timer-based and its source notes at
  `src/root.js` that "not found is a sensitive issue... should probably be
  handled more carefully"; it never was).
- **Path forward:** a feature-gated NACK extension (precedent: the
  `strict-msg-id` feature flag) would let consumers distinguish
  "confirmed absent" from "timed out." Deferred until a real consumer
  need appears — wire parity with Gun.js is the standing rule, and a NACK
  would be a BEAM-only wire extension Gun.js ignores.

## [0.19.2] — 2026-10-25 — Retiform Rebrand

Published 2026-10-25 without a CHANGELOG section and without a git tag; the
section is reconstructed here from the fifteen commits `v0.19.1..27adb8c`. No
functional or API changes: identity, packaging and CI only.

### Changed
- Package identity moved to Retiform Labs: `repository` and `homepage` in
  `Cargo.toml` moved from `github.com/guan-tends/beam` to
  `github.com/retiform-labs/beam`. The URL host stayed GitHub throughout; the
  organisation is what changed. (`retiform.dev` is a separate surface and is
  not referenced by the manifest.)
- npm distribution scope migrated to `@retiform/beamdb`; the unscoped `beamdb`
  package is deprecated with a pointer to the new name.
- README rebranded (organisation, domain, scope) and given a Sage Labs footer
  plus a canonical Sponsors section.
- `FUNDING.yml` refreshed: Bitcoin rail added, the non-standard `crypto:` key
  replaced with a valid `custom:` list, native GitHub Sponsors key added.

### Added
- Gitea-native CI workflow, exercising a clean clone over the in-network Gitea
  service rather than a LAN address.

### Fixed
- CI: Docker build unblocked and the wire-mirror job wired back in; the
  `packages: write` permission granted so `GITHUB_TOKEN` can push to ghcr.io.

## [0.19.1] — 2026-09-23 — OPSEC Remediation

Clean-up release superseding 0.19.0: the published 0.19.0 crate carried
internal-only identifiers in shipped documentation and a release-pipeline
recipe, and its `opsec-audit` stage printed findings without failing the
build. No functional or API changes.

### Changed
- Shipped docs (`docs/FJALL_ADAPTER_PLAN.md`, `docs/PROFILING.md`) no longer
  reference internal identifiers or internal research-system names.
- Test-file comments no longer carry personal/directive attributions.
- `justfile`: the release pipeline's audit stage now delegates to an
  externalized gate (pattern list kept OUTSIDE the repository, never packaged).

### Added
- `scripts/opsec-audit.sh` — pre-publish gate that audits the exact
  `cargo package` staging set and exits non-zero on any hit, failing the
  release instead of printing and continuing.

### Security
- Supersedes 0.19.0, which is yanked.

## [0.19.0] — 2026-09-10 — Gun.js Parity: Resubscribe-on-Reconnect + Reconnect Loops

The hardening lap: close the one genuine parity gap found in the parity
verification pass — BEAM nodes lost their live subscriptions whenever a
relay connection dropped (Gun.js's `mesh.js` re-asks `node.ask` souls on
`'hi'`; BEAM never did). Verified end-to-end against a real Gun.js relay
with wire-level traces.

### Added

- **Resubscribe-on-reconnect** (Router, commit abfde42): the Router records
  locally-originated `Get`s (asks) in a bounded registry
  (`local_asks`, `SEEN_MSGS_MAX_SIZE` — matching Gun's ~10K ask ceiling).
  On `Hi` (initial contact — the one transport-agnostic seam: native
  WsConn, WASM WasmWsConn, and WebRTC all send `Hi` on `pre_start`),
  after the `dam:"?"` ack, the Router re-issues every recorded ask with
  FRESH message IDs (the `seen_get_messages` dedup would eat reused IDs)
  through the normal pipeline. Live subscriptions now survive reconnects
  with zero user action — Gun `mesh.js 'hi'` parity.
- **E2E resubscribe test** (`resubscribe_after_reconnect`, wire_live,
  commit b172dab): SAME node, persistent `on()` subscription survives a
  relay kill + restart on the same port and receives post-restart data
  without a new `on()` — the full disconnect-detect → reconnect → Hi →
  re-issue chain verified against a real Gun.js relay (unlike the
  existing `reconnection_sync` test, which reconnects a NEW node).
- **Protocol sentinel module** (`src/sentinel.rs`, commit ce91802): the
  wire protocol sentinels (`__beam_replay_complete__` etc.) centralized
  as named constants with rename-guard + distinctness tests; 59 scattered
  literals refactored across node/router/7 storage adapters;
  `ack::QUORUM_MET_SENTINEL` kept as a deprecated alias (API preserved).
  Storage table identifiers (`rod_nodes_v1`, `ROD_NODES`, …) deliberately
  remain literals — they are wire-format/database identifiers, not
  consumer sentinels.

### Fixed

- **Get fan-out for pure-client topologies** (Router, commit b172dab):
  `handle_get`'s blanket `peer_addrs` already-sent marking assumed every
  known peer is an OWM/WsServer-managed child. For pure
  `Node::connect_peer` clients (WsConn actors with no OWM parent) that
  suppressed the ONLY path a Get had to the relay — such clients could
  push data but never fetch it. Now the marking applies only when a
  server peer exists to do the fan-out; otherwise the known-peers sample
  delivers the Get directly. (Hybrid topologies keep the marking —
  documented pre-existing limitation.)
- **connect_peer disconnect detection** (commit 610adbd): `connect_peer`
  slept 3600s after connecting ("TODO: detect disconnect") — reconnect
  latency up to an hour. It now awaits the `WsConn` actor's lifecycle
  handle via the new `start_actor_with_handle`; resumption of the
  connect loop IS the disconnect signal. Reconnects within seconds.
- **WASM reconnect loop** (commit 25bfab6): browser `WebSocket` peers
  never reconnected — `WasmWsConn.onclose` was an empty closure and
  `connect_peer_wasm` was one-shot. Now: `onclose`/`onerror` stop the
  actor (same chain as native), `new()` split into `from_socket` (closure
  wiring, written once) + `try_new` (URL → `Result`, no panic on
  construction failure), and `connect_peer_wasm` runs the same reconnect
  loop as native (immediate reconnect on disconnect; exponential backoff
  1s→60s only on construction failures; loop aborted on `node.stop()`).
  `ActorContext::child_task` drops its `Send` bound on WASM (browser
  futures are `!Send` via `spawn_local`; existing callers unchanged).
- **once() Lagged panic** (commits f1bd37b + 7511542): `once()` panicked
  on `RecvError::Lagged` (`.expect("recv error??")`) — a routine replay
  burst larger than the broadcast buffer crashed the node. Now: bounded
  wait with a remaining-budget loop (lag recovery never extends the
  caller's timeout; portable across native + WASM), `Lagged` → log and
  continue (delivery resumes at the oldest retained value), `Closed` →
  `None`. Burst test with `broadcast_buffer_size = 2` proves the crash
  path is structurally impossible.
- **Wire msg-id edge fixtures** (commit 94c76f7): three edge fixtures
  predated the `c8e8268` Gun-parity msg-id relaxation and failed on a
  clean checkout of main — updated to the standing spec (any string
  accepted, missing ID generated). Pre-existing breakage, verified
  against a clean worktree before fixing.

### Changed

- **once() default wait 99ms** (commit f1bd37b): was 66ms, documented as
  "matching Gun opt.wait" — Gun's actual default is `opt.wait || 99`
  (`src/on.js:66`). Now exported as `DEFAULT_ONCE_WAIT` with tuning
  guidance; the doc lie is fixed.
- **CHANGELOG**: NACK absence-signal documented as future work with the
  Gun.js parity rationale (commit 8ed33a7).

## [0.18.0] — 2026-09-10 — PANIC Distributed Test Suite + Gun.js Wire Compatibility Fixes

### Added — PANIC Distributed Test Suite (18 test files, all green)

- **PANIC harness scaffold** (`tests/panic/`, commit c4ecd7d): distributed
  testing infrastructure using panic-server/panic-manager — real multi-client
  WebSocket meshes against the BEAM relay, replacing in-process simulation.
- **Sprint 1 — wire correctness** (`1put-ack-get`): Put → storage ack → Get
  round-trip; cross-client reads; ack-before-close discipline.
- **Sprint 1 — convergence** (`2convergence`): 2 clients converge on shared
  state through a relay.
- **Sprint 2 — partition recovery** (`3partition-recovery`): client
  disconnect → reconnect → state resync verified.
- **Sprint 2 — mixed mesh** (`4mixed-mesh`): hub topologies with mixed
  client/relay roles, 5/5 green.
- **Sprint 3 — cross-relay sync** (`8s2s-all`): relay-to-relay sync, 4/4
  green after relay gap fix; `9delayed-peer` (late joiner syncs, 5/5);
  `10on-recovery` (subscription survives disconnect, both green);
  `11no-override` (older writes don't clobber newer, both green).
- **Sprint 4 — load & latency** (`12load`, `13latency`) + harness hardening
  (full-suite runner: version sort, `mocha --exit`, unified debug binary).
- **Sprint 5 — bulk import** (`14bulkimport`, `15large-nodes`): large-node
  handling and bulk put ingestion through the wire.
- **Sprint 6 — SEA user accounts** (`16users`, `17user-paste`, `18who`):
  full Gun SEA lifecycle through BEAM — signed `~pubkey` souls,
  alias/pub indirection, shared-credential cross-session reads (vanishing
  property), `~@alias` reverse-index discovery, `set()` dynamic lists,
  and re-auth session sync. Every SEA criterion runs through BEAM.
- **Gun parity calibration** (`parity/12load-gun.js`): identical load test
  against reference Gun.js — Gun fails 6 clients × 200 all-verify-all
  (600/1200); BEAM passes the same criteria verbatim (1200/1200 @ ~224ms).
  Gun is the calibration floor; test criteria are never bent for BEAM.
- **`helpers/gunboot.js`**: DRY Gun+SEA bootstrap for headless client tests
  (dynamic import, forced `mesh.hi`, `Gun.window.WebSocket` shim).

### Fixed — Gun.js Wire Compatibility

- **Relaxed `msg_id` validation** (c8e8268): BEAM accepted only alphanumeric
  message IDs ≤32 chars; Gun.js accepts any string and generates random IDs
  when missing. BEAM now matches Gun.js behavior (any string accepted,
  9-char random ID generated when absent). Stricter validation remains
  available behind the opt-in `strict-msg-id` feature flag.
- **Subscriber dedup in WsServer fan-out** (02723f6): Put messages arriving
  from a relay were fanned out to subscribers AND echoed back through the
  sender path, producing duplicate deliveries. Relay-origin Puts no longer
  duplicate to subscribers.
- **Graceful web UI degradation** (30197e7): when the web UI port (relay
  port + 1) is unavailable, the relay now degrades gracefully instead of
  disrupting router acking — WebSocket operation is unaffected.

### Fixed — Test Infrastructure

- **Playwright browser pinning** (9913526): CI browser tests pin Playwright
  chromium build 1148 via `executablePath` — the default CFT 151
  headless-shell silently kills pages running wasm async runtimes ~1s after
  `init()`. Full chromium under headless CI launches with
  `xvfb-run -a dbus-run-session --` (session bus required or SIGABRT).
- **Headless CI GPU** (ebff3fe): `--disable-gpu` for deterministic software
  compositing; browser bundle rebuilt.

### Internal

- 36 files changed, +6,763/−43 lines since v0.17.0. Test suite totals:
  450+ tests across native/WASM/browser/fjall layers, zero failures; PANIC
  suite 18/18 files green.

## [0.17.0] — 2026-08-21 — Fjall Storage Backend + WASM Storage Adapters + Relay Dedup Fixes

### Added — Fjall Storage Backend

- **`FjallStorage` adapter** (`adapters/fjall_storage.rs`, 907 lines):
  LSM-tree storage backend using `fjall` v3. WAL journalling with LZ4
  compression — writes are journal appends to OS page cache (microseconds),
  no `fsync` until explicit `Flush` triggers `persist(SyncAll)`. Recommended
  for multi-node deployments where peers hold copies of data.
  Feature-gated behind `--features fjall`. Available via
  `FjallStorage::new()` and `FjallStorage::new_with_config()`.
- **Empty key encoding**: Fjall LSM-tree panics on empty keys (`""` root soul).
  Fixed with `encode_key()` using `0x00` prefix — preserves lexicographic sort
  order (root sorts first).
- **Fjall e2e tests** (`tests/fjall_e2e.rs`, 6 tests): Round-trip put/get,
  batch operations, concurrent access, large value handling, key encoding.
- **Fjall vs redb benchmarks** (`bench/RESULTS.md`):
  | Benchmark | redb | fjall | Winner |
  |---|---|---|---|
  | write_storm (sequential) | 977 elem/s | 2,999 elem/s | fjall 3.1× |
  | concurrent_write_storm (4 tasks) | 1,195 elem/s | 4,836 elem/s | fjall 4.0× |
  | read_storm (random) | 610 elem/s | 447 elem/s | redb 1.4× |

### Added — Universal Migration Tool

- **`beam migrate` subcommand**: Converts between all supported storage
  formats (redb ↔ fjall ↔ Persy). Batch processing with checksum
  verification. Reader/writer abstraction pattern — each backend implements
  `MigrationReader`/`MigrationWriter` traits.
- **Migration e2e tests** (`tests/migration_e2e.rs`, expanded to 425 lines):
  All format combinations, large datasets, checksum verification, progress
  reporting.

### Added — WASM Storage Adapters

- **OPFS (Origin Private File System) storage adapter** (`WasmOpfsStorage`):
  Browser-native file-based persistence using the OPFS API. Postcard-serialized
  binary files, async via `spawn_local` + `Arc<AtomicBool>` signaling. Available
  via `Beam.new_with_opfs()` and `Beam.new_with_opfs_name(name)`. Requires
  Chrome 102+, Firefox 111+, or Safari 15.2+.
- **Node.js filesystem storage adapter** (`WasmNodeFsStorage`):
  Server-side WASM persistence for Node.js/Electron environments. Postcard-
  serialized files, async via `spawn_local` + `JsFuture`. Available via
  `Beam.new_with_node_fs()` and `Beam.new_with_node_fs_dir(dir)`. Requires
  `--features node-fs`.
- **Playwright OPFS persistence tests**: Browser tests verifying data survives
  page reload and full browser context close.
- **webServer config in `playwright.config.mjs`**: Auto-serves `browser-test/`
  via `http-server` on port 8080.

### Changed — IDB Refactor

- **WasmIdbStorage serialization**: Migrated from JSON to postcard (base64-encoded)
  for wire format consistency with OPFS and Node.js fs adapters. Includes
  automatic JSON fallback for backward compatibility with pre-v0.17 databases.
- **Unified WASM wire format**: All three WASM storage adapters (IDB, OPFS,
  Node.js fs) now use postcard serialization for stored data.

### Fixed — Relay Dedup

- **Sender double-send bug**: When a sender had both `server_peers` (OWM) and
  `peer_addrs` (WsConn children of OWM), Puts were sent twice — once via the
  OWM fan-out path and once via the direct `peer_addrs` path. Fixed by marking
  `peer_addrs` as `already_sent_to` when OWM was sent the Put (commit 856f24d).
- **`subscriber_fanout` counter spin**: Random sampling loop incremented
  `sent_to` before checking `already_sent_to`, spinning 4× per Put with zero
  sends. Fixed by guarding when `known_peers.len() - already_sent_to.len() == 0`.
- **Duplicate fan-out in `handle_put_relay`**: WsConn actors received duplicate
  messages via two independent Router paths (`server_peers` + `known_peers`).
  Fixed by adding `peer_addrs.values()` to `already_sent_to` in both
  `handle_get` and `handle_put_relay` (commit c925c75).

### Fixed — Supply Chain

- **`time` crate RUSTSEC-2026-0009**: Patched `time` from 0.3.45 → 0.3.47
  (DoS via stack exhaustion).

### Benchmark Results (v0.17.0, 5× isolation)

| Benchmark | Avg Throughput | Dedup | Status |
|-----------|---------------|-------|--------|
| Local Put 10K | 42,685 puts/sec | n/a | ✅ clean |
| Local Put 100K | 41,795 puts/sec | n/a | ✅ clean |
| Relay 1×10K | 5,163 msgs/sec | 0 | ✅ zero waste |
| Relay 1×50K | 8,725 msgs/sec | 0 | ✅ zero waste |
| Relay 10×5K | 2,934 msgs/sec | ~449K | ⚠️ topological (10-node mesh amplification) |
## [0.16.0] — 2026-08-20 — Arena-Allocated Children + WASM Test Architecture + Reconnection Sync

### Changed — Architecture

- **Arena-allocated `Children`**: Replaced `std::collections::BTreeMap<String, NodeData>`
  with `arena_btreemap::BTreeMap` backed by `SyncBumpArena` — a Send+Sync bump allocator.
  All `Children` in `Put`, `NodeInner`, and storage adapters now use arena allocation.
  Eliminates per-node BTreeMap heap allocation — bump pointer arithmetic instead of
  malloc/free. Profiling showed this eliminated 100% of context switches and reduced
  page faults by 95% (25,378 → 1,151) on local put benchmark.
- **`arena-btreemap` v0.1.2**: Switched from path dependency to published crates.io
  version. Published by Guan as a companion crate.
- **`pub mod utils`**: Made `utils` module public for benchmarking access.

### Changed — WASM

- **WASM test architecture**: Split WASM tests into three tiers following industry
  standards:
  - `wasm_tests.rs` (wasm-bindgen-test): 5 pure logic tests (parsing, serialization,
    local put/get) — no network I/O
  - `tests/wasm-integration/node-integration.mjs` (Node.js): 7 network tests
    (WebSocket connectivity, cross-talk, throughput) — real event loop
  - `tests/e2e/gun-beam-interop.spec.mjs` (Playwright/Chromium): 3 browser interop
    tests with Gun.js
  - Root cause: `wasm-bindgen-test-runner` uses microtask-based event loop executor
    that processes ALL microtasks before ANY I/O events (macrotasks). Network tests
    in wasm-bindgen-test are fundamentally unreliable.
- **WASM WebSocket send strategy**: Replaced unreliable `web_sys::WebSocket::ready_state()`
  check with direct `send_with_str()` try-send pattern. `Ok(())` = sent, `Err(_)` =
  buffer to outbox. `onopen` flushes outbox. Bypasses `ready_state()` entirely.
- **WASM Hi handshake fix**: Both `Message::Hi` constructions in `wasm_ws.rs` now
  include `is_ack: None` and `msg_id: uid.clone()` — required after struct gained
  new fields for DAM handshake protocol.

### Fixed

- **Reconnection sync**: `on()` uses `self.inner.uid` for root's direct children
  (empty soul bug fix), `parent_id` for deep children. Soul-level Gets (no `.` field).
  Relay custom Get handler bypasses `mesh.say` entirely, sends Put directly to
  requesting peer's WebSocket.
- **`handle_put` child-descendant matching**: Fires `map_sender` when
  `node_id.starts_with("{uid}/")` — extracts child key for map() callbacks.
- **Wire-live DAM handshake**: Fixed `dam:?` handshake protocol, soul filtering
  for relay, dedup, HTTP path handling, and test timing.
- **Hub relay topology**: Fixed cross-backend mesh E2E tests and relay forwarding
  for hub topology (non-mesh relay where all peers connect to central relay).
- **WebRTC RtcSignal**: Removed phantom `json_str` field from construction sites.
- **Persy storage**: Arena-allocated Children in `persy_storage` + borrow lifetime fixes.
- **Browser WASM**: Use web-target WASM build (not nodejs), add subscription settle delay.
- **Clippy**: Fixed pre-existing `unused mut` warnings in `persy_storage.rs`.

### Added

- `docs/TESTING.md` — standardized test workflow for all 7 test suites
- `docs/PROFILING.md` — profiling guide for perf, flamegraph, heaptrack, and dhat
- `justfile` — 21-stage release pipeline with `just` task runner
- `deny.toml` — added Zlib license to allow-list (for `foldhash` transitive dep)
- `.gitignore` — added `radata/` directory
- `radata/` junk files removed from git tracking

### Test Summary

| Suite | Count | Status |
|---|---|---|
| Native unit (lib) | 320 | ✅ ALL PASS |
| Binary (CLI) | 21 | ✅ ALL PASS |
| Integration | 10 | ✅ ALL PASS |
| Wire live (Gun.js interop) | 7 | ✅ ALL PASS |
| WASM unit (logic only) | 5 | ✅ ALL PASS |
| Node.js WASM integration | 7 | ✅ ALL PASS |
| Browser (Playwright) | 3 | ✅ ALL PASS |
| **Total** | **373** | **0 failures** |

Zero clippy warnings on both native and WASM targets.

## [0.15.0] — 2026-08-15 — Growable Mailboxes + mimalloc

### Changed — Performance

- **mimalloc global allocator**: Added mimalloc 0.1.52 as the default global
  allocator on native targets (optional via `mimalloc` feature). Profiling
  showed the system allocator at 31.9% of CPU. mimalloc's per-thread heap
  segments with deferred freeing reduce allocation contention. Local put
  benchmark improved 34% on average (47K → 64K puts/sec), with warm runs
  hitting 91K puts/sec — nearly 2× the v0.14.0 baseline.
- **Eliminated mailbox pre-allocation**: `MailboxInner::new()` now uses
  `VecDeque::new()` instead of `VecDeque::with_capacity(capacity)`. The
  previous code pre-allocated 65536 slots (512KB) per actor — 94.6% of
  all allocated bytes per DHAT profiling. The queue now grows on demand
  with amortized O(1) push. The `capacity` field remains as a backpressure
  ceiling (DoS prevention) — `send()` returns `Err(())` when full.
- **Configurable mailbox ceilings**: Added `mailbox_capacity` (default 65536)
  and `child_mailbox_capacity` (default 256) to `Config`. The router/root
  actor uses `mailbox_capacity`; child nodes use `child_mailbox_capacity`
  via the new `start_actor_bounded` / `start_router_bounded` API. Operators
  can tune for memory-constrained or high-throughput environments.

### Security

- **Reduced DoS surface**: With pre-allocation eliminated, a malicious peer
  creating unique soul paths to spawn child actors now allocates ~2KB per
  actor (256-slot queue grown on demand) instead of 512KB pre-allocated.
  Attack memory cost reduced 256×.

### Benchmark Results

| Benchmark | v0.14.0 | v0.15.0 (avg) | Change |
|-----------|---------|---------------|--------|
| Local put (100k) | 47,499/sec | 63,568/sec | +33.8% |
| Relay 1×10k | 6,931/sec | 6,634/sec | -4.3% (noise) |
| Relay 1×50k | 15,594/sec | 18,337/sec | +17.6% |
| Relay 10×5k | 11,966/sec | 12,277/sec | +2.6% |

## [0.14.0] — 2026-08-15 — Relay Hot-Path Optimization (FxHash + String Allocation Reduction)

### Changed — Performance

- **FxHash replacement**: Replaced SipHasher-1-3 (std default) with FxHash
  (`rustc-hash` crate) for all non-cryptographic `HashMap`/`HashSet` across
  the codebase. FxHash is the hasher used by the Rust compiler itself — ~3-4×
  faster than SipHash for non-cryptographic workloads. Profiling showed
  `sip::Hasher::write` at 2.98% + `hash_one` at 0.84% of CPU in the relay
  hot path. Security tradeoff: FxHash is not HashDoS-resistant, but affected
  maps are keyed by message IDs from semi-trusted WebSocket peers (same trust
  model as Gun.js's JavaScript `HashMap`).

- **`sea::session` kept on SipHash**: Cryptographic session storage retains
  std's default `RandomState` (SipHash) for HashDoS resistance — security-
  critical context where adversarial key crafting is a real threat.

- **String allocation reduction in message parsing**: `from_json_obj` and
  `from_put_obj` now accept `&str` for `json_str` instead of `String`,
  eliminating one `String` allocation per message on the common path (only
  cloned on signature verification failure, which is rare).

- **`msg_id` move instead of clone**: Fixed `msg_id.to_string()` in
  `from_put_obj` — was cloning an already-owned `String`. Now moved directly.

- **`TryFrom<&SerdeJsonValue>` for `Value`**: Added borrowed conversion impl
  alongside the existing owned `TryFrom<SerdeJsonValue>`. Avoids cloning the
  `JsonValue` tree when only a reference is available during parsing.

### Added

- `BoundedHashMap` is now generic over `BuildHasher` (default: `FxBuildHasher`),
  allowing callers to choose their hasher. Existing code using
  `BoundedHashMap::new()` or `BoundedHashMap::default()` works unchanged.

- `FxHashMap` and `FxHashSet` type aliases re-exported from `crate::utils`,
  using `BuildHasherDefault<rustc_hash::FxHasher>` as the default hasher.

### Benchmark Results (vs v0.13.0, normal load, ~75°F ambient)

| Benchmark | v0.13.0 | v0.14.0 | Change |
|-----------|---------|---------|--------|
| Local put (100k) | 46,380 | 47,499 | +2.4% |
| Relay 1×50k | 15,419 | 15,594 | +1.1% |
| Relay 10×5k | 11,355 | 11,966 | +5.4% |

### Dependencies

- Added `rustc-hash = "2.1.3"` — pure Rust, zero transitive deps, WASM-compatible.

## [0.13.0] — 2026-08-15 — Relay Optimization (Serialized Caching + Per-Key HAM + Batched Frames)

Three Gun.js-inspired relay optimizations that reduce redundant work on the
network fan-out path. All three are transparent to the wire protocol — a
Gun.js peer sees identical JSON, just packed more efficiently in transit.

### Sprint 1: Serialized Message Caching
- `OnceLock<Bytes>` on `Put` struct — first serialization populates the cache,
  subsequent peers get `Bytes::clone()` (Arc refcount bump, zero-copy)
- Mirrors Gun.js `meta.raw`: serialize once per relayed Put, reuse for all peers
- `Message::to_writer` checks cache before serializing
- `WsConn::send_msg` uses cached bytes for Put variant
- Cache resets on `Clone` (each clone is a different message)

### Sprint 2: Per-Key HAM Filtering
- `HamFilterResult` enum replaces `bool` return: `Stale`, `New`, `PartiallyNew`
- Each (soul, key) pair independently evaluated — stale keys dropped, only new
  keys proceed to storage and relay
- Mirrors Gun.js `ham()` called per-key inside its `while` loop
- Common case (all-new) is zero overhead — uses original `&Put` with no allocation
- `Put::with_updated_nodes()` constructor for the partial case

### Sprint 3: Batched WebSocket Frames
- `handle_batch` packs >1 messages into a JSON array in a single WS text frame
- Single-message sends unchanged (no array wrapper) — backwards compatible
- Mirrors Gun.js `peer.batch` packing in `mesh.say`
- Receive side already handles arrays (`Message::try_from` checks `as_array()`)
- Integrates with Sprint 1 cache for Put messages in batch

### Benchmark Results

| Test | v0.12.0 | v0.13.0 | Change |
|------|---------|---------|--------|
| Local put (100K) | ~53,300 puts/sec | ~46,400 puts/sec | neutral (within variance) |
| Relay 1 sender × 10k | 5,287 msgs/sec | 6,984 msgs/sec | **+32%** |
| Relay 1 sender × 50k | 10,643 msgs/sec | 15,419 msgs/sec | **+45%** |
| Relay 10 senders × 5k | 11,380 msgs/sec | 11,355 msgs/sec | neutral |

The 50k relay test shows the biggest gain because serialization caching and
batched frame packing both amortize over more messages.

### Test Summary
- 356 native tests (10 new for relay optimizations), 0 failures
- 19 doctests, 0 failures
- 7 WASM tests pass, 4 ignored (browser-only), 0 failures
- 0 clippy warnings

## [0.12.0] — 2026-08-13 — Performance Overhaul + HAM Pre-Filter

**17.5× throughput improvement** (3,050 → 53,300 puts/sec on clean machine)
with zero functional regressions. Adds Gun.js-compatible HAM stale-data
pre-filter for "avoid work" optimization.

### Added

- **HAM (Hypothetical Amnesia Machine) pre-filter** (`src/router.rs`):
  Router-maintained timestamp index that checks incoming Put timestamps
  against cached state before any storage/relay work. Mirrors Gun.js
  `ham()` function — eliminates redundant processing for stale data.
  Third deduplication layer (after msg-ID and checksum dedup).
  - `BoundedHashMap<String, HashMap<String, f64>>` — soul → key → timestamp
  - Ack messages bypass HAM (control messages, not data writes)
  - Empty `updated_nodes` → pass (matches Gun.js key-loop semantics)
  - Same timestamp → skip (incumbent wins, last-write-wins)
  - `messages_dropped_ham` metric counter
  - 2 E2E tests (`tests/ham_stale_relay.rs`)
- **Mailbox module** (`src/mailbox.rs`): Custom SPSC ring buffer with
  batch drain and `tokio::sync::Notify` wakeup. Replaces tokio mpsc.
- **`echo_back_regression` test suite** (`tests/echo_back_regression.rs`):
  3 tests verifying relay forwarding and no echo-back to sender.
- **`local_put_bench` benchmark** (`tests/local_put_bench.rs`): 10,000
  local puts with memory storage for throughput measurement.

### Changed

- **`Arc<Message>` in Actor trait**: Messages are `Arc`'d for zero-copy
  fanout. `Addr::send()` takes `impl Into<Arc<Message>>` — zero call-site
  changes for baseline, opt-in `Arc::clone` for hot paths.
- **Lazy broadcast channels**: `Arc<RwLock<Option<broadcast::Sender>>>`
  pattern — channels created on first subscriber, not on node creation.
  Eliminates 37% allocation hotspot (9.7× improvement alone).
- **`Arc<NodeInner>` consolidation**: Node is now a thin handle wrapping
  `Arc<NodeInner>`. Clone cost reduced from ~12 atomics + 3 heap allocs
  to a single atomic increment.
- **`&Put` signatures**: `handle_put` across router, node, and storage
  takes `&Put` instead of owned `Put` — eliminates unconditional deep
  clone of `BTreeMap` on every message (the 17.5× win).
- **Zero-copy WebSocket serialization**: `to_writer` + `std::mem::take`
  replaces `send_buf.clone()` + `String::from_utf8`.

### Removed

- **Bloom filter dedup**: Replaced by `HashMap` — bloom filters performed
  terribly (64-157 msgs/sec vs HashMap's 1,977+). 7 cache-missing hash
  probes > 1 HashMap lookup + String alloc. Suckless philosophy holds.
- **`json_str` cache**: Removed — `to_string(&self)` replaces
  `to_string(&mut self)` with internal caching.
- **mimalloc**: Removed — zero benefit on single-threaded benchmark.

### Performance

| Metric | v0.11.0 | v0.12.0 | Improvement |
|--------|---------|---------|------------|
| Local put throughput (clean) | 3,050/sec | ~53,300/sec | 17.5× |
| Local put throughput (loaded) | — | ~26,800/sec | — |
| + HAM pre-filter (loaded, 100°F) | — | ~22,600/sec | minimal overhead |
| Relay 1×10k | 3,041/sec | 6,952/sec | 2.3× |
| Relay 1×50k | 2,410/sec | 16,005/sec | 6.6× |
| Relay 10×5k | 2,014/sec | 11,604/sec | 5.8× |

Flame graph confirms flat profile — no dominant hotspot above 4.74%.


## [0.11.1] — 2026-08-10 — WASM Relay TPS + Browser Benchmark

Native + browser relay throughput parity. WASM relay TPS benchmarks
and interactive browser benchmark page.

### Added

- **WASM relay throughput benchmarks** (`src/wasm_tests.rs`): Two new
  `#[wasm_bindgen_test(async)]` tests measuring end-to-end relay TPS
  from a WASM client. Ground truth from relay `/metrics` HTTP endpoint.
  - `wasm_relay_throughput_1k`: 1,000 messages → 115 msgs/sec
  - `wasm_relay_throughput_5k`: 5,000 messages → 651 msgs/sec
- **Browser relay TPS** (`examples/bench.html`): Relay URL input,
  connect button, and TPS measurement using `/metrics` ground truth.
  Shows full hot-path counter breakdown (ws_recv, parsed, relayed,
  dedup, fanout, ws_sent).
- **Local WASM API benchmarks**: Put throughput, Get throughput, and
  Put→Get round-trip — all using BEAM's WASM API (not native JS).
- **RESULTS.md**: WASM relay TPS section with analysis.
- **README**: WASM relay TPS table + browser benchmark instructions.

### Changed

- `bench.html`: Removed native JS `JSON.parse`/`JSON.stringify`
  benchmarks — they didn't measure BEAM at all. Replaced with BEAM
  WASM API benchmarks.
- `bench.html`: Added relay connection UI with configurable message count.

### Performance Results (v0.11.1)

| Metric | Native | WASM (Node) |
|--------|--------|-------------|
| Relay 1k burst | 3,041 msgs/sec | 115 msgs/sec |
| Relay 5k sustained | 2,410 msgs/sec | 651 msgs/sec |
| Parse small Put | 851 ns | 8,069 ns |
| Serialize small Put | 152 ns | 18,144 ns |

## [0.11.0] — 2026-08-10 — Benchmark & Instrumentation

Comprehensive benchmarking suite: hot-path instrumentation, relay
throughput tests, Criterion micro-benchmarks, and WASM/browser
benchmarks. First published performance numbers for BEAM.

### Added

- **Hot-path metrics** (`metrics.rs`): 7 new lock-free `AtomicU64` counters
  tracking the relay's critical path — `ws_messages_received`,
  `messages_parsed`, `messages_dropped_dup`, `messages_relayed`,
  `subscriber_fanout_total`, `serialization_calls`, `ws_messages_sent`
- **`/metrics` HTTP endpoint**: JSON metrics snapshot on relay web UI
  (both warp HTTP and TLS paths). `start_web_server` now takes
  `Arc<Metrics>`.
- **Relay throughput benchmark** (`tests/relay_throughput_bench.rs`):
  Real WebSocket connections through memory-only relay. 3 scenarios:
  single-publisher burst, multi-publisher concurrent, relay fan-out.
  Measured from relay's metrics counters (ground truth).
- **Criterion micro-benchmarks** (T4/T5): Wire protocol parse/serialize
  (small/medium/large JSON), dedup check (fresh + duplicate), actor
  mailbox throughput, router dispatch throughput.
- **WASM benchmarks** (`src/wasm_tests.rs`): `performance.now()`-based
  benchmarks for parse, serialize, and Get operations behind
  regular `#[wasm_bindgen_test]` functions (no feature gate needed).
- **Browser benchmark page** (`examples/bench.html`): Interactive HTML
  page for running WASM benchmarks in the browser.
- **`benches/RESULTS.md`**: Full benchmark results with methodology and
  analysis.
- **README benchmark section**: Summary tables and run commands.

### Changed

- `ActorContext` now carries `metrics: Arc<Metrics>` — propagated through
  `child_context()`. Counters incremented at call sites (no method
  signatures changed). Composition-Root IoC pattern.
- `Cargo.toml`: Fixed `[[bench]]` section — was `[target.cfg.bench]`
  which didn't activate Criterion's custom harness. Now uses standard
  `[[bench]]` with `harness = false`.
- `Cargo.toml`: No new dependencies — uses existing `web_time::Instant`.
- `Cargo.toml`: Added regular `#[wasm_bindgen_test]` functions (no feature gate needed).

### Performance Results (v0.11.0)

| Metric | Value |
|--------|-------|
| Relay throughput (1 sender, 10k msgs) | ~3,000 msgs/sec |
| Relay throughput (1 sender, 50k msgs) | ~2,400 msgs/sec |
| Relay throughput (10 senders, 50k msgs) | ~2,000 msgs/sec |
| Parse small Put JSON | 851 ns |
| Serialize small Put JSON | 152 ns |
| Dedup check (fresh) | 274 µs |
| Actor mailbox send+recv | 309 µs |
| WASM parse small Put | 8,069 ns |
| WASM serialize small Put | 18,144 ns |
| WASM parse Get | 4,644 ns |


## [0.10.0] — 2026-08-09 — Gun.js Wire Protocol Compatibility Verified

Bidirectional Gun.js ↔ BEAM wire protocol compatibility proven with
Playwright E2E tests. All three interop scenarios pass: Gun.js→BEAM,
BEAM→Gun.js, and bidirectional convergence.

### Fixed

- **ws_server.rs**: Internal messages (RegisterQuorum, CheckQuorumTimeouts)
  no longer relayed to wire clients — only Put/Get forwarded
- **message.rs**: Put::to_string() now skips BEAM-internal souls (empty root
  pointer, slash-containing value nodes) in wire serialization — Gun.js
  cannot parse these internal graph structures
- **message.rs**: json_str cache is now cleared in WsConn::handle before
  re-serializing, ensuring soul filtering applies to relayed Puts
- **ws_conn.rs**: Idiomatic `while let` + `match` receive loop replacing
  try_for_each closure, with proper handling of all WsMessage variants
  (Binary, Ping, Pong, Close, Frame) — empty frames no longer cause
  connection cleanup

### Added

- Playwright E2E test suite for Gun.js ↔ BEAM bidirectional interop
  (`tests/e2e/gun-beam-interop.spec.mjs`)
- Each test auto-starts a fresh relay (memory-only) for isolation
- Dynamic per-test soul subscription prevents cross-test contamination
- Gun.js served locally for VPN-compatible testing

### Security

- OPSEC audit: removed hardcoded internal network IP from browser-test pages
- Removed stale duplicate README from browser-test directory
- Generated test HTML files gitignored

## [0.9.2] — 2026-08-08 — WASM Browser Support + Automated Test Suite

BEAM compiles to WebAssembly and runs in the browser. Browser nodes connect
to relay servers via WebSocket and participate in the P2P graph as full
clients — put, get, and real-time subscriptions all work cross-window.

### Added

- WASM target support (wasm32-unknown-unknown) — BEAM compiles to WebAssembly
- Browser WebSocket adapter using web-sys::WebSocket with outbox buffering
- IndexedDB persistent storage adapter with write-through cache
- JavaScript bindings via wasm-bindgen:
  - Beam struct: new(), new_persistent(), connect(), put(), put_num(), put_bool(), put_null(), get(), on(), stop()
  - put() — fire-and-forget write via spawn_local
  - get() — returns a JS Promise via future_to_promise
  - on(path, callback) — real-time subscription with Gun.js .on() semantics
  - TypeScript definitions auto-generated
- Automated WASM test suite (6 tests via wasm-bindgen-test-runner in Node.js):
  - smoke_test, local_put_get_roundtrip, relay_connect, relay_put_echo
  - two_clients_cross_talk (unidirectional)
  - bidirectional_cross_talk (both directions verified)
- Browser chat example (examples/browser-chat.html)
- wasm-pack build --target web --release produces a deployable package
- Cargo.toml target-gated: native-only deps excluded on WASM
- tokio_time shim module (tokio::time on native, tokio_with_wasm on WASM)
- Full SEA crypto stack compiles to WASM with zero source changes

### Changed

- Cargo.toml split into platform-specific dependency sections
- 12 source files cfg-gated to separate native-only from WASM-compatible code
- std::time replaced with web-time across all shared source files
- Tokio time feature excluded on WASM (provided by tokio_with_wasm)
- Quorum reaper task cfg-gated to native only (browser nodes are leaf clients)

### WASM Runtime Gotchas Resolved

1. Panic hook — console_error_panic_hook for readable WASM panics
2. Tokio runtime context — OnceLock<Runtime> + enter() guard
3. std::time and tokio time — web-time crate + tokio_with_wasm
4. Tokio spawn — tokio_with_wasm shim for browser event loop integration
5. JS Closure types are !Send — solved by leaking to JS heap
6. on() vs map() semantics — use map() for Gun.js-compatible child subscriptions
7. Dead spawn scheduler — tokio_spawn shim
8. Noop addr in known_peers — pre_start lifecycle hook
9. WebSocket CONNECTING state — initial Arc<Mutex> coordination
10. WebSocket CONNECTING for user Puts — outbox buffer with Addr::noop()

### Added
- WASM target support (`wasm32-unknown-unknown`) — BEAM compiles to WebAssembly
- Browser WebSocket adapter (`wasm_ws.rs`) using `web-sys::WebSocket`
- IndexedDB persistent storage adapter (`wasm_idb.rs`) with write-through cache
- JavaScript bindings (`wasm.rs`) via `wasm-bindgen`:
  - `Beam` struct with `new()`, `new_persistent()`, `connect()`, `put()`, `put_num()`, `put_bool()`, `put_null()`, `get()`, `on()`, `stop()`
  - `put()` — fire-and-forget write via `wasm_bindgen_futures::spawn_local`
  - `get()` — returns a JS `Promise` via `future_to_promise` (reads value once with timeout)
  - `on(path, callback)` — real-time subscription, invokes JS callback on each received value
  - TypeScript definitions auto-generated
- `wasm-pack build --target web --release` produces a deployable package
- Cargo.toml target-gated: native-only deps (redb, Persy, tokio-tungstenite, multicast) excluded on WASM
- `connect_peer_wasm()` method on `Node` (cfg-gated to `wasm32`)
- `tokio_time` shim module — re-exports `tokio::time` on native, `tokio_with_wasm::time` on WASM
- Full SEA crypto stack (P-256, AES-256-GCM, SHA-256, PBKDF2) compiles to WASM with zero source changes

### Changed
- `Cargo.toml`: split into `[dependencies]`, `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`, and `[target.wasm32-unknown-unknown.dependencies]`
- 12 source files cfg-gated to separate native-only from WASM-compatible code
- `std::time` → `web_time` across all shared source files (uses `performance.now()` / `Date.now()` on WASM)
- Tokio `time` feature excluded on WASM — timer functions provided by `tokio_with_wasm` via `tokio_time` shim
- Quorum reaper task cfg-gated to native only (browser nodes are leaf clients, don't manage quorums)
- `web-sys` features: WebSocket, MessageEvent, ErrorEvent, CloseEvent, Window, IdbFactory, IdbDatabase, IdbObjectStore, IdbTransaction, IdbTransactionMode, IdbRequest, IdbOpenDbRequest, IdbVersionChangeEvent, Event, EventTarget

### Key Findings
- Core graph engine, router, and crypto stack are WASM-pure (zero changes needed)
- `tokio::spawn` works on WASM via `rt` feature — no `spawn_task()` abstraction needed
- JS `Closure` types are `!Send` — solved by leaking closures to the JS heap (same pattern as `WasmWsConn`)
- `wasm-opt` disabled due to bulk memory validation bug in old binary
- Three WASM runtime gotchas discovered and fixed:
  1. **Panic hook** — Rust panics show cryptic offsets without `console_error_panic_hook` (add first)
  2. **Tokio runtime context** — `tokio::spawn()` compiles but panics without runtime context (fix: `OnceLock<Runtime>` + `enter()` guard)
  3. **`std::time` and tokio `time` feature** — both panic on `wasm32-unknown-unknown` (fix: `web-time` crate + `tokio_with_wasm` for timer functions)
- Pattern: `cargo check --target wasm32` passing ≠ runtime working. Std/tokio stubs compile but panic at runtime


## [0.9.1] — 2026-08-08 — Multicast Message Chunking

Application-layer chunking for the UDP multicast adapter. Messages exceeding
the safe UDP datagram size (~1400 bytes) are now transparently split into
chunked JSON envelopes and reassembled by the receiver, preventing IP
fragmentation and enabling multicast to relay large `Put` messages.

### Added

- **Multicast chunking protocol:** Messages > `MAX_DATAGRAM_SIZE` (1400 bytes)
  are split into `CHUNK_PAYLOAD_SIZE` (900 byte) fragments, each wrapped in a
  `{"beam_chunk":{"id","seq","total","data"}}` JSON envelope. The receiver's
  `ReassemblyBuffer` collects chunks by message ID and reassembles when all
  arrive. Supports out-of-order delivery, duplicate detection, concurrent
  message reassembly, and timeout-based eviction (5s) with a 64-slot capacity
  cap.
- **18 unit tests** for chunking and reassembly: round-trip, out-of-order,
  duplicate, concurrent, timeout, eviction, threshold boundary, empty
  message, invalid base64, total mismatch, seq out of bounds.

### Changed

- `Multicast::handle_incoming_message` now accepts a `&mut ReassemblyBuffer`
  parameter and handles both raw messages (backward compatible) and chunk
  envelopes. Existing message flow unchanged for small messages.
- `Multicast::handle` uses `broadcast_message` helper that chunks large
  messages before sending.
- Extracted `forward_message` helper to avoid code duplication between
  direct-parse and reassembly-complete paths.


## [0.9.0] — 2026-08-08 — Enterprise-Grade Release

15 dependency modernization sprints across 3 tiers, eliminating 5 dependencies
(ring, jsonwebtoken, jsonwebkey, bincode, ctrlc). Full graceful shutdown
implementation. CI pipeline modernized with full test suite, clippy enforcement,
and supply chain security auditing. Release profile hardened for production
binaries.

### Changed

- **Crypto consolidation:** Eliminated ring/jsonwebtoken/jsonwebkey —
  consolidated on p256 + sha2 (already in dependency tree). Single
  verification path instead of two. Gun.js double-hashing semantics
  CLAIMED preserved here (SHA256(SHA256(message))) and **were not** — the
  consolidation shipped single-hash. Corrected in Unreleased; see the
  signature hash-depth entry there.
- **CLI framework:** clap 2.33 → 4.6. New `cli.rs` module (467 lines)
  with derive API. `main.rs` reduced from 354 to 167 lines
  (composition-root pattern). 21 unit tests for CLI argument parsing.
- **Serialization:** bincode → postcard (RUSTSEC-2025-0141 resolved).
  Smaller, faster, maintained.
- **WebSocket transport:** tokio-tungstenite 0.17 → 0.30. Utf8Bytes
  replaces String for Text messages.
- **Web server:** warp 0.3 → 0.4. TLS path replaced with tokio_native_tls
  (same stack as WsServer — DRY). Plain HTTP still uses warp::serve.
- **Dependency upgrades:** rand 0.8 → 0.9, multicast-socket 0.2 →
  oko-multicast-socket 0.5 (fork with maintained nix dependency),
  criterion 0.3 → 0.8, base64 0.13 → 0.22, thiserror, env_logger, dirs
  updated to latest. str0m 0.19 → 0.21 (WebRTC). postcard
  default-features=false (eliminates heapless/atomic-polyfill).

### Added

- **Graceful shutdown:** Full graceful shutdown via tokio::sync::watch
  channel on ActorContext. SIGINT + SIGTERM handling via tokio::signal
  (replaces ctrlc crate). All adapter `stopping()` implementations filled
  in. `--shutdown-timeout` CLI flag (default 30s). 5 E2E shutdown tests.
  Shutdown sequence: flush → signal → drain → force stop.
- **Release profile:** `[profile.release]` with opt-level=3, strip, LTO,
  codegen-units=1 for optimized production binaries.
- **CI pipeline:** Modernized with full test suite (262+ tests), clippy
  `-D warnings`, fmt check, doc tests, cargo audit, cargo deny. All
  actions updated to current versions (checkout@v4,
  dtolnay/rust-toolchain, Swatinem/rust-cache).
- **SECURITY.md:** Security policy with vulnerability reporting process.
- **CONTRIBUTING.md:** Contributor guide with build, test, and PR workflow.
- **Supply chain security:** cargo-audit + cargo-deny with deny.toml
  configuration for advisories, licenses, bans, and sources.

### Security

- RUSTSEC-2025-0010 (ring unmaintained) — resolved: ring eliminated
- RUSTSEC-2025-0141 (bincode unmaintained) — resolved: replaced with postcard
- RUSTSEC-2021-0119 (nix 0.19 OOB write) — resolved: switched to
  oko-multicast-socket 0.5 (uses nix 0.24)
- RUSTSEC-2023-0089 (atomic-polyfill unmaintained) — resolved:
  postcard default-features=false eliminates heapless transitive dep
- RUSTSEC-2026-0009 (time 0.3.45 stack exhaustion DoS) — resolved:
  pinned time >=0.3.47
- Supply chain: cargo-audit + cargo-deny integrated into CI
  (advisories, licenses, bans, sources — all passing)

### Removed

- 5 direct dependencies eliminated (ring, jsonwebtoken, jsonwebkey, bincode, ctrlc)
- 3 transitive dependencies eliminated (heapless, atomic-polyfill, rustc_version)
- Smaller attack surface, fewer transitive dependencies

### Tests

- 257 tests pass (238 lib + 19 doctests), 0 failures, 0 clippy warnings
- 0 compiler warnings
- Gun.js wire compatibility: 3-layer proof (golden fixtures, Node.js
  mirror, live integration)

### 0.8.0 — 2026-07-25 — The BEAM Rebrand

This release marks BEAM's identity as an independent successor to Rod. The
codebase has diverged significantly since the May 2026 fork (7 releases,
367 commits, 25+ new features including redb+Persy adapters, WebRTC,
quorum-ack, send-metrics). v0.8.0 makes that independence explicit.

#### Changed

- **Crate name:** `rod` → `beamdb`
- **Repository:** `mmalmi/rod` → `guan/beamdb` 
- **Module path:** `rod::*` → `beam::*`
- **CLI binary:** `rod` → `beam`
- **Keygen binary:** `beam-sea-keygen` (already named for BEAM)
- **License header:** Dual copyright — `Copyright (c) 2021 Martti Malmi`,
  `Copyright (c) 2026 David Newman <david@retiform.dev>`

#### Preserved

- MIT license (no relicensing — MIT permits dual copyright additions)
- Gun.js wire-format compatibility (ask-pattern intact)
- All substrate improvements from v0.3.0 onwards (sentinel-drain ack,
  redb+Persy adapters, WebRTC, quorum)

#### Removed

- `docs/plans/` — implementation plans preserved in git history under
  the commit that introduced them, per project policy of archiving
  ephemeral planning artifacts

#### Contributors Added

- **David Newman** — maintainer (legal name in LICENSE/NOTICES)
- **Guan** — development partner (architecture, code, tests, docs)

#### Substrate Truths Verified

- `cargo check -p beamdb` — 0 errors, 0 new warnings
- `cargo check -p beamdb --all-features` — 0 errors, 0 new warnings
- `cargo test -p beamdb --lib` — 199/199 tests pass
- 13 pre-existing warnings preserved (verified identical to master)
- Zero `\brod\b` references in source files (LICENSE and NOTICES.md
  contain historical attribution only)

---

## Historical — Rod Lineage

The following entries preserve Rod's release history through v0.7.2
(the last release under the Rod name).

### 0.7.2 — 2026-07-25 — Enterprise stabilization

#### Changed

- Replaced blind `sleep()` calls with active readiness polling
  (`wait_for_peer_count`, `wait_for_port`, `wait_for_handshake`)
- Test suite: 0 flakiness across 4 feature configs
- Resurrected silently-broken `webrtc_node_sync` test (was missing `.await`
  on `put()` — test passed for the wrong reason)

#### Test Counts

- Default: 264 tests passed
- webrtc: 272 tests passed
- persy: 282 tests passed
- webrtc+persy: 292 tests passed

### 0.7.1 — 2026-07-24 — Bench harness RSS fix

#### Fixed

- `clean_storage_file()` called between Criterion iterations
- `write_storm` group: await all `put()` calls to prevent actor mailbox flood
- Root cause: Persy's `background_ops` was innocent — harness bug was
  the actual culprit (database file accumulating ~700 MB per iteration)

#### Bench Results

- redb: flat ~1 MB RSS, ~1.4× to ~3.4× faster than Persy
- Persy: flat ~3 MB RSS
- Recommendation: redb as default backend

### 0.7.0 — 2026-07-24 — Heavy Abusive Benchmarks

#### Added

- 4 storage bench groups: `write_storm`, `concurrent`, `read_storm`, `mixed`
- Crash recovery test via subprocess pattern
- Memory pressure test using `sysinfo` for RSS measurement
- `benches/RESULTS.md`: comparison report with redb vs Persy numbers

### 0.6.0 — 2026-07-23 — Persy migration tool

#### Added

- `beam migrate` CLI command for redb ↔ Persy database conversion
- Single-transaction-per-batch safety
- Checksum verification
- 421/421 lib tests pass

### 0.5.0 — 2026-07-22 — Persy storage adapter

#### Added

- `src/adapters/persy_storage.rs` (652L, feature-gated via `--features persy`)
- Cross-backend mesh interop with redb nodes
- `background_ops` enabled at dep level (honest benchmark reporting)

### 0.4.0 — 2026-07-22 — Send metrics observability

#### Added

- `src/metrics/` module with bounded-channel silent-drop fix
- Prevents unbounded growth under burst load
- Fixes Follow-up B (silent message drop bug)

### 0.3.0 — 2026-07-22 — Quorum ack (network fanout)

#### Added

- `Message::RegisterQuorum`, sentinel-driven drain pattern
- 6 surfaces use unified `pending_puts` oneshot registry
- Gun.js ask-pattern wire compatibility
- ADR-011: Network fanout ack design rationale
- Threat model: safe for trusted networks, hardening recommended for public

### 0.2.5 — 2026-05-XX — Initial Rod release

- 229 upstream commits from `mmalmi/rod` at fork time
- Rust 2024 edition, MSRV 1.85
- Core: actor framework, central router, Gun.js wire protocol
- SEA: full crypto stack (pair, sign, verify, encrypt, decrypt, user, certify)
- Adapters: WebSocket server/client, UDP multicast, WebRTC, redb
- 178 unit tests + 9 integration tests + 7 doctests

---

## See Also

- `NOTICES.md` — Full contributor attribution and license notices
- `docs/adr/` — Architectural Decision Records (permanent record)
- `docs/architecture.md` — Deep architectural overview
- `docs/migrations/migration-guide.md` — Storage backend migration procedure
- `benches/RESULTS.md` — Storage backend benchmark comparison

For releases prior to v0.2.5, see the upstream `mmalmi/rod` repository.