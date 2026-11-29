# R1 + R2 — ONE ROOT, ONE FIX: the writer must sign its own location

Status: PLAN (2026-11-29). Supersedes the "two-pass admit-links" design in
`2026-11-28-signed-value-location-binding.md` §T1b, which is WITHDRAWN.

## What changed, and why (measured, not reasoned)

A recon shard measured Gun v0.2020.1241's own writer and verifier:

    gun.user().get('a').get('b').put('VALUE')

emits the ancestor value at key `a` on soul `~<pub>` as a **signed envelope
whose payload is the link object**:

    {"__":"{\"#\":\"~<pub>/a\"}","~":"XsF2xAWlKIg3..."}

and its verifier ACCEPTS exactly that, while REJECTING a bare
`{"#":"~<pub>/a"}` child with "Unverified data." — measured, both controls green.

⇒ **BEAM's verifier is CORRECT. BEAM's WRITER is wrong.** `add_parent_nodes`
(node.rs:885) emits `Value::Link`, a bare link. A real Gun peer refuses it.
R2 is a write-side defect.

⇒ **THE TWO-PASS "ADMIT SAME-GRAPH LINKS" DESIGN IS WITHDRAWN.** It would have
taught the verifier to accept unsigned links — precisely the bypass that
`b6869a4` shipped and `f86b263` reverted. The correct answer was never to
loosen the gate; it was to make the writer produce what Gun produces.

## The single root

Both regressions are **the same defect**: nothing in BEAM's write path signs
where the value is going.

- **R1** — `sign_value` signs the payload alone (`{m,s}`), so the location is
  unbound and the gate must refuse it.
- **R2** — ancestor links are emitted **entirely unsigned**, because the link
  is synthesised inside `add_parent_nodes` where no signer exists.

Fix the root and both close at once. Neither may ship alone.

## The fix

### 1. `sea::sign_value_at(payload, pair, soul, child_key, state)` — new
Signs the **located object** `{#: soul, .: child_key, :: payload, >: state}`
and emits the old-format envelope `{":": payload, "~": sig}` as `BeamValue::Text`.

This is the shape `cert_put` (message.rs, `#[cfg(test)]`) already builds and
that `to_writer`/`verify_sig` already agree on. Lift the construction; do not
re-invent it.

### 2. `Node::put` gains signing — `put_signed(value, pair)`
`put` keeps its signature and delegates to a private `put_inner(value, Option<&KeyPair>)`.
`put_inner`:

  1. derives `updated_at = next_state()` **once** (already does);
  2. builds `updated_nodes` exactly as today;
  3. **then transforms**: for every `(soul, children)` where
     `soul_space(soul)` is `Signed(owner)` and `owner == pair.pub_key`,
     every child value is replaced by `sign_value_at(value, pair, soul, key, updated_at)`.

Because the transform runs **inside the put**, the state signed is the state the
wire carries — the state-threading blocker dissolves without choosing between
(a)/(b)/(c). It is (b) done properly.

**The emitted location is `{parent_soul, path_segment, state}`, never
`{own_uid, "_", state}`** — `to_writer` skips `_`-only souls, so the `self_record`
copy never reaches the wire. Signing walks `updated_nodes` as emitted, so this
cannot drift.

### 3. Fail closed — an unsigned child in a signed soul is an ERROR
After the transform, if a signer WAS supplied and any child in a `Signed` soul
owned by that signer remains a non-envelope, return `Err`. This makes R2
impossible by construction rather than by vigilance: a future call site that
forgets to sign fails loudly instead of shipping a value every peer rejects.

With NO signer supplied, behaviour is unchanged (public-space writes unaffected),
but every Signed-soul write logs `error!` naming soul and key.

### 4. Read side — `unwrap_envelope` shared helper
`user.rs:440`, `:676`, `:937` each inline the `{m,s}` unwrap with an
`else { outer }` fallback. Add ONE helper handling both shapes:

    `{m,s}`      -> parse m
    `{":", "~"}` -> payload at `:`
    otherwise    -> outer unchanged  (pre-migration compatibility)

Migration is one-directional in the end state (write old-format), but the
reader accepts both so an old `{m,s}` value already on disk still opens.

### 5. Call sites — four writes, one commit
`user.rs:460`, `:475`, `:520`, `:571` switch from
`sign_value(...)` + `node.put(...)` to `node.put_signed(..., pair)`.

Both directions migrate in ONE commit — a partial migration is a broken one.

## Test obligations (all six classes)

- **unit** — `sign_value_at` produces `{":", "~"}` whose signed bytes are
  `{#,. ,:, >}`; round-trips through `verify_sig` via `Message::try_from`.
- **unit** — `unwrap_envelope` on all three shapes.
- **regression** — the two `defect_*` tests INVERT to `pin_*` in the same
  commit as the fix, never weakened.
- **e2e** — a full `put_signed` at depth 3 through `Message::try_from`:
  leaf + both ancestor links accepted.
- **adversarial** — an unsigned link in `~pub` stays REFUSED (the `3c6510d`
  pin must remain green); a signed link transplanted from another graph is
  refused by signature.
- **docs** — `docs/gun-parity-divergences.md` §8.17 updated: R1/R2 closed,
  the two-pass design recorded as WITHDRAWN with the reason.

## Falsifiers

1. Revert the transform → both `pin_*` tests go RED; leaf and ancestor both
   refused. Predicted: exactly 2 red, no others.
2. Revert `unwrap_envelope` → the three read-site tests go RED. Predicted: 3.
3. Remove the fail-closed check → a new test that writes unsigned to a Signed
   soul must fail. Predicted: 1 red.

## Order of work

1. `sign_value_at` + unit tests.
2. `put_inner` / `put_signed` + transform + fail-closed + unit tests.
3. Invert `defect_*` → `pin_*`; full e2e at depth 3.
4. Migrate four write sites + three read sites (one commit).
5. Adversarial re-run of the shipped bypass pins.
6. Docs + divergences update.
7. Full gate; then `completion-gate`.

## NOT in scope

- `~@` alias interop (`Node::put` doesn't sign there either; separate lap).
- Removing the `{m,s}` verifier refusal. It stays — defence in depth for any
  peer still emitting new-format.
- Gun's `opt.faith` undetermined interaction (shard's item 1, unmeasured).
