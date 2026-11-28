# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.9.x   | ✅        |
| < 0.9   | ❌        |

## Reporting a Vulnerability

If you discover a security vulnerability in BEAM, please report it
responsibly:

1. **Preferred:** Use GitHub's private vulnerability reporting feature
   (Security tab → "Report a vulnerability")
2. **Alternative:** Email guan@retiform.dev

Please do not open a public GitHub issue for security vulnerabilities.

## Response Timeline

- **Acknowledgment:** Within 72 hours
- **Assessment:** Within 7 days
- **Fix for critical issues:** Within 30 days
- **Disclosure:** After fix is released, or 90 days from report
  (whichever is sooner)

## Security Measures

- Dependency advisories monitored via `cargo-audit` and `cargo-deny`
- All releases pass `cargo audit` before publishing
- CI enforces `clippy -D warnings` and zero compiler warnings

## Write Authorization and the Certificate ACL

BEAM enforces Gun.js-style write certificates on owner-scoped graphs.

**What is enforced.** A write to a `~pubkey` graph must carry a signed
certificate whose payload verifies against **the graph owner's** key — not
the writer's. The writer must then be a named certificant of that
certificate, and the certificate's `w` (write) policy must permit the
specific path and child key being written. A delegated write (one that sets
`*` to the putter's public key) additionally requires a `+` certificate;
BEAM rejects `*` without `+`. The check lives in `src/message.rs`, in
`verify_sig()` under the `WRITE-CERTIFICATE GATE` banner, and runs inside
the per-node loop of `from_put_obj()`.

**The ceiling — what this does NOT give you.** A peer that receives a put it
cannot authorize rejects it for its own copy and declines to propagate it.
It cannot stop the offending writer from storing that write on its own disk,
and it cannot stop a different peer that does not check from accepting it.
There is no global rejection: closing that gap requires an ordering
authority that Gun.js does not have and BEAM is not adding (see Kleppmann &
Howard, arXiv:2012.00472, Theorem 3.1). For Gun.js wire compatibility this
ceiling is the specification, not a shortfall — read it before assuming the
ACL prevents an unauthorized write from existing anywhere.

**Deliberately not implemented.**
- `wb` (write-block map) — parsed and ignored. It is the only I/O in the
  whole check, and Gun.js marks it intent-to-deprecate; honouring it would
  make two honest peers reach different verdicts on the same put.
- `r` (read policies) — preserved in the signed certificate, never
  enforced. Read control belongs at the transport/decryption layer, not at
  ingest.
- Revocation and key rotation — none. A certificate is valid until it
  expires or the owner stops honouring it.
- Global write rejection — see the ceiling above.

## Fixed since 0.19.2 — unreleased; upgrade once a release carrying these lands

**Check whether your version has this by looking for THREE things in
`src/message.rs`:** `SoulSpace`; the rejection of a node carrying no `_`/`>`
metadata in `verify_sig`; and the string `no envelope fields` (the rejection of
a signed-space value that parses as an object with neither `{m,s}` nor `{: ,~}`).
All three are the same bypass class — the signed-space gate accepting a frame it
did not verify — reached through three different value shapes.

⚠️ **The second and third checks are the ones people will miss.** Neither names
a function; both are single edits inside `verify_sig`, and both were present in
every build before 2026-11-28 — **including builds already upgraded for the
`SoulSpace` bypass.** A build can be fixed against one shape and still be open
against the next.

- **A frame with no `_`/`>` metadata was accepted into signed space.** An
  authentication bypass — the third of four found on this path, not the last;
  see the entry below it. `verify_sig` returned
  `Ok(())` when a node carried no timestamps, justified by a comment claiming
  Gun *"tolerates missing metadata in relay messages."* Gun does not: it errors
  the whole message at `gun.js:335`/`:337` and errors per key at `:350`. Because
  the function returned Ok, `is_public_space` stayed `false`, the only rejection
  arm could not fire, and the unsigned child was stored at state `0.0`.
  **Create-only** — `0.0` cannot overwrite an existing child — but it could
  forge any child key that did not yet exist. Fixed by rejecting meta-less nodes
  in every non-public space, plus a per-child sweep for a key absent from `>`.
  A public-space control test pins the other direction, so a blanket rejection
  cannot pass in its place.

- **A string that encodes an object was accepted unverified in signed space.**
  The fourth half of the same bypass, found the same day, one value shape over.
  A child value that IS a string, DOES parse as JSON, IS an object, but carries
  neither `{m,s}` nor `{: ,~}`, reached a `continue` whose comment read *"it's
  not a signed envelope, just relay data"* — true in public space, false inside
  a loop that only ever runs for a `>`-claimed child in signed space.
  **MEASURED as accepted before the fix**, with an attacker-chosen inner payload.
  Gun rejects the shape (`SEA.pack` finds no `~`, hands the raw put to
  `SEA.verify`, which throws and surfaces as `no("Unverified data.")`).
  ⚠️ Gun's side is derived by reading, not executed; the BEAM side was measured.
  The fix turns the `continue` into a rejection, with a positive control proving
  a genuine envelope is still accepted — otherwise a reject-every-string patch
  would pass every test in the set.

**✅ AND THE FIFTH BYPASS IS NOW CLOSED — by REFUSAL, not by repair.**
`docs/gun-parity-divergences.md` §8.17. BEAM's **new-format** `{m,s}` arm
verified a signature over the payload only. Gun's `SEA.opt.pack` *rebuilds*
`{m:{'#':soul,'.':key,':':data,'>':state}, s}` from the frame, so Gun's signed
bytes bind soul, child key AND state; BEAM's bind none of the three.
**Measured consequence:** any owner-signed `{m,s}` blob an attacker has SEEN — a
grant ciphertext, or a certificate travelling in `+` — can be re-planted as a
child value at any child key, in any soul under the same owner, with any state
(`9e15` wins last-write-wins permanently), and it is ACCEPTED.
**Bounded, and the bound matters:** cross-owner transplant was REJECTED
(measured), so this was a binding gap *inside one owner's own graph*, never a
forgery of another owner's data.
**The fix is a REFUSAL:** the `{m,s}` arm now returns an error in signed space
instead of accepting. A signature that does not commit to the location cannot be
made to commit to it — you cannot bind an unbound signature after the fact. The
old-format `{: ,~}` path is the only shape on this stack whose signature covers
`{#,.,:,>}`, and it is what legitimate writers should use.
**Measured cost: none.** `wire_live` (BEAM↔Gun) 8/8, cross-impl parity 17/17 and
cross-backend mesh all stayed green — because nothing legitimate was writing
new-format into signed space; only the hole was.
⚠️ **The stronger fix is still owed:** `sign_value` must sign the location
(old-format shape, as `cert_put` already does) across 4 production call sites.
The refusal stops the acceptance in the meantime and is not a substitute for it.

⚠️ **The pattern worth carrying, now at four firings:** each of these bypasses
was invisible to the tests written for the previous one, because the tests
enumerated *shapes* the author had thought of. The fourth hid behind six
measured-closed shapes; the fifth hid behind fifteen *shapes carrying invalid
signatures*. **A valid signature over the wrong claims is a different question
from an invalid signature, and only asking the first question finds it.**

⚠️ **And a fifth lesson, about this document itself.** The first write-up of the
fifth bypass asserted Gun's behaviour **from reading Gun's source**, and it was
wrong: the rebuild it quoted is guarded three lines above by a check that
new-format values fail. Executing a live Gun peer falsified it in one probe.
**Any claim of the form "the reference does X and we do Y" requires running the
reference — a quoted code block is not an execution.** The consequence reached
further than the error: Gun **rejects BEAM's grant/secret blobs outright**,
because their `m` is object-JSON-text and Gun's fallback verifier hashes
`"[object Object]"`. BEAM's real interop gap with Gun is *upstream* of signature
binding, and it was invisible until the reference was executed.

Six defects are listed below. The first three were found by measuring against a
real Gun.js peer rather than by reading its source; the two newest (above) were
found by attacking the verification path directly. Four of the six were
authentication or availability failures, and all are worth understanding even
after upgrading:

- **Signed-space detection used the wrong rule, which was an authentication
  bypass.** Gun decides a soul is signed space by `s.split('~')[1]` — *any*
  `~` with a pubkey-shaped segment after it. BEAM tested only the **first
  character**. So an attacker could mint `abc~<victimpub>`, which Gun
  verifies against `<victimpub>` and **rejects unsigned**, while BEAM
  classified it as public space and — under the default
  `allow_public_space: true` — accepted it. Fixed: one `SoulSpace` derivation
  now serves both the verification gate and the graph-owner key.
- **Unsigned scalars were accepted into genuinely signed space.** The verifier
  returned `continue` for any value that was not a string, not parseable as
  JSON, or not a JSON object — so reclassifying a soul was not enough on its
  own. A plain string written to `~<realpub>` was accepted even with
  `allow_public_space = false`. Gun rejects plain strings, links and numbers
  alike (`Unverified data`). Fixed; Gun's one legitimate exception — the
  `pub` child whose value is the node's own key, which a real login sends
  bare — is preserved.
- **A remote panic on peer-supplied input.** `Nonce::<U12>::from_slice()`
  panics on any length other than 12, and Gun sends **15-byte** IVs by
  default. Any genuine Gun encryption envelope reaching BEAM's decrypt path
  crashed the process. Fixed by length dispatch.
- **Encryption could not interoperate at all, and the alphabet was not the
  reason.** Gun encodes its KDF salt Latin-1-per-byte; BEAM used
  `from_utf8_lossy`. A random 9-byte salt contains a byte >= 0x80 with
  probability 511/512, so essentially no BEAM ciphertext ever opened in Gun.
  Fixed, with the legacy derivation retained as a decrypt fallback.

**Also fixed, and it cost data:** `grant()` sealed the owner's backup under
`SHA256(epriv + salt)` while `accept_grant()` opened it under the ECDH key,
so an owner could never decrypt their own backup. The writer was corrected.
**Backups written before this release are permanently unrecoverable** — no
code path derives the key they were sealed under, and that is deliberate
rather than an oversight.

**Still unfixed, and known.** The full list with measurements is in
[`docs/gun-parity-divergences.md`](docs/gun-parity-divergences.md):
- **`~@` alias records are validated by Gun and not by BEAM.** Gun requires
  an alias's value to be a self-link and rejects otherwise (`Alias not
  same!`). BEAM accepts any value there, so it is strictly more permissive.
- **RESOLVED — was: "an unsigned `pub` child passes in any signed soul."**
  This entry was stale in *both* directions. Gun does **not** behave the same:
  its exception requires the soul to be **exactly** `~<pub>`
  (`sea/index.js:128`, `'pub' === key && '~' + pub === soul`), so a bare `pub`
  in any other signed soul is rejected with `Unverified data.` And BEAM no
  longer accepts it either — the exception is gated on the soul shape, and
  `bare_pub_child_in_non_owner_signed_soul_is_rejected` pins the measured case
  (`abc~def.ghi/pub = "def.ghi"` → rejected).
- **No revocation, no key rotation, no global write rejection** — see the
  ceiling above.
