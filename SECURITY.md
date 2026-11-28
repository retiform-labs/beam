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

**Check whether your version has this by looking for `SoulSpace` in
`src/message.rs`.** If it is absent, your build has the signed-space bypass
below.

Four defects were found by measuring against a real Gun.js peer rather than
by reading its source. Two were authentication or availability failures, and
both are worth understanding even after upgrading:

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
- **An unsigned `pub` child passes in any signed soul.** Gun behaves the
  same, so this is parity rather than a regression — but it is a real
  unsigned write path into signed space, and it is documented rather than
  closed.
- **No revocation, no key rotation, no global write rejection** — see the
  ceiling above.
