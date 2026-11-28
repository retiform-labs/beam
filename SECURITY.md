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

**Known unfixed crypto gaps.** The full list, with measurements, is in
[`docs/gun-parity-divergences.md`](docs/gun-parity-divergences.md) §8
("KNOWN UNFIXED GAPS"). Two that matter most:
- §8.1 `encrypt`/`decrypt` use a different base64 alphabet than Gun.js, so
  the two sides cannot decrypt each other's ciphertext. Unfixed because a
  naive fix would strand every encrypted grant and secret already on disk;
  it needs a versioned migration.
- §8.2 `grant()` writes the owner's backup under one key derivation and
  `accept_grant()` reads it under another, so the owner cannot decrypt their
  own backup. Unfixed.
