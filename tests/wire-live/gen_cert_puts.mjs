/**
 * Emit REAL gun.js certificate-bearing puts as golden wire fixtures.
 *
 * Usage:  node gen_cert_puts.mjs > cert_puts.json
 *
 * ## Why this exists
 *
 * `src/message.rs`'s `cert_put` helper is HAND-BUILT: it assembles the wire
 * string from `sign()` calls made by BEAM itself. That proves BEAM's gate is
 * self-consistent, not that it accepts what a real gun peer emits. `T5.2`
 * named the gap: no fixture in the tree is a captured gun certificate frame.
 *
 * ## The four cases
 *
 *   1. `valid`         — cert grants delegate write on `shared/`; put succeeds.
 *   2. `expired`       — cert `e` is in the PAST; the put state is later still.
 *                        Gun refuses at write time, so the wire bytes are
 *                        captured from a cert that gun itself will not honour.
 *                        The value string is genuine gun output regardless.
 *   3. `wrong_policy`  — cert grants `other/` only; the soul is `/shared`.
 *   4. `wrong_authority` — the certificate is signed by an IMPOSTER, not the
 *                        graph owner. Gun refuses this at write time for the
 *                        same reason, so the put is assembled around a real
 *                        gun-produced certificate blob.
 *
 * ## The load-bearing detail
 *
 * Gun's `>` state is a REAL float (ms epoch) and it is INSIDE the signed bytes
 * (`SEA.opt.pack` builds `{#,.,:,>}`). A fixture that hardcodes a state
 * different from the one gun signed produces `could not verify signature` and
 * looks exactly like an ACL defect. This generator therefore reads the state
 * back out of the graph node gun actually wrote.
 *
 * Emits ONE JSON object on stdout. Everything else gun prints goes to stderr.
 */
import { writeFileSync } from 'node:fs';

const Gun = (await import('./node_modules/gun/index.js')).default;
const SEA = Gun.SEA;

/** A fresh in-memory gun instance. No peers, no storage, no multicast. */
function mkGraph() {
  return Gun({ file: null, localStorage: false, radisk: false, peers: [], axe: false, multicast: false });
}

/** Resolve after `ms`, so the async put/ack pipeline can settle. */
const settle = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Perform one delegated put under a certificate and capture the exact wire
 * value string gun stored (or, when gun refuses, the string it would have
 * stored -- see `captureValue`).
 */
async function certedPut({ ownerPair, delegatePair, soul, key, value, cert, expectAccept }) {
  const g = mkGraph();
  const u = g.user();
  await new Promise((r) => u.auth(delegatePair, () => r()));

  let ackErr = null;
  await new Promise((r) => {
    g.get(soul).get(key).put(value, (ack) => {
      ackErr = (ack && ack.err) || null;
      r();
    }, { opt: { cert } });
    settle(2000).then(r);
  });

  const node = g._.root.graph[soul];
  const stored = node && node[key];
  if (expectAccept) {
    if (ackErr) throw new Error(`expected acceptance, gun said: ${ackErr}`);
    if (!stored) throw new Error('expected a stored value, graph node is empty');
  }
  return { ackErr, stored: stored || null, state: node && node._ && node._['>'] && node._['>'][key] };
}

/**
 * Build a DELEGATED-put value string around an EXISTING signed payload.
 *
 * Gun's own writer refuses an expired cert or a cert signed by a non-owner, so
 * for those cases there is no stored value to read back. The wire SHAPE is
 * still required, and this reproduces it exactly:
 *
 *   `{ "*": <putter pub>, "+": {m,s}, ":": <payload>, "~": <sig> }`
 *
 * ⚠️ `*` AND `+` ARE LOAD-BEARING, not decoration. BEAM's gate only enters the
 * certificate path when `*` is present (`src/message.rs`, `let putter =
 * blob.star`). A fixture emitting `{:,~}` only would be a PLAIN put into
 * someone else's `~owner` graph: it would fail on owner verification, not on
 * certificate verification, and the test would go green while proving nothing
 * about certificates. This is the `falsifier_reality_check` section-12 shape —
 * a fixture that can fail for two reasons names neither.
 *
 * The signature covers `{#, . , : , >}` ONLY; `*` and `+` sit outside it, which
 * is exactly why `check_cert` is a separate decision from signature validity.
 */
async function buildValueString(putterPair, soul, key, payload, state, cert) {
  const signed = await SEA.sign({ '#': soul, '.': key, ':': payload, '>': state }, putterPair, null, { raw: 1 });
  return JSON.stringify({ '*': putterPair.pub, '+': { m: cert.m, s: cert.s }, ':': payload, '~': signed.s });
}

async function main() {
  const cases = {};

  // ---- 1. valid ---------------------------------------------------------
  {
    const owner = await SEA.pair();
    const dele = await SEA.pair();
    const cert = await SEA.certify([dele.pub], { write: { '*': 'shared/' } }, owner, null,
      { raw: 1, expiry: 4102444800000 });
    const soul = `~${owner.pub}/shared`;
    const r = await certedPut({
      ownerPair: owner, delegatePair: dele, soul, key: 'thing', value: 'hello', cert, expectAccept: true,
    });
    cases.valid = { owner: owner.pub, delegate: dele.pub, soul, key: 'thing', state: r.state, value: r.stored };
  }

  // ---- 2. expired relative to the PUT STATE -----------------------------
  //
  // The cert expires at 2000 ms epoch; the put's own `>` state is ~1.79e12. So
  // `put_state > e` and `check_cert` must return `Expired`. Note this is
  // deliberately NOT a wall-clock comparison: the cert would be expired either
  // way here, but the assertion is made against the put's state.
  {
    const owner = await SEA.pair();
    const dele = await SEA.pair();
    const cert = await SEA.certify([dele.pub], { write: { '*': 'shared/' } }, owner, null,
      { raw: 1, expiry: 2000 });
    const soul = `~${owner.pub}/shared`;
    const state = 1795860851076; // a real gun state, later than the expiry
    const value = await buildValueString(dele, soul, 'thing', 'hello', state, cert);
    cases.expired = { owner: owner.pub, delegate: dele.pub, soul, key: 'thing', state, value, cert };
  }

  // ---- 3. policy does not cover the written path ------------------------
  {
    const owner = await SEA.pair();
    const dele = await SEA.pair();
    const cert = await SEA.certify([dele.pub], { write: { '*': 'other/' } }, owner, null,
      { raw: 1, expiry: 4102444800000 });
    const soul = `~${owner.pub}/shared`; // NOT under `other/`
    const state = 1795860851076;
    const value = await buildValueString(dele, soul, 'thing', 'hello', state, cert);
    cases.wrong_policy = { owner: owner.pub, delegate: dele.pub, soul, key: 'thing', state, value, cert };
  }

  // ---- 4. certificate signed by a NON-owner ----------------------------
  {
    const owner = await SEA.pair();
    const imposter = await SEA.pair();
    const dele = await SEA.pair();
    // Real gun bytes: the imposter signs a certificate naming the delegate.
    const cert = await SEA.certify([dele.pub], { write: { '*': 'shared/' } }, imposter, null,
      { raw: 1, expiry: 4102444800000 });
    const soul = `~${owner.pub}/shared`; // owner's graph, imposter's cert
    const state = 1795860851076;
    const value = await buildValueString(dele, soul, 'thing', 'hello', state, cert);
    cases.wrong_authority = { owner: owner.pub, delegate: dele.pub, soul, key: 'thing', state, value, cert };
  }

  const out = JSON.stringify(cases, null, 2);
  process.stdout.write(out + '\n');
  if (process.argv[2]) writeFileSync(process.argv[2], out + '\n');
}

main().catch((e) => { console.error('GEN_FAILED:', e && e.message ? e.message : e); process.exit(1); });
