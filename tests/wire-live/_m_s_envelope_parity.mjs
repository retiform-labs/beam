// ═══════════════════════════════════════════════════════════════════════════
// LOCATED-ENVELOPE ACCEPTANCE AT A PRISTINE GUN PEER — an ASSERTING probe
// ═══════════════════════════════════════════════════════════════════════════
//
// WHY THIS FILE EXISTS: the upstream report to gun, and `docs/gun-parity-
// divergences.md` §8.17, make claims about what a Gun peer ACCEPTS from a peer
// that is not Gun. A report whose measurements cannot be re-derived is a report
// a maintainer has to take on faith. This ships the instrument.
//
// WHAT IT ASSERTS (each row writes to a FRESH location, so a read-back cannot
// be satisfied by a value that was already there)
//
//   C1   BEAM's located envelope at a fresh child key of its owner -> STORED
//   T1   the SAME envelope transplanted to a different child key   -> REFUSED
//   T2a  `{m,s}` with a SCALAR `m`, fresh child key                -> STORED   ⚠️
//   T2b  that same scalar-`m` blob transplanted to another key     -> STORED   ⚠️
//   T3   `{m,s}` whose `m` is JSON text of an OBJECT, fresh key    -> REFUSED
//   T4   unsigned plaintext in an owner graph                      -> REFUSED
//   T5   a bare link `{"#":"~<pub>"}` as a child value             -> REFUSED
//
// C1 IS THE CONTROL. If it fails the run has NO RESULT — never a result in the
// alarming direction.
//
// ⚠️ T2a/T2b ASSERT AN ACCEPTANCE, NOT A REFUSAL — and that is the upstream
// finding, not a bug in this probe. Gun's new-format path does NOT bind
// location: `SEA.opt.pack` takes its `sig` branch only when the parsed value
// carries `~` (sea/index.js:223), so a `{m,s}` blob falls through to
// `SEA.opt.fall_verify`, which hashes `TextEncoder(S.parse(json.m))` — the
// PAYLOAD ONLY. A scalar `m` survives that coercion, so the blob verifies and is
// stored; and because nothing in the signed bytes names a key, the SAME blob
// also stores at a different key. An OBJECT `m` fails the coercion (it becomes
// `"[object Object]"`), which is why T3 refuses — BEAM's actual emitted shape is
// rejected BY ACCIDENT, not by a location check.
//
// ⇒ The divergence, stated precisely: BEAM is STRICTER than Gun here. Gun
// accepts a relocation of a scalar-`m` envelope; BEAM refuses the whole
// `{m,s}` shape inbound in signed space (§8.17, `db9f6c3`). These two rows are
// the measured basis for the upstream report — a real Gun peer has a
// location-binding hole that BEAM does not.
//
// THREE DEFECTS THIS FILE WAS REWRITTEN TO FIX, all measured 2026-11-29:
//   1. Every "fresh soul" was `#<rid>` — a CONTENT-ADDRESSED soul. Gun routes
//      those to `check.hash` (sea/index.js:63) BEFORE any ACL, so every row
//      died on "Data hash not same as hash!" and never reached the gate it was
//      supposed to test. The table was meaningless. Souls here live under a
//      real owner key, which is the space BEAM actually writes.
//   2. `SEA.sign(x, pair)` returns a `SEA{...}` STRING, not `{m,s}`. Its `.s`
//      is `undefined`, so an envelope built from it carries garbage in `~`.
//      Signatures here come from `{raw:true}`, whose `.s` is the 88-char b64.
//   3. The probe had no assertions and called `process.exit(0)` unconditionally,
//      so it could not fail. That is not a test. It now exits 1 on any failure.
//   4. The relay bound a hardcoded port and died EADDRINUSE to a sibling probe.
//      It now binds an ephemeral port, which removes the class rather than
//      moving it.
//
// METHOD: pristine gun from the npm tarball (md5 asserted below), stock relay
// with no `root.on('get')` handler and no taps, raw WebSocket put frames, and
// storage read DIRECTLY out of `gun._.root.graph[soul][key]` — not over the
// wire, so "stored" cannot be satisfied by echo. A FRESH message id per frame:
// Gun's wire ingress drops a duplicate `#` before any signature work, which
// once made an earlier attempt reject its own unchanged control.
//
// ⚠️ WHAT THIS PROBE DOES **NOT** COVER, measured rather than assumed
//
// The §8.19 `>`-canonicalisation defect is NOT exercised here. Falsified
// 2026-11-29: reintroducing the defect (rendering an integral state as
// `1764331200000.0` instead of gun's `1764331200000`) left all seven rows
// passing. The reason is that this probe mints its signature over a PREIMAGE
// STRING, while gun's located-envelope path rebuilds `m` as an OBJECT and
// verifies `sha(json.m)` — so the two disagree about which bytes are hashed and
// the signature fails to verify for a reason unrelated to `>` rendering. The
// `.0` defect is covered instead by the Rust cross-impl leg,
// `tests/sea_cross_impl_parity.rs::direction_f1_gun_accepts_beam_located_envelope`,
// which drives real BEAM frames through gun and WAS measured to go red with the
// canonicalisation reverted while a gun-signed control stayed green.
//
// The probe's own discrimination was falsified in the other direction:
// signing the control for a different child key than the one it is written at
// turns C1 red and prints "CONTROL FAILED — NO RESULT", exit 1. So `record()`
// is not inert; it simply measures a different property.
//
// RUN:  cd tests/wire-live && node _m_s_envelope_parity.mjs
// ═══════════════════════════════════════════════════════════════════════════
import http from 'http';
import crypto from 'crypto';
import { readFileSync } from 'fs';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const Gun = require('gun');
const WS = require('ws');
const SEA = Gun.SEA;

const GUN_JS_MD5 = 'db548064752ad5bfad44fc698c0f5fbb';
let md5 = 'unreadable';
try {
  md5 =
    crypto
      .createHash('md5')
      .update(readFileSync(require.resolve('gun/gun.js')))
      .digest('hex');
} catch {}
const pristine = md5 === GUN_JS_MD5;
console.log(`GUN_JS_MD5: ${md5}`);
console.log(
  pristine
    ? 'PRISTINE: yes'
    : `** NOT the tarball these numbers were measured against (expected ${GUN_JS_MD5}). Report the numbers; do not "fix" them.`,
);

// Ephemeral port: a hardcoded one collides with a sibling probe and the failure
// (EADDRINUSE) looks like a broken test rather than a busy port.
const server = http.createServer((_q, r) => {
  r.writeHead(200);
  r.end('ok');
});
const relay = Gun({
  web: server,
  file: null,
  localStorage: false,
  radisk: false,
  axe: false,
  multicast: false,
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const PORT = server.address().port;
console.log(`RELAY: 127.0.0.1:${PORT} (ephemeral)`);
await new Promise((r) => setTimeout(r, 1500));

const graph = (relay._.root || relay._).graph;
const rid = () => Math.random().toString(36).slice(2, 11);
const NOW = 1764331200000; // integral ms epoch: the case that exposed §8.19
const present = (s, k) => (graph[s] && graph[s][k] !== undefined ? 'STORED' : 'absent');

/** Send one put frame; report the in-process storage state plus any wire error. */
async function send(frame, soul, key) {
  const errs = [];
  await new Promise((done) => {
    const ws = new WS(`ws://127.0.0.1:${PORT}/gun`);
    ws.on('open', () => ws.send(JSON.stringify({ ...frame, '#': rid() })));
    ws.on('message', (d) => {
      const t = d.toString();
      if (!t.includes('"err"')) return;
      try {
        const parsed = JSON.parse(t);
        errs.push((parsed[0] || {}).err || t.slice(0, 70));
      } catch {
        errs.push(t.slice(0, 70));
      }
    });
    setTimeout(() => {
      try {
        ws.close();
      } catch {}
      done();
    }, 1400);
  });
  return { where: present(soul, key), errs };
}

const putFrame = (soul, key, value, state) => ({
  put: { [soul]: { _: { '#': soul, '>': { [key]: state } }, [key]: value } },
});

// ── The signing pair and the owner space BEAM actually writes into ──────────
const pair = await SEA.pair();
const OWNER_SOUL = `~${pair.pub}`;

/**
 * BEAM's located preimage, reproduced byte-for-byte from `sea::located_preimage`:
 * `{#: soul, .: child_key, :: payload, >: state}` with `>` as a JS number.
 * JSON.stringify renders an integral number without `.0`, which is precisely
 * the §8.19 fix — Gun renders `1764331200000` where serde rendered
 * `1764331200000.0` and the digests disagreed.
 */
function locatedPreimage(soul, childKey, payload, state) {
  return `{"#":${JSON.stringify(soul)},".":${JSON.stringify(childKey)},":":${JSON.stringify(
    payload,
  )},">":${JSON.stringify(state)}}`;
}

/** A BEAM-shaped envelope: `{":": payload, "~": sig}` over the located preimage. */
async function beamEnvelope(soul, childKey, payload, state, signer = pair) {
  const pre = locatedPreimage(soul, childKey, payload, state);
  const sig = await SEA.sign(pre, signer, null, { raw: true });
  // Guard: a `SEA{...}` string (the non-raw return) has no `.s`, and an envelope
  // built from it measures nothing. Fail loudly rather than reporting a table.
  if (typeof sig?.s !== 'string' || sig.s.length === 0) {
    throw new Error(
      `SEA.sign(..., {raw:true}) returned no usable .s — got ${typeof sig?.s}. ` +
        'Without {raw:true} it returns a SEA{...} string.',
    );
  }
  return JSON.stringify({ ':': payload, '~': sig.s });
}

/** A `{m,s}` blob: what BEAM's `sign_value` emits, and what §8.17 refuses. */
async function newFormatEnvelope(payload, signer = pair) {
  const sig = await SEA.sign(payload, signer, null, { raw: true });
  if (typeof sig?.s !== 'string' || sig.s.length === 0) {
    throw new Error('SEA.sign(..., {raw:true}) returned no usable .s');
  }
  return JSON.stringify({ m: payload, s: sig.s });
}

// ── The rows ───────────────────────────────────────────────────────────────
const results = [];
function record(id, label, expected, got) {
  const ok = got === expected;
  results.push({ id, label, expected, got, ok });
  console.log(
    `  ${ok ? 'PASS' : '** FAIL'}  ${id.padEnd(3)} ${label.padEnd(52)} expected=${expected.padEnd(7)} got=${got}`,
  );
}

// C1 — THE CONTROL. A located envelope at a fresh child key of its own owner.
// Everything below is read against this: if the control does not store, the
// refusals prove nothing.
console.log('\n── C1  CONTROL: located envelope, fresh child key of its owner ──');
let c1Env;
{
  const key = `ctl${rid()}`;
  c1Env = await beamEnvelope(OWNER_SOUL, key, 'CONTROL-VALUE', NOW);
  const r = await send(putFrame(OWNER_SOUL, key, c1Env, NOW), OWNER_SOUL, key);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('C1', 'located envelope at its own location', 'STORED', r.where);
}

// T1 — the same envelope at a different child key. The signature covers `.`, so
// this must be refused. This is the whole location-binding claim, measured.
console.log('\n── T1  the SAME envelope transplanted to a different child key ──');
{
  const srcKey = `src${rid()}`;
  const env = await beamEnvelope(OWNER_SOUL, srcKey, 'TRANSPLANT-VALUE', NOW);
  const dstKey = `dst${rid()}`;
  const r = await send(putFrame(OWNER_SOUL, dstKey, env, NOW + 5000), OWNER_SOUL, dstKey);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('T1', 'transplanted to another child key', 'absent', r.where);
}

// T2a — `{m,s}` with a SCALAR payload. This is expected to be ACCEPTED: a
// scalar `m` survives `TextEncoder(S.parse(m))`, so `fall_verify` hashes the
// payload it was given and the signature checks out. Asserting the acceptance
// rather than a refusal is the honest reading — see the header note.
console.log('\n── T2a `{m,s}` with a scalar `m` (expected ACCEPTED — Gun binds no location) ──');
let scalarBlob;
{
  const key = `ms${rid()}`;
  scalarBlob = await newFormatEnvelope('SCALAR-PAYLOAD');
  const r = await send(putFrame(OWNER_SOUL, key, scalarBlob, NOW), OWNER_SOUL, key);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('T2a', '{m,s} scalar payload, fresh child key', 'STORED', r.where);
}

// T2b — THE UPSTREAM FINDING. The same scalar-`m` blob at a different child key.
// Nothing in its signed bytes names a key, so nothing can refuse the move.
console.log('\n── T2b the SAME scalar-`m` blob TRANSPLANTED (expected STORED — the hole) ──');
{
  const dstKey = `mst${rid()}`;
  const r = await send(putFrame(OWNER_SOUL, dstKey, scalarBlob, NOW + 7000), OWNER_SOUL, dstKey);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('T2b', 'scalar-{m,s} transplanted to another child key', 'STORED', r.where);
}

// T3 — `{m,s}` whose `m` is JSON text of an object: BEAM's actual emitted shape
// for an encrypted blob, and the interop defect this arc exists to close.
console.log('\n── T3  `{m,s}` whose `m` is JSON text of an object ──');
{
  const key = `msj${rid()}`;
  const blob = await newFormatEnvelope(JSON.stringify({ ct: 'X', iv: 'Y' }));
  const r = await send(putFrame(OWNER_SOUL, key, blob, NOW), OWNER_SOUL, key);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('T3', '{m,s} object-as-JSON-text, fresh child key', 'absent', r.where);
}

// T4 — unsigned plaintext in an owner graph. The discrimination control: if
// this were STORED, T1–T3's refusals would say nothing about signatures.
console.log('\n── T4  unsigned plaintext in an owner graph ──');
{
  const key = `raw${rid()}`;
  const r = await send(putFrame(OWNER_SOUL, key, 'PLAINTEXT', NOW), OWNER_SOUL, key);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('T4', 'unsigned plaintext', 'absent', r.where);
}

// T5 — a bare link as a child value. §8.18 / the same-graph bypass: a link is
// topology, but asserting one inside `~<pub>` changes that graph, so it must
// carry an envelope.
console.log('\n── T5  a bare link `{"#":"~<pub>"}` as a child value ──');
{
  const key = `lnk${rid()}`;
  const r = await send(putFrame(OWNER_SOUL, key, { '#': OWNER_SOUL }, NOW), OWNER_SOUL, key);
  console.log(`        err=${r.errs.length ? JSON.stringify(r.errs) : 'none'}`);
  record('T5', 'bare same-graph link', 'absent', r.where);
}

// ── Verdict ────────────────────────────────────────────────────────────────
const failed = results.filter((r) => !r.ok);
console.log(`\n── VERDICT ─────────────────────────────────────────────────────`);
console.log(`  rows=${results.length}  passed=${results.length - failed.length}  failed=${failed.length}`);
if (!pristine) console.log('  ⚠️  gun.js md5 is not the pinned tarball — numbers are not comparable.');
for (const f of failed) console.log(`  ** FAIL ${f.id}: ${f.label} — expected ${f.expected}, got ${f.got}`);

const controlOk = results.find((r) => r.id === 'C1')?.ok;
if (!controlOk) {
  console.log('\n  *** CONTROL FAILED — NO RESULT. The refusals above prove nothing. ***');
}

process.exit(failed.length === 0 ? 0 : 1);
