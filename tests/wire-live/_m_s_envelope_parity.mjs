// ═══════════════════════════════════════════════════════════════════════════
// `{m,s}` ENVELOPE ACCEPTANCE — the measured basis for the upstream report
// ═══════════════════════════════════════════════════════════════════════════
//
// WHY THIS FILE EXISTS: the upstream report to gun makes claims about what a
// Gun peer ACCEPTS from a peer that is not Gun. Those claims were measured with
// throwaway probes. A report whose measurements cannot be re-derived is a
// report a maintainer has to take on faith -- and a doc citing a probe that
// does not exist is a citation to nothing. This ships the instrument.
//
// WHAT IT PROVES (each row is a fresh soul unless stated)
//   T1  old-format {':','~'} relocated to another soul+key+state  -> REFUSED
//   T3  old-format with `>` forced to 9e15                        -> DROPPED, no error
//   T4a {m,s} with scalar `m`, fresh soul                         -> ACCEPTED
//   T4b same blob, different soul key                             -> ACCEPTED
//   T4c same blob, different path under the same owner            -> ACCEPTED
//   T5  same blob at the `~<pub>` root                            -> ACCEPTED
//   T6  control: unsigned plaintext                               -> REFUSED
//   T7  control: blob signed by a different keypair               -> REFUSED
//   ISO isolation matrix from a genuine frame, one change at a time
//   MS  what the SHAPE of `m` does: scalar accepted, object refused
//
// METHOD
//   Pristine gun from the npm tarball (md5 asserted below), stock relay with no
//   `root.on('get')` handler and no taps, raw WebSocket put frames, and storage
//   read DIRECTLY out of `gun._.root.graph[soul][key]` -- not over the wire, so
//   "stored" cannot be satisfied by a value that was already there.
//   A FRESH message id per frame: Gun's wire ingress drops a duplicate `#`
//   before any signature work, which made an earlier attempt reject its own
//   unchanged control.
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
  md5 = crypto.createHash('md5').update(readFileSync(require.resolve('gun/gun.js'))).digest('hex');
} catch {}
console.log(`GUN_JS_MD5: ${md5}`);
console.log(md5 === GUN_JS_MD5 ? 'PRISTINE: yes'
  : `** NOT the tarball this was measured against (expected ${GUN_JS_MD5}). Report the numbers; do not "fix" them.`);

const PORT = 8853;
const server = http.createServer((q, r) => { r.writeHead(200); r.end('ok'); });
const relay = Gun({ web: server, file: null, localStorage: false, radisk: false, axe: false, multicast: false });
server.listen(PORT);
await new Promise((r) => setTimeout(r, 1800));
const graph = (relay._.root || relay._).graph;

const rid = () => Math.random().toString(36).slice(2, 11);
const NOW = Date.now();
const fresh = (p = '#') => p + rid();
const present = (s, k) => (graph[s] && graph[s][k] !== undefined ? 'STORED' : 'absent');

/** Send one put frame; report storage state plus any wire error. */
async function send(frame, soul, key) {
  const errs = [];
  await new Promise((done) => {
    const ws = new WS(`ws://localhost:${PORT}/gun`);
    ws.on('open', () => ws.send(JSON.stringify({ ...frame, '#': rid() })));
    ws.on('message', (d) => { const t = d.toString(); if (t.includes('"err"')) errs.push((JSON.parse(t)[0] || {}).err || t.slice(0, 60)); });
    setTimeout(() => { try { ws.close(); } catch {} done(); }, 1500);
  });
  const where = soul && key ? present(soul, key) : 'n/a';
  console.log(`  ${String(where).padEnd(7)} err=${errs.length ? JSON.stringify(errs) : 'none'}`);
  return { where, errs };
}

// Build a put frame the way a non-Gun peer would.
const putFrame = (soul, key, value, state) => ({
  put: { [soul]: { _: { '#': soul, '>': { [key]: state } }, [key]: value } },
});

// ── A genuine old-format frame, produced the way Gun produces one ───────────
// `SEA.sign` over the {#,.,:,>} tuple and wrap it as {":", "~"}. This is the
// shape sea/index.js:137 builds and :143 stringifies before it goes on the wire.
const pair = await SEA.pair();
const other = await SEA.pair();
const OWNER_SOUL = `~${pair.pub}`;

async function oldFormat(soul, key, payload, state) {
  const tuple = { '#': soul, '.': key, ':': payload, '>': state };
  const sig = await SEA.sign(tuple, pair);
  return JSON.stringify({ ':': payload, '~': sig });
}
async function oldFormatWith(p, soul, key, payload, state) {
  const tuple = { '#': soul, '.': key, ':': payload, '>': state };
  const sig = await SEA.sign(tuple, p);
  return JSON.stringify({ ':': payload, '~': sig });
}
async function newFormat(payloadObj, p) {
  const sig = await SEA.sign(payloadObj, p);
  return JSON.stringify({ m: payloadObj, s: sig });
}

console.log('\n── BASELINE: the genuine frame at its own location ──');
{
  const soul = fresh(), key = 'probe', state = NOW;
  const val = await oldFormat(soul, key, 'GENUINE-1', state);
  await send(putFrame(soul, key, val, state), soul, key);
}

console.log('\n── T1: old-format RELOCATED (different soul, key, state) ──');
{
  const src = fresh(), skey = 'probe';
  const val = await oldFormat(src, skey, 'RELOCATE', NOW);
  const dst = fresh(), dkey = 'other';
  await send(putFrame(dst, dkey, val, NOW + 5000), dst, dkey);
}

console.log('\n── T3: old-format with `>` forced to 9e15 ──');
{
  const soul = fresh(), key = 'probe';
  const val = await oldFormatWith(pair, soul, key, 'FARFUTURE', 9e15);
  await send(putFrame(soul, key, val, 9e15), soul, key);
}

console.log('\n── T4: `{m,s}` with SCALAR m ──');
const scalarBlob = await newFormat('SCALAR-PAYLOAD', pair);
{
  const soul = fresh(), key = 'probe';
  console.log(' T4a fresh soul:');            await send(putFrame(soul, key, scalarBlob, NOW), soul, key);
  const s2 = fresh(), k2 = 'other';
  console.log(' T4b different soul key:');    await send(putFrame(s2, k2, scalarBlob, NOW + 1000), s2, k2);
  console.log(' T4c same owner, other path:');await send(putFrame(OWNER_SOUL, `path${rid()}`, scalarBlob, NOW + 2000), OWNER_SOUL, null);
  console.log(' T5  at the owner root:');     await send(putFrame(OWNER_SOUL, 'wireprobe', scalarBlob, NOW + 3000), OWNER_SOUL, 'wireprobe');
}

console.log('\n── T6/T7: CONTROLS (both must refuse, or the instrument cannot discriminate) ──');
{
  const soul = fresh(), key = 'probe';
  console.log(' T6 unsigned plaintext:');     await send(putFrame(soul, key, 'PLAINTEXT', NOW), soul, key);
  const s2 = fresh(), k2 = 'probe';
  const foreign = await newFormat('SCALAR-PAYLOAD', other);
  console.log(' T7 other keypair:');          await send(putFrame(s2, k2, foreign, NOW), s2, k2);
}

console.log('\n── MS: the SHAPE of `m` decides whether it verifies at all ──');
for (const [label, payload] of [
  ['scalar string', 'SCALAR'],
  ['JS object', { a: 1 }],
  ['JSON text of an object', '{"a":1}'],
]) {
  const soul = fresh(), key = 'probe';
  let blob;
  try { blob = await newFormat(payload, pair); } catch (e) { console.log(`  ${label}: sign threw ${e.message}`); continue; }
  console.log(` ${label}:`);
  await send(putFrame(soul, key, blob, NOW), soul, key);
}

console.log('\n── ISO: from a genuine frame, change ONE thing at a time ──');
{
  const soul = fresh(), key = 'probe', state = NOW;
  const payload = 'ISO-BASE';
  const val = await oldFormat(soul, key, payload, state);
  console.log(' identical replay (same soul/key/state):');
  await send(putFrame(soul, key, val, state), soul, key);

  const boosted = await oldFormat(soul, key, payload, state + 1000);
  console.log(' `>` advanced 1000ms:');
  await send(putFrame(soul, key, boosted, state + 1000), soul, key);

  const otherKey = await oldFormat(soul, 'second', payload, state);
  console.log(' key changed, soul same:');
  await send(putFrame(soul, 'second', otherKey, state), soul, 'second');

  const otherSoul = await oldFormat(fresh(), key, payload, state);
  console.log(' soul changed, key same:');
  await send(putFrame(OWNER_SOUL, key, otherSoul, state), OWNER_SOUL, null);
}

console.log('\nDone. STORED/absent above are in-process storage reads, not wire echo.');
process.exit(0);
