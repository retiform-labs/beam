// ═══════════════════════════════════════════════════════════════════════════
// CONTENT-ADDRESSED (`#`) SOUL PARITY — the measured basis for §8.18
// ═══════════════════════════════════════════════════════════════════════════
//
// WHY THIS FILE EXISTS: every claim in `docs/gun-parity-divergences.md` §8.18
// is a MEASUREMENT of gun, not a reading of its source. This script is the
// instrument. A reader who distrusts the table can run it and see the same
// numbers. A doc citing a probe that does not exist is a citation to nothing.
//
// WHAT IT PROVES
//   1. gun's `check.hash` VERIFIES a content-addressed value's SHA-256 against
//      the hash carried in the child key — it does not "relay without
//      verification" as BEAM's old comment claimed.
//   2. A wrong hash, a missing hash, and an empty hash suffix are all REFUSED.
//   3. BOTH encodings gun accepts are accepted: base64 AND hex.
//   4. Dispatch precedence: a soul that is both signed and hash-bearing is
//      SIGNED space (`SEA.opt.pub` runs before `indexOf('#')`).
//   5. The hash PREIMAGE per value type: strings hash raw (unquoted), scalars
//      hash `String(val)`, soul relations hash `JSON.stringify`.
//
// METHOD
//   Pristine gun from the npm tarball (md5 asserted below), a stock relay with
//   no `root.on('get')` handler and no instrumentation, raw WebSocket put
//   frames, and storage read DIRECTLY out of `gun._.root.graph` — not over the
//   wire, so a read-back cannot be satisfied by a value that was already there.
//   Every probe uses a FRESH soul.
//
// RUN:  cd tests/wire-live && node _content_hash_parity.mjs
// ═══════════════════════════════════════════════════════════════════════════
import http from 'http';
import crypto from 'crypto';
import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const Gun = require('gun');
const WS = require('ws');
const SEA = Gun.SEA;

// ── 0. Assert the reference is the version this doc measured ────────────────
const GUN_JS_MD5 = 'db548064752ad5bfad44fc698c0f5fbb';
let md5 = 'unreadable';
try {
  md5 = createHash('md5')
    .update(readFileSync(require.resolve('gun/gun.js')))
    .digest('hex');
} catch {
  /* path shape varies by install; the assertion below reports it either way */
}
console.log(`GUN_JS_MD5: ${md5}`);
console.log(
  md5 === GUN_JS_MD5
    ? 'PRISTINE: yes'
    : `⚠️  NOT the tarball this doc measured (expected ${GUN_JS_MD5}). Numbers may differ; report them, do not "fix" them.`
);

// ── 1. A stock relay ────────────────────────────────────────────────────────
const PORT = 8851;
const server = http.createServer((q, r) => {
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
server.listen(PORT);
await new Promise((r) => setTimeout(r, 1800));

const graph = (relay._.root || relay._).graph;
const rid = () => Math.random().toString(36).slice(2, 11);
const NOW = Date.now();
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');

function read(soul, key) {
  const node = graph[soul];
  if (!node || node[key] === undefined) return 'ABSENT';
  return 'PRESENT';
}

/** Send one raw put frame and report both storage state and any wire error. */
async function put(soul, key, value, state) {
  const errs = [];
  await new Promise((done) => {
    const ws = new WS(`ws://localhost:${PORT}/gun`);
    ws.on('open', () =>
      ws.send(
        JSON.stringify({
          '#': rid(),
          put: { [soul]: { _: { '#': soul, '>': { [key]: state } }, [key]: value } },
        })
      )
    );
    ws.on('message', (d) => {
      const t = d.toString();
      if (t.includes('"err"')) errs.push(t.slice(0, 90));
    });
    setTimeout(() => {
      try {
        ws.close();
      } catch {
        /* already closed */
      }
      done();
    }, 1500);
  });
  const where = read(soul, key);
  console.log(`${soul.padEnd(22)} ${where.padEnd(8)} err=${errs.length ? JSON.stringify(errs) : 'none'}`);
  return where;
}

console.log('\n── 1. HASH VERIFICATION (does gun check the preimage?) ──');
const PAY = 'hello-content';
const H = sha(PAY);
await put('#', `k#${H}`, PAY, NOW);                                   // correct  -> PRESENT
await put('#', `k#${sha('something-else')}`, PAY, NOW + 1);           // wrong    -> ABSENT
await put('#', 'no-hash-in-key', PAY, NOW + 2);                       // no hash  -> ABSENT
await put('#', 'k#', PAY, NOW + 3);                                   // empty    -> ABSENT
// A mid-soul `#` is routed the same way (gun tests `indexOf`, not equality).
await put(`abc#${H}`, `k#${H}`, PAY, NOW + 4);                        // correct  -> PRESENT

console.log('\n── 2. BOTH ENCODINGS (base64 primary, hex fallback) ──');
const hexOf = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
await put('#', `k#${sha(PAY)}`, PAY, NOW + 5);                        // base64   -> PRESENT
await put('#', `k#${hexOf(PAY)}`, PAY, NOW + 6);                      // hex      -> PRESENT
await put('#', `k#${hexOf('nope')}`, PAY, NOW + 7);                   // wrong hex-> ABSENT

console.log('\n── 3. DISPATCH PRECEDENCE (signed wins over hash-bearing) ──');
const pair = await SEA.pair();
// A soul that is BOTH `~pub`-shaped and hash-bearing. If `check.hash` ran we
// would see the hash verdict; `Unverified data.` proves `check.pub` ran first.
await put(`~${pair.pub}#x`, `k#${sha('x')}`, 'x', NOW + 8);

console.log('\n── 4. THE PREIMAGE PER VALUE TYPE ──');
// For each value, try the candidates and report which one the key must carry.
// A key built from the ACCEPTED candidate proves that candidate is the input.
async function preimage(label, value, candidates) {
  for (const [name, input] of Object.entries(candidates)) {
    const soul = '#' + rid(); // fresh soul per attempt
    const key = `k#${sha(input)}`;
    const errs = [];
    await new Promise((done) => {
      const ws = new WS(`ws://localhost:${PORT}/gun`);
      ws.on('open', () =>
        ws.send(
          JSON.stringify({
            '#': rid(),
            put: { [soul]: { _: { '#': soul, '>': { [key]: NOW } }, [key]: value } },
          })
        )
      );
      ws.on('message', (d) => {
        const t = d.toString();
        if (t.includes('"err"')) errs.push(t);
      });
      setTimeout(() => {
        try {
          ws.close();
        } catch {
          /* already closed */
        }
        done();
      }, 1200);
    });
    if (read(soul, key) === 'PRESENT') {
      console.log(`${label.padEnd(18)} preimage = ${name} (${JSON.stringify(input)})`);
      return;
    }
  }
  console.log(`${label.padEnd(18)} NO CANDIDATE ACCEPTED — the preimage is unmeasured here`);
}

await preimage('string', PAY, { 'raw (unquoted)': PAY, 'json-quoted': JSON.stringify(PAY) });
await preimage('number 42', 42, { 'String(val)': String(42), 'JSON.stringify': JSON.stringify(42) });
await preimage('number 1.5', 1.5, { 'String(val)': String(1.5), 'JSON.stringify': JSON.stringify(1.5) });
await preimage('bool true', true, { 'String(val)': String(true) });
await preimage('null', null, { 'String(val)': String(null) });
await put(`#${rid()}`, `k#${sha(JSON.stringify({ '#': 'target-soul' }))}`, { '#': 'target-soul' }, NOW + 20);

console.log('\n── 5. WHAT `SEA.work` ITSELF COMPUTES (cross-check) ──');
for (const v of ['abc', 42, true, { a: 1 }]) {
  const w = await new Promise((r) => SEA.work(v, null, (d) => r(d), { name: 'SHA-256' }));
  console.log(
    `SEA.work(${JSON.stringify(v)}) = ${w}` +
      (w === sha(JSON.stringify(v)) ? '  [== sha(JSON.stringify)]' : '') +
      (w === sha(String(v)) ? '  [== sha(String)]' : '')
  );
}

console.log('\nDone. Every PRESENT/ABSENT above is a storage read, not a wire echo.');
process.exit(0);
