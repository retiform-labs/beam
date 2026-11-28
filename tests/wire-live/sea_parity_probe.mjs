/**
 * SEA cross-implementation parity probe — the Node half of
 * tests/sea_cross_impl_parity.rs.
 *
 * Reads ONE JSON request from a file (argv[2]) and prints ONE JSON line to
 * stdout. Gun prints a greeting and SEA.certify prints a warning, so the Rust
 * caller takes the LAST line that parses as a JSON object carrying `ok`.
 *
 * Ops:
 *   pair             -> { pub, priv, epub, epriv }
 *   sign             -> { pub, m, m_text, s }
 *   sign_single_hash -> { pub, m_text, s }   (SHA256(m) once — NOT Gun's shape)
 *   verify           -> { ok, raw }
 *   certify          -> { pub, m, m_text, s }
 *   certifies        -> { certifies, c, c_is_array }  (gun's own `c` predicate)
 *
 * IMPORTANT -- SEA.certify's INPUT field names differ from its OUTPUT names.
 * The policy is read from `policy.read` / `policy.write` and emitted as `r`/`w`.
 * The block list is read from `opt.block.read` / `opt.block.write` and emitted
 * as `rb`/`wb`. Expiry is `opt.expiry` and is emitted as `e`. Sending `{r,w}`
 * as the INPUT policy makes gun print "No policy found." and return undefined
 * -- a silent failure, not an error. This probe passes the request through
 * verbatim, so the Rust caller must use gun's input names.
 *
 * `m` is whatever SEA.sign produced: a bare string for a string payload, an
 * object for an object payload.
 *
 * ## `m_text` — THE ONE THING THAT MUST BE RIGHT
 *
 * `m_text` is the EXACT byte string Gun hashed, and it is NOT `JSON.stringify(m)`.
 * `gun/sea/sha256.js` does `var t = (typeof d == 'string') ? d : await shim.stringify(d)`,
 * and `shim.stringify` is overridden by `gun/lib/ison.js` (and `yson.js`) with a
 * **DEEP key-sorting** stringifier. So for an object payload Gun hashes the
 * alphabetically-sorted form at EVERY level, not the insertion-ordered form.
 *
 * Measured on v0.2020.1241: for `{z:1, a:{y:2,b:3}, m:[{q:1,p:2}]}`,
 *   shim.stringify -> {"a":{"b":3,"y":2},"m":[{"p":2,"q":1}],"z":1}
 *   JSON.stringify -> {"z":1,"a":{"y":2,"b":3},"m":[{"q":1,"p":2}]}
 * Those are different bytes, so a different SHA-256, so a different signature.
 *
 * BEAM's `serde_json` uses `BTreeMap` (no `preserve_order` feature), which is
 * ALSO deep-alphabetical — so the two implementations genuinely agree. Feeding
 * BEAM `JSON.stringify(m)` instead would hand it bytes Gun never signed and
 * fail the verification for a reason that has nothing to do with cryptography.
 */
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';

const Gun = (await import('./node_modules/gun/index.js')).default;
const SEA = Gun.SEA;
const shim = (await import('./node_modules/gun/sea/shim.js')).default;

const req = JSON.parse(readFileSync(process.argv[2], 'utf8'));

/** Pull the actual payload out of a `{kind, value}` descriptor. */
function payloadValue(p) {
  if (p && typeof p === 'object' && !Array.isArray(p) && 'kind' in p && 'value' in p) {
    return p.value;
  }
  return p;
}

/**
 * Exactly the bytes Gun hashed.
 *
 * Delegates to `shim.stringify`, which is Gun's own deep key-sorting
 * stringifier -- the same function `gun/sea/sha256.js` calls. Using
 * `JSON.stringify` here instead would return insertion order and produce bytes
 * Gun never signed. See the module header.
 */
async function envelopeText(m) {
  return typeof m === 'string' ? m : await shim.stringify(m);
}

try {
  let out;
  switch (req.op) {
    case 'pair': {
      const pair = await SEA.pair();
      out = { pub: pair.pub, priv: pair.priv, epub: pair.epub, epriv: pair.epriv };
      break;
    }
    case 'sign': {
      const data = payloadValue(req.payload);
      const env = await SEA.sign(data, { pub: req.pub, priv: req.priv }, null, { raw: 1 });
      out = { pub: req.pub, m: env.m, m_text: await envelopeText(env.m), s: env.s };
      break;
    }
    case 'sign_single_hash': {
      // Deliberately NOT Gun's shape. Gun does sha(m) then signs the digest, so
      // WebCrypto hashes the digest again: SHA256(SHA256(m)). Here we sign m
      // directly and let WebCrypto hash it once: SHA256(m). Both sides must reject.
      const data = payloadValue(req.payload);
      const m = typeof data === 'string' ? data : JSON.stringify(data);
      const [x, y] = req.pub.split('.');
      const jwk = { kty: 'EC', crv: 'P-256', x, y, d: req.priv, ext: true, key_ops: ['sign'] };
      const key = await webcrypto.subtle.importKey(
        'jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'],
      );
      const sig = await webcrypto.subtle.sign(
        { name: 'ECDSA', hash: { name: 'SHA-256' } }, key, new TextEncoder().encode(m),
      );
      out = {
        pub: req.pub,
        m,
        m_text: JSON.stringify(m),
        s: Buffer.from(new Uint8Array(sig)).toString('base64'),
      };
      break;
    }
    case 'verify': {
      const r = await SEA.verify({ m: req.m, s: req.s }, req.pub);
      out = { ok: r !== undefined && r !== null, raw: r === undefined ? null : r };
      break;
    }
    case 'certify': {
      const env = await SEA.certify(
        req.certificants,
        req.policy,
        { pub: req.pub, priv: req.priv },
        null,
        Object.assign({ raw: 1 }, req.opt || {}),
      );
      out = { pub: req.pub, m: env.m, m_text: await envelopeText(env.m), s: env.s };
      break;
    }
    case 'certifies': {
      // Evaluate GUN'S OWN membership expression over a certificate payload.
      //
      // Reproduced verbatim from gun/sea/index.js:102 so that a BEAM-issued
      // certificate is judged by the exact predicate a gun peer runs, not by a
      // paraphrase of it written on the Rust side:
      //
      //   data.c === certificant || data.c.indexOf('*' || certificant) > -1
      //
      // `'*' || certificant` evaluates to `'*'`, so the right-hand arm is
      // `data.c.indexOf('*')` for EVERY certificant. That is precisely why a
      // single-element ARRAY certifies nobody in gun: indexOf('*') on
      // ["someone"] is -1 on both arms.
      const data = req.cert;
      const certificant = req.certificant;
      try {
        out = {
          certifies: !!(data.c && (data.c === certificant || data.c.indexOf('*' || certificant) > -1)),
          c: data.c,
          c_is_array: Array.isArray(data.c),
        };
      } catch (e) {
        out = {
          certifies: false,
          c: data.c,
          c_is_array: Array.isArray(data.c),
          threw: String(e && e.message ? e.message : e),
        };
      }
      break;
    }
    default:
      throw new Error('unknown op: ' + req.op);
  }
  process.stdout.write(JSON.stringify({ ok: true, result: out }) + '\n');
} catch (e) {
  process.stdout.write(JSON.stringify({ ok: false, error: String(e && e.message ? e.message : e) }) + '\n');
}
