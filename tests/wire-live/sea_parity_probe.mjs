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
 *   encrypt          -> { ct, iv, s }   (SEA.encrypt; optional `key` = DH string)
 *   decrypt          -> { ok, raw }     (SEA.decrypt over a supplied envelope)
 *   secret           -> { secret }      (SEA.secret(other_epub, pair) -> DH b64url)
 *   work             -> { work }        (SEA.work -> derived key, STANDARD padded b64)
 *
 * ## The encrypt/decrypt ops and WHY they exist
 *
 * `SEA.encrypt` returns a `SEA{...}`-prefixed JSON string whose `ct`/`iv`/`s`
 * are STANDARD PADDED base64 (`Buffer.toString('base64')` and `btoa`, see
 * `sea/encrypt.js:23-26` and `sea/array.js:21-23`). BEAM used to emit
 * URL-safe unpadded for the same three fields, which gun rejects with
 * "Could not decrypt" — measured, not inferred. These ops are what lets the
 * cross-impl test prove the alphabets now agree, in both directions, instead of
 * asserting it in a comment.
 *
 * `encrypt` takes an optional `iv_len` so the caller can pin gun's own default
 * (15) against BEAM's (12); both lengths are valid AES-GCM nonces.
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
 * and `shim.stringify` delegates to `JSON.stringifyAsync`, which `gun/lib/yson.js:200`
 * overrides (`Object.keys(data).sort()`) with a **DEEP key-sorting** stringifier.
 * ⚠️ It is `yson.js`, NOT `ison.js`: `lib/ison.js` contains zero occurrences of
 * `.sort` (measured on both this vendored tree and the `gun-js` checkout).
 * So for an object payload Gun hashes the
 * alphabetically-sorted form at EVERY level, not the insertion-ordered form.
 *
 * Measured on v0.2020.1241: for `{z:1, a:{y:2,b:3}, m:[{q:1,p:2}]}`,
 *   shim.stringify -> {"a":{"b":3,"y":2},"m":[{"p":2,"q":1}],"z":1}
 *   JSON.stringify -> {"z":1,"a":{"y":2,"b":3},"m":[{"q":1,"p":2}]}
 * Those are different bytes, so a different SHA-256, so a different signature.
 *
 * BEAM's `serde_json` uses `BTreeMap` (no `preserve_order` feature), which is
 * ALSO deep-alphabetical — so on this build the two genuinely agree.
 *
 * ⚠️ **THIS PROBE IS A NODE-BUILD PROBE, AND `m_text` IS WHY.** It loads
 * `gun/index.js`, which pulls in `gun/lib/yson.js`; a browser page loading only
 * `gun.js` gets `sea/shim.js`'s PLAIN `JSON.stringify` fallback and signs
 * INSERTION order instead. Because this helper hashes through the sorted
 * `shim.stringify`, every `m_text` it emits is alphabetical regardless — which
 * made `direction_h` unable to see the browser case at all. That gap is what
 * §8.3 fell into twice. `fixtures/cert_sign_order.json` carries one real
 * certificate from each configuration for that reason; see `direction_i` in
 * `tests/sea_cross_impl_parity.rs`.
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
    case 'work': {
      // SEA.work(data, salt, {name}) -> the derived key/proof as a string.
      // gun encodes it with Buffer.toString('base64') => STANDARD PADDED.
      // `salt_b64` is decoded to raw bytes here: SEA.work's `salt` is a
      // binary string in gun, and passing `null` makes it fall into the
      // callback branch of sea.js, so a salt must always be supplied explicitly.
      const opts = Object.assign({ name: 'PBKDF2' }, req.opt || {});
      const salt = req.salt_b64
        ? Buffer.from(req.salt_b64, 'base64').toString('binary')
        : undefined;
      out = { work: await SEA.work(req.data, salt, opts) };
      break;
    }
    case 'secret': {
      // SEA.secret(otherEpub, pair) -> the ECDH shared secret as a base64url
      // string. This is what gun feeds to SEA.encrypt as the KEY when doing
      // shared-secret (rather than self) encryption — see sea/share.js:75.
      const pair = { pub: req.pub, priv: req.priv, epub: req.epub, epriv: req.epriv };
      out = { secret: await SEA.secret(req.other_epub, pair) };
      break;
    }
    case 'encrypt': {
      // SEA.encrypt(payload, key, null, opt). `key` may be:
      //   - absent     -> the emitter's own pair (self encryption, uses epriv)
      //   - a string   -> used verbatim as the key (shared-secret encryption;
      //                   caller passes SEA.secret(otherEpub, pair))
      // This mirrors sea/encrypt.js:11 `var key = (pair||opt).epriv || pair`.
      const data = payloadValue(req.payload);
      const keyArg = req.key
        ? req.key
        : { pub: req.pub, priv: req.priv, epub: req.epub, epriv: req.epriv };
      const raw = await SEA.encrypt(data, keyArg, null, Object.assign({ raw: 1 }, req.opt || {}));
      // `raw:1` yields the object; re-serialise so the Rust side gets one shape.
      const obj = typeof raw === 'string' ? JSON.parse(raw.replace(/^SEA/, '')) : raw;
      out = { ct: obj.ct, iv: obj.iv, s: obj.s };
      break;
    }
    case 'decrypt': {
      // SEA.decrypt(envelope, key) -> plaintext | undefined. As with `encrypt`,
      // `key` may be absent (self, uses epriv) or a base64url DH string.
      const keyArg = req.key
        ? req.key
        : { pub: req.pub, priv: req.priv, epub: req.epub, epriv: req.epriv };
      const envelope = req.envelope;
      // Accept either the bare {ct,iv,s} object or the SEA-string form.
      const asGun = typeof envelope === 'string'
        ? envelope
        : (envelope && envelope.ct ? 'SEA' + JSON.stringify(envelope) : envelope);
      let r;
      try { r = await SEA.decrypt(asGun, keyArg); } catch (e) { r = undefined; }
      out = { ok: r !== undefined && r !== null, raw: r === undefined ? null : r };
      break;
    }
    case 'opt_pub': {
      // gun's OWN signed-space classifier, called literally. Returns either
      // the claimed pubkey (signed space) or null (not signed space).
      //
      // This is the op that makes tests/sea_cross_impl_parity.rs an
      // INTEROP assertion rather than a transcription: BEAM's
      // `claimed_pubkey` must equal this function's output for every soul,
      // including the content-tilde bypass case.
      //
      // ⚠️ It answers "what key does this soul claim", NOT "which gate runs".
      // gun ROUTES `~@` before ever calling this (sea/index.js:51-56), so a
      // `~@alias` soul reaches check.alias/check.pubs, not check.pub. The
      // Rust side models that split in `soul_space`; this op deliberately
      // exposes the raw function so the two can be compared where they are
      // actually comparable.
      const v = Gun.SEA.opt.pub(req.soul);
      out = { verdict: (v === undefined || v === null) ? null : v };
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
    case 'sign_located': {
      // CONTROL for `verify_located`: let GUN sign the located object itself.
      //
      // Gun's `SEA.sign({#,. ,:,>})` with `{raw:1}` signs the deep-sorted
      // stringification of that object -- exactly the bytes its verifier will
      // rebuild via `SEA.opt.pack`. If this signature does not verify through
      // `verify_located`, the harness is broken and no BEAM row means anything.
      const pair = { pub: req.pub, priv: req.priv };
      const located = {
        '#': req.soul,
        '.': req.key,
        ':': req.payload,
        '>': req.state,
      };
      const env = await SEA.sign(located, pair, null, { raw: 1 });
      out = { pub: req.pub, s: env.s };
      break;
    }
    case 'verify_located': {
      // THE INTEROP PROBE. Assemble the frame a peer would receive, let Gun's
      // `SEA.opt.pack` rebuild the signed object from it, and run `SEA.verify`.
      //
      // `pack(d, cb, k, n)` is FOUR arguments -- the fifth is the SOUL default,
      // and passing the state there silently produces a `m` whose `#` is the
      // state. That was the bug in the first version of this probe and it
      // produced an all-refused table with no passing control.
      //
      // Gun rebuilds `>` with `d['>'] || Gun.state.is(n,k)` -- a JS NUMBER --
      // and stringifies it. An integral value therefore renders WITHOUT `.0`,
      // which is the whole of F1.
      const frameNode = {
        '#': req.soul,
        '.': req.key,
        '>': req.state,
        ':': req.envelope_text,
      };
      const packed = await new Promise((res) => {
        SEA.opt.pack(frameNode, (p) => res(p), req.key, req.state);
      });
      if (!packed || !packed.s) {
        out = { accepted: false, reason: 'pack produced no envelope' };
        break;
      }
      let got;
      let threw = null;
      try {
        got = await SEA.verify(packed, req.pub);
      } catch (e) {
        threw = String(e && e.message ? e.message : e);
      }
      // ⚠️ `SEA.verify` returns the object it verified -- `{#,. ,:,>}` with the
      // payload at `:` -- NOT the bare payload. Comparing the whole object to
      // the payload reported the CONTROL as refused, which is exactly how a
      // broken harness gets read as a finding. The payload is at `[:]`.
      const payload = payloadValue(req.payload);
      const gotPayload = got && typeof got === 'object' ? got[':'] : got;
      const ok = threw === null
        && got !== undefined
        && JSON.stringify(gotPayload) === JSON.stringify(payload);
      out = {
        accepted: ok,
        threw,
        got_hint: threw !== null
          ? undefined
          : got === undefined
            ? '<undefined>'
            : JSON.stringify(got).slice(0, 160),
      };
      break;
    }
    default:
      throw new Error('unknown op: ' + req.op);
  }
  process.stdout.write(JSON.stringify({ ok: true, result: out }) + '\n');
} catch (e) {
  process.stdout.write(JSON.stringify({ ok: false, error: String(e && e.message ? e.message : e) }) + '\n');
}
