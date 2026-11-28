/**
 * CORRECTED generator. gun's per-key wire put is
 *   {'#':soul, '.':key, ':':value, '>': STATE_NUMBER}
 * (state_ify -> number; check.pub compares msg.put['>'] > parseFloat(data.e)).
 * BEAM's reconstruction {">": timestamp:NUMBER} matches. My earlier frames
 * signed ">":{"key":ts} — a harness bug, not a BEAM defect.
 */
const Gun = (await import('./node_modules/gun/index.js')).default;
const SEA = Gun.SEA;

const TS = 1700000000000;

async function signedNodeData(soul, key, payload, pair, extra) {
  const m = { '#': soul, '.': key, ':': payload, '>': TS };   // NUMBER
  const sig = await SEA.sign(m, pair, null, { raw: 1 });
  const env = { ':': payload, '~': sig.s };
  if (extra) Object.assign(env, extra);
  return { '_': { '#': soul, '>': { [key]: TS } }, [key]: JSON.stringify(env) };
}

const owner = await SEA.pair();
const writer = await SEA.pair();

const frames = {};

// 1. plain signed ~pub put
{
  const soul = '~' + owner.pub;
  frames.plain = { soul, key: 'name', node: await signedNodeData(soul, 'name', 'Alice', owner) };
}

// 2. cert-granted put (writer certifies by owner for path ~owner/shared)
{
  const soul = '~' + owner.pub;
  const cert = await SEA.certify([writer.pub], { write: soul + '/shared' }, owner, null, { raw: 1 });
  frames.certified = {
    soul, key: 'sharedkey',
    node: await signedNodeData(soul, 'sharedkey', 'granted-value', writer, { '*': writer.pub, '+': cert }),
    cert_c_type: Array.isArray(cert.c) ? 'array' : typeof cert.c,
    cert_c_is_bare_string: typeof cert.c === 'string',
    cert_w: cert.w,
  };
}

// 3. wildcard cert shape
{
  const soul = '~' + owner.pub;
  const wc = await SEA.certify(['*'], { write: soul + '/w' }, owner, null, { raw: 1 });
  frames.wildcard = { soul, cert_c: wc.c, c_type: Array.isArray(wc.c) ? 'array' : typeof wc.c };
}

// 4. expired cert shape
{
  const soul = '~' + owner.pub;
  const ec = await SEA.certify([writer.pub], { write: soul + '/e' }, owner, null, { raw: 1, expiry: Date.now() - 60000 });
  frames.expired = { soul, cert_e: ec.e, is_past: ec.e < Date.now(), c_type: Array.isArray(ec.c) ? 'array' : typeof ec.c };
}

console.log(JSON.stringify({ owner_pub: owner.pub, writer_pub: writer.pub, ts: TS, frames }, null, 1));
process.exit(0);
