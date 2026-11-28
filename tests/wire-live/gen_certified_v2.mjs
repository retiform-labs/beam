/**
 * Certified frame v2 — policy aligned to the actual key the put writes.
 * Gun's check_cert path logic (sea/index.js:106):
 *   path = soul.indexOf('/') > -1 ? soul-after-first-slash : ''
 *   match = (path && lex['#'] && match(path,lex['#'])) || (!lex['.']&&!lex['#'] ...)
 *          || match(path?path+'/'+key:key, lex['#']||lex)
 * For a flat soul (no '/'), path='' and the final disjunct matches `key` against the lex.
 * So a bare-string write policy 'name' SHOULD match key 'name'.
 */
const Gun = (await import('./node_modules/gun/index.js')).default;
const SEA = Gun.SEA;
const TS = 1700000000000;

const owner = await SEA.pair(), writer = await SEA.pair();
const soul = '~' + owner.pub;
const key = 'name';

const cert = await SEA.certify([writer.pub], { write: key }, owner, null, { raw: 1 });
const m = { '#': soul, '.': key, ':': 'granted-value', '>': TS };
const sig = await SEA.sign(m, writer, null, { raw: 1 });
const env = { ':': 'granted-value', '~': sig.s, '*': writer.pub, '+': cert };
const node = { '_': { '#': soul, '>': { [key]: TS } }, [key]: JSON.stringify(env) };

console.log(JSON.stringify({ owner_pub: owner.pub, writer_pub: writer.pub, soul, key, node,
  cert_m: cert.m, cert_s_len: cert.s.length, c_type: Array.isArray(cert.m.c)?'array':typeof cert.m.c }, null, 1));
process.exit(0);
