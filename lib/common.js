// Tiện ích dùng chung cho /api/auth và /api/sync (không cần thư viện ngoài).
const crypto = require('crypto');

function cfg() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  const secret = process.env.AUTH_SECRET || '';
  if (!url || !token || secret.length < 16) return null;
  return { url, token, secret, invite: process.env.INVITE_CODE || '' };
}

async function redis(c, cmd) {
  const r = await fetch(c.url, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + c.token, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  if (!r.ok) throw new Error('redis ' + r.status);
  return (await r.json()).result;
}

const b64 = (b) => Buffer.from(b).toString('base64url');
function sign(c, user, days) {
  const p = b64(JSON.stringify({ u: user, exp: Date.now() + (days || 90) * 86400000 }));
  const m = crypto.createHmac('sha256', c.secret).update(p).digest();
  return p + '.' + b64(m);
}
function verify(c, token) {
  try {
    const [p, m] = String(token || '').split('.');
    if (!p || !m) return null;
    const want = crypto.createHmac('sha256', c.secret).update(p).digest();
    const got = Buffer.from(m, 'base64url');
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
    const o = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (!o.u || !(o.exp > Date.now())) return null;
    return o.u;
  } catch (e) { return null; }
}

function scrypt(pw, salt) {
  return new Promise((ok, no) => crypto.scrypt(pw, salt, 64, (e, k) => (e ? no(e) : ok(k))));
}
function body(req) {
  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch (e) { b = null; } }
  return b && typeof b === 'object' ? b : {};
}
function same(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}

module.exports = { cfg, redis, sign, verify, scrypt, body, same };
