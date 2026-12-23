// Đăng ký / đăng nhập. Mật khẩu được băm bằng scrypt, không lưu mật khẩu gốc.
// Biến môi trường: AUTH_SECRET (chuỗi bí mật dài >= 16 ký tự), INVITE_CODE (tùy chọn, mã mời để đăng ký),
// và KV_REST_API_URL / KV_REST_API_TOKEN do Upstash Redis tự thêm.
const crypto = require('crypto');
const { cfg, redis, sign, scrypt, body, same } = require('../lib/common.js');

const USER_RE = /^[a-z0-9_.-]{3,24}$/;

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return res.status(405).json({ error: 'method' }); }
  const c = cfg();
  if (!c) return res.status(500).json({ error: 'not_configured' });
  const b = body(req);
  const action = b.action;
  const user = String(b.username || '').trim().toLowerCase();
  const pass = typeof b.password === 'string' ? b.password : '';
  if (!USER_RE.test(user)) return res.status(400).json({ error: 'bad_user' });
  if (pass.length < 8 || pass.length > 128) return res.status(400).json({ error: 'bad_pass' });

  try {
    if (action === 'register') {
      if (c.invite && !same(b.invite || '', c.invite)) return res.status(403).json({ error: 'invite' });
      const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'x';
      const rk = 'reg:' + crypto.createHash('sha256').update(ip).digest('hex').slice(0, 16);
      const n = await redis(c, ['INCR', rk]);
      if (n === 1) await redis(c, ['EXPIRE', rk, 3600]);
      if (n > 10) return res.status(429).json({ error: 'locked' });
      const salt = crypto.randomBytes(16);
      const hash = await scrypt(pass, salt);
      const rec = JSON.stringify({ salt: salt.toString('hex'), hash: hash.toString('hex'), created: Date.now() });
      const set = await redis(c, ['SET', 'user:' + user, rec, 'NX']);
      if (!set) return res.status(409).json({ error: 'exists' });
      return res.status(200).json({ token: sign(c, user), username: user });
    }
    if (action === 'login') {
      const fk = 'fail:' + user;
      const fails = Number(await redis(c, ['GET', fk])) || 0;
      if (fails >= 8) return res.status(429).json({ error: 'locked' });
      const raw = await redis(c, ['GET', 'user:' + user]);
      let ok = false;
      if (raw) {
        const r = JSON.parse(raw);
        const h = await scrypt(pass, Buffer.from(r.salt, 'hex'));
        ok = crypto.timingSafeEqual(h, Buffer.from(r.hash, 'hex'));
      } else {
        await scrypt(pass, Buffer.alloc(16)); // giữ thời gian trả lời như nhau
      }
      if (!ok) {
        const n = await redis(c, ['INCR', fk]);
        if (n === 1) await redis(c, ['EXPIRE', fk, 900]);
        return res.status(401).json({ error: 'invalid' });
      }
      if (fails) await redis(c, ['DEL', fk]);
      return res.status(200).json({ token: sign(c, user), username: user });
    }
    return res.status(400).json({ error: 'bad_action' });
  } catch (e) {
    return res.status(502).json({ error: 'storage' });
  }
};
