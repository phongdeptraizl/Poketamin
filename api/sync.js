// Đọc / ghi dữ liệu của người đã đăng nhập (Authorization: Bearer <token>).
const { cfg, redis, verify, body } = require('../lib/common.js');

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const c = cfg();
  if (!c) return res.status(500).json({ error: 'not_configured' });
  const auth = String(req.headers.authorization || '');
  const user = verify(c, auth.startsWith('Bearer ') ? auth.slice(7) : '');
  if (!user) return res.status(401).json({ error: 'auth' });
  const KEY = 'data:' + user;
  try {
    if (req.method === 'GET') {
      const v = await redis(c, ['GET', KEY]);
      return res.status(200).json(v ? JSON.parse(v) : {});
    }
    if (req.method === 'PUT') {
      const b = body(req);
      if (typeof b.json !== 'string' || typeof b.updatedAt !== 'number' || b.json.length > 900000) {
        return res.status(400).json({ error: 'bad_body' });
      }
      const cur = await redis(c, ['GET', KEY]);
      if (cur) {
        const o = JSON.parse(cur);
        if ((o.updatedAt || 0) > b.updatedAt) return res.status(409).json(o); // thiết bị khác đã lưu bản mới hơn
      }
      await redis(c, ['SET', KEY, JSON.stringify({ json: b.json, updatedAt: b.updatedAt })]);
      return res.status(200).json({ ok: true });
    }
    res.setHeader('Allow', 'GET, PUT');
    return res.status(405).json({ error: 'method' });
  } catch (e) {
    return res.status(502).json({ error: 'storage' });
  }
};
