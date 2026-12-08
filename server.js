'use strict';
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const {
  PORT = 3000,
  ADMIN_KEY = '',
  STAFF_KEY = '',
  JSONBIN_KEY = '',
  CFG_BIN = '',
  LIST_BIN = '',
  GEMINI_KEY = '',
  PA_WEBHOOK_URL = '',
  PA_SECRET = '',
} = process.env;

if (!ADMIN_KEY) { console.error('Thiếu ADMIN_KEY trong .env – server không khởi động.'); process.exit(1); }

const BK_DIR = path.join(__dirname, 'backup');
fs.mkdirSync(BK_DIR, { recursive: true });
const backup = (kind, data) => {
  try {
    const t = new Date().toISOString().replace(/[:.]/g, '-');
    fs.writeFileSync(path.join(BK_DIR, kind + '_' + t + '.json'), JSON.stringify(data));
    const old = fs.readdirSync(BK_DIR).filter(f => f.startsWith(kind + '_')).sort().slice(0, -30);
    old.forEach(f => fs.unlinkSync(path.join(BK_DIR, f)));
  } catch (e) { console.error('backup lỗi:', e.message); }
};

const SECRET_FIELDS = ['adminKey', 'staffKey', 'geminiKey', 'webhook', 'listUrl'];
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '60mb' })); // PDF base64 + chữ ký

/* ---------- xác thực ---------- */
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const roleOf = k => {
  if (!k) return '';
  if (same(k, ADMIN_KEY)) return 'admin';
  if (STAFF_KEY && same(k, STAFF_KEY)) return 'staff';
  return '';
};
const need = min => (req, res, next) => {
  const r = roleOf(req.get('x-key'));
  const ok = min === 'staff' ? !!r : r === 'admin';
  if (!ok) return res.status(401).json({ error: 'unauthorized' });
  req.role = r; next();
};

/* chống dò mật khẩu: 8 lần sai / 10 phút / IP */
const fails = new Map();
const blocked = ip => { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 600000; };
const noteFail = ip => { const f = fails.get(ip); fails.set(ip, f && Date.now() - f.t < 600000 ? { n: f.n + 1, t: f.t } : { n: 1, t: Date.now() }); };

app.post('/api/login', (req, res) => {
  const ip = req.ip;
  if (blocked(ip)) return res.status(429).json({ error: 'thử lại sau ít phút' });
  const role = roleOf(req.body && req.body.key);
  if (!role) { noteFail(ip); return res.status(401).json({ error: 'sai mật khẩu' }); }
  fails.delete(ip);
  res.json({ role });
});

/* ---------- Lưu trữ bằng file JSON (thư mục data/) ---------- */
const DATA_DIR = path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const fileOf = k => path.join(DATA_DIR, k + '.json');
const readJson = (k, def) => {
  try { return JSON.parse(fs.readFileSync(fileOf(k), 'utf8')); }
  catch (e) { if (e.code === 'ENOENT') return def; throw e; } // file hỏng thì báo lỗi, KHÔNG âm thầm ghi đè
};
const writeJson = (k, data) => { const f = fileOf(k), t = f + '.tmp'; fs.writeFileSync(t, JSON.stringify(data)); fs.renameSync(t, f); };
let chain = Promise.resolve();
const lock = fn => { const p = chain.then(fn); chain = p.catch(() => {}); return p; }; // ghi tuần tự, tránh ghi chồng
const lastDaily = {};
const daily = k => {
  const day = new Date().toISOString().slice(0, 10);
  if (lastDaily[k] !== day) { lastDaily[k] = day; backup(k, readJson(k, k === 'list' ? [] : {})); }
};
const unwrap = d => { while (d && !Array.isArray(d) && (d.rows || d.record || d.data)) d = d.rows || d.record || d.data; return d; };
const strip = o => { const c = { ...(o || {}) }; SECRET_FIELDS.forEach(k => delete c[k]); return c; };

/* key Gemini do admin nhập ở trang quản lý (lưu trong data/, ưu tiên hơn .env) */
const SEC_FILE = path.join(DATA_DIR, 'secrets.json');
let secrets = {};
try { secrets = JSON.parse(fs.readFileSync(SEC_FILE, 'utf8')); } catch (e) {}
const geminiKey = () => secrets.gemini || GEMINI_KEY;

/* chuyển dữ liệu từ JSONBin sang file, chỉ chạy 1 lần khi chưa có file */
(async () => {
  if (!JSONBIN_KEY) return;
  for (const [k, id] of [['cfg', CFG_BIN], ['list', LIST_BIN]]) {
    if (!id || fs.existsSync(fileOf(k))) continue;
    try {
      const r = await fetch('https://api.jsonbin.io/v3/b/' + id + '/latest', { headers: { 'X-Master-Key': JSONBIN_KEY } });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      let d = (await r.json()).record;
      if (k === 'list') d = unwrap(d);
      if (k === 'cfg') d = strip(d);
      writeJson(k, d || (k === 'list' ? [] : {}));
      console.log('Đã chuyển ' + k + ' từ JSONBin sang file.');
    } catch (e) { console.error('Không chuyển được ' + k + ' từ JSONBin:', e.message); }
  }
})();

// Cấu hình + danh sách IT (công khai, KHÔNG chứa mật khẩu/key)
app.get('/api/cfg', (_req, res) => {
  try {
    const cfg = strip(readJson('cfg', {}));
    cfg.webhook = true; cfg.listUrl = true; // cờ cho giao diện: server lo việc lưu
    res.json({ record: cfg });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.put('/api/cfg', need('staff'), (req, res) => {
  lock(() => { backup('cfg', readJson('cfg', {})); writeJson('cfg', strip(req.body)); })
    .then(() => res.json({ ok: true })).catch(e => res.status(500).json({ error: e.message }));
});

// Danh sách kiểm kê
app.get('/api/list', need('staff'), (_req, res) => {
  try { res.json({ record: unwrap(readJson('list', [])) || [] }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
app.put('/api/list', need('admin'), (req, res) => {
  const rows = Array.isArray(req.body && req.body.rows) ? req.body.rows : null;
  if (!rows) return res.status(400).json({ error: 'rows phải là mảng' });
  lock(() => { backup('list', readJson('list', [])); writeJson('list', rows); })
    .then(() => res.json({ ok: true })).catch(e => res.status(500).json({ error: e.message }));
});

app.get('/api/backups', need('admin'), (_req, res) => {
  res.json(fs.readdirSync(BK_DIR).filter(f => f.endsWith('.json')).sort().reverse().map(f => ({ name: f, size: fs.statSync(path.join(BK_DIR, f)).size })));
});
app.get('/api/backups/:name', need('admin'), (req, res) => {
  if (!/^(cfg|list)_[\w\-]+\.json$/.test(req.params.name)) return res.status(400).end();
  res.sendFile(path.join(BK_DIR, req.params.name));
});

/* ---------- Lưu biên bản: ghi danh sách + gửi PDF sang Power Automate ---------- */
app.post('/api/save', need('staff'), async (req, res) => {
  const { pdfBase64, key, ...rec } = req.body || {};
  if (!rec.fileName || typeof rec.fileName !== 'string') return res.status(400).json({ error: 'thiếu fileName' });

  let forwarded = false, url = '';
  if (PA_WEBHOOK_URL) {
    try {
      const r = await fetch(PA_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(PA_SECRET ? { 'x-secret': PA_SECRET } : {}) },
        body: JSON.stringify({
          fileName: rec.fileName, pdfBase64, type: rec.type, receiver: rec.receiver, date: rec.date,
          returnDate: rec.returnDate, unit: rec.unit, deliveredBy: rec.deliveredBy, refFile: rec.refFile,
        }),
        signal: AbortSignal.timeout(120000),
      });
      if (!r.ok) return res.status(502).json({ error: 'Power Automate trả về ' + r.status });
      forwarded = true;
      try { const j = JSON.parse(await r.text()); if (j && typeof j.url === 'string') url = j.url; } catch (e) {}
    } catch (e) { return res.status(502).json({ error: 'Không gọi được Power Automate: ' + e.message }); }
  }

  try {
    await lock(() => {
      daily('list');
      const rows = unwrap(readJson('list', [])) || [];
      if (rec.type === 'return') {
        // bản ghi nhập cũ có thể thiếu fileName -> nếu không khớp tên file thì khớp theo người nhận + ngày, chưa trả
        const o = rows.find(x => rec.refFile && x.fileName === rec.refFile)
          || rows.find(x => x.type !== 'return' && !x.returnDate && x.receiver === rec.receiver && x.date === rec.date);
        if (o) { o.returnDate = rec.returnDate; o.sigReturn = rec.sigReturn; if (rec.note) o.note = rec.note; }
      } else {
        const i = rows.findIndex(x => x.fileName === rec.fileName);
        const item = { ...rec, ...(url ? { url } : {}) };
        if (i >= 0) rows[i] = item; else rows.unshift(item);
      }
      writeJson('list', rows);
    });
    res.json({ ok: true, forwarded, url });
  } catch (e) { res.status(500).json({ error: 'Không ghi được danh sách: ' + e.message }); }
});

/* ---------- Gemini ---------- */
app.post('/api/gemini/:model', need('staff'), async (req, res) => {
  if (!geminiKey()) return res.status(501).json({ error: 'chưa cấu hình GEMINI_KEY' });
  if (!/^gemini-[\w.\-]+$/.test(req.params.model)) return res.status(400).json({ error: 'model không hợp lệ' });
  try {
    const r = await fetch('https://generativelanguage.googleapis.com/v1beta/models/' + req.params.model + ':generateContent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': geminiKey() },
      body: JSON.stringify(req.body),
    });
    res.status(r.status).type('application/json').send(await r.text());
  } catch (e) { res.status(502).json({ error: e.message }); }
});

/* ---------- Quản lý key Gemini (chỉ admin) ---------- */
app.get('/api/admin/gemini', need('admin'), (_req, res) => {
  const k = geminiKey();
  res.json({ configured: !!k, source: secrets.gemini ? 'trang quản lý' : (GEMINI_KEY ? '.env' : 'chưa có'), tail: k ? '…' + k.slice(-4) : '' });
});
app.put('/api/admin/gemini', need('admin'), (req, res) => {
  const k = String((req.body && req.body.key) || '').trim();
  if (k && !/^[\w\-]{20,120}$/.test(k)) return res.status(400).json({ error: 'key không hợp lệ' });
  if (k) secrets.gemini = k; else delete secrets.gemini;
  try { fs.writeFileSync(SEC_FILE, JSON.stringify(secrets), { mode: 0o600 }); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/admin/gemini/test', need('admin'), async (_req, res) => {
  if (!geminiKey()) return res.json({ ok: false, status: 0, body: 'Chưa có key Gemini.' });
  try {
    const r = await fetch('https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': geminiKey() },
      body: JSON.stringify({ contents: [{ parts: [{ text: 'Trả lời đúng 1 từ: ok' }] }] }),
      signal: AbortSignal.timeout(30000),
    });
    res.json({ ok: r.ok, status: r.status, body: (await r.text()).slice(0, 600) });
  } catch (e) { res.json({ ok: false, status: 0, body: 'Không kết nối được tới Google: ' + e.message }); }
});

/* ---------- giao diện ---------- */
app.use(express.static(path.join(__dirname, 'public'), {
  setHeaders: (res, f) => { if (f.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache'); }, // luôn lấy bản HTML mới
}));
app.listen(PORT, () => console.log('EMASI bàn giao chạy ở cổng ' + PORT));
