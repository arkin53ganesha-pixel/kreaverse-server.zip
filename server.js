'use strict';
// Server Kreaverse — tanpa dependensi. Butuh Node 22.5+ (memakai node:sqlite bawaan).
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const ADMIN = process.env.ADMIN_TOKEN || '';
const MAX_BODY = 8 * 1024 * 1024;
fs.mkdirSync(DATA, { recursive: true });

const db = new DatabaseSync(path.join(DATA, 'kreaverse.db'));
db.exec(`
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, th TEXT UNIQUE, name TEXT, code TEXT UNIQUE, ts INTEGER);
CREATE TABLE IF NOT EXISTS friends(a TEXT, b TEXT, st TEXT, PRIMARY KEY(a,b));
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, f TEXT, t TEXT, text TEXT, ts INTEGER, seen INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_msgs ON msgs(f,t);
CREATE TABLE IF NOT EXISTS backup(uid TEXT PRIMARY KEY, data TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS shared(id TEXT PRIMARY KEY, uid TEXT, name TEXT, html TEXT, ts INTEGER, reports INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS reports(sid TEXT, uid TEXT, PRIMARY KEY(sid,uid));
CREATE TABLE IF NOT EXISTS official(id TEXT PRIMARY KEY, name TEXT, html TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS inbox(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, body TEXT, ts INTEGER);
`);

try { db.exec('ALTER TABLE users ADD COLUMN username TEXT'); } catch {}
try { db.exec('ALTER TABLE users ADD COLUMN pw TEXT'); } catch {}
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS ix_username ON users(username)');
db.exec('CREATE TABLE IF NOT EXISTS sessions(th TEXT PRIMARY KEY, uid TEXT, ts INTEGER)');

for (const t of ['official', 'shared'])
  for (const col of ['descr TEXT', 'cat TEXT', 'icon TEXT', 'shots TEXT', 'nshots INTEGER DEFAULT 0', 'plays INTEGER DEFAULT 0', 'iconimg TEXT', 'hi INTEGER DEFAULT 0'])
    try { db.exec(`ALTER TABLE ${t} ADD COLUMN ${col}`); } catch {}
const CATS = ['Aksi', 'Petualangan', 'Teka-teki', 'Balapan', 'Olahraga', 'Santai', 'Edukasi', 'Lainnya'];
const IMG_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;
function cleanMeta(b) {
  const shots = (Array.isArray(b.shots) ? b.shots : []).slice(0, 3).filter(x => typeof x === 'string' && x.length < 600000 && IMG_RE.test(x));
  return {
    descr: String(b.desc ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, ' ').trim().slice(0, 500),
    cat: CATS.includes(b.cat) ? b.cat : 'Lainnya',
    icon: Array.from(String(b.icon ?? '').replace(/[\u0000-\u001f\u007f<>&"']/g, '').trim()).slice(0, 2).join(''),
    shots: JSON.stringify(shots), nshots: shots.length,
    iconimg: (typeof b.iconimg === 'string' && b.iconimg.length < 250000 && IMG_RE.test(b.iconimg)) ? b.iconimg : '',
  };
}
const scrypt = require('node:util').promisify(crypto.scrypt);
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  return salt.toString('hex') + ':' + (await scrypt(pw, salt, 32)).toString('hex');
}
async function checkPw(pw, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;
  const h = await scrypt(pw, Buffer.from(salt, 'hex'), 32);
  return crypto.timingSafeEqual(h, Buffer.from(hash, 'hex'));
}
function newSession(uid) {
  const token = crypto.randomBytes(24).toString('base64url');
  db.prepare('INSERT INTO sessions(th,uid,ts) VALUES(?,?,?)').run(sha(token), uid, now());
  db.prepare('DELETE FROM sessions WHERE uid=? AND th NOT IN (SELECT th FROM sessions WHERE uid=? ORDER BY ts DESC LIMIT 10)').run(uid, uid);
  return token;
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const now = () => Date.now();
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode = () => Array.from(crypto.randomBytes(6), b => CODE_CHARS[b % CODE_CHARS.length]).join('');
const clean = (s, n) => String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, n);

class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }

// ---- pembatas laju sederhana (dalam memori) ----
const hits = new Map();
function limit(key, max, ms) {
  const t = now(), h = hits.get(key);
  if (!h || t > h.until) { hits.set(key, { n: 1, until: t + ms }); return; }
  if (++h.n > max) throw new HttpError(429, 'Terlalu cepat. Coba lagi sebentar.');
}
setInterval(() => { const t = now(); for (const [k, h] of hits) if (t > h.until) hits.delete(k); }, 60000).unref();

function readBody(req) {
  return new Promise((ok, no) => {
    const parts = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > MAX_BODY) { no(new HttpError(413, 'Data terlalu besar.')); req.destroy(); } else parts.push(c); });
    req.on('end', () => {
      if (!n) return ok({});
      try { ok(JSON.parse(Buffer.concat(parts).toString('utf8'))); } catch { no(new HttpError(400, 'Data tidak valid.')); }
    });
    req.on('error', no);
  });
}

function send(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(b);
}

const q = {
  userByTh: db.prepare('SELECT * FROM users WHERE th=?'),
  userById: db.prepare('SELECT * FROM users WHERE id=?'),
  userByCode: db.prepare('SELECT * FROM users WHERE code=?'),
};

function auth(req) {
  const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '');
  const h = m && sha(m[1]);
  const sess = h && db.prepare('SELECT uid FROM sessions WHERE th=?').get(h);
  const u = h && (sess ? q.userById.get(sess.uid) : q.userByTh.get(h));
  if (!u) throw new HttpError(401, 'Sesi habis. Silakan masuk lagi.');
  return u;
}

const pub = u => ({ id: u.id, name: u.name, code: u.code });
const areFriends = (a, b) => !!db.prepare("SELECT 1 FROM friends WHERE st='ok' AND ((a=? AND b=?) OR (a=? AND b=?))").get(a, b, b, a);

const routes = [];
const route = (method, re, fn) => routes.push([method, re, fn]);

// ---- akun ----
const userOk = u => /^[a-z0-9_]{3,20}$/.test(u);
const mePub = (u, token) => ({ id: u.id, code: u.code, name: u.name, username: u.username, token });
route('POST', /^\/api\/register$/, async (req, res, ctx) => {
  limit('reg:' + ctx.ip, 10, 3600e3);
  const b = await readBody(req);
  const username = String(b.username ?? '').trim().toLowerCase(), password = String(b.password ?? '');
  if (!userOk(username)) throw new HttpError(400, 'Nama pengguna 3-20 karakter: huruf kecil, angka, atau _.');
  if (password.length < 6 || password.length > 100) throw new HttpError(400, 'Kata sandi minimal 6 karakter.');
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) throw new HttpError(409, 'Nama pengguna sudah dipakai.');
  const id = crypto.randomUUID(), pw = await hashPw(password);
  let code, tries = 0;
  for (;;) {
    code = newCode();
    try { db.prepare('INSERT INTO users(id,th,name,code,ts,username,pw) VALUES(?,?,?,?,?,?,?)').run(id, null, username, code, now(), username, pw); break; }
    catch (e) { if (/username/.test(String(e.message))) throw new HttpError(409, 'Nama pengguna sudah dipakai.'); if (++tries > 8) throw e; }
  }
  send(res, 200, mePub(q.userById.get(id), newSession(id)));
});
route('POST', /^\/api\/login$/, async (req, res, ctx) => {
  limit('login:' + ctx.ip, 30, 600e3);
  const b = await readBody(req);
  const username = String(b.username ?? '').trim().toLowerCase();
  limit('loginu:' + username, 10, 600e3);
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  const ok = u ? await checkPw(String(b.password ?? ''), u.pw) : (await scrypt('x', 'y', 32), false);
  if (!ok) throw new HttpError(401, 'Nama pengguna atau kata sandi salah.');
  send(res, 200, mePub(u, newSession(u.id)));
});
route('POST', /^\/api\/logout$/, async (req, res) => {
  const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '');
  if (m) db.prepare('DELETE FROM sessions WHERE th=?').run(sha(m[1]));
  send(res, 200, { ok: true });
});
route('POST', /^\/api\/password$/, async (req, res) => {
  const u = auth(req); limit('pwd:' + u.id, 10, 3600e3);
  const b = await readBody(req), np = String(b.new ?? '');
  if (!(await checkPw(String(b.old ?? ''), u.pw))) throw new HttpError(401, 'Kata sandi lama salah.');
  if (np.length < 6 || np.length > 100) throw new HttpError(400, 'Kata sandi baru minimal 6 karakter.');
  db.prepare('UPDATE users SET pw=? WHERE id=?').run(await hashPw(np), u.id);
  db.prepare('DELETE FROM sessions WHERE uid=?').run(u.id);
  send(res, 200, { ok: true, token: newSession(u.id) });
});
route('GET', /^\/api\/me$/, async (req, res) => { send(res, 200, pub(auth(req))); });
route('PUT', /^\/api\/me$/, async (req, res) => {
  const u = auth(req); const b = await readBody(req);
  const name = clean(b.name, 20) || 'Pemain';
  db.prepare('UPDATE users SET name=? WHERE id=?').run(name, u.id);
  send(res, 200, { ...pub(u), name });
});

// ---- teman ----
route('GET', /^\/api\/friends$/, async (req, res) => {
  const u = auth(req);
  const rows = db.prepare('SELECT * FROM friends WHERE a=? OR b=?').all(u.id, u.id);
  const out = { friends: [], incoming: [], outgoing: [] };
  const unread = db.prepare('SELECT COUNT(*) c FROM msgs WHERE f=? AND t=? AND seen=0');
  for (const r of rows) {
    const other = q.userById.get(r.a === u.id ? r.b : r.a); if (!other) continue;
    if (r.st === 'ok') out.friends.push({ ...pub(other), unread: unread.get(other.id, u.id).c });
    else if (r.b === u.id) out.incoming.push(pub(other));
    else out.outgoing.push(pub(other));
  }
  send(res, 200, out);
});
route('POST', /^\/api\/friends\/request$/, async (req, res) => {
  const u = auth(req); limit('fr:' + u.id, 20, 3600e3);
  const code = clean((await readBody(req)).code, 12).toUpperCase().replace(/[^A-Z0-9]/g, '');
  const t = code && q.userByCode.get(code);
  if (!t) throw new HttpError(404, 'Kode teman tidak ditemukan.');
  if (t.id === u.id) throw new HttpError(400, 'Itu kodemu sendiri.');
  const mine = db.prepare('SELECT * FROM friends WHERE a=? AND b=?').get(u.id, t.id);
  const theirs = db.prepare('SELECT * FROM friends WHERE a=? AND b=?').get(t.id, u.id);
  if ((mine && mine.st === 'ok') || (theirs && theirs.st === 'ok')) throw new HttpError(409, 'Kalian sudah berteman.');
  if (mine) throw new HttpError(409, 'Permintaan sudah dikirim.');
  if (theirs) { db.prepare("UPDATE friends SET st='ok' WHERE a=? AND b=?").run(t.id, u.id); return send(res, 200, { ok: true, accepted: true, name: t.name }); }
  const n = db.prepare('SELECT COUNT(*) c FROM friends WHERE a=? OR b=?').get(u.id, u.id).c;
  if (n >= 50) throw new HttpError(400, 'Daftar teman sudah penuh.');
  db.prepare("INSERT INTO friends(a,b,st) VALUES(?,?,'pending')").run(u.id, t.id);
  send(res, 200, { ok: true, accepted: false, name: t.name });
});
route('POST', /^\/api\/friends\/([\w-]+)\/accept$/, async (req, res, ctx) => {
  const u = auth(req);
  const r = db.prepare("UPDATE friends SET st='ok' WHERE a=? AND b=? AND st='pending'").run(ctx.m[1], u.id);
  if (!r.changes) throw new HttpError(404, 'Permintaan tidak ada.');
  send(res, 200, { ok: true });
});
route('DELETE', /^\/api\/friends\/([\w-]+)$/, async (req, res, ctx) => {
  const u = auth(req), o = ctx.m[1];
  db.prepare('DELETE FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)').run(u.id, o, o, u.id);
  db.prepare('DELETE FROM msgs WHERE (f=? AND t=?) OR (f=? AND t=?)').run(u.id, o, o, u.id);
  send(res, 200, { ok: true });
});

// ---- chat (hanya antar teman) ----
route('GET', /^\/api\/chat\/([\w-]+)$/, async (req, res, ctx) => {
  const u = auth(req), o = ctx.m[1];
  if (!areFriends(u.id, o)) throw new HttpError(403, 'Kalian belum berteman.');
  const after = Math.max(0, parseInt(ctx.url.searchParams.get('after')) || 0);
  const rows = db.prepare('SELECT id,f,text,ts FROM msgs WHERE id>? AND ((f=? AND t=?) OR (f=? AND t=?)) ORDER BY id LIMIT 100').all(after, u.id, o, o, u.id);
  db.prepare('UPDATE msgs SET seen=1 WHERE f=? AND t=? AND seen=0').run(o, u.id);
  send(res, 200, { msgs: rows.map(r => ({ id: r.id, mine: r.f === u.id, text: r.text, ts: r.ts })) });
});
route('POST', /^\/api\/chat\/([\w-]+)$/, async (req, res, ctx) => {
  const u = auth(req), o = ctx.m[1]; limit('chat:' + u.id, 30, 60e3);
  if (!areFriends(u.id, o)) throw new HttpError(403, 'Kalian belum berteman.');
  const text = clean((await readBody(req)).text, 200);
  if (!text) throw new HttpError(400, 'Pesan kosong.');
  const r = db.prepare('INSERT INTO msgs(f,t,text,ts) VALUES(?,?,?,?)').run(u.id, o, text, now());
  send(res, 200, { id: Number(r.lastInsertRowid) });
});

// ---- cadangan game ----
route('PUT', /^\/api\/backup$/, async (req, res) => {
  const u = auth(req); limit('bk:' + u.id, 30, 3600e3);
  const b = await readBody(req);
  if (!Array.isArray(b.games) || b.games.length > 50) throw new HttpError(400, 'Maksimal 50 game.');
  const games = b.games.map(g => { const m = cleanMeta({ desc: g.d, cat: g.c, icon: g.i, shots: g.s, iconimg: g.ii }); return { n: clean(g.n, 40), h: String(g.h ?? ''), fav: !!g.fav, t: Number(g.t) || 0, d: m.descr, c: m.cat, i: m.icon, s: JSON.parse(m.shots), ii: m.iconimg }; }).filter(g => g.n && g.h.trim());
  db.prepare('INSERT INTO backup(uid,data,ts) VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET data=excluded.data, ts=excluded.ts').run(u.id, JSON.stringify(games), now());
  send(res, 200, { ok: true, count: games.length });
});
route('GET', /^\/api\/backup$/, async (req, res) => {
  const u = auth(req); const r = db.prepare('SELECT data,ts FROM backup WHERE uid=?').get(u.id);
  send(res, 200, r ? { games: JSON.parse(r.data), ts: r.ts } : { games: [], ts: 0 });
});

// ---- komunitas ----
route('GET', /^\/api\/community$/, async (req, res) => {
  const u = auth(req);
  const rows = db.prepare('SELECT s.id,s.name,s.uid,s.ts,s.descr,s.cat,s.icon,s.nshots n,s.hi,s.plays,u.name author FROM shared s LEFT JOIN users u ON u.id=s.uid WHERE s.reports<3 ORDER BY s.ts DESC LIMIT 60').all();
  send(res, 200, { games: rows.map(r => ({ id: r.id, name: r.name, author: r.author || 'Pemain', mine: r.uid === u.id, ts: r.ts, descr: r.descr, cat: r.cat, icon: r.icon, n: r.n, hi: r.hi, plays: r.plays })) });
});
route('POST', /^\/api\/community$/, async (req, res) => {
  const u = auth(req); limit('sh:' + u.id, 5, 3600e3);
  const b = await readBody(req);
  const name = clean(b.name, 40), html = String(b.html ?? '');
  if (!name || !html.trim()) throw new HttpError(400, 'Nama dan kode game wajib diisi.');
  if (html.length > 1024 * 1024) throw new HttpError(413, 'Game terlalu besar untuk dibagikan (maks 1 MB).');
  if (db.prepare('SELECT COUNT(*) c FROM shared WHERE uid=?').get(u.id).c >= 10) throw new HttpError(400, 'Kamu sudah membagikan 10 game. Hapus salah satu dulu.');
  const id = crypto.randomUUID();
  const m = cleanMeta(b);
  db.prepare('INSERT INTO shared(id,uid,name,html,ts,descr,cat,icon,shots,nshots,iconimg,hi) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(id, u.id, name, html, now(), m.descr, m.cat, m.icon, m.shots, m.nshots, m.iconimg, m.iconimg ? 1 : 0);
  send(res, 200, { id });
});
route('GET', /^\/api\/community\/([\w-]+)$/, async (req, res, ctx) => {
  auth(req);
  const r = db.prepare('SELECT name,html FROM shared WHERE id=? AND reports<3').get(ctx.m[1]);
  if (!r) throw new HttpError(404, 'Game tidak ditemukan.');
  send(res, 200, r);
});
route('POST', /^\/api\/community\/([\w-]+)\/report$/, async (req, res, ctx) => {
  const u = auth(req); limit('rp:' + u.id, 20, 3600e3);
  const s = db.prepare('SELECT id FROM shared WHERE id=?').get(ctx.m[1]);
  if (!s) throw new HttpError(404, 'Game tidak ditemukan.');
  const r = db.prepare('INSERT OR IGNORE INTO reports(sid,uid) VALUES(?,?)').run(s.id, u.id);
  if (r.changes) db.prepare('UPDATE shared SET reports=reports+1 WHERE id=?').run(s.id);
  send(res, 200, { ok: true });
});
route('DELETE', /^\/api\/community\/([\w-]+)$/, async (req, res, ctx) => {
  const u = auth(req);
  db.prepare('DELETE FROM shared WHERE id=? AND uid=?').run(ctx.m[1], u.id);
  send(res, 200, { ok: true });
});

// ---- game resmi (diterbitkan admin, otomatis muncul di semua pemain) ----
route('GET', /^\/api\/official$/, async (req, res) => {
  send(res, 200, { games: db.prepare('SELECT id,name,descr,cat,icon,nshots n,hi,plays,ts FROM official ORDER BY ts DESC LIMIT 200').all() });
});
route('GET', /^\/api\/official\/([\w-]+)$/, async (req, res, ctx) => {
  const r = db.prepare('SELECT name,html FROM official WHERE id=?').get(ctx.m[1]);
  if (!r) throw new HttpError(404, 'Game tidak ditemukan.');
  send(res, 200, r);
});

// ---- gambar preview & hitung dimainkan ----
route('GET', /^\/api\/(official|community)\/([\w-]+)\/img\/([0-2])$/, async (req, res, ctx) => {
  const table = ctx.m[1] === 'official' ? 'official' : 'shared';
  const r = db.prepare(`SELECT shots FROM ${table} WHERE id=?`).get(ctx.m[2]);
  const src = r && (JSON.parse(r.shots || '[]')[Number(ctx.m[3])] || '');
  const mm = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(src || '');
  if (!mm) throw new HttpError(404, 'Gambar tidak ada.');
  res.writeHead(200, { 'Content-Type': mm[1], 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
  res.end(Buffer.from(mm[2], 'base64'));
});
route('GET', /^\/api\/(official|community)\/([\w-]+)\/icon$/, async (req, res, ctx) => {
  const table = ctx.m[1] === 'official' ? 'official' : 'shared';
  const r = db.prepare(`SELECT iconimg FROM ${table} WHERE id=?`).get(ctx.m[2]);
  const mm = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec((r && r.iconimg) || '');
  if (!mm) throw new HttpError(404, 'Ikon tidak ada.');
  res.writeHead(200, { 'Content-Type': mm[1], 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
  res.end(Buffer.from(mm[2], 'base64'));
});
route('POST', /^\/api\/(official|community)\/([\w-]+)\/play$/, async (req, res, ctx) => {
  try { limit('play:' + ctx.ip + ctx.m[2], 1, 30e3); } catch { return send(res, 200, { ok: true }); }
  const table = ctx.m[1] === 'official' ? 'official' : 'shared';
  db.prepare(`UPDATE ${table} SET plays=plays+1 WHERE id=?`).run(ctx.m[2]);
  send(res, 200, { ok: true });
});

// ---- pesan dari Kreaverse ----
route('GET', /^\/api\/inbox$/, async (req, res) => {
  send(res, 200, { items: db.prepare('SELECT id,title,body,ts FROM inbox ORDER BY id DESC LIMIT 30').all() });
});

// ---- admin (butuh ADMIN_TOKEN) ----
function admin(req) {
  const t = String(req.headers['x-admin-token'] || '');
  const a = Buffer.from(sha(t)), b = Buffer.from(sha(ADMIN));
  if (!ADMIN || !crypto.timingSafeEqual(a, b)) throw new HttpError(403, 'Ditolak.');
}
route('POST', /^\/api\/admin\/inbox$/, async (req, res) => {
  admin(req); const b = await readBody(req);
  const title = clean(b.title, 80), body = clean(b.body, 1000);
  if (!title) throw new HttpError(400, 'Judul wajib.');
  db.prepare('INSERT INTO inbox(title,body,ts) VALUES(?,?,?)').run(title, body, now());
  send(res, 200, { ok: true });
});
route('POST', /^\/api\/admin\/official$/, async (req, res, ctx) => {
  limit('adm:' + ctx.ip, 30, 600e3);
  admin(req); const b = await readBody(req);
  const name = clean(b.name, 40), html = String(b.html ?? '');
  if (!name || !html.trim()) throw new HttpError(400, 'Nama dan kode game wajib diisi.');
  if (html.length > 3 * 1024 * 1024) throw new HttpError(413, 'Game terlalu besar (maks 3 MB).');
  if (!b || typeof b !== 'object') throw new HttpError(400, 'Data tidak valid.');
  const m = cleanMeta(b);
  const old = db.prepare('SELECT id FROM official WHERE lower(name)=lower(?)').get(name);
  if (old) { db.prepare('UPDATE official SET html=?, ts=?, descr=?, cat=?, icon=?, shots=?, nshots=?, iconimg=?, hi=? WHERE id=?').run(html, now(), m.descr, m.cat, m.icon, m.shots, m.nshots, m.iconimg, m.iconimg ? 1 : 0, old.id); return send(res, 200, { id: old.id, updated: true }); }
  const id = crypto.randomUUID();
  db.prepare('INSERT INTO official(id,name,html,ts,descr,cat,icon,shots,nshots,iconimg,hi) VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(id, name, html, now(), m.descr, m.cat, m.icon, m.shots, m.nshots, m.iconimg, m.iconimg ? 1 : 0);
  send(res, 200, { id, updated: false });
});
route('DELETE', /^\/api\/admin\/official\/([\w-]+)$/, async (req, res, ctx) => {
  admin(req); db.prepare('DELETE FROM official WHERE id=?').run(ctx.m[1]); send(res, 200, { ok: true });
});
route('GET', /^\/api\/admin\/stats$/, async (req, res) => {
  admin(req);
  const n = sql => db.prepare(sql).get().c;
  send(res, 200, {
    users: n('SELECT COUNT(*) c FROM users'), official: n('SELECT COUNT(*) c FROM official'),
    shared: n('SELECT COUNT(*) c FROM shared'), reported: n('SELECT COUNT(*) c FROM shared WHERE reports>0'),
    msgs: n('SELECT COUNT(*) c FROM msgs'),
  });
});
route('GET', /^\/api\/admin\/users$/, async (req, res, ctx) => {
  admin(req);
  const q = '%' + clean(ctx.url.searchParams.get('q'), 20).toLowerCase() + '%';
  send(res, 200, { users: db.prepare('SELECT id,username,name,ts FROM users WHERE username IS NOT NULL AND (lower(username) LIKE ? OR lower(name) LIKE ?) ORDER BY ts DESC LIMIT 50').all(q, q) });
});
route('POST', /^\/api\/admin\/users\/([\w-]+)\/password$/, async (req, res, ctx) => {
  admin(req); limit('admpw:' + ctx.ip, 30, 600e3);
  const pw = String((await readBody(req)).password ?? '');
  if (pw.length < 6 || pw.length > 100) throw new HttpError(400, 'Kata sandi minimal 6 karakter.');
  const u = q.userById.get(ctx.m[1]);
  if (!u) throw new HttpError(404, 'Pengguna tidak ditemukan.');
  db.prepare('UPDATE users SET pw=? WHERE id=?').run(await hashPw(pw), u.id);
  db.prepare('DELETE FROM sessions WHERE uid=?').run(u.id);
  send(res, 200, { ok: true });
});
route('GET', /^\/api\/admin\/shared\/([\w-]+)$/, async (req, res, ctx) => {
  admin(req);
  const r = db.prepare('SELECT name,html FROM shared WHERE id=?').get(ctx.m[1]);
  if (!r) throw new HttpError(404, 'Game tidak ditemukan.');
  send(res, 200, r);
});
route('DELETE', /^\/api\/admin\/inbox\/(\d+)$/, async (req, res, ctx) => {
  admin(req); db.prepare('DELETE FROM inbox WHERE id=?').run(Number(ctx.m[1])); send(res, 200, { ok: true });
});
route('GET', /^\/api\/admin\/reports$/, async (req, res) => {
  admin(req);
  send(res, 200, { games: db.prepare('SELECT s.id,s.name,s.reports,u.username author FROM shared s LEFT JOIN users u ON u.id=s.uid WHERE s.reports>0 ORDER BY s.reports DESC LIMIT 100').all() });
});
route('DELETE', /^\/api\/admin\/shared\/([\w-]+)$/, async (req, res, ctx) => {
  admin(req); db.prepare('DELETE FROM shared WHERE id=?').run(ctx.m[1]); send(res, 200, { ok: true });
});

// ---- file statis ----
const INDEX = [path.join(__dirname, 'public', 'index.html'), path.join(__dirname, 'index.html')].find(f => fs.existsSync(f)) || path.join(__dirname, 'index.html');

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    // CORS: izinkan membuka index.html dari file/artifact lain. Token ada di header, bukan cookie.
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-Admin-Token');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    if (url.pathname === '/health') return send(res, 200, { ok: true });
    if (url.pathname.startsWith('/api/')) {
      limit('ip:' + ip, 300, 60e3);
      for (const [method, re, fn] of routes) {
        const m = re.exec(url.pathname);
        if (m && method === req.method) return await fn(req, res, { m, url, ip });
      }
      throw new HttpError(404, 'Tidak ditemukan.');
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-cache' });
      return fs.createReadStream(INDEX).pipe(res);
    }
    send(res, 404, { error: 'Tidak ditemukan.' });
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.code, { error: e.message });
    console.error(e); send(res, 500, { error: 'Kesalahan server.' });
  }
});

// bersihkan chat lama (> 30 hari)
const prune = () => db.prepare('DELETE FROM msgs WHERE ts<?').run(now() - 30 * 864e5);
prune(); setInterval(prune, 6 * 3600e3).unref();

server.listen(PORT, () => console.log('Kreaverse server di port ' + PORT));
