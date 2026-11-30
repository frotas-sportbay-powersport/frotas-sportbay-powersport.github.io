// Servidor do Sistema de Gestão de Frota — Sportbay Powersports
// Node 18+ · Postgres (DATABASE_URL) · código de acesso opcional (ACCESS_CODE)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const ACCESS_CODE = (process.env.ACCESS_CODE || '').trim();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === '1' ? { rejectUnauthorized: false } : false,
});

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/logo.png': ['logo.png', 'image/png'],
  '/manifest.json': ['manifest.json', 'application/manifest+json'],
  '/icon-180.png': ['icon-180.png', 'image/png'],
  '/icon-192.png': ['icon-192.png', 'image/png'],
  '/icon-512.png': ['icon-512.png', 'image/png'],
};

const tokenFor = (code) => crypto.createHmac('sha256', 'sportbay-frota').update(code).digest('hex');
function autorizado(req) {
  if (!ACCESS_CODE) return true;
  const c = Object.fromEntries((req.headers.cookie || '').split(';').map((x) => x.trim().split('=')));
  return c.frota_acc === tokenFor(ACCESS_CODE);
}
function send(res, code, obj, headers = {}) {
  const body = typeof obj === 'string' || Buffer.isBuffer(obj) ? obj : JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}
function readBody(req, limit) {
  return new Promise((ok, no) => {
    let size = 0; const parts = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { no(Object.assign(new Error('grande demais'), { status: 413 })); req.destroy(); } else parts.push(c); });
    req.on('end', () => { try { ok(JSON.parse(Buffer.concat(parts).toString('utf8') || '{}')); } catch (e) { no(Object.assign(e, { status: 400 })); } });
    req.on('error', no);
  });
}

async function init() {
  await pool.query(`create table if not exists app_state(id int primary key, rev int not null, data jsonb not null, atualizado timestamptz not null default now())`);
  await pool.query(`create table if not exists fotos(id text primary key, mime text not null, data bytea not null, criado timestamptz not null default now())`);
  await pool.query(`create table if not exists historico(id serial primary key, rev int not null, data jsonb not null, criado timestamptz not null default now())`);
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;

  if (req.method === 'GET' && STATIC[p]) {
    const [file, type] = STATIC[p];
    return fs.readFile(path.join(__dirname, file), (err, buf) => {
      if (err) return send(res, 404, { erro: 'não encontrado' });
      res.writeHead(200, { 'Content-Type': type, 'Cache-Control': file === 'index.html' ? 'no-cache' : 'public, max-age=86400' });
      res.end(buf);
    });
  }
  if (p === '/health') return send(res, 200, { ok: true });

  if (p === '/api/login' && req.method === 'POST') {
    const b = await readBody(req, 10_000);
    if (!ACCESS_CODE || String(b.code || '').trim() === ACCESS_CODE)
      return send(res, 200, { ok: true }, { 'Set-Cookie': `frota_acc=${tokenFor(ACCESS_CODE)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000${req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}` });
    return send(res, 401, { erro: 'Código de acesso incorreto' });
  }

  if (p.startsWith('/api/')) {
    if (!autorizado(req)) return send(res, 401, { erro: 'acesso', precisaCodigo: true });

    if (p === '/api/rev' && req.method === 'GET') {
      const r = await pool.query('select rev from app_state where id=1');
      return send(res, 200, { rev: r.rows[0] ? r.rows[0].rev : 0 });
    }
    if (p === '/api/db' && req.method === 'GET') {
      const r = await pool.query('select rev, data from app_state where id=1');
      return send(res, 200, r.rows[0] || { rev: 0, data: null });
    }
    if (p === '/api/db' && req.method === 'PUT') {
      const b = await readBody(req, 30 * 1024 * 1024);
      if (!b.data || !Array.isArray(b.data.res)) return send(res, 400, { erro: 'dados inválidos' });
      const c = await pool.connect();
      try {
        await c.query('begin');
        const cur = await c.query('select rev, data from app_state where id=1 for update');
        const atual = cur.rows[0];
        if (atual && atual.rev !== b.rev) { await c.query('rollback'); return send(res, 409, atual); }
        const nova = (atual ? atual.rev : 0) + 1;
        await c.query(`insert into app_state(id,rev,data,atualizado) values(1,$1,$2,now())
                       on conflict(id) do update set rev=$1, data=$2, atualizado=now()`, [nova, b.data]);
        if (nova % 50 === 0) await c.query('insert into historico(rev,data) values($1,$2)', [nova, b.data]);
        await c.query('commit');
        return send(res, 200, { rev: nova });
      } catch (e) { await c.query('rollback').catch(() => {}); throw e; } finally { c.release(); }
    }
    if (p === '/api/foto' && req.method === 'POST') {
      const b = await readBody(req, 8 * 1024 * 1024);
      const m = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(b.data || '');
      if (!m) return send(res, 400, { erro: 'imagem inválida' });
      const id = crypto.randomBytes(12).toString('hex');
      await pool.query('insert into fotos(id,mime,data) values($1,$2,$3)', [id, m[1], Buffer.from(m[2], 'base64')]);
      return send(res, 200, { url: '/api/foto/' + id });
    }
    const fm = /^\/api\/foto\/([a-f0-9]{24})$/.exec(p);
    if (fm && req.method === 'GET') {
      const r = await pool.query('select mime, data from fotos where id=$1', [fm[1]]);
      if (!r.rows[0]) return send(res, 404, { erro: 'foto não encontrada' });
      res.writeHead(200, { 'Content-Type': r.rows[0].mime, 'Cache-Control': 'private, max-age=31536000, immutable' });
      return res.end(r.rows[0].data);
    }
  }
  send(res, 404, { erro: 'não encontrado' });
}

init().then(() => {
  http.createServer((req, res) => handle(req, res).catch((e) => {
    console.error(e);
    if (!res.headersSent) send(res, e.status || 500, { erro: e.status ? e.message : 'erro no servidor' });
  })).listen(PORT, () => console.log('Frota Sportbay rodando na porta ' + PORT));
}).catch((e) => { console.error('Falha ao iniciar o banco:', e); process.exit(1); });
