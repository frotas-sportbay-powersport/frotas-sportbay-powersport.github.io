// Servidor do Sistema de Gestão de Frota — Sportbay Powersports
// Node 18+ · Postgres (DATABASE_URL) · código de acesso opcional (ACCESS_CODE)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = (process.env.ADMIN_PASSWORD || '').trim();
const SESS_DIAS = 30;
// versão do app (muda a cada publicação): o totem recarrega sozinho quando ela muda
const VERSAO = require('crypto').createHash('sha1').update(require('fs').readFileSync(require('path').join(__dirname, 'index.html'))).digest('hex').slice(0, 12);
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
  '/icon-maskable-512.png': ['icon-maskable-512.png', 'image/png'],
  '/favicon.ico': ['favicon.ico', 'image/x-icon'],
  '/sw.js': ['sw.js', 'application/javascript'],
};

// ---------- senhas e sessões ----------
const hashSenha = (senha, salt) => new Promise((ok, no) => crypto.scrypt(senha, salt, 64, (e, k) => (e ? no(e) : ok(k.toString('hex')))));
async function confere(senha, salt, hash) { const h = await hashSenha(senha, salt); return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(hash, 'hex')); }
const cookies = (req) => Object.fromEntries((req.headers.cookie || '').split(';').map((x) => x.trim().split('=')).filter((x) => x[0]));
const cookieSess = (req, tok, maxAge) => `frota_sess=${tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}`;
async function sessao(req) {
  const tok = cookies(req).frota_sess;
  if (!tok || !/^[a-f0-9]{64}$/.test(tok)) return null;
  const r = await pool.query('select user_id from sessoes where token=$1 and expira>now()', [tok]);
  if (!r.rows[0]) return null;
  await pool.query(`update sessoes set expira=now()+interval '${SESS_DIAS} days' where token=$1`, [tok]);
  return r.rows[0].user_id;
}
async function dados() { const r = await pool.query('select data from app_state where id=1'); return r.rows[0] ? r.rows[0].data : null; }
async function usuarioDb(id) { const d = await dados(); return d && (d.users || []).find((u) => u.id === id); }
async function podeGerirUsuarios(id) {
  if (id === 'admin') return true;
  const d = await dados(); const u = d && (d.users || []).find((x) => x.id === id);
  if (!(u && u.ativo && d.perm)) return false;
  return [u.perfil, ...(u.extras || [])].some((p) => d.perm[p] && d.perm[p].usuarios);
}
const limiteLogin = new Map();
function bloqueado(chave) { const x = limiteLogin.get(chave); return x && x.n >= 8 && Date.now() - x.t < 10 * 60 * 1000; }
function falhou(chave) { const x = limiteLogin.get(chave) || { n: 0, t: Date.now() }; if (Date.now() - x.t > 10 * 60 * 1000) { x.n = 0; x.t = Date.now(); } x.n++; limiteLogin.set(chave, x); }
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
  await pool.query(`create table if not exists videos(id text primary key, mime text not null, data bytea not null, criado timestamptz not null default now())`);
  await pool.query(`create table if not exists credenciais(user_id text primary key, login text unique not null, salt text not null, hash text not null, trocar boolean not null default false, atualizado timestamptz not null default now())`);
  await pool.query(`create table if not exists sessoes(token text primary key, user_id text not null, criado timestamptz not null default now(), expira timestamptz not null)`);
  await pool.query(`delete from sessoes where expira<now()`);
  const adm = await pool.query(`select 1 from credenciais where user_id='admin'`);
  if (!adm.rows[0] && ADMIN_PASSWORD) {
    const salt = crypto.randomBytes(16).toString('hex');
    await pool.query(`insert into credenciais(user_id,login,salt,hash,trocar) values('admin','admin',$1,$2,true)`, [salt, await hashSenha(ADMIN_PASSWORD, salt)]);
    console.log('Usuário admin criado.');
  }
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
    const login = String(b.login || '').trim().toLowerCase(), senha = String(b.senha || '');
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    if (bloqueado(ip + '|' + login)) return send(res, 429, { erro: 'Muitas tentativas. Aguarde 10 minutos.' });
    const r = await pool.query('select user_id, salt, hash, trocar from credenciais where lower(login)=$1', [login]);
    const c = r.rows[0];
    if (!c || !(await confere(senha, c.salt, c.hash))) { falhou(ip + '|' + login); return send(res, 401, { erro: 'Usuário ou senha incorretos.' }); }
    if (c.user_id !== 'admin') { const u = await usuarioDb(c.user_id); if (!u || !u.ativo) return send(res, 403, { erro: 'Usuário inativo. Fale com o gerente.' }); }
    const tok = crypto.randomBytes(32).toString('hex');
    await pool.query(`insert into sessoes(token,user_id,expira) values($1,$2,now()+interval '${SESS_DIAS} days')`, [tok, c.user_id]);
    limiteLogin.delete(ip + '|' + login);
    return send(res, 200, { userId: c.user_id, trocar: c.trocar }, { 'Set-Cookie': cookieSess(req, tok, SESS_DIAS * 86400) });
  }
  if (p === '/api/logout' && req.method === 'POST') {
    const tok = cookies(req).frota_sess;
    if (tok) await pool.query('delete from sessoes where token=$1', [tok]);
    return send(res, 200, { ok: true }, { 'Set-Cookie': cookieSess(req, '', 0) });
  }

  // painel do totem: sem login, só leitura, com a chave do link
  if (p === '/api/totem' && req.method === 'GET') {
    const k = String(url.searchParams.get('k') || '');
    const d = await dados();
    const chave = d && d.cfg && d.cfg.totemKey;
    if (!chave || !/^[a-f0-9]{36}$/.test(k) || !crypto.timingSafeEqual(Buffer.from(k), Buffer.from(String(chave).padEnd(36).slice(0, 36)))) return send(res, 403, { erro: 'link inválido' });
    const lim = new Date(Date.now() - 2 * 86400000).toISOString().slice(0, 10);
    const data = {
      ver: d.ver, cfg: { bloq: (d.cfg || {}).bloq }, eventos: d.eventos || [], perm: {}, log: [], seq: d.seq,
      users: (d.users || []).map((x) => ({ id: x.id, nome: x.nome, perfil: x.perfil, extras: x.extras, ativo: x.ativo })),
      fleet: (d.fleet || []).map((f) => ({ id: f.id, placa: f.placa, marca: f.marca, modelo: f.modelo, ano: f.ano, tipo: f.tipo, status: f.status, km: f.km, prevKm: f.prevKm, prevData: f.prevData, docs: (f.docs || []).map((x) => ({ tipo: x.tipo, venc: x.venc })), manut: [] })),
      res: (d.res || []).filter((r) => ['pendente', 'aprovada', 'em_uso'].includes(r.status) || (r.retorno || '') >= lim).map((r) => ({ id: r.id, chamado: r.chamado, obs: r.obs, status: r.status, prioridade: r.prioridade, destino: r.destino, saida: r.saida, horaSaida: r.horaSaida, retorno: r.retorno, horaRetorno: r.horaRetorno, tracao: r.tracao, apoios: r.apoios || [], motorista: r.motorista, solicitante: r.solicitante, eventos: (r.eventos || []).map((e) => ({ eid: e.eid, status: e.status, inicio: e.inicio, fim: e.fim })), checklists: [], hist: [], custos: {} })),
    };
    return send(res, 200, { data, v: VERSAO });
  }

  if (p.startsWith('/api/')) {
    const uid = await sessao(req);
    if (!uid) return send(res, 401, { erro: 'login' });

    if (p === '/api/me' && req.method === 'GET') {
      const r = await pool.query('select login, trocar from credenciais where user_id=$1', [uid]);
      return send(res, 200, { userId: uid, login: r.rows[0] && r.rows[0].login, trocar: !!(r.rows[0] && r.rows[0].trocar) });
    }
    if (p === '/api/acessos' && req.method === 'GET') {
      if (!(await podeGerirUsuarios(uid))) return send(res, 403, { erro: 'sem permissão' });
      const r = await pool.query('select user_id, login, trocar from credenciais order by login');
      return send(res, 200, r.rows);
    }
    if (p === '/api/senha' && req.method === 'POST') {
      const b = await readBody(req, 10_000);
      const alvo = String(b.userId || uid), nova = String(b.senha || '');
      const proprio = alvo === uid;
      if (nova.length < 6) return send(res, 400, { erro: 'A senha precisa ter pelo menos 6 caracteres.' });
      const atual = (await pool.query('select login, salt, hash from credenciais where user_id=$1', [alvo])).rows[0];
      if (proprio && !b.admin) {
        if (!atual || !(await confere(String(b.senhaAtual || ''), atual.salt, atual.hash))) return send(res, 401, { erro: 'Senha atual incorreta.' });
      } else if (!(await podeGerirUsuarios(uid))) return send(res, 403, { erro: 'Somente quem gerencia usuários pode definir senhas de outras pessoas.' });
      if (alvo === 'admin' && uid !== 'admin') return send(res, 403, { erro: 'Somente o próprio administrador altera a senha do admin.' });
      const login = alvo === 'admin' ? 'admin' : String(b.login || (atual && atual.login) || '').trim().toLowerCase();
      if (!/^[a-z0-9._@-]{3,60}$/.test(login)) return send(res, 400, { erro: 'Usuário inválido: use de 3 a 60 letras minúsculas, números, ponto, hífen ou @.' });
      const dup = await pool.query('select 1 from credenciais where lower(login)=$1 and user_id<>$2', [login, alvo]);
      if (dup.rows[0]) return send(res, 409, { erro: 'Esse usuário de login já está em uso.' });
      const salt = crypto.randomBytes(16).toString('hex');
      await pool.query(`insert into credenciais(user_id,login,salt,hash,trocar,atualizado) values($1,$2,$3,$4,$5,now())
        on conflict(user_id) do update set login=$2, salt=$3, hash=$4, trocar=$5, atualizado=now()`, [alvo, login, salt, await hashSenha(nova, salt), !proprio]);
      if (!proprio) await pool.query('delete from sessoes where user_id=$1', [alvo]);
      return send(res, 200, { ok: true, login });
    }
    if (p === '/api/acesso' && req.method === 'DELETE') {
      const b = await readBody(req, 10_000);
      if (!(await podeGerirUsuarios(uid))) return send(res, 403, { erro: 'sem permissão' });
      if (b.userId === 'admin') return send(res, 400, { erro: 'O administrador não pode ser removido.' });
      await pool.query('delete from credenciais where user_id=$1', [b.userId]);
      await pool.query('delete from sessoes where user_id=$1', [b.userId]);
      return send(res, 200, { ok: true });
    }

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
    if (p === '/api/video' && req.method === 'POST') {
      const mime = String(req.headers['content-type'] || '').split(';')[0];
      if (!/^video\/[a-z0-9.+-]+$/.test(mime)) return send(res, 400, { erro: 'vídeo inválido' });
      const buf = await new Promise((ok, no) => { let size = 0; const parts = []; req.on('data', (c) => { size += c.length; if (size > 60 * 1024 * 1024) { no(Object.assign(new Error('Vídeo maior que 60 MB'), { status: 413 })); req.destroy(); } else parts.push(c); }); req.on('end', () => ok(Buffer.concat(parts))); req.on('error', no); });
      if (!buf.length) return send(res, 400, { erro: 'vídeo vazio' });
      const id = crypto.randomBytes(12).toString('hex');
      await pool.query('insert into videos(id,mime,data) values($1,$2,$3)', [id, mime, buf]);
      return send(res, 200, { url: '/api/video/' + id });
    }
    const vm = /^\/api\/video\/([a-f0-9]{24})$/.exec(p);
    if (vm && req.method === 'GET') {
      const r = await pool.query('select mime, data from videos where id=$1', [vm[1]]);
      if (!r.rows[0]) return send(res, 404, { erro: 'vídeo não encontrado' });
      const buf = r.rows[0].data, total = buf.length, rg = /bytes=(\d*)-(\d*)/.exec(req.headers.range || '');
      if (rg) {
        let ini = rg[1] ? +rg[1] : total - (+rg[2]), fim = rg[1] && rg[2] ? +rg[2] : total - 1;
        if (ini < 0) ini = 0; if (fim >= total) fim = total - 1;
        res.writeHead(206, { 'Content-Type': r.rows[0].mime, 'Content-Range': `bytes ${ini}-${fim}/${total}`, 'Accept-Ranges': 'bytes', 'Content-Length': fim - ini + 1, 'Cache-Control': 'private, max-age=31536000' });
        return res.end(buf.subarray(ini, fim + 1));
      }
      res.writeHead(200, { 'Content-Type': r.rows[0].mime, 'Content-Length': total, 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=31536000' });
      return res.end(buf);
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
