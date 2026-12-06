'use strict';
// Exam generator: teacher accounts and saved exams. Local prototype, listens on 127.0.0.1 only.
// Built-in Node modules only. Accounts, sessions and saved exams live in one JSON file, written atomically.
// The Gemini key never reaches this server: the browser keeps it and calls Google itself.

const http = require('node:http');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

const HOST = process.env.RENDER ? '0.0.0.0' : '127.0.0.1';
const PORT = Number(process.env.PORT) || 8787;
const PAGE_FILE = path.join(__dirname, 'index.html');
const DATA_FILE = process.env.HYV_DATA_FILE || path.join(__dirname, 'data', 'db.json');
const COOKIE_NAME = 'hyv_session';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY = 2 * 1024 * 1024;     // bytes per request body
const MAX_PAPER = 1024 * 1024;        // bytes for one saved exam
const MAX_EXAMS = 200;                // saved exams per account
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILS = 10;           // wrong passwords per email inside the window
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const FORM_KEYS = ['subject', 'level', 'lessons', 'type', 'trimester', 'duration', 'totalMarks', 'exCount',
  'difficulty', 'lang', 'school', 'date', 'showInstructions'];
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  'connect-src \'self\' https://generativelanguage.googleapis.com',
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'"
].join('; ');

let db = { version: 1, users: [], sessions: [], exams: [] };
let dummyHash = null;                 // used to spend the same time on an unknown email
const failures = new Map();           // email -> { count, first }, kept in memory only

class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const fail = (status, code) => new HttpError(status, code);

// ---------- storage ----------
async function loadDb() {
  try {
    const parsed = JSON.parse(await fsp.readFile(DATA_FILE, 'utf8'));
    db = {
      version: 1,
      users: Array.isArray(parsed.users) ? parsed.users : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      exams: Array.isArray(parsed.exams) ? parsed.exams : []
    };
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;   // a damaged file stops the start, so nothing is overwritten
  }
  pruneSessions();
}

function pruneSessions() {
  const now = Date.now();
  db.sessions = db.sessions.filter((s) => s.expires > now);
}

// Writes run one after another. Each write goes to a temp file first, then replaces the real file in one step.
let writeQueue = Promise.resolve();
function persist() {
  pruneSessions();
  const text = JSON.stringify(db, null, 2);
  const job = writeQueue.catch(() => {}).then(async () => {
    const tmp = DATA_FILE + '.tmp';
    await fsp.mkdir(path.dirname(DATA_FILE), { recursive: true });
    await fsp.writeFile(tmp, text, { mode: 0o600 });
    await fsp.rename(tmp, DATA_FILE);
  });
  writeQueue = job;
  return job;
}

// ---------- passwords and sessions ----------
function scryptAsync(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, SCRYPT_OPTS, (err, key) => (err ? reject(err) : resolve(key)));
  });
}
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(password, salt);
  return ['scrypt', salt.toString('base64'), key.toString('base64')].join('$');
}
async function checkPassword(password, stored) {
  const [alg, saltB64, keyB64] = String(stored || '').split('$');
  if (alg !== 'scrypt' || !saltB64 || !keyB64) return false;
  const expected = Buffer.from(keyB64, 'base64');
  const got = await scryptAsync(password, Buffer.from(saltB64, 'base64'));
  return expected.length === got.length && crypto.timingSafeEqual(expected, got);
}

const tokenHash = (token) => crypto.createHash('sha256').update(token).digest('hex');

function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}

function sessionFromRequest(req) {
  const token = readCookie(req, COOKIE_NAME);
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const hash = tokenHash(token);
  const now = Date.now();
  const session = db.sessions.find((s) => s.tokenHash === hash && s.expires > now);
  if (!session) return null;
  const user = db.users.find((u) => u.id === session.userId);
  return user ? { session, user } : null;
}

function requireUser(req) {
  const cur = sessionFromRequest(req);
  if (!cur) throw fail(401, 'unauthorized');
  return cur.user;
}

function createSession(user) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.sessions.push({ tokenHash: tokenHash(token), userId: user.id, expires: Date.now() + SESSION_MS });
  return token;
}

function setCookie(res, token) {
  const parts = [`${COOKIE_NAME}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${SESSION_MS / 1000}`];
  if (process.env.HYV_HTTPS === '1') parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

// ---------- input checks ----------
function cleanEmail(v) {
  const e = String(v || '').trim().toLowerCase();
  if (e.length > 254 || !EMAIL_RE.test(e)) throw fail(400, 'bad_email');
  return e;
}
function cleanNewPassword(v) {
  const p = typeof v === 'string' ? v : '';
  if (p.length < 8 || p.length > 200) throw fail(400, 'weak_password');
  return p;
}
function recordFailure(email) {
  const now = Date.now();
  const f = failures.get(email);
  if (!f || now - f.first >= LOGIN_WINDOW_MS) failures.set(email, { count: 1, first: now });
  else f.count += 1;
}
function cleanTitle(v) {
  const t = String(v == null ? '' : v).replace(/\s+/g, ' ').trim().slice(0, 200);
  return t || 'امتحان بدون عنوان';
}
function cleanForm(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw fail(400, 'bad_exam');
  const out = {};
  for (const k of FORM_KEYS) {
    const x = v[k];
    if (typeof x === 'string') out[k] = x.slice(0, 5000);
    else if (typeof x === 'number' && Number.isFinite(x)) out[k] = x;
    else if (typeof x === 'boolean') out[k] = x;
  }
  return out;
}
function cleanPaper(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v) || !Array.isArray(v.exercises)) throw fail(400, 'bad_exam');
  if (JSON.stringify(v).length > MAX_PAPER) throw fail(413, 'too_large');
  return v;
}
const meta = (x) => ({ id: x.id, title: x.title, createdAt: x.createdAt, updatedAt: x.updatedAt });
const full = (x) => ({ ...meta(x), form: x.form, paper: x.paper });

// ---------- HTTP helpers ----------
function securityHeaders() {
  return {
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY'
  };
}
function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...securityHeaders() });
  res.end(JSON.stringify(obj));
}
async function sendPage(res) {
  const html = await fsp.readFile(PAGE_FILE);
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...securityHeaders() });
  res.end(html);
}
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') return reject(fail(415, 'bad_type'));
    const chunks = [];
    let size = 0;
    let tooBig = false;
    req.on('data', (c) => {
      if (tooBig) return;
      size += c.length;
      if (size > MAX_BODY) { tooBig = true; reject(fail(413, 'too_large')); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooBig) return;
      let body;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        body = text ? JSON.parse(text) : {};
      } catch (e) {
        return reject(fail(400, 'bad_json'));
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return reject(fail(400, 'bad_json'));
      resolve(body);
    });
    req.on('error', reject);
  });
}
// Browsers send an Origin header on cross-site writes. Refuse those that do not come from this server.
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch (e) { return false; }
}

// ---------- routes ----------
async function route(req, res, url) {
  const p = url.pathname;
  const method = req.method;

  if (method === 'GET' && (p === '/' || p === '/index.html')) return sendPage(res);
  if (!p.startsWith('/api/')) throw fail(404, 'not_found');
  if (method !== 'GET' && !sameOrigin(req)) throw fail(403, 'bad_origin');

  if (method === 'POST' && p === '/api/register') {
    const body = await readJsonBody(req);
    const email = cleanEmail(body.email);
    const password = cleanNewPassword(body.password);
    const passwordHash = await hashPassword(password);
    if (db.users.some((u) => u.email === email)) throw fail(409, 'email_taken');
    const user = { id: crypto.randomUUID(), email, passwordHash, createdAt: new Date().toISOString() };
    db.users.push(user);
    const token = createSession(user);
    await persist();
    setCookie(res, token);
    return sendJson(res, 201, { user: { email: user.email } });
  }

  if (method === 'POST' && p === '/api/login') {
    const body = await readJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';
    const f = failures.get(email);
    if (f && f.count >= LOGIN_MAX_FAILS && Date.now() - f.first < LOGIN_WINDOW_MS) throw fail(429, 'too_many_attempts');
    const user = db.users.find((u) => u.email === email);
    const valid = password.length > 0 && password.length <= 200
      && await checkPassword(password, user ? user.passwordHash : dummyHash);
    if (!user || !valid) {
      recordFailure(email);
      throw fail(401, 'bad_login');
    }
    failures.delete(email);
    const token = createSession(user);
    await persist();
    setCookie(res, token);
    return sendJson(res, 200, { user: { email: user.email } });
  }

  if (method === 'POST' && p === '/api/logout') {
    const cur = sessionFromRequest(req);
    if (cur) {
      db.sessions = db.sessions.filter((s) => s !== cur.session);
      await persist();
    }
    clearCookie(res);
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'GET' && p === '/api/me') {
    const user = requireUser(req);
    return sendJson(res, 200, { user: { email: user.email } });
  }

  if (p === '/api/exams' && method === 'GET') {
    const user = requireUser(req);
    const list = db.exams
      .filter((x) => x.userId === user.id)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .map(meta);
    return sendJson(res, 200, { exams: list });
  }

  if (p === '/api/exams' && method === 'POST') {
    const user = requireUser(req);
    const body = await readJsonBody(req);
    if (db.exams.filter((x) => x.userId === user.id).length >= MAX_EXAMS) throw fail(409, 'too_many_exams');
    const title = cleanTitle(body.title);
    const form = cleanForm(body.form);
    const paper = cleanPaper(body.paper);
    const now = new Date().toISOString();
    const exam = { id: crypto.randomUUID(), userId: user.id, title, form, paper, createdAt: now, updatedAt: now };
    db.exams.push(exam);
    await persist();
    return sendJson(res, 201, { exam: meta(exam) });
  }

  const m = /^\/api\/exams\/([0-9a-f-]{36})$/.exec(p);
  if (m) {
    const user = requireUser(req);
    const exam = db.exams.find((x) => x.id === m[1] && x.userId === user.id);
    if (!exam) throw fail(404, 'not_found');
    if (method === 'GET') return sendJson(res, 200, { exam: full(exam) });
    if (method === 'PUT') {
      const body = await readJsonBody(req);
      const title = cleanTitle(body.title);
      const form = cleanForm(body.form);
      const paper = cleanPaper(body.paper);
      exam.title = title;
      exam.form = form;
      exam.paper = paper;
      exam.updatedAt = new Date().toISOString();
      await persist();
      return sendJson(res, 200, { exam: meta(exam) });
    }
    if (method === 'DELETE') {
      db.exams = db.exams.filter((x) => x !== exam);
      await persist();
      return sendJson(res, 200, { ok: true });
    }
  }

  throw fail(404, 'not_found');
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  try {
    await route(req, res, url);
  } catch (err) {
    if (err instanceof HttpError) return sendJson(res, err.status, { error: err.code });
    console.error('request failed:', req.method, url.pathname, '-', err && err.message);
    return sendJson(res, 500, { error: 'server' });
  }
});

server.on('error', (err) => {
  console.error('Could not start the server:', err.code || err.message);
  process.exit(1);
});

async function main() {
  await loadDb();
  dummyHash = await hashPassword(crypto.randomBytes(16).toString('hex'));
  server.listen(PORT, HOST, () => {
    console.log('Exam app is running at http://localhost:' + PORT + ' (this computer only). Stop with Ctrl+C.');
  });
}

function stop() {
  server.close();
  if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  writeQueue.finally(() => process.exit(0));
}
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

main().catch((err) => {
  console.error('Could not start:', err.code || err.message);
  process.exit(1);
});
