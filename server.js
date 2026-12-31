/**
 * Ideaz Fit — account server (zero external dependencies).
 * Username + password accounts; ALL app data stored per-account.
 *
 *   POST /api/signup  {username, password}   -> {token, username}
 *   POST /api/login   {username, password}   -> {token, username}
 *   GET  /api/me      (Bearer token)          -> {username, updatedAt, hasData}
 *   GET  /api/sync    (Bearer token)          -> {data: {...blob}, updatedAt}
 *   PUT  /api/sync    (Bearer token, json)    -> {ok, updatedAt}   body = data blob
 *   POST /api/estimate (Bearer token, json)   -> {estimate: {name,kcal,protein,carbs,fat,confidence}}
 *        body = {imageBase64, mimeType?, hint?}; forwards the photo to the
 *        configured vision model (VISION_API_URL / VISION_API_KEY / VISION_MODEL
 *        env vars, or a key pasted into server/vision-key.txt — AIza… keys
 *        auto-use the free Google Gemini endpoint). OpenAI-compatible
 *        chat/completions. Same JSON contract as the
 *        Ideazfit AI agent (totals: kcal / protein_g / carbs_g / fat_g).
 *
 * Storage: JSON files under server/data/ (users.json, sessions.json).
 * Passwords: scrypt hashes, never stored in plain text.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8787;
// Data dir override lets tests run against an isolated temp store
// (production behaviour unchanged: defaults to server/data/).
const DATA_DIR = process.env.IDEAZFIT_DATA_DIR || path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const MAX_BODY = 8 * 1024 * 1024; // 8 MB blob cap

// ---------- tiny JSON store ----------
function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}
function readJSON(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}
let writeChain = Promise.resolve();
function writeJSONAtomic(file, obj) {
  // Unique tmp name + serialized writes: concurrent sync PUTs must not
  // race on the same tmp path (would surface as a 500).
  const job = writeChain.then(() => {
    const tmp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
    fs.renameSync(tmp, file);
  });
  writeChain = job.catch(() => {});
  return job;
}
ensureDir();
let users = readJSON(USERS_FILE, {});
let sessions = readJSON(SESSIONS_FILE, {});
const saveUsers = () => writeJSONAtomic(USERS_FILE, users);
const saveSessions = () => writeJSONAtomic(SESSIONS_FILE, sessions);

// ---------- helpers ----------
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, PUT, POST, OPTIONS',
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('payload too large'), { code: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('invalid json'), { code: 400 }));
      }
    });
    req.on('error', reject);
  });
}
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function verifyPassword(password, salt, storedHash) {
  const h = hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(storedHash));
}
function bearer(req) {
  const h = req.headers.authorization || '';
  return h.startsWith('Bearer ') ? h.slice(7).trim() : null;
}
function userFromToken(req) {
  const token = bearer(req);
  if (!token || !sessions[token]) return null;
  const username = sessions[token];
  return users[username] ? { username, token } : null;
}

/** Parse + clamp the vision model's JSON (Ideazfit AI contract). */
function parseEstimate(text) {
  const match = String(text).match(/\{[\s\S]*\}/);
  if (!match) return null;
  let obj;
  try {
    obj = JSON.parse(match[0]);
  } catch {
    return null;
  }
  const num = (v, max) => {
    const n = Math.round(Number(v));
    return Number.isFinite(n) ? Math.min(Math.max(n, 0), max) : 0;
  };
  const totals = obj.totals && typeof obj.totals === 'object' ? obj.totals : {};
  const items = Array.isArray(obj.items) ? obj.items : [];
  const name =
    (items.find((i) => i && typeof i.name === 'string' && i.name.trim())?.name || '').trim().slice(0, 60) ||
    'AI-estimated meal';
  const confidence = ['low', 'medium', 'high'].includes(obj.confidence) ? obj.confidence : 'low';
  return {
    name,
    kcal: num(totals.kcal, 5000),
    protein: num(totals.protein_g, 500),
    carbs: num(totals.carbs_g, 1000),
    fat: num(totals.fat_g, 500),
    confidence,
    notes: String(obj.notes || '').slice(0, 200),
  };
}

// ---------- routes ----------
const server = http.createServer(async (req, res) => {
  const url = req.url.split('?')[0];
  try {
    if (req.method === 'OPTIONS') return send(res, 204, {});

    // --- signup ---
    if (url === '/api/signup' && req.method === 'POST') {
      const body = await readBody(req);
      const username = String(body.username || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!/^[a-z0-9_]{3,20}$/.test(username)) {
        return send(res, 400, { error: 'Username: 3-20 letters, numbers or _' });
      }
      if (password.length < 6) {
        return send(res, 400, { error: 'Password must be at least 6 characters' });
      }
      if (users[username]) {
        return send(res, 409, { error: 'That username is already taken' });
      }
      const salt = crypto.randomBytes(16).toString('hex');
      users[username] = {
        salt,
        hash: hashPassword(password, salt),
        createdAt: new Date().toISOString(),
        updatedAt: null,
        data: null,
      };
      saveUsers();
      const token = crypto.randomBytes(32).toString('hex');
      sessions[token] = username;
      saveSessions();
      return send(res, 200, { token, username });
    }

    // --- login ---
    if (url === '/api/login' && req.method === 'POST') {
      const body = await readBody(req);
      const username = String(body.username || '').trim().toLowerCase();
      const password = String(body.password || '');
      const u = users[username];
      if (!u || !verifyPassword(password, u.salt, u.hash)) {
        return send(res, 401, { error: 'Wrong username or password' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      sessions[token] = username;
      saveSessions();
      return send(res, 200, { token, username });
    }

    // --- protected ---
    const auth = userFromToken(req);
    if (!auth) return send(res, 401, { error: 'Not signed in' });
    const u = users[auth.username];

    if (url === '/api/me' && req.method === 'GET') {
      return send(res, 200, {
        username: auth.username,
        updatedAt: u.updatedAt,
        hasData: u.data !== null,
      });
    }

    if (url === '/api/sync' && req.method === 'GET') {
      return send(res, 200, { data: u.data, updatedAt: u.updatedAt });
    }

    if (url === '/api/sync' && req.method === 'PUT') {
      const data = await readBody(req);
      if (typeof data !== 'object' || data === null) {
        return send(res, 400, { error: 'Body must be a JSON object' });
      }
      u.data = data;
      u.updatedAt = new Date().toISOString();
      saveUsers();
      return send(res, 200, { ok: true, updatedAt: u.updatedAt });
    }

    // --- AI meal photo estimate (Ideazfit AI contract) ---
    if (url === '/api/estimate' && req.method === 'POST') {
      const body = await readBody(req);
      const image = String(body.imageBase64 || '').replace(/^data:[^;]+;base64,/, '');
      if (!image || image.length > 6 * 1024 * 1024) {
        return send(res, 400, { error: 'A photo is required (base64, max ~4.5 MB)' });
      }
      // Vision key: env var first, then server/vision-key.txt (paste-only file,
      // so the key never has to live in shell history). Key prefix auto-picks
      // the endpoint: AIza… -> Google Gemini free tier, sk-or-… -> OpenRouter,
      // sk-… -> OpenAI. Env vars VISION_API_URL / VISION_MODEL override.
      let apiKey = (process.env.VISION_API_KEY || '').trim();
      if (!apiKey) {
        try {
          const raw = fs.readFileSync(path.join(__dirname, 'vision-key.txt'), 'utf8');
          apiKey = raw
            .split('\n')
            .map((l) => l.trim())
            .filter((l) => l && !l.startsWith('#'))
            .join('')
            .trim();
        } catch {
          apiKey = '';
        }
      }
      if (!apiKey) {
        return send(res, 503, {
          error: 'Vision AI is not configured — paste a FREE Gemini API key into server/vision-key.txt (get one at https://aistudio.google.com/apikey).',
        });
      }
      let apiUrl = (process.env.VISION_API_URL || '').trim();
      let model = (process.env.VISION_MODEL || '').trim();
      if (!apiUrl || !model) {
        if (/^AIza/.test(apiKey)) {
          apiUrl = apiUrl || 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';
          model = model || 'gemini-2.5-flash';
        } else if (/^sk-or-/.test(apiKey)) {
          apiUrl = apiUrl || 'https://openrouter.ai/api/v1/chat/completions';
          model = model || 'google/gemini-2.5-flash';
        } else {
          apiUrl = apiUrl || 'https://api.openai.com/v1/chat/completions';
          model = model || 'gpt-4o-mini';
        }
      }
      const mime = /^image\/(png|webp|gif)$/.test(String(body.mimeType)) ? String(body.mimeType) : 'image/jpeg';
      const hint = String(body.hint || '').slice(0, 200);
      const prompt =
        'You are a nutrition analysis AI. Look at this food photo and estimate the nutrition of what is shown, including reasonable portion sizes. ' +
        (hint ? `User hint: ${hint}. ` : '') +
        'Reply with ONLY this JSON, no other text: ' +
        '{"items":[{"name":"","quantity_g":0,"kcal":0,"protein_g":0,"carbs_g":0,"fat_g":0}],"totals":{"kcal":0,"protein_g":0,"carbs_g":0,"fat_g":0},"confidence":"low|medium|high","notes":""}';
      let up;
      try {
        up = await fetch(apiUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
          body: JSON.stringify({
            model,
            max_tokens: 500,
            messages: [
              {
                role: 'user',
                content: [
                  { type: 'text', text: prompt },
                  { type: 'image_url', image_url: { url: `data:${mime};base64,${image}` } },
                ],
              },
            ],
          }),
        });
      } catch (e) {
        console.error('[estimate] vision API unreachable:', e);
        return send(res, 502, { error: 'Vision AI unreachable' });
      }
      if (!up.ok) {
        console.error(`[estimate] vision API ${up.status}`);
        return send(res, 502, { error: `Vision AI error (${up.status})` });
      }
      const upJson = await up.json();
      const text = upJson?.choices?.[0]?.message?.content ?? '';
      const estimate = parseEstimate(text);
      if (!estimate) {
        console.error('[estimate] unparseable model output:', String(text).slice(0, 200));
        return send(res, 502, { error: 'Could not read the AI estimate — try again' });
      }
      return send(res, 200, { estimate });
    }

    send(res, 404, { error: 'Not found' });
  } catch (err) {
    const code = err.code === 400 || err.code === 413 ? err.code : 500;
    if (code === 500) console.error(`[500] ${req.method} ${url}:`, err);
    send(res, code, { error: err.message || 'Server error' });
  }
});

server.listen(PORT, () => {
  console.log(`Ideaz Fit account server on http://localhost:${PORT}`);
});