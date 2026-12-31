/**
 * Ideaz Fit — server integration tests (zero dependencies, node:test).
 * Boots server.js on a test port with an ISOLATED temp data dir
 * (IDEAZFIT_DATA_DIR), then exercises the real HTTP API:
 *   signup → duplicate/weak-input rejection → login (wrong + right password)
 *   → sync PUT/GET roundtrip → auth enforcement (401s) → estimate auth.
 *
 * Run:  node --test test-server.js     (or: npm test)
 */
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PORT = 8791; // test port — production runs on 8787
const BASE = `http://127.0.0.1:${PORT}`;
let child = null;
let tmpDir = null;

async function call(method, url, body, token) {
  const res = await fetch(url, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    /* non-JSON body */
  }
  return { status: res.status, json };
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ideazfit-test-'));
  child = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    env: { ...process.env, PORT: String(PORT), IDEAZFIT_DATA_DIR: tmpDir },
    stdio: 'ignore',
  });
  const deadline = Date.now() + 10000;
  for (;;) {
    try {
      const r = await fetch(`${BASE}/api/me`);
      if (r.status === 401 || r.status === 200) return; // server is up
    } catch {
      /* not listening yet */
    }
    if (Date.now() > deadline) {
      child.kill();
      throw new Error('test server did not start within 10s');
    }
    await new Promise((r) => setTimeout(r, 150));
  }
});

after(() => {
  if (child) child.kill();
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('signup returns a token', async () => {
  const r = await call('POST', `${BASE}/api/signup`, { username: 'aqeel_test', password: 'secret123' });
  assert.equal(r.status, 200);
  assert.ok(r.json && r.json.token, 'token missing');
  assert.equal(r.json.username, 'aqeel_test');
});

test('duplicate signup is rejected with 409', async () => {
  const r = await call('POST', `${BASE}/api/signup`, { username: 'aqeel_test', password: 'secret123' });
  assert.equal(r.status, 409);
});

test('invalid username / weak password rejected with 400', async () => {
  const short = await call('POST', `${BASE}/api/signup`, { username: 'x', password: 'secret123' });
  assert.equal(short.status, 400);
  const weak = await call('POST', `${BASE}/api/signup`, { username: 'valid_user', password: '123' });
  assert.equal(weak.status, 400);
});

test('login: wrong password 401, correct password 200', async () => {
  const bad = await call('POST', `${BASE}/api/login`, { username: 'aqeel_test', password: 'wrongpass' });
  assert.equal(bad.status, 401);
  const good = await call('POST', `${BASE}/api/login`, { username: 'aqeel_test', password: 'secret123' });
  assert.equal(good.status, 200);
  assert.ok(good.json && good.json.token, 'token missing');
});

test('sync roundtrip: PUT a blob, GET returns the same data', async () => {
  const login = await call('POST', `${BASE}/api/login`, { username: 'aqeel_test', password: 'secret123' });
  const token = login.json.token;
  const blob = {
    workouts: [{ id: 'w1', name: 'pushups', done: true }],
    diet: { kcal: 2000, protein: 120 },
    streak: 3,
  };
  const put = await call('PUT', `${BASE}/api/sync`, blob, token);
  assert.equal(put.status, 200);
  assert.equal(put.json.ok, true);

  const get = await call('GET', `${BASE}/api/sync`, undefined, token);
  assert.equal(get.status, 200);
  assert.deepEqual(get.json.data, blob);

  const me = await call('GET', `${BASE}/api/me`, undefined, token);
  assert.equal(me.status, 200);
  assert.equal(me.json.hasData, true);
});

test('sync and me enforce auth (401 without / with bad token)', async () => {
  assert.equal((await call('GET', `${BASE}/api/sync`)).status, 401);
  assert.equal((await call('PUT', `${BASE}/api/sync`, { a: 1 })).status, 401);
  assert.equal((await call('GET', `${BASE}/api/me`, undefined, 'garbage-token')).status, 401);
});

test('estimate enforces auth (401 without token)', async () => {
  const r = await call('POST', `${BASE}/api/estimate`, { imageBase64: 'aGk=' });
  assert.equal(r.status, 401);
});