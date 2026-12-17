// v1: one key pair per browser, persisted in IndexedDB.
const API_BASE = 'http://localhost:3001';

const DB_NAME = 'signed-api-poc';
const STORE = 'identity';
const RECORD_ID = 'current';

let identityPromise = null; // resolves to { keyId, privateKey: CryptoKey (non-extractable) }
let lastRequest = null; // { url, init } of the last signed request, for the replay demo

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const logEl = document.getElementById('log');
function log(...parts) {
  const line = parts.map((p) => (typeof p === 'string' ? p : JSON.stringify(p, null, 2))).join(' ');
  logEl.textContent += `[${new Date().toLocaleTimeString()}] ${line}\n`;
  logEl.scrollTop = logEl.scrollHeight;
}

function toBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

// ---------------------------------------------------------------------------
// IndexedDB storage. CryptoKey objects can be stored directly, and a
// non-extractable private key stays non-extractable after being stored.
// ---------------------------------------------------------------------------
function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function dbOp(mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => { db.close(); resolve(req.result); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

const loadIdentity = () => dbOp('readonly', (s) => s.get(RECORD_ID));
const saveIdentity = (value) => dbOp('readwrite', (s) => s.put(value, RECORD_ID));
const deleteIdentity = () => dbOp('readwrite', (s) => s.delete(RECORD_ID));

// ---------------------------------------------------------------------------
// Key management
// ---------------------------------------------------------------------------
async function createIdentity() {
  // extractable=false applies to the private key; the public key is always exportable.
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify']
  );
  const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);

  const res = await fetch(`${API_BASE}/api/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ publicKey: toBase64(spki) }),
  });
  const body = await res.json();
  if (!res.ok) throw new Error(`Registration failed (${res.status}): ${body.message}`);

  const newIdentity = { keyId: body.keyId, privateKey: keyPair.privateKey };
  await saveIdentity(newIdentity);
  log('Registered new key:', body.keyId);
  return newIdentity;
}

// Shares one in-flight load/registration between concurrent callers; retries after a failure.
function getIdentity() {
  if (!identityPromise) {
    identityPromise = (async () => {
      const identity = (await loadIdentity()) || (await createIdentity());
      document.getElementById('key-id').textContent = identity.keyId;
      return identity;
    })().catch((err) => {
      identityPromise = null;
      throw err;
    });
  }
  return identityPromise;
}

async function resetIdentity() {
  identityPromise = null;
  await deleteIdentity();
  return getIdentity();
}

// ---------------------------------------------------------------------------
// Signing. Canonical data = timestamp + nonce + METHOD + path + body
// (literal concatenation; the path excludes any query string).
// ---------------------------------------------------------------------------
async function buildSignedRequest(method, path, body = '') {
  const { keyId, privateKey } = await getIdentity();
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomUUID();
  const canonical = timestamp + nonce + method + path + body;

  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(canonical)
  );

  const headers = {
    'X-Key-Id': keyId,
    'X-Timestamp': timestamp,
    'X-Nonce': nonce,
    'X-Signature': toBase64(signature),
  };
  if (body) headers['Content-Type'] = 'application/json';

  return { url: API_BASE + path, init: { method, headers, body: body || undefined } };
}

async function send({ url, init }) {
  const res = await fetch(url, init);
  const data = await res.json().catch(() => null);
  return { status: res.status, data, retryAfter: res.headers.get('Retry-After') };
}

async function signedFetch(method, path, body = '') {
  let request = await buildSignedRequest(method, path, body);
  let result = await send(request);

  // Server restarted (in-memory keys lost) or key unknown: register a new key and retry once.
  if (result.status === 401 && result.data?.error === 'UNKNOWN_KEY') {
    log('Server does not know this key; registering a new one.');
    await resetIdentity();
    request = await buildSignedRequest(method, path, body);
    result = await send(request);
  }

  lastRequest = request;
  return result;
}

function report(label, { status, data, retryAfter }) {
  const suffix = retryAfter ? ` (Retry-After: ${retryAfter}s)` : '';
  log(`${label} -> ${status}${suffix}`, data);
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------
function onClick(id, handler) {
  document.getElementById(id).addEventListener('click', async () => {
    try { await handler(); } catch (err) { log('Error:', err.message); }
  });
}

onClick('btn-call', async () => {
  report('GET /api/data', await signedFetch('GET', '/api/data'));
});

onClick('btn-burst', async () => {
  for (let i = 1; i <= 15; i++) {
    const { status, data } = await signedFetch('GET', '/api/data');
    log(`#${i} -> ${status}${status === 200 ? '' : ` ${data?.error}`}`);
  }
});

onClick('btn-replay', async () => {
  if (!lastRequest) return log('Nothing to replay yet: call the API first.');
  report('Replay of last request (same headers)', await send(lastRequest));
});

onClick('btn-tamper', async () => {
  const request = await buildSignedRequest('GET', '/api/data');
  // Change a signed value after signing, as a user editing the request would.
  request.init.headers['X-Timestamp'] = String(Number(request.init.headers['X-Timestamp']) - 1);
  report('Tampered request (X-Timestamp edited after signing)', await send(request));
});

onClick('btn-reset', async () => {
  await resetIdentity();
});

onClick('btn-clear', () => { logEl.textContent = ''; });

getIdentity().catch((err) => log('Error:', err.message));
