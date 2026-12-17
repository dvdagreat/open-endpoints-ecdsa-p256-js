// POC: public API protected by ECDSA P-256 request signing + rate limiting.
// Everything is kept in memory: restarting the server forgets all keys and nonces.

const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');

const PORT = 3001;
const FRONTEND_ORIGINS = ['http://localhost:5501', 'http://127.0.0.1:5501'];

const TIMESTAMP_WINDOW_SECONDS = 60; // accept timestamps within ±60s of server time
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// keyId -> Node KeyObject (the client's public key)
const registeredKeys = new Map();
// `${keyId}:${nonce}` -> expiry time (ms). A nonce only needs to be remembered while a
// request carrying it could still pass the timestamp check: at most 2 windows.
const seenNonces = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [nonceKey, expiresAt] of seenNonces) {
    if (expiresAt <= now) seenNonces.delete(nonceKey);
  }
}, 30_000).unref();

const app = express();

app.use(
  cors({
    origin: FRONTEND_ORIGINS,
    allowedHeaders: ['Content-Type', 'X-Key-Id', 'X-Timestamp', 'X-Nonce', 'X-Signature'],
    exposedHeaders: ['RateLimit', 'RateLimit-Policy', 'Retry-After'],
  })
);

// Keep the exact raw body bytes: the signature covers the body as sent, not as re-serialised.
app.use(
  express.json({
    limit: '2kb',
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString('utf8');
    },
  })
);

// ---------------------------------------------------------------------------
// Rate limiters (in-memory). All return 429 with RateLimit / Retry-After headers.
// ---------------------------------------------------------------------------
function limiter({ windowMs, limit, keyGenerator, message }) {
  return rateLimit({
    windowMs,
    limit,
    keyGenerator,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'RATE_LIMITED', message },
  });
}

// Strict: registering keys is like /signup in the PDF.
const registerIpLimiter = limiter({
  windowMs: 10 * 60_000,
  limit: 5,
  message: 'Too many key registrations from this IP. Try again later.',
});

// Runs before signature verification, so floods of bad requests are also capped
// and never reach the (more expensive) ECDSA verify.
const dataIpLimiter = limiter({
  windowMs: 60_000,
  limit: 30,
  message: 'Too many requests from this IP.',
});

// Runs after verification, so the key ID is proven and cannot be spoofed to dodge the limit.
const dataKeyLimiter = limiter({
  windowMs: 60_000,
  limit: 10,
  keyGenerator: (req) => `key:${req.verifiedKeyId}`,
  message: 'Too many requests for this client key.',
});

// ---------------------------------------------------------------------------
// Common authorizer: validates headers, timestamp, nonce and ECDSA signature.
// Canonical data = timestamp + nonce + METHOD + path + body (literal concatenation,
// path excludes the query string).
// ---------------------------------------------------------------------------
function reject(res, code, message) {
  return res.status(401).json({ error: code, message });
}

function verifySignedRequest(req, res, next) {
  const keyId = req.get('X-Key-Id');
  const timestamp = req.get('X-Timestamp');
  const nonce = req.get('X-Nonce');
  const signature = req.get('X-Signature');

  if (!keyId || !timestamp || !nonce || !signature) {
    return reject(res, 'MISSING_HEADERS', 'X-Key-Id, X-Timestamp, X-Nonce and X-Signature are required.');
  }

  if (!/^\d{1,12}$/.test(timestamp)) {
    return reject(res, 'INVALID_TIMESTAMP', 'X-Timestamp must be Unix time in seconds.');
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSeconds - Number(timestamp)) > TIMESTAMP_WINDOW_SECONDS) {
    return reject(res, 'TIMESTAMP_OUT_OF_WINDOW', 'Request timestamp is expired or too far in the future.');
  }

  if (!UUID_RE.test(nonce)) {
    return reject(res, 'INVALID_NONCE', 'X-Nonce must be a UUID.');
  }

  const publicKey = registeredKeys.get(keyId);
  if (!publicKey) {
    return reject(res, 'UNKNOWN_KEY', 'Unknown X-Key-Id. Register a public key first.');
  }

  // Web Crypto produces raw r||s (IEEE P1363) signatures: 64 bytes for P-256.
  const signatureBytes = Buffer.from(signature, 'base64');
  if (signatureBytes.length !== 64) {
    return reject(res, 'INVALID_SIGNATURE', 'Malformed signature.');
  }

  const path = req.baseUrl + req.path;
  const canonical = timestamp + nonce + req.method + path + (req.rawBody ?? '');

  const valid = crypto.verify(
    'sha256',
    Buffer.from(canonical, 'utf8'),
    { key: publicKey, dsaEncoding: 'ieee-p1363' },
    signatureBytes
  );
  if (!valid) {
    return reject(res, 'INVALID_SIGNATURE', 'Signature does not match the request.');
  }

  // Record the nonce only after the signature checks out, so junk can't fill the store.
  const nonceKey = `${keyId}:${nonce}`;
  if (seenNonces.has(nonceKey)) {
    return reject(res, 'REPLAYED_REQUEST', 'This request has already been used.');
  }
  seenNonces.set(nonceKey, Date.now() + 2 * TIMESTAMP_WINDOW_SECONDS * 1000);

  req.verifiedKeyId = keyId;
  next();
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// Client sends its ECDSA P-256 public key (SPKI, base64) and gets a key ID back.
app.post('/api/register', registerIpLimiter, (req, res) => {
  const publicKey = req.body?.publicKey;
  if (typeof publicKey !== 'string' || publicKey.length > 200) {
    return res.status(400).json({ error: 'INVALID_PUBLIC_KEY', message: 'publicKey must be a base64 SPKI string.' });
  }

  let keyObject;
  try {
    keyObject = crypto.createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' });
  } catch {
    return res.status(400).json({ error: 'INVALID_PUBLIC_KEY', message: 'publicKey could not be parsed.' });
  }
  if (keyObject.asymmetricKeyType !== 'ec' || keyObject.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    return res.status(400).json({ error: 'INVALID_PUBLIC_KEY', message: 'Only ECDSA P-256 keys are accepted.' });
  }

  const keyId = crypto.randomUUID();
  registeredKeys.set(keyId, keyObject);
  console.log(`registered key ${keyId} (${registeredKeys.size} total)`);
  res.status(201).json({ keyId });
});

// The protected public endpoint: IP limit -> signature check -> per-key limit -> handler.
app.get('/api/data', dataIpLimiter, verifySignedRequest, dataKeyLimiter, (req, res) => {
  res.json({
    message: 'Hello from the protected public API',
    items: [
      { id: 1, name: 'Alpha' },
      { id: 2, name: 'Beta' },
      { id: 3, name: 'Gamma' },
    ],
    servedAt: new Date().toISOString(),
  });
});

// JSON errors (e.g. malformed or oversized JSON bodies) instead of Express's HTML page.
app.use((err, _req, res, _next) => {
  const status = err.status || 500;
  res.status(status).json({ error: 'BAD_REQUEST', message: status === 500 ? 'Internal error' : err.message });
});

app.listen(PORT, () => {
  console.log(`API listening on http://localhost:${PORT}`);
  console.log(`Allowed frontend origins: ${FRONTEND_ORIGINS.join(', ')}`);
});
