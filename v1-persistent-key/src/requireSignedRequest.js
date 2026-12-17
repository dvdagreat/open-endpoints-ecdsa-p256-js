const crypto = require('crypto');
const { timestampToleranceSeconds } = require('./config');
const { buildCanonicalRequest } = require('./canonicalRequest');
const { findPublicKey } = require('./keyRegistry');
const { useNonceOnce } = require('./nonceStore');

const ERROR_MESSAGES = {
  MISSING_HEADERS: 'X-Key-Id, X-Timestamp, X-Nonce and X-Signature are required.',
  INVALID_TIMESTAMP: 'X-Timestamp must be Unix time in seconds.',
  TIMESTAMP_OUT_OF_WINDOW: 'Request timestamp is expired or too far in the future.',
  INVALID_NONCE: 'X-Nonce must be a UUID.',
  UNKNOWN_KEY: 'Unknown X-Key-Id. Register a public key first.',
  INVALID_SIGNATURE: 'Signature does not match the request.',
  REPLAYED_REQUEST: 'This request has already been used.',
};

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Express middleware: lets a request through only if it is signed, fresh and not replayed. */
function requireSignedRequest(req, res, next) {
  const keyId = req.get('X-Key-Id');
  const timestamp = req.get('X-Timestamp');
  const nonce = req.get('X-Nonce');
  const signature = req.get('X-Signature');

  if (!keyId || !timestamp || !nonce || !signature) return reject(res, 'MISSING_HEADERS');
  if (!/^\d{1,12}$/.test(timestamp)) return reject(res, 'INVALID_TIMESTAMP');
  if (!isWithinTolerance(timestamp)) return reject(res, 'TIMESTAMP_OUT_OF_WINDOW');
  if (!UUID_PATTERN.test(nonce)) return reject(res, 'INVALID_NONCE');

  const publicKey = findPublicKey(keyId);
  if (!publicKey) return reject(res, 'UNKNOWN_KEY');

  const canonicalRequest = buildCanonicalRequest({
    timestamp,
    nonce,
    method: req.method,
    path: req.baseUrl + req.path,
    body: req.rawBody,
  });
  if (!isValidSignature(publicKey, canonicalRequest, signature)) return reject(res, 'INVALID_SIGNATURE');

  // Checked last, so only correctly signed requests use up a nonce.
  if (!useNonceOnce(keyId, nonce)) return reject(res, 'REPLAYED_REQUEST');

  req.verifiedKeyId = keyId;
  next();
}

function isWithinTolerance(timestamp) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  return Math.abs(nowSeconds - Number(timestamp)) <= timestampToleranceSeconds;
}

// Web Crypto signs in raw r||s format (IEEE P1363): exactly 64 bytes for P-256.
function isValidSignature(publicKey, canonicalRequest, base64Signature) {
  const signature = Buffer.from(base64Signature, 'base64');
  if (signature.length !== 64) return false;

  return crypto.verify(
    'sha256',
    Buffer.from(canonicalRequest, 'utf8'),
    { key: publicKey, dsaEncoding: 'ieee-p1363' },
    signature
  );
}

function reject(res, errorCode) {
  res.status(401).json({ error: errorCode, message: ERROR_MESSAGES[errorCode] });
}

module.exports = { requireSignedRequest };
