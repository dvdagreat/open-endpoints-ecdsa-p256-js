const { timestampToleranceSeconds } = require('./config');

// A request's timestamp can pass the check for at most two tolerance windows,
// so its nonce only needs to be remembered that long.
const NONCE_LIFETIME_MS = 2 * timestampToleranceSeconds * 1000;

const expiryByNonce = new Map();

/** Returns true the first time a key uses a nonce, and false for every repeat (a replay). */
function useNonceOnce(keyId, nonce) {
  const nonceId = `${keyId}:${nonce}`;
  if (expiryByNonce.has(nonceId)) return false;

  expiryByNonce.set(nonceId, Date.now() + NONCE_LIFETIME_MS);
  return true;
}

function forgetExpiredNonces() {
  const now = Date.now();
  for (const [nonceId, expiresAt] of expiryByNonce) {
    if (expiresAt <= now) expiryByNonce.delete(nonceId);
  }
}

setInterval(forgetExpiredNonces, 30_000).unref();

module.exports = { useNonceOnce };
