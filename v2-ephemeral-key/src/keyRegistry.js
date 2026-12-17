const crypto = require('crypto');

// In memory: a server restart forgets every registered key.
const publicKeysById = new Map();

/** Stores a base64 SPKI ECDSA P-256 public key. Returns its new key ID, or null if the key is invalid. */
function registerPublicKey(base64Spki) {
  const publicKey = parseP256PublicKey(base64Spki);
  if (!publicKey) return null;

  const keyId = crypto.randomUUID();
  publicKeysById.set(keyId, publicKey);
  return keyId;
}

function findPublicKey(keyId) {
  return publicKeysById.get(keyId);
}

function parseP256PublicKey(base64Spki) {
  if (typeof base64Spki !== 'string' || base64Spki.length > 200) return null;

  try {
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(base64Spki, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const isP256 = publicKey.asymmetricKeyType === 'ec' && publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1';
    return isP256 ? publicKey : null;
  } catch {
    return null;
  }
}

module.exports = { registerPublicKey, findPublicKey };
