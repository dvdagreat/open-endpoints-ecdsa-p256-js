import { API_BASE_URL } from './config.js';
import { bytesToBase64 } from './base64.js';
import { log } from './log.js';

/**
 * Creates an ECDSA P-256 key pair and registers its public key with the API.
 * The private key is non-extractable: it can sign, but its bytes can never be read or exported.
 * Returns the identity used to sign requests: { keyId, privateKey }.
 */
export async function registerNewKey() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const keyId = await sendPublicKeyToServer(publicKey);
  log(`Registered new key: ${keyId}`);
  return { keyId, privateKey };
}

async function sendPublicKeyToServer(publicKey) {
  const spki = await crypto.subtle.exportKey('spki', publicKey);
  const response = await fetch(`${API_BASE_URL}/api/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ publicKey: bytesToBase64(spki) }),
  });

  const result = await response.json();
  if (!response.ok) throw new Error(`Registration failed (${response.status}): ${result.message}`);
  return result.keyId;
}
