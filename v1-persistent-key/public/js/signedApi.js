import { API_BASE_URL } from './config.js';
import { bytesToBase64 } from './base64.js';
import { buildCanonicalRequest } from './canonicalRequest.js';
import { getIdentity, replaceIdentity } from './identity.js';

/**
 * Signs and sends a request. If the server no longer knows our key (for example after
 * it restarted), registers a new key and retries once.
 * Returns { request, response } so the request can be inspected or resent.
 */
export async function signedFetch(method, path, body = '') {
  let request = await createSignedRequest(method, path, body);
  let response = await sendRequest(request);

  if (response.data?.error === 'UNKNOWN_KEY') {
    await replaceIdentity();
    request = await createSignedRequest(method, path, body);
    response = await sendRequest(request);
  }

  return { request, response };
}

/** Builds a request with the X-Key-Id, X-Timestamp, X-Nonce and X-Signature headers. */
export async function createSignedRequest(method, path, body = '') {
  const { keyId, privateKey } = await getIdentity();
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomUUID();

  const canonicalRequest = buildCanonicalRequest({ timestamp, nonce, method, path, body });
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(canonicalRequest)
  );

  const headers = {
    'X-Key-Id': keyId,
    'X-Timestamp': timestamp,
    'X-Nonce': nonce,
    'X-Signature': bytesToBase64(signature),
  };
  if (body) headers['Content-Type'] = 'application/json';

  return { url: API_BASE_URL + path, options: { method, headers, body: body || undefined } };
}

/** Sends a prepared request as is. Returns { status, data, retryAfter }. */
export async function sendRequest({ url, options }) {
  const response = await fetch(url, options);
  return {
    status: response.status,
    data: await response.json().catch(() => null),
    retryAfter: response.headers.get('Retry-After'),
  };
}
