// The exact data the client signs. Must match the server's buildCanonicalRequest (src/canonicalRequest.js).
export function buildCanonicalRequest({ timestamp, nonce, method, path, body = '' }) {
  return timestamp + nonce + method + path + body;
}
