// The exact data a client signs. The browser builds it the same way (public/js/canonicalRequest.js).
function buildCanonicalRequest({ timestamp, nonce, method, path, body = '' }) {
  return timestamp + nonce + method + path + body;
}

module.exports = { buildCanonicalRequest };
