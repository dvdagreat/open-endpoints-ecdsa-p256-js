# Public API protection POC: ECDSA P-256 request signing + rate limiting

An Express API and a small HTML/JS page that protect a public (unauthenticated) endpoint.
There are two self-contained versions. They differ only in how the browser keeps its key:

| Project | Browser key | API | Frontend |
|---|---|---|---|
| `v1-persistent-key/` | Generated once, stored in IndexedDB, survives reloads | http://localhost:3001 | http://localhost:5501 |
| `v2-ephemeral-key/` | New key pair on every page load, memory only | http://localhost:3002 | http://localhost:5502 |

## Run

In each project folder (two terminals per project):

```
npm install
npm start          # API server
npm run client     # static server for public/
```

## Code layout (same in both projects)

```
server.js                    wires up Express: CORS, JSON body, /api routes, errors
src/
  config.js                  ports, allowed origins, timestamp tolerance, rate limits
  routes.js                  POST /api/register, GET /api/data
  requireSignedRequest.js    the "common authorizer": headers, timestamp, signature, nonce
  canonicalRequest.js        the exact string that gets signed
  keyRegistry.js             registered public keys (in memory)
  nonceStore.js              used nonces, forgotten after they expire
  rateLimiters.js            per-IP and per-key limits
public/
  index.html                 demo page
  js/main.js                 demo buttons
  js/signedApi.js            signs and sends requests
  js/identity.js             which key the browser uses   <- the only real v1/v2 difference
  js/savedIdentity.js        IndexedDB storage (v1 only)
  js/registerKey.js          creates a key pair and registers it
  js/canonicalRequest.js     same string as the server's
  js/config.js, base64.js, log.js
```

Open the frontend URL. Use `localhost`, not a LAN IP: Web Crypto needs a secure context, and `localhost` counts as one.

The page has buttons to demo each protection: a normal call, a 15-request burst (hits the rate limit), a replay of the last request, a request edited after signing, and resetting the key.

## Protocol

1. **Register**: the browser generates a P-256 key pair with Web Crypto. The private key is non-extractable. The browser sends `POST /api/register` with body `{ "publicKey": "<base64 SPKI>" }` and gets back `{ "keyId": "<uuid>" }`. The server accepts only EC P-256 keys.
2. **Sign each request**. The canonical data is a literal concatenation, with no separators and no query string:
   ```
   timestamp + nonce + METHOD + path + body
   e.g. 1786423200 + 3b1c…-uuid + GET + /api/data + ""
   ```
   The client signs it with ECDSA P-256 / SHA-256 and sends these headers:
   ```
   X-Key-Id: <keyId>
   X-Timestamp: <unix seconds>
   X-Nonce: <uuid v4>
   X-Signature: <base64 raw r||s, 64 bytes>
   ```
3. **Server checks (common authorizer middleware)**, in order:
   - all headers are present
   - the timestamp is within ±60 s of server time
   - the nonce is a UUID
   - the key ID is known
   - the signature verifies over the rebuilt canonical string
   - the nonce has not been seen before (nonces are remembered for 120 s)

   Any failure returns `401` with an `error` code: `MISSING_HEADERS`, `TIMESTAMP_OUT_OF_WINDOW`, `UNKNOWN_KEY`, `INVALID_SIGNATURE`, `REPLAYED_REQUEST`, and so on. If a client gets `UNKNOWN_KEY` (for example after a server restart), it registers a new key and retries once.

## Rate limits (express-rate-limit, in memory, HTTP 429 + `Retry-After` / `RateLimit` headers)

| Route | Limit | Keyed by | When it runs |
|---|---|---|---|
| `POST /api/register` | 5 per 10 min | IP | before the handler ("strict", like `/signup`) |
| `GET /api/data` | 30 per min | IP | **before** signature verification |
| `GET /api/data` | 10 per min | key ID | **after** signature verification |

The PDF's flow puts the authorizer before rate limiting. The IP limit here runs first on purpose, so a flood of junk requests is capped before the server spends CPU on ECDSA verification. The per-key limit runs after verification, so a client can't dodge it by spoofing someone else's `X-Key-Id`.

In v2, every page reload registers a new key, so reloading more than 5 times in 10 minutes from one IP returns 429 until the window passes.

## Security notes

Already applied in the POC:
- The private key is non-extractable and never hardcoded or sent anywhere.
- Each client has its own key pair.
- The signature format is strict: exactly 64 bytes, IEEE P1363, over the raw body bytes.
- Nonces are recorded only after the signature verifies, so junk requests can't fill the nonce store.
- Registration rejects anything that isn't a P-256 key.
- Request bodies are capped at 2 KB.
- CORS allows only the frontend's origin.
- Errors are returned as JSON.

Limits of the approach, and what to consider before production:
1. **Signing does not prove the request came from your frontend.** "Non-extractable" stops the key from being exported, but the user can still *use* it: from DevTools they can call `crypto.subtle.sign` with the page's key and sign any request. Since registration is open, a script can also create its own keys. Signing gives integrity, replay protection and a stable client identity for rate limiting. It is not authentication. The real cap on abuse is the rate limiting, especially per IP and on registration. To raise the cost further, consider a challenge on registration, such as a CAPTCHA/Turnstile or proof-of-work, and on mobile, platform attestation (Play Integrity, App Attest).
2. **The canonical string is ambiguous without separators.** For example, path `/api/data` + body `x` produces the same string as path `/api/datax` + an empty body. Joining fields with `\n` removes this.
3. **The query string is not signed.** If an endpoint takes query parameters, they can be changed without breaking the signature. Include the sorted query string in the canonical data for such endpoints.
4. **State is in memory.** Keys, nonces and rate-limit counters are lost on restart and aren't shared across instances. On Lambda / API Gateway, keep them in DynamoDB (with TTL) or Redis. Add API Gateway throttling or WAF rate-based rules in front, so blocked traffic never invokes Lambda.
5. **Keys never expire, and the key store grows without bound.** Add a TTL per key ID, for example 24 h for v1 and a session length for v2, and evict old keys.
6. **Behind a proxy or API Gateway**, set Express `trust proxy` correctly so `req.ip` is the real client IP. Otherwise every client shares one IP bucket.
7. **Clock skew.** A client whose clock is off by more than 60 s is always rejected. The server could return its time (for example in the 401 response) so the client can correct for the offset.
8. **Use HTTPS only** in production, and keep the CORS allowlist strict.
