const { rateLimit } = require('express-rate-limit');
const { rateLimits } = require('./config');

// In memory, per server process. Over the limit: HTTP 429 with Retry-After and RateLimit headers.
function createRateLimiter({ windowMs, limit }, message, keyGenerator) {
  return rateLimit({
    windowMs,
    limit,
    keyGenerator, // undefined means "by client IP"
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'RATE_LIMITED', message },
  });
}

const limitRegistrationsPerIp = createRateLimiter(
  rateLimits.registrationsPerIp,
  'Too many key registrations from this IP. Try again later.'
);

// Runs before signature checks, so floods of bad requests never reach ECDSA verification.
const limitDataRequestsPerIp = createRateLimiter(
  rateLimits.dataRequestsPerIp,
  'Too many requests from this IP.'
);

// Runs after signature checks, so the key ID is proven and cannot be spoofed.
const limitDataRequestsPerKey = createRateLimiter(
  rateLimits.dataRequestsPerKey,
  'Too many requests for this client key.',
  (req) => `key:${req.verifiedKeyId}`
);

module.exports = { limitRegistrationsPerIp, limitDataRequestsPerIp, limitDataRequestsPerKey };
