const MINUTE_MS = 60_000;

module.exports = {
  port: 3002,
  allowedOrigins: ['http://localhost:5502', 'http://127.0.0.1:5502'],

  // A request is accepted only if its timestamp is within this many seconds of server time.
  timestampToleranceSeconds: 60,

  rateLimits: {
    registrationsPerIp: { windowMs: 10 * MINUTE_MS, limit: 5 },
    dataRequestsPerIp: { windowMs: MINUTE_MS, limit: 30 },
    dataRequestsPerKey: { windowMs: MINUTE_MS, limit: 10 },
  },
};
