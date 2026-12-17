// Public API protected by ECDSA P-256 request signing and rate limiting.
const express = require('express');
const cors = require('cors');
const { port, allowedOrigins } = require('./src/config');
const apiRoutes = require('./src/routes');

const app = express();

app.use(
  cors({
    origin: allowedOrigins,
    allowedHeaders: ['Content-Type', 'X-Key-Id', 'X-Timestamp', 'X-Nonce', 'X-Signature'],
    exposedHeaders: ['RateLimit', 'RateLimit-Policy', 'Retry-After'],
  })
);

app.use(
  express.json({
    limit: '2kb',
    // The signature covers the body exactly as sent, so keep the raw text.
    verify: (req, _res, buffer) => {
      req.rawBody = buffer.toString('utf8');
    },
  })
);

app.use('/api', apiRoutes);

// Answer malformed or oversized bodies with JSON instead of Express's HTML error page.
app.use((error, _req, res, _next) => {
  const status = error.status || 500;
  const message = status === 500 ? 'Internal error' : error.message;
  res.status(status).json({ error: 'BAD_REQUEST', message });
});

app.listen(port, () => {
  console.log(`API listening on http://localhost:${port}`);
});
