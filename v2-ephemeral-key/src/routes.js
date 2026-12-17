const express = require('express');
const { registerPublicKey } = require('./keyRegistry');
const { requireSignedRequest } = require('./requireSignedRequest');
const {
  limitRegistrationsPerIp,
  limitDataRequestsPerIp,
  limitDataRequestsPerKey,
} = require('./rateLimiters');

const router = express.Router();

router.post('/register', limitRegistrationsPerIp, registerKey);
router.get('/data', limitDataRequestsPerIp, requireSignedRequest, limitDataRequestsPerKey, sendData);

/** Body: { publicKey: base64 SPKI ECDSA P-256 key }. Responds with { keyId }. */
function registerKey(req, res) {
  const keyId = registerPublicKey(req.body?.publicKey);
  if (!keyId) {
    return res.status(400).json({
      error: 'INVALID_PUBLIC_KEY',
      message: 'publicKey must be a base64 SPKI ECDSA P-256 public key.',
    });
  }
  res.status(201).json({ keyId });
}

function sendData(_req, res) {
  res.json({
    message: 'Hello from the protected public API',
    items: [
      { id: 1, name: 'Alpha' },
      { id: 2, name: 'Beta' },
      { id: 3, name: 'Gamma' },
    ],
    servedAt: new Date().toISOString(),
  });
}

module.exports = router;
