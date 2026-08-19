const express = require('express');
const fetch = require('node-fetch');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ── Webhook connectivity test ──────────────────────────────────────
// VULN: classic SSRF. The server fetches whatever URL the client
// supplies, server-side, with no allowlist and no block on private/
// internal address ranges. The server itself can reach the "internal"
// service on 127.0.0.1 (see internal/internal-service.js) even though
// that service is not exposed to the internet — so this endpoint is a
// pivot point to reach it.
router.post('/webhook-test', requireAuth, async (req, res) => {
  const { url } = req.body || {};
  if (!url) return res.status(400).json({ error: 'url required' });
  try {
    const r = await fetch(url, { timeout: 4000 });
    const text = await r.text();
    res.json({ status: r.status, bodyPreview: text.slice(0, 1000) });
  } catch (e) {
    res.status(502).json({ error: 'Webhook unreachable', detail: e.message });
  }
});

// ── Partner telematics sync ────────────────────────────────────────
// Simulates ingesting data from a "trusted" 3rd-party telematics
// provider. VULN (unsafe consumption of APIs): the response is
// trusted blindly — fields are written straight into the DB with no
// validation or sanitization, including a free-text "driverNote"
// field. That note later gets rendered UNESCAPED in the admin ticket
// view (see views + admin routes), so a malicious/compromised partner
// response becomes stored XSS against whoever reviews it in the admin
// panel. In the lab, POST here with your own "partner payload" to
// simulate a compromised or malicious upstream partner.
router.post('/partner-sync', requireAuth, (req, res) => {
  const { driverNote, subject } = req.body || {};
  db.prepare('INSERT INTO tickets (orgId, userId, subject, message) VALUES (?,?,?,?)')
    .run(req.user.orgId, req.user.id, subject || 'Partner sync note', driverNote || '');
  res.json({ message: 'Partner data ingested', note: 'This will appear in the admin support queue.' });
});

module.exports = router;
