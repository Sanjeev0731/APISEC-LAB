const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/', requireAuth, (req, res) => {
  const org = db.prepare('SELECT walletBalance FROM orgs WHERE id = ?').get(req.user.orgId);
  res.json({ walletBalance: org.walletBalance });
});

// ── Redeem credits ──────────────────────────────────────────────────
// VULN: classic TOCTOU race condition. Balance is read, checked in
// application code, and only THEN written back — as two separate
// statements with an await/async gap between them (simulated here via
// setTimeout to represent a real "process redemption" step like
// calling a payment processor). Concurrent requests can all pass the
// balance check before any of them writes the deduction, allowing a
// redemption total far exceeding the actual balance. A single UPDATE
// with a `WHERE walletBalance >= ?` guard would fix this atomically —
// that's not what's happening here.
router.post('/redeem', requireAuth, (req, res) => {
  const { amount } = req.body || {};
  if (!amount || amount <= 0) return res.status(400).json({ error: 'amount must be positive' });

  const org = db.prepare('SELECT walletBalance FROM orgs WHERE id = ?').get(req.user.orgId);
  if (org.walletBalance < amount) {
    return res.status(400).json({ error: 'Insufficient balance' });
  }

  // Simulated processing delay — this is the race window.
  setTimeout(() => {
    const current = db.prepare('SELECT walletBalance FROM orgs WHERE id = ?').get(req.user.orgId);
    db.prepare('UPDATE orgs SET walletBalance = ? WHERE id = ?')
      .run(current.walletBalance - amount, req.user.orgId);
    res.json({ message: 'Redeemed', newBalance: current.walletBalance - amount });
  }, 150);
});

module.exports = router;
