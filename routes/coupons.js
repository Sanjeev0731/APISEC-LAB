const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ── Apply a coupon ──────────────────────────────────────────────────
// VULN: business logic abuse. `maxUses` exists on the coupon record
// and is loaded but NEVER CHECKED before recording a redemption — the
// intended one-per-org limit on PARTNER25 (25% off) is not enforced.
// The same org can apply the same coupon repeatedly, stacking
// discount credit into the wallet balance indefinitely.
router.post('/apply', requireAuth, (req, res) => {
  const { code } = req.body || {};
  const coupon = db.prepare('SELECT * FROM coupons WHERE code = ?').get(code);
  if (!coupon) return res.status(404).json({ error: 'Invalid coupon' });

  // maxUses is loaded onto `coupon` but this handler never queries
  // coupon_redemptions to check how many times this org already used it.
  const org = db.prepare('SELECT * FROM orgs WHERE id = ?').get(req.user.orgId);
  const bonus = (org.walletBalance * coupon.discountPct) / 100;
  const newBalance = org.walletBalance + bonus;

  db.prepare('UPDATE orgs SET walletBalance = ? WHERE id = ?').run(newBalance, req.user.orgId);
  db.prepare('INSERT INTO coupon_redemptions (orgId, code) VALUES (?, ?)').run(req.user.orgId, code);

  res.json({ message: `Coupon applied, +${bonus.toFixed(2)} credit`, newBalance });
});

module.exports = router;
