const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

const PRICE_PER_LITER = 1.85;

// ── Order fuel (charged against org wallet) ────────────────────────
// VULN: no validation that quantityLiters is positive. A negative
// quantity produces a negative cost, which is then SUBTRACTED from
// the wallet balance — i.e. it ADDS credit instead of charging for
// fuel. This exact class of bug (negative quantity/amount flipping a
// debit into a credit) has shown up repeatedly in real bug bounty
// reports against e-commerce and billing APIs.
router.post('/', requireAuth, (req, res) => {
  const { quantityLiters } = req.body || {};
  if (quantityLiters === undefined) return res.status(400).json({ error: 'quantityLiters required' });

  const cost = quantityLiters * PRICE_PER_LITER;
  const org = db.prepare('SELECT walletBalance FROM orgs WHERE id = ?').get(req.user.orgId);
  const newBalance = org.walletBalance - cost;

  db.prepare('INSERT INTO fuel_orders (orgId, quantityLiters, costEstimate) VALUES (?,?,?)')
    .run(req.user.orgId, quantityLiters, cost);
  db.prepare('UPDATE orgs SET walletBalance = ? WHERE id = ?').run(newBalance, req.user.orgId);

  res.status(201).json({ message: 'Fuel order placed', cost, newBalance });
});

module.exports = router;
