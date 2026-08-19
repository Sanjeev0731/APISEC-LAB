const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// The frontend only ever reaches invoices via /api/trips/:id/invoice
// (nested route below), so the flat /api/invoices/:id resource is
// never linked from any UI page. It still works if you find it —
// nothing about it is actually protected by obscurity, the auth check
// just has the same missing-ownership bug as trips.
router.get('/:id', requireAuth, (req, res) => {
  const invoice = db.prepare('SELECT * FROM invoices WHERE id = ?').get(req.params.id);
  if (!invoice) return res.status(404).json({ error: 'Invoice not found' });
  res.json({ invoice });
});

router.get('/trip/:tripId', requireAuth, (req, res) => {
  const invoice = db.prepare('SELECT * FROM invoices WHERE tripId = ? AND orgId = ?')
    .get(req.params.tripId, req.user.orgId);
  if (!invoice) return res.status(404).json({ error: 'No invoice for this trip' });
  res.json({ invoice });
});

module.exports = router;
