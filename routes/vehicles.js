const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/', requireAuth, (req, res) => {
  const vehicles = db.prepare('SELECT * FROM vehicles WHERE orgId = ?').all(req.user.orgId);
  res.json({ vehicles });
});

module.exports = router;
