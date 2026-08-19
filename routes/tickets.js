const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.post('/', requireAuth, (req, res) => {
  const { subject, message } = req.body || {};
  if (!subject || !message) return res.status(400).json({ error: 'subject and message required' });
  const info = db.prepare('INSERT INTO tickets (orgId, userId, subject, message) VALUES (?,?,?,?)')
    .run(req.user.orgId, req.user.id, subject, message);
  res.status(201).json({ id: info.lastInsertRowid, message: 'Ticket submitted' });
});

router.get('/', requireAuth, (req, res) => {
  const tickets = db.prepare('SELECT * FROM tickets WHERE orgId = ? AND userId = ?')
    .all(req.user.orgId, req.user.id);
  res.json({ tickets });
});

module.exports = router;
