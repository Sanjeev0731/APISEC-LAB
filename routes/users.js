const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ── Current user profile ───────────────────────────────────────────
// VULN: excessive data exposure. The frontend only displays fullName,
// email, and role — but the API returns the entire row, including
// passwordHash, internalNotes, and isInternalTestAccount. A client
// that just reads the raw JSON response gets far more than the UI shows.
router.get('/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// ── Update own profile ─────────────────────────────────────────────
// VULN (mass assignment, again): whitelist is attempted here via
// destructuring, but `role` sneaks through because the destructured
// fields are merged back with the DB row before the update, and the
// update statement uses whichever `role` ends up on the merged object.
router.patch('/me', requireAuth, (req, res) => {
  const allowedFields = ['fullName', 'bio'];
  const updates = { ...req.user };
  for (const key of Object.keys(req.body)) {
    updates[key] = req.body[key]; // <-- no filtering against allowedFields actually happens
  }
  db.prepare(`UPDATE users SET fullName = ?, bio = ?, role = ? WHERE id = ?`)
    .run(updates.fullName, updates.bio, updates.role, req.user.id);
  res.json({ message: 'Profile updated' });
});

// ── Admin: change a user's role ────────────────────────────────────
// VULN: BFLA. This is clearly an admin action (changing someone
// else's role) but only requireAuth is applied — there is no
// requireRole('org_admin','super_admin') guard. Any authenticated
// user, including a driver, can PATCH any user's role, including
// their own, to org_admin or even super_admin.
router.patch('/:id/role', requireAuth, (req, res) => {
  const { role } = req.body || {};
  const targetId = req.params.id;
  if (!role) return res.status(400).json({ error: 'role required' });
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(targetId);
  if (!target) return res.status(404).json({ error: 'User not found' });
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, targetId);
  res.json({ message: `Role updated to ${role}` });
});

// ── Public driver profile ──────────────────────────────────────────
// Meant to show a driver's name/bio on a "trip confirmation" page a
// customer might see. VULN: still returns driverLicenseNumber and
// internalNotes — a field that's genuinely PII and should never be
// public. No auth required on this route at all (by design — it's a
// public page), which makes the over-exposure worse.
router.get('/:id/public', (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  res.json({
    id: user.id,
    fullName: user.fullName,
    bio: user.bio,
    role: user.role,
    driverLicenseNumber: user.driverLicenseNumber,
    internalNotes: user.internalNotes,
  });
});

module.exports = router;
