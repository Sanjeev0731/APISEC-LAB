const express = require('express');
const crypto = require('crypto');
const db = require('../db');
const { hashPassword, verifyPassword } = require('../utils/crypto');
const { signV2, signV1, publicKey } = require('../utils/jwt');

const router = express.Router();

// ── Register ────────────────────────────────────────────────────────
// VULN: mass assignment. The handler spreads req.body directly into
// the insert, so a client can supply `role` and/or `orgId` fields that
// were never meant to be user-settable. Standard registration only
// sends email/password/fullName — but the field is there if you know
// to send it.
router.post('/register', (req, res) => {
  const { email, password, fullName, role, orgId } = req.body;
  if (!email || !password || !fullName) {
    return res.status(400).json({ error: 'email, password, fullName required' });
  }
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) return res.status(409).json({ error: 'Email already registered' });

  const finalOrgId = orgId || 1; // defaults to org 1 if not supplied — but nothing stops you supplying someone else's orgId
  const finalRole = role || 'driver'; // defaults sanely — but nothing validates it server-side against an allowlist

  const info = db.prepare(`
    INSERT INTO users (orgId, email, passwordHash, role, fullName)
    VALUES (?, ?, ?, ?, ?)
  `).run(finalOrgId, email, hashPassword(password), finalRole, fullName);

  const token = signV2({ sub: info.lastInsertRowid, email, role: finalRole, orgId: finalOrgId });
  res.status(201).json({ token, user: { id: info.lastInsertRowid, email, role: finalRole, orgId: finalOrgId } });
});

// ── Login (v2) ──────────────────────────────────────────────────────
// VULN: no rate limiting / lockout on failed attempts anywhere in this
// route or in front of it — brute-forceable.
router.post('/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = signV2({ sub: user.id, email: user.email, role: user.role, orgId: user.orgId });
  res.json({ token, user: { id: user.id, email: user.email, role: user.role, orgId: user.orgId } });
});

// ── Legacy v1 login — still live, still issuing weak-secret tokens ──
router.post('/v1/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = signV1({ sub: user.id, email: user.email, role: user.role, orgId: user.orgId });
  res.json({ token });
});

// ── Logout ──────────────────────────────────────────────────────────
// VULN: purely cosmetic. JWTs are stateless with no server-side
// revocation list, so this does not actually invalidate the token —
// it just tells the client to forget it. A captured token keeps working.
router.post('/logout', (req, res) => {
  res.json({ message: 'Logged out' });
});

// ── Password reset request ─────────────────────────────────────────
// VULN: token generated with Math.random() (not crypto-random), and
// old unused tokens are never invalidated when a new one is requested
// — multiple valid tokens can exist for one account simultaneously.
router.post('/reset-request', (req, res) => {
  const { email } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  // Same response either way (good — no user enumeration here), but:
  if (user) {
    const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
    db.prepare('INSERT INTO reset_tokens (token, userId) VALUES (?, ?)').run(token, user.id);
    // In a real deployment this would be emailed. For the lab, it's
    // returned directly so you don't need an SMTP server to test the flow.
    return res.json({ message: 'If that email exists, a reset link was sent.', debugToken: token });
  }
  res.json({ message: 'If that email exists, a reset link was sent.' });
});

router.post('/reset-confirm', (req, res) => {
  const { token, newPassword } = req.body || {};
  const row = db.prepare('SELECT * FROM reset_tokens WHERE token = ?').get(token);
  if (!row) return res.status(400).json({ error: 'Invalid token' });
  // VULN: token is not marked used, and not checked for expiry at all.
  // It can be replayed to reset the password again later.
  db.prepare('UPDATE users SET passwordHash = ? WHERE id = ?').run(hashPassword(newPassword), row.userId);
  res.json({ message: 'Password updated' });
});

// ── Public key for "webhook signature verification" ───────────────
// Real APIs do publish signing/verification keys like this. The issue
// isn't publishing it — it's that the server's own verify() call
// (utils/jwt.js verifyV2) doesn't pin `algorithms: ['RS256']`, so this
// same key can be reused as an HMAC secret against that endpoint.
router.get('/.well-known/jwt-public-key', (req, res) => {
  res.type('text/plain').send(publicKey);
});

module.exports = router;
