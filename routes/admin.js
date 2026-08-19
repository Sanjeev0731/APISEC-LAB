const express = require('express');
const db = require('../db');
const { verifyPassword } = require('../utils/crypto');

const router = express.Router();

function requireAdminSession(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.redirect('/admin/login');
  }
  next();
}

router.get('/login', (req, res) => {
  res.render('login', { error: null });
});

router.post('/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(password, user.passwordHash) ||
      !['org_admin', 'super_admin'].includes(user.role)) {
    return res.render('login', { error: 'Invalid credentials or insufficient privileges' });
  }
  // VULN: session cookie set with no CSRF token issued anywhere in
  // this app. Every state-changing action below trusts the session
  // cookie alone — classic CSRF surface.
  req.session.userId = user.id;
  req.session.orgId = user.orgId;
  req.session.role = user.role;
  res.redirect('/admin/dashboard');
});

router.get('/logout', requireAdminSession, (req, res) => {
  req.session = null;
  res.redirect('/admin/login');
});

router.get('/dashboard', requireAdminSession, (req, res) => {
  const org = db.prepare('SELECT * FROM orgs WHERE id = ?').get(req.session.orgId);
  const userCount = db.prepare('SELECT COUNT(*) c FROM users WHERE orgId = ?').get(req.session.orgId).c;
  const tripCount = db.prepare('SELECT COUNT(*) c FROM trips WHERE orgId = ?').get(req.session.orgId).c;
  res.render('dashboard', { org, userCount, tripCount, session: req.session });
});

router.get('/users', requireAdminSession, (req, res) => {
  const users = db.prepare('SELECT * FROM users WHERE orgId = ?').all(req.session.orgId);
  res.render('users', { users, session: req.session });
});

// ── Promote a user to org_admin ────────────────────────────────────
// VULN: CSRF. This is a state-changing GET request — reachable by
// simply loading an <img src="..."> or a naked link from anywhere on
// the web while an admin is logged in. No CSRF token, no
// confirmation step, no method restriction (should be POST at minimum).
router.get('/users/:id/promote', requireAdminSession, (req, res) => {
  db.prepare('UPDATE users SET role = ? WHERE id = ? AND orgId = ?')
    .run('org_admin', req.params.id, req.session.orgId);
  res.redirect('/admin/users');
});

// ── Delete a user ───────────────────────────────────────────────────
// VULN: also CSRF-able. This one IS a POST, but there's still no
// token check — a hidden auto-submitting form on an attacker page
// will fire it just fine using the admin's ambient session cookie.
router.post('/users/:id/delete', requireAdminSession, (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ? AND orgId = ?').run(req.params.id, req.session.orgId);
  res.redirect('/admin/users');
});

router.get('/tickets', requireAdminSession, (req, res) => {
  const tickets = db.prepare('SELECT * FROM tickets WHERE orgId = ? ORDER BY id DESC').all(req.session.orgId);
  res.render('tickets', { tickets, session: req.session });
});

// ── Debug info ──────────────────────────────────────────────────────
// VULN: security misconfiguration. Meant as a "temporary" ops
// diagnostics page and never removed. Leaks process.env (including
// the legacy JWT secret if it were ever set via env), Node version,
// and internal file paths. Gated only by a valid admin session — no
// separate stronger check, no IP allowlist, nothing that would stop
// a compromised low-privilege admin (or a session cookie stolen via
// the stored XSS elsewhere in this panel) from reading it.
router.get('/debug', requireAdminSession, (req, res) => {
  res.json({
    env: process.env,
    nodeVersion: process.version,
    cwd: process.cwd(),
    platform: process.platform,
  });
});

module.exports = router;
