const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const cookieSession = require('cookie-session');
const path = require('path');
const fs = require('fs');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 4000;

// ── VULN: CORS misconfiguration ────────────────────────────────────
// Reflects whatever Origin the browser sends AND allows credentials.
// This combination lets any external website make authenticated
// (cookie-carrying) cross-origin requests against the admin session
// and read the JSON responses — defeats same-origin protections for
// the cookie-session-based /admin routes if a victim admin visits a
// malicious page while logged in.
app.use(cors({
  origin: (origin, cb) => cb(null, origin || '*'),
  credentials: true,
}));

app.use(bodyParser.json({ limit: '5mb' }));
app.use(bodyParser.urlencoded({ extended: true }));

// ── VULN: no helmet / security headers ─────────────────────────────
// No X-Frame-Options / frame-ancestors (clickjacking on /admin), no
// X-Content-Type-Options: nosniff (enables the SVG/MIME-sniffing
// upload XSS chain), no CSP at all.
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(cookieSession({
  name: 'fleetpilot.sid',
  keys: ['fleetpilot-session-key-2023'], // VULN: hardcoded, weak, checked into source
  maxAge: 24 * 60 * 60 * 1000,
}));

// Static file serving for uploads — VULN: no auth check whatsoever.
// Anyone who knows/guesses the orgId/userId/filename path gets the
// file, and no nosniff header is set (see above).
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Static frontend
app.use(express.static(path.join(__dirname, 'public')));

// ── Recon artifact: exposed backup file ────────────────────────────
// A "temporary" config backup someone forgot to remove, discoverable
// via directory brute-forcing (e.g. with your own api-fuzzer). Not
// linked from anywhere in the UI.
app.get('/backup/fleetpilot-config.bak.json', (req, res) => {
  res.json({
    _comment: 'auto-backup before 2024-01 migration, DELETE ME',
    legacyJwtSecret: process.env.LEGACY_JWT_SECRET || 'fleetpilot-dev-2023',
    smtpPassword: 'lab-fake-smtp-pw-not-real',
    superAdminSeedEmail: 'platform-support@fleetpilot.internal',
    note: 'super admin password was reset during onboarding, check 1Password vault "FleetPilot Ops"',
  });
});

// ── API routes ──────────────────────────────────────────────────────
app.use('/api/auth', require('./routes/auth'));
app.use('/api/users', require('./routes/users'));
app.use('/api/trips', require('./routes/trips'));
app.use('/api/invoices', require('./routes/invoices'));
app.use('/api/vehicles', require('./routes/vehicles'));
app.use('/api/documents', require('./routes/documents'));
app.use('/api/integrations', require('./routes/integrations'));
app.use('/api/reports', require('./routes/reports'));
app.use('/api/settings', require('./routes/settings'));
app.use('/api/wallet', require('./routes/wallet'));
app.use('/api/coupons', require('./routes/coupons'));
app.use('/api/fuel-orders', require('./routes/fuelOrders'));
app.use('/api/search', require('./routes/search'));
app.use('/api/tickets', require('./routes/tickets'));

// ── Shadow / improper inventory management ─────────────────────────
// A deprecated v1 users endpoint, still live, that never got the org-
// scoping fix applied to the current /api/users routes — returns
// EVERY user across EVERY org, no auth check at all. It's not linked
// from the frontend or the current openapi.json; only discoverable by
// noticing the /api/auth/v1/login route exists and guessing siblings,
// or by finding it referenced in a code comment / JS bundle.
app.get('/api/v1/users/all', (req, res) => {
  const users = db.prepare('SELECT * FROM users').all();
  res.json({ users });
});

// ── Exposed OpenAPI spec (recon artifact + partial inventory leak) ─
app.get('/api-docs', (req, res) => {
  res.sendFile(path.join(__dirname, 'openapi.json'));
});

// ── Unauthenticated debug endpoint ─────────────────────────────────
// VULN: security misconfiguration. No auth guard at all (unlike the
// session-gated /admin/debug) — meant to be dev-only, shipped anyway.
app.get('/api/debug/env', (req, res) => {
  if (process.env.NODE_ENV === 'production') {
    return res.status(404).json({ error: 'Not found' });
  }
  res.json({ env: process.env, cwd: process.cwd() });
});

// ── Prototype-pollution impact demo ─────────────────────────────────
// A "feature flag" check written with a loose truthy check on a
// freshly created plain object. If /api/settings/ was used to pollute
// Object.prototype with e.g. {"__proto__":{"maintenanceBypass":true}},
// this endpoint — which has NOTHING to do with settings — starts
// behaving differently, demonstrating how far prototype pollution
// impact can travel from the endpoint that caused it.
app.get('/api/system/status', (req, res) => {
  const flags = {}; // intentionally empty plain object
  if (flags.maintenanceBypass) {
    return res.json({ status: 'ok', maintenanceMode: false, note: 'bypass flag detected — polluted prototype' });
  }
  res.json({ status: 'ok', maintenanceMode: false });
});

// ── Admin panel (legacy, cookie-session) ───────────────────────────
app.use('/admin', require('./routes/admin'));

// ── Open redirect ───────────────────────────────────────────────────
// VULN: `redirect` query param is used unvalidated. Useful for
// phishing chains (send a victim a legitimate fleetpilot.example link
// that bounces them to an attacker-controlled page) and can be
// combined with the CSRF/XSS findings above for more convincing
// social-engineering delivery.
app.get('/auth/login', (req, res) => {
  const dest = req.query.redirect;
  if (dest) return res.redirect(dest);
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// ── Verbose error handler ───────────────────────────────────────────
// VULN: stack traces returned to the client on unhandled errors.
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(PORT, () => {
  console.log(`FleetPilot running on http://localhost:${PORT}`);
  console.log(`Admin panel:  http://localhost:${PORT}/admin/login`);
  console.log(`API docs:     http://localhost:${PORT}/api-docs`);
  console.log(`Run the internal service separately: npm run internal`);
});
