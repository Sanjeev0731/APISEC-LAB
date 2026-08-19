const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ── Advanced trip search ───────────────────────────────────────────
// VULN: ReDoS (Regular Expression Denial of Service). The `pattern`
// query param is compiled directly into a RegExp and run against
// every trip's locations. A catastrophic-backtracking pattern like
// (a+)+$ against a crafted long input can pin a CPU core for a very
// long time — and since Node is single-threaded for JS execution,
// one malicious request can stall the entire server for every user.
router.get('/trips', requireAuth, (req, res) => {
  const { pattern } = req.query;
  if (!pattern) return res.status(400).json({ error: 'pattern required' });

  let regex;
  try {
    regex = new RegExp(pattern, 'i'); // no length cap, no timeout, no safe-regex check
  } catch (e) {
    return res.status(400).json({ error: 'Invalid pattern' });
  }

  const trips = db.prepare('SELECT * FROM trips WHERE orgId = ?').all(req.user.orgId);
  const matches = trips.filter(t =>
    regex.test(t.startLoc || '') || regex.test(t.endLoc || '')
  );
  res.json({ matches });
});

// ── Server-rendered "did you mean" search page (reflected XSS) ────
// This is a plain server-rendered HTML fragment (not JSON), reflecting
// the query straight back unescaped. Frontend/server-rendering bug,
// distinct from the JSON-API vulns above — the kind of thing that
// only shows up if you actually browse the site rather than just hit
// the API.
router.get('/page', (req, res) => {
  const q = req.query.q || '';
  res.send(`
    <!DOCTYPE html>
    <html><head><title>Search — FleetPilot</title></head>
    <body>
      <h2>Search results for: ${q}</h2>
      <p>No results found. Did you mean something else?</p>
      <a href="/">Back to dashboard</a>
    </body></html>
  `);
});

module.exports = router;
