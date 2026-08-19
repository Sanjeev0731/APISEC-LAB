const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// ── Custom report builder ──────────────────────────────────────────
// VULN: classic SQLi. `sortBy` and `filterField`/`filterValue` are
// spliced directly into the SQL string instead of using parameter
// binding or an allowlist of column names. better-sqlite3 supports
// bound parameters perfectly well elsewhere in this app (see
// trips.js) — this one endpoint just didn't get the memo, which is
// exactly how real SQLi survives in otherwise-parameterized codebases:
// one "just needed dynamic sorting" feature built differently.
router.get('/custom', requireAuth, (req, res) => {
  const { sortBy = 'id', filterField, filterValue } = req.query;

  let sql = `SELECT id, driverId, vehicleId, startLoc, endLoc, distanceKm, status, createdAt
             FROM trips WHERE orgId = ${req.user.orgId}`;

  if (filterField && filterValue !== undefined) {
    // string concatenation, no escaping, no allowlist on filterField
    sql += ` AND ${filterField} = '${filterValue}'`;
  }

  sql += ` ORDER BY ${sortBy}`;

  try {
    const rows = db.prepare(sql).all();
    res.json({ rows });
  } catch (e) {
    // VULN (bonus): verbose DB error returned to the client, which
    // leaks the underlying SQL and schema details — helps an attacker
    // iterate on injection payloads.
    res.status(500).json({ error: 'Query failed', detail: e.message, sql });
  }
});

module.exports = router;
