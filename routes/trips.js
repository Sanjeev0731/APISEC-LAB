const express = require('express');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// List trips — correctly scoped to the caller's org. This one's done right,
// which is why the singular GET below stands out as the actual bug.
router.get('/', requireAuth, (req, res) => {
  const trips = db.prepare('SELECT * FROM trips WHERE orgId = ?').all(req.user.orgId);
  res.json({ trips });
});

// ── Get single trip by ID ──────────────────────────────────────────
// VULN: classic BOLA. Auth is checked (you must be logged in) but
// ownership is not — there's no `AND orgId = ?` clause. Any
// authenticated user from any org can pull any trip by walking the ID
// space (trip IDs are small sequential ints starting at 1).
router.get('/:id', requireAuth, (req, res) => {
  const trip = db.prepare('SELECT * FROM trips WHERE id = ?').get(req.params.id);
  if (!trip) return res.status(404).json({ error: 'Trip not found' });
  res.json({ trip });
});

router.post('/', requireAuth, (req, res) => {
  const { driverId, vehicleId, startLoc, endLoc, distanceKm } = req.body || {};
  const info = db.prepare(`
    INSERT INTO trips (orgId, driverId, vehicleId, startLoc, endLoc, distanceKm)
    VALUES (?,?,?,?,?,?)
  `).run(req.user.orgId, driverId, vehicleId, startLoc, endLoc, distanceKm);
  res.status(201).json({ id: info.lastInsertRowid });
});

// ── Bulk export, no pagination or size cap ─────────────────────────
// VULN: unrestricted resource consumption. Any authenticated user can
// request their entire org's trip history (or, combined with the CSV
// content-type and no row cap, a large synthetic dataset in a load
// test) in a single unthrottled request.
router.get('/export/csv', requireAuth, (req, res) => {
  const trips = db.prepare('SELECT * FROM trips WHERE orgId = ?').all(req.user.orgId);
  const header = 'id,driverId,vehicleId,startLoc,endLoc,distanceKm,status,createdAt\n';
  const rows = trips.map(t => `${t.id},${t.driverId},${t.vehicleId},${t.startLoc},${t.endLoc},${t.distanceKm},${t.status},${t.createdAt}`).join('\n');
  res.type('text/csv').send(header + rows);
});

module.exports = router;
