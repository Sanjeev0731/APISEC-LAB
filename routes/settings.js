const express = require('express');
const db = require('../db');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

// A hand-rolled deep merge — written because "we don't want to pull
// in a whole library for this." This exact pattern (recursive merge
// with no key filtering) is one of the most common real-world sources
// of prototype pollution in Node.js apps, including in some popular
// npm packages that shipped this same bug for years.
function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) {
      if (!target[key] || typeof target[key] !== 'object') target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
// VULN: no check for `__proto__`, `constructor`, or `prototype` as
// keys. A request body like {"__proto__":{"isAdmin":true}} will walk
// up into Object.prototype and pollute it for the entire running
// process — every plain object in the app will suddenly appear to
// have `isAdmin: true`, which can flip logic elsewhere in the app
// that does loose truthy checks like `if (obj.isAdmin)`.

router.patch('/', requireAuth, requireRole('org_admin', 'super_admin'), (req, res) => {
  const org = db.prepare('SELECT * FROM orgs WHERE id = ?').get(req.user.orgId);
  const currentSettings = JSON.parse(org.settings || '{}');
  const merged = deepMerge(currentSettings, req.body || {});
  db.prepare('UPDATE orgs SET settings = ? WHERE id = ?').run(JSON.stringify(merged), req.user.orgId);
  res.json({ message: 'Settings updated', settings: merged });
});

router.get('/', requireAuth, (req, res) => {
  const org = db.prepare('SELECT * FROM orgs WHERE id = ?').get(req.user.orgId);
  res.json({ settings: JSON.parse(org.settings || '{}') });
});

module.exports = router;
module.exports.deepMerge = deepMerge;
