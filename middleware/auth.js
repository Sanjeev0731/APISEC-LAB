const { verifyV2, verifyV1 } = require('../utils/jwt');
const db = require('../db');

// Accepts a v2 (RS256) or v1 (legacy HS256) token in Authorization: Bearer <token>.
// Both are treated as equally valid — the app never fully retired v1
// after the v2 rollout, it just stopped issuing new v1 tokens.
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing bearer token' });

  let payload;
  try {
    payload = verifyV2(token);
  } catch (e) {
    try {
      payload = verifyV1(token);
    } catch (e2) {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
  if (!user) return res.status(401).json({ error: 'User no longer exists' });

  req.user = user;
  next();
}

// Role guard — deliberately NOT applied to every route that should have it.
// Where it IS applied, it works correctly. The vulnerability is routes
// that skip it, not a flaw in this function itself (mirrors how BFLA
// actually happens in real codebases: one forgotten middleware call).
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient role' });
    }
    next();
  };
}

module.exports = { requireAuth, requireRole };
