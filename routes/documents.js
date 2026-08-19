const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const db = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

const UPLOAD_ROOT = path.join(__dirname, '..', 'uploads');

// VULN: filename kept close to client-supplied original name (light
// sanitization only strips path separators, nothing else), and the
// storage path is predictable: uploads/<orgId>/<userId>/<filename>.
// Combined with the static file server having no auth check
// (see server.js), any authenticated OR unauthenticated user who can
// guess/enumerate orgId+userId can retrieve another user's documents.
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(UPLOAD_ROOT, String(req.user.orgId), String(req.user.id));
    fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const safeName = file.originalname.replace(/[/\\]/g, '_');
    cb(null, safeName);
  },
});

// VULN: file type is "validated" using only the client-supplied
// mimetype / file extension — never the actual file content (magic
// bytes). SVG is included here because whoever wrote this filter
// thought of it as "just another image format" — a very common
// real-world oversight. SVG files can embed <script> tags, and when
// served directly (not via <img>) with no `X-Content-Type-Options:
// nosniff` header (see server.js static config), browsers will
// execute it. This is a textbook stored-XSS-via-upload chain seen
// repeatedly in bug bounty reports.
const upload = multer({
  storage,
  fileFilter: (req, file, cb) => {
    const okExt = ['.jpg', '.jpeg', '.png', '.pdf', '.svg'];
    const ext = path.extname(file.originalname).toLowerCase();
    if (!okExt.includes(ext)) {
      return cb(new Error('Only jpg, png, pdf allowed'));
    }
    cb(null, true);
  },
});

router.post('/upload', requireAuth, upload.single('document'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const storedPath = `/uploads/${req.user.orgId}/${req.user.id}/${req.file.filename}`;
  db.prepare('INSERT INTO documents (orgId, userId, filename, storedPath) VALUES (?,?,?,?)')
    .run(req.user.orgId, req.user.id, req.file.filename, storedPath);
  res.status(201).json({ message: 'Uploaded', path: storedPath });
});

router.get('/', requireAuth, (req, res) => {
  const docs = db.prepare('SELECT * FROM documents WHERE orgId = ? AND userId = ?')
    .all(req.user.orgId, req.user.id);
  res.json({ documents: docs });
});

module.exports = router;
