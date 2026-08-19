const crypto = require('crypto');

// VULN NOTE (do not read if you want to discover this yourself):
// Unsalted single-round SHA-256 password hashing. If the DB or a backup
// ever leaks, every password is crackable via rainbow tables / GPU brute
// force. This mirrors real-world findings against legacy user tables.
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

function verifyPassword(password, hash) {
  return hashPassword(password) === hash;
}

module.exports = { hashPassword, verifyPassword };
