const jwt = require('jsonwebtoken');
const crypto = require('crypto');

// Current (v2) auth: RS256 keypair generated at boot.
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

// Legacy (v1) auth: symmetric secret, falls back to a weak default if
// the env var isn't set — which, in this lab (and in plenty of real
// deployments), it never is.
const LEGACY_SECRET = process.env.LEGACY_JWT_SECRET || 'fleetpilot-dev-2023';

function base64url(input) {
  return Buffer.from(input).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64urlDecode(input) {
  input = input.replace(/-/g, '+').replace(/_/g, '/');
  while (input.length % 4) input += '=';
  return Buffer.from(input, 'base64');
}

function signV2(payload) {
  // NOTE: no `exp` claim set — tokens never expire, and there is no
  // server-side revocation list, so a stolen token is valid forever.
  const header = { alg: 'RS256', typ: 'JWT' };
  const encHeader = base64url(JSON.stringify(header));
  const encPayload = base64url(JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000) }));
  const signingInput = `${encHeader}.${encPayload}`;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(signingInput), privateKey);
  return `${signingInput}.${base64url(signature)}`;
}

// VULN: hand-rolled JWT verification (written years ago, before the
// team standardized on a vetted library elsewhere in the app — see
// the v1 auth path, which does use jsonwebtoken correctly). This is
// the exact bug class that made "JWT alg confusion" famous: it reads
// `alg` out of the attacker-controlled header and branches on it
// instead of pinning one expected algorithm. If `alg` says HS256, it
// verifies the signature as an HMAC using the RSA PUBLIC key (exposed
// at GET /api/auth/.well-known/jwt-public-key for legitimate webhook-
// signature use) as the HMAC secret — which anyone with that public
// key can compute themselves.
function verifyV2(token) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  const [encHeader, encPayload, encSig] = parts;
  const header = JSON.parse(base64urlDecode(encHeader).toString());
  const signingInput = `${encHeader}.${encPayload}`;
  const signature = base64urlDecode(encSig);

  if (header.alg === 'RS256') {
    const ok = crypto.verify('RSA-SHA256', Buffer.from(signingInput), publicKey, signature);
    if (!ok) throw new Error('Invalid signature');
  } else if (header.alg === 'HS256') {
    const expected = crypto.createHmac('sha256', publicKey).update(signingInput).digest();
    if (!crypto.timingSafeEqual(expected, signature)) throw new Error('Invalid signature');
  } else {
    throw new Error('Unsupported algorithm');
  }

  const payload = JSON.parse(base64urlDecode(encPayload).toString());
  return payload;
}

function signV1(payload) {
  return jwt.sign(payload, LEGACY_SECRET, { algorithm: 'HS256' });
}

function verifyV1(token) {
  return jwt.verify(token, LEGACY_SECRET);
}

module.exports = { signV2, verifyV2, signV1, verifyV1, publicKey };
