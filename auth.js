const jwt = require('jsonwebtoken');

// ─── [C-08] Secret must come from the environment, not source code ───
// Fail closed: refuse to start if the secret is missing or weak.
// 32-byte minimum gives ≥256 bits of entropy — matches HS256 key-size guidance
// in RFC 7518 §3.2. A short secret is brute-forceable offline from any
// captured token.
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  // Throwing at module-load time aborts the process before app.listen().
  // This is deliberate: a portal running with no secret (or a guessable one)
  // is worse than a portal that isn't running.
  throw new Error(
    'FATAL: JWT_SECRET environment variable must be set to a string of at ' +
    'least 32 characters. Generate one with: openssl rand -base64 48'
  );
}

// Single source of truth for the signing algorithm. sign() and verify()
// both reference this constant, so they cannot drift apart — a mismatch
// would silently invalidate every issued token.
const JWT_ALGORITHM = 'HS256';

function generateToken(user) {
  const payload = {
    id: user._id,
    email: user.email,
    role: user.role,
    department: user.department
  };
  // Explicit `algorithm` pins signing to HS256. Without it, jsonwebtoken
  // would still default to HS256, but explicit > implicit for a security
  // boundary — and it documents intent for the next reader.
  return jwt.sign(payload, JWT_SECRET, {
    algorithm: JWT_ALGORITHM,
    expiresIn: '24h'
  });
}

function verifyToken(token) {
  try {
    // ─── [C-01] FIX ───
    // Before: jwt.decode() → base64 split, ZERO signature check → if the
    //         attacker-controlled header said alg:"none", the attacker-
    //         controlled payload was returned as trusted. Complete auth
    //         bypass in one forged token.
    //
    // After:  jwt.verify() with an `algorithms` allow-list.
    //   • verify() recomputes HMAC-SHA256(header.payload, JWT_SECRET) and
    //     constant-time-compares it to the token's signature segment.
    //     Any tamper → 'invalid signature' thrown.
    //   • `algorithms: ['HS256']` means a token whose header declares
    //     alg:"none" (or RS256, or anything else) is rejected BEFORE
    //     signature comparison with 'invalid algorithm'. The attacker
    //     cannot choose the verification path by editing the header.
    //   • verify() also enforces the `exp` claim — expired tokens throw
    //     'jwt expired'. decode() never did this.
    //
    // jwt.decode() is no longer called anywhere. It has no place in an
    // authentication path — it is a debugging tool that trusts its input.
    return jwt.verify(token, JWT_SECRET, { algorithms: [JWT_ALGORITHM] });
  } catch (err) {
    // All failure modes — bad signature, wrong alg, expired, malformed —
    // collapse to null. authenticateToken turns null into a generic 403
    // (auth.js:40), so nothing about WHY verification failed leaks to
    // the client.
    return null;
  }
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const cookieToken = req.cookies ? req.cookies.session_token : null;
  const token = (authHeader && authHeader.split(' ')[1]) || cookieToken;

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  const user = verifyToken(token);
  if (!user) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }

  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user && req.user.role === 'admin') {
    return next();
  }
  return res.status(403).json({ error: 'Admin access required' });
}

module.exports = {
  // JWT_SECRET deliberately NOT exported. Nothing outside this module
  // should touch raw key material — all JWT operations go through
  // generateToken / verifyToken. Narrows the blast radius if another
  // module is compromised and reduces accidental-logging risk.
  generateToken,
  verifyToken,
  authenticateToken,
  requireAdmin
};
