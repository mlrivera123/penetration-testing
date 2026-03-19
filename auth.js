const jwt = require('jsonwebtoken');

// Tokens are only accepted from a deployment-managed secret so they can be
// rotated without code changes and are never committed to source control.
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_ALGORITHMS = ['HS256'];
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '24h';

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required');
}

function generateToken(user) {
  const payload = {
    id: String(user._id),
    email: user.email,
    role: user.role,
    department: user.department || null
  };

  return jwt.sign(payload, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: JWT_EXPIRES_IN,
    issuer: 'employee-portal',
    subject: String(user._id)
  });
}

function verifyToken(token) {
  try {
    // Explicit algorithm and issuer checks prevent alg:none and mixed-issuer
    // token confusion attacks.
    return jwt.verify(token, JWT_SECRET, {
      algorithms: JWT_ALGORITHMS,
      issuer: 'employee-portal'
    });
  } catch (err) {
    return null;
  }
}

function extractToken(req) {
  const authHeader = req.headers.authorization;
  if (authHeader) {
    const [scheme, token] = authHeader.split(' ');
    if (scheme === 'Bearer' && token) {
      return token;
    }
  }

  if (req.cookies && req.cookies.session_token) {
    return req.cookies.session_token;
  }

  return null;
}

function authenticateToken(req, res, next) {
  const token = extractToken(req);

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  const user = verifyToken(token);
  // Downstream handlers assume these claims are present for authorization.
  if (!user || !user.id || !user.email || !user.role) {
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
  JWT_SECRET,
  generateToken,
  verifyToken,
  authenticateToken,
  requireAdmin
};
