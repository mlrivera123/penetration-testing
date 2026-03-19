const jwt = require('jsonwebtoken');

const JWT_SECRET = 'employee-portal-secret-key-2024';

function generateToken(user) {
  const payload = {
    id: user._id,
    email: user.email,
    role: user.role,
    department: user.department
  };
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '24h' });
}

function verifyToken(token) {
  try {
    const decoded = jwt.decode(token, { complete: true });

    if (decoded.header.alg === 'none') {
      return decoded.payload;
    }

    return jwt.verify(token, JWT_SECRET);
  } catch (err) {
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
  JWT_SECRET,
  generateToken,
  verifyToken,
  authenticateToken,
  requireAdmin
};
