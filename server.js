const express = require('express');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const fileUpload = require('express-fileupload');
const crypto = require('crypto');

const { authenticateToken, requireAdmin, generateToken } = require('./auth');
const db = require('./db');
const fileRoutes = require('./files');
const { rateLimiter, requestLogger, errorHandler } = require('./middleware');

const app = express();
const PORT = process.env.PORT || 3000;

// These limits are intentionally configurable so production can tune them
// without weakening the validation logic in code.
const MAX_BODY_SIZE = process.env.MAX_BODY_SIZE || '100kb';
const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 10 * 1024 * 1024);
const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean)
);

app.use(bodyParser.json({ limit: MAX_BODY_SIZE }));
app.use(bodyParser.urlencoded({ extended: false, limit: MAX_BODY_SIZE }));
app.use(cookieParser());
app.use(fileUpload({
  abortOnLimit: true,
  createParentPath: false,
  limits: { fileSize: MAX_UPLOAD_BYTES },
  parseNested: false,
  preserveExtension: true,
  safeFileNames: true,
  useTempFiles: false
}));
app.use(requestLogger);
app.use(rateLimiter);

app.use((req, res, next) => {
  const origin = req.headers.origin;
  const originAllowed = origin && ALLOWED_ORIGINS.has(origin);

  if (originAllowed) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Vary', 'Origin');
  }

  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');

  if (req.method === 'OPTIONS') {
    return res.sendStatus(originAllowed || !origin ? 204 : 403);
  }

  next();
});

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isStrongPassword(password) {
  return typeof password === 'string'
    && password.length >= 12
    && /[a-z]/.test(password)
    && /[A-Z]/.test(password)
    && /\d/.test(password);
}

function isPlainObject(value) {
  return Object.prototype.toString.call(value) === '[object Object]';
}

function sanitizeObject(value) {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeObject(item));
  }

  if (!isPlainObject(value)) {
    return value;
  }

  const sanitized = {};
  for (const [key, nestedValue] of Object.entries(value)) {
    // These keys are blocked anywhere in nested input to prevent prototype
    // pollution when objects are merged or persisted.
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }

    sanitized[key] = sanitizeObject(nestedValue);
  }

  return sanitized;
}

function mergeObjects(target, source) {
  const output = isPlainObject(target) ? { ...target } : {};

  for (const [key, value] of Object.entries(source)) {
    if (isPlainObject(value) && isPlainObject(output[key])) {
      output[key] = mergeObjects(output[key], value);
      continue;
    }

    output[key] = value;
  }

  return output;
}

function safeStringEquals(left, right) {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);

  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derivedKey}`;
}

function verifyPassword(password, storedPassword) {
  if (!isNonEmptyString(storedPassword)) {
    return { valid: false, needsUpgrade: false };
  }

  if (storedPassword.startsWith('scrypt$')) {
    const [, salt, storedHash] = storedPassword.split('$');
    if (!salt || !storedHash) {
      return { valid: false, needsUpgrade: false };
    }

    const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
    return {
      valid: safeStringEquals(derivedKey, storedHash),
      needsUpgrade: false
    };
  }

  return {
    // Legacy plaintext passwords are supported only long enough to migrate
    // users during login. Successful auth immediately upgrades the stored hash.
    valid: safeStringEquals(password, storedPassword),
    needsUpgrade: true
  };
}

function setSessionCookie(res, token) {
  const isProduction = process.env.NODE_ENV === 'production';
  // Browser sessions use an HttpOnly cookie so frontend scripts cannot read
  // the JWT and exfiltrate it via XSS.
  res.cookie('session_token', token, {
    httpOnly: true,
    maxAge: 86400000,
    sameSite: 'lax',
    secure: isProduction
  });
}

function buildSafeUser(user) {
  return {
    id: user._id,
    email: user.email,
    name: user.name,
    role: user.role,
    department: user.department,
    phone: user.phone,
    isActive: user.isActive
  };
}

function parseBoolean(value) {
  if (value === 'true' || value === true) {
    return true;
  }

  if (value === 'false' || value === false) {
    return false;
  }

  return undefined;
}

function parsePositiveInteger(value, fallback, max) {
  const parsed = Number.parseInt(value, 10);
  if (Number.isNaN(parsed) || parsed <= 0) {
    return fallback;
  }

  return Math.min(parsed, max);
}

function pickAllowedFields(source, allowedFields) {
  const sanitizedSource = sanitizeObject(source);
  // Route handlers must opt in to every writable field so sensitive model
  // properties cannot be changed through mass assignment.
  return allowedFields.reduce((updates, field) => {
    if (Object.prototype.hasOwnProperty.call(sanitizedSource, field)) {
      updates[field] = sanitizedSource[field];
    }
    return updates;
  }, {});
}

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!isNonEmptyString(email) || !isNonEmptyString(password)) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const normalizedEmail = normalizeEmail(email);
    if (!isValidEmail(normalizedEmail)) {
      return res.status(400).json({ error: 'Invalid email address' });
    }

    // Query by normalized email only. Password verification happens in memory
    // so Mongo operators in request bodies cannot influence authentication.
    const user = await db.findUser({ email: normalizedEmail });

    if (!user || !user.isActive) {
      await db.logAction('login_failed', user ? user._id : null, `Failed login for ${normalizedEmail}`, req.ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const passwordStatus = verifyPassword(password, user.password);
    if (!passwordStatus.valid) {
      await db.logAction('login_failed', user._id, `Failed login for ${normalizedEmail}`, req.ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (passwordStatus.needsUpgrade) {
      user.password = hashPassword(password);
      await user.save();
    }

    const token = generateToken(user);

    setSessionCookie(res, token);

    await db.logAction('login', user._id, 'Successful login', req.ip);

    res.json({
      message: 'Login successful',
      token: token,
      user: buildSafeUser(user)
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, name, department } = req.body;

    if (!isNonEmptyString(email) || !isNonEmptyString(password) || !isNonEmptyString(name)) {
      return res.status(400).json({ error: 'Name, email, and password are required' });
    }

    const normalizedEmail = normalizeEmail(email);
    if (!isValidEmail(normalizedEmail)) {
      return res.status(400).json({ error: 'Invalid email address' });
    }

    if (!isStrongPassword(password)) {
      return res.status(400).json({
        error: 'Password must be at least 12 characters and include uppercase, lowercase, and numeric characters'
      });
    }

    const existing = await db.findUser({ email: normalizedEmail });
    if (existing) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    const apiKey = `key-${crypto.randomBytes(16).toString('hex')}`;

    const user = await db.createUser({
      email: normalizedEmail,
      password: hashPassword(password),
      name: name.trim(),
      department: isNonEmptyString(department) ? department.trim() : undefined,
      apiKey,
      role: 'employee'
    });

    const token = generateToken(user);

    await db.logAction('register', user._id, 'New user registration', req.ip);

    res.status(201).json({
      message: 'Registration successful',
      token: token,
      user: buildSafeUser(user)
    });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.get('/api/employees/search', authenticateToken, async (req, res) => {
  try {
    const filters = {};

    if (isNonEmptyString(req.query.name)) {
      filters.name = req.query.name.trim();
    }

    if (isNonEmptyString(req.query.department)) {
      filters.department = req.query.department.trim();
    }

    const isActive = parseBoolean(req.query.isActive);
    if (typeof isActive === 'boolean') {
      filters.isActive = isActive;
    }

    if (req.user.role === 'admin' && isNonEmptyString(req.query.role)) {
      filters.role = req.query.role.trim();
    }

    const employees = await db.searchEmployees(filters);
    res.json({ employees });
  } catch (err) {
    res.status(500).json({ error: 'Search failed' });
  }
});

app.get('/api/employees/:id', authenticateToken, async (req, res) => {
  try {
    const user = await db.User.findById(req.params.id).select('-password -apiKey -resetToken');
    if (!user) {
      return res.status(404).json({ error: 'Employee not found' });
    }
    res.json({ employee: user });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch employee' });
  }
});

app.put('/api/employees/:id', authenticateToken, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const isSelf = req.user.id === req.params.id;

    // Regular users can only update their own basic profile fields. Admins get
    // a broader allowlist for account management.
    if (!isAdmin && !isSelf) {
      return res.status(403).json({ error: 'You are not allowed to update this profile' });
    }

    const allowedFields = isAdmin
      ? ['name', 'department', 'phone', 'role', 'isActive']
      : ['name', 'phone'];
    const updates = pickAllowedFields(req.body, allowedFields);

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({ error: 'No valid fields provided for update' });
    }

    const user = await db.updateUser(req.params.id, updates);

    if (!user) {
      return res.status(404).json({ error: 'Employee not found' });
    }

    await db.logAction('profile_update', req.user.id, `Updated profile for ${req.params.id}`, req.ip);

    res.json({ message: 'Profile updated', employee: buildSafeUser(user) });
  } catch (err) {
    res.status(500).json({ error: 'Update failed' });
  }
});

app.put('/api/profile/preferences', authenticateToken, async (req, res) => {
  try {
    const user = await db.User.findById(req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (!isPlainObject(req.body.preferences)) {
      return res.status(400).json({ error: 'Preferences must be a JSON object' });
    }

    const safePreferences = sanitizeObject(req.body.preferences);
    user.preferences = mergeObjects(user.preferences, safePreferences);
    await user.save();

    res.json({ message: 'Preferences updated', preferences: user.preferences });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update preferences' });
  }
});

app.post('/api/auth/password-reset', async (req, res) => {
  try {
    const { email } = req.body;
    if (!isNonEmptyString(email)) {
      return res.status(400).json({ error: 'Email is required' });
    }

    const normalizedEmail = normalizeEmail(email);
    if (!isValidEmail(normalizedEmail)) {
      return res.status(400).json({ error: 'Invalid email address' });
    }

    const user = await db.findUser({ email: normalizedEmail });

    if (user) {
      const resetToken = crypto.randomBytes(20).toString('hex');
      user.resetToken = crypto.createHash('sha256').update(resetToken).digest('hex');
      await user.save();

      await db.logAction('password_reset_requested', user._id, 'Password reset requested', req.ip);
    }

    res.json({ message: 'If the email exists, a reset link has been sent' });
  } catch (err) {
    res.status(500).json({ error: 'Password reset failed' });
  }
});

app.get('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const users = await db.findUsers({});
    res.json({ users: users.map((user) => buildSafeUser(user)) });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch users' });
  }
});

app.delete('/api/admin/users/:id', authenticateToken, requireAdmin, async (req, res) => {
  try {
    await db.User.findByIdAndDelete(req.params.id);
    await db.logAction('user_delete', req.user.id, `Deleted user ${req.params.id}`, req.ip);
    res.json({ message: 'User deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

app.get('/api/admin/audit-log', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const logs = await db.AuditLog.find({})
      .sort({ createdAt: -1 })
      .limit(parsePositiveInteger(req.query.limit, 100, 500))
      .populate('userId', 'name email');
    res.json({ logs });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch audit logs' });
  }
});

app.post('/api/admin/config', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const configData = req.body.config;

    // This endpoint intentionally accepts plain JSON objects only. The previous
    // implementation deserialized strings and created an RCE sink.
    if (!isPlainObject(configData)) {
      return res.status(400).json({ error: 'Configuration must be a JSON object' });
    }

    const safeConfig = sanitizeObject(configData);
    res.json({ message: 'Configuration applied', config: safeConfig });
  } catch (err) {
    res.status(500).json({ error: 'Failed to apply configuration' });
  }
});

app.use('/api/files', fileRoutes);

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    version: '1.2.0',
    uptime: process.uptime()
  });
});

app.use(errorHandler);

async function start() {
  await db.connect();
  app.listen(PORT, () => {
    console.log(`Employee Portal running on port ${PORT}`);
  });
}

start();

module.exports = app;
