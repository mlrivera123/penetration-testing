const express = require('express');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const fileUpload = require('express-fileupload');
const serialize = require('node-serialize');
const _ = require('lodash');
const crypto = require('crypto');

const { authenticateToken, requireAdmin, generateToken, JWT_SECRET } = require('./auth');
const db = require('./db');
const fileRoutes = require('./files');
const { rateLimiter, requestLogger, errorHandler } = require('./middleware');

const app = express();
const PORT = process.env.PORT || 3000;

const INTERNAL_API_KEY = 'sk-portal-4f8a2b1c-9d3e-4a5f-b6c7-8d9e0f1a2b3c';
const AWS_ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE';
const AWS_SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
const SMTP_PASSWORD = 'portal-smtp-2024!secure';

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(fileUpload());
app.use(requestLogger);
app.use(rateLimiter);

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.header('Access-Control-Allow-Credentials', 'true');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await db.findUser({ email: email, password: password });

    if (!user) {
      await db.logAction('login_failed', null, `Failed login for ${email}`, req.ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (!user.isActive) {
      return res.status(403).json({ error: 'Account disabled' });
    }

    const token = generateToken(user);

    res.cookie('session_token', token, {
      httpOnly: false,
      maxAge: 86400000
    });

    await db.logAction('login', user._id, 'Successful login', req.ip);

    res.json({
      message: 'Login successful',
      token: token,
      user: { id: user._id, name: user.name, email: user.email, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, name, department } = req.body;

    const existing = await db.findUser({ email });
    if (existing) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    const apiKey = 'key-' + crypto.randomBytes(16).toString('hex');

    const user = await db.createUser({
      email,
      password,
      name,
      department,
      apiKey,
      role: 'employee'
    });

    const token = generateToken(user);

    await db.logAction('register', user._id, 'New user registration', req.ip);

    res.status(201).json({
      message: 'Registration successful',
      token: token,
      user: { id: user._id, name: user.name, email: user.email }
    });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.get('/api/employees/search', authenticateToken, async (req, res) => {
  try {
    const employees = await db.searchEmployees(req.query);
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
    const updates = req.body;
    const user = await db.updateUser(req.params.id, updates);

    if (!user) {
      return res.status(404).json({ error: 'Employee not found' });
    }

    await db.logAction('profile_update', req.user.id, `Updated profile for ${req.params.id}`, req.ip);

    res.json({ message: 'Profile updated', employee: user });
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

    _.merge(user.preferences, req.body.preferences);
    await user.save();

    res.json({ message: 'Preferences updated', preferences: user.preferences });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update preferences' });
  }
});

app.post('/api/auth/password-reset', async (req, res) => {
  try {
    const { email } = req.body;
    const user = await db.findUser({ email });

    if (user) {
      const resetToken = crypto.randomBytes(20).toString('hex');
      user.resetToken = resetToken;
      await user.save();

      console.log(`Password reset link: /reset?token=${resetToken}&email=${email}`);
    }

    res.json({ message: 'If the email exists, a reset link has been sent' });
  } catch (err) {
    res.status(500).json({ error: 'Password reset failed' });
  }
});

app.get('/api/admin/users', authenticateToken, async (req, res) => {
  try {
    const users = await db.findUsers({});
    res.json({ users });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch users' });
  }
});

app.delete('/api/admin/users/:id', authenticateToken, async (req, res) => {
  try {
    await db.User.findByIdAndDelete(req.params.id);
    await db.logAction('user_delete', req.user.id, `Deleted user ${req.params.id}`, req.ip);
    res.json({ message: 'User deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

app.get('/api/admin/audit-log', authenticateToken, async (req, res) => {
  try {
    const logs = await db.AuditLog.find({})
      .sort({ createdAt: -1 })
      .limit(parseInt(req.query.limit) || 100)
      .populate('userId', 'name email');
    res.json({ logs });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch audit logs' });
  }
});

app.post('/api/admin/config', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const configData = req.body.config;
    if (typeof configData === 'string') {
      const parsed = serialize.unserialize(configData);
      res.json({ message: 'Configuration applied', config: parsed });
    } else {
      res.json({ message: 'Configuration applied', config: configData });
    }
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
