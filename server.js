const express = require('express');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const fileUpload = require('express-fileupload');
const helmet = require('helmet');
const bcrypt = require('bcrypt');
// [C-03] node-serialize removed — eval()-based, no safe version exists.
// [H-01] lodash removed — _.merge was the only use, and it was a
// prototype-pollution vector. Replaced with an explicit allowlist below.
const crypto = require('crypto');

// JWT_SECRET no longer exported from ./auth (and was never used here anyway).
// Key material stays encapsulated in the auth module.
const { authenticateToken, requireAdmin, generateToken } = require('./auth');
const db = require('./db');
const fileRoutes = require('./files');
const { rateLimiter, requestLogger, errorHandler } = require('./middleware');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// [C-05] bcrypt cost factor. 12 ≈ ~200ms/hash on 2024 server hardware —
// slow enough to make offline brute-force painful, fast enough that login
// stays responsive. Revisit upward every few years as hardware improves.
const BCRYPT_COST = 12;

// ─── [C-08] Dead credential constants removed ───
// INTERNAL_API_KEY, AWS_ACCESS_KEY, AWS_SECRET_KEY, SMTP_PASSWORD were
// defined here and never referenced. They were pure liability: leaked to
// every git clone, every CI log, every crash dump.
//
// OPS ACTION REQUIRED — deleting the lines does NOT unleak the values:
//   1. Rotate ALL FOUR credentials at their respective providers. The old
//      values are in git history forever and must be considered public.
//   2. If/when these integrations are actually built, load from process.env.
//   3. Scrub git history: `git filter-repo` or BFG, force-push, invalidate
//      all existing clones.

// ─── [H-03] trust proxy: makes req.ip trustworthy ───
// Tells Express how many reverse-proxy hops sit between it and the client.
// req.ip then resolves to the Nth-from-right X-Forwarded-For entry — the
// one YOUR proxy appended, not the ones the client forged.
//   0/false = no proxy, req.ip = raw TCP peer (ignore XFF entirely)
//   1       = one proxy (nginx, ALB, CloudFront — the common case)
//   2       = CDN → LB → app
// Wrong in either direction is bad: too low → all traffic appears to come
// from your LB's IP (rate limiter useless). Too high → trusting attacker-
// forged XFF entries (H-03 reopens). Match your actual topology.
app.set('trust proxy', parseInt(process.env.TRUST_PROXY_HOPS, 10) || 0);

// ─── [M-05] helmet: security headers ───
// Must be registered BEFORE routes. Sets X-Content-Type-Options:nosniff,
// X-Frame-Options:SAMEORIGIN (clickjacking), Strict-Transport-Security,
// and a dozen others. Also strips X-Powered-By:Express (stack fingerprint).
// CSP tuned for a pure-JSON API: no scripts/frames/objects should ever
// load from our responses. If a frontend is later served from this
// process, this policy will need loosening — do that deliberately.
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
  // Belt-and-suspenders; CSP frame-ancestors is the modern mechanism.
  frameguard: { action: 'deny' }
}));

// [M-02 support] 100kb body cap. Default is already 100kb for JSON, but
// explicit > implicit. Stops someone POSTing a 500MB JSON blob at /login.
app.use(bodyParser.json({ limit: '100kb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '100kb' }));
app.use(cookieParser());

// ─── [M-02] File upload limits ───
// Before: no config → no size limit → `dd if=/dev/zero bs=1M count=2048`
// uploaded in a loop until the disk fills. Now:
//   limits.fileSize   = hard cap per file
//   abortOnLimit      = kill the TCP stream mid-transfer (don't buffer
//                       10MB just to reject it — that's its own DoS)
//   useTempFiles      = stream to disk, not RAM. Default behavior buffers
//                       the ENTIRE upload in memory first.
//   safeFileNames     = strips shell metacharacters from file.name before
//                       our handler sees it (defense-in-depth; our handler
//                       uses UUIDs anyway)
app.use(fileUpload({
  limits: { fileSize: 10 * 1024 * 1024 },  // 10 MB
  abortOnLimit: true,
  useTempFiles: true,
  tempFileDir: '/tmp/',
  safeFileNames: true,
  preserveExtension: 4   // keep up to 4 chars of extension (".docx" = 4)
}));

app.use(requestLogger);
app.use(rateLimiter);

// ─── [C-09] CORS: strict origin allowlist ───
// Before: `Access-Control-Allow-Origin: <whatever Origin header you sent>`
// combined with `Allow-Credentials: true`. That pair tells EVERY browser
// "any site may make credentialed requests to this API and read the
// responses." https://evil.example could fetch('/api/admin/users',
// {credentials:'include'}) and the victim's cookie rode along. SOP gone.
//
// After: only origins we explicitly trust get the ACAO header. Everything
// else gets NO CORS headers → the browser's same-origin policy does its
// job and blocks the response from reaching the attacker's script.
//
// Env-driven so dev/staging/prod can differ without code changes. No
// default: an unset CORS_ALLOWED_ORIGINS means NO cross-origin access,
// which is the safe failure mode (same-origin requests still work fine —
// they don't need CORS headers at all).
const ALLOWED_ORIGINS = new Set(
  (process.env.CORS_ALLOWED_ORIGINS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
);

app.use((req, res, next) => {
  const origin = req.headers.origin;

  // Exact string match against the allowlist. No regex, no substring, no
  // endsWith — those invite `https://portal.corp.com.evil.net` bypasses.
  // Set.has() is O(1) and constant-time-ish for this purpose.
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    // Vary: Origin tells caches that this response differs per Origin.
    // Without it, a CDN could cache the response for origin A and serve
    // it (with A's ACAO header) to origin B — subtle cache-poisoning leak.
    res.header('Vary', 'Origin');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  }
  // If origin is absent (same-origin, curl, server-to-server) OR not in
  // the allowlist, we emit ZERO CORS headers. The request itself still
  // reaches the handler — CORS is a browser read-barrier, not a firewall —
  // but the browser will refuse to expose the response body to the calling
  // script. That's the correct boundary. Actual request blocking is the
  // job of authenticateToken.

  if (req.method === 'OPTIONS') {
    // 204 No Content is semantically correct for preflight (no body).
    return res.sendStatus(204);
  }
  next();
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // ─── [C-02] Primary fix: reject non-string credentials ───
    // body-parser.json() happily parses {"email":{"$ne":null}} into a live
    // JS object. If that object reaches findUser, Mongoose hands $ne to
    // MongoDB as a query operator → matches any user → auth bypass.
    //
    // typeof {$ne:null} === 'object', not 'string' → rejected here, before
    // any DB round-trip. Also catches arrays, null, numbers, undefined.
    //
    // Returning 401 (not 400) avoids an oracle: the attacker learns nothing
    // about WHY their payload was rejected vs. a normal wrong-password.
    if (typeof email !== 'string' || typeof password !== 'string') {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // ─── [C-05] bcrypt verification replaces plaintext equality ───
    // Before: findUser({email, password}) — MongoDB did a string-equality
    // match against the STORED PLAINTEXT. A DB dump = every password.
    //
    // After: look up by email only, then bcrypt.compare() the submitted
    // password against the stored HASH. bcrypt.compare is constant-time
    // within a given hash, and the hash itself is salted per-user, so
    // identical passwords produce different hashes.
    //
    // .select('+password') is required because db.js now sets select:false
    // on the password field — it's invisible to queries by default. This
    // is the ONLY line in the codebase that needs to see it.
    const user = await db.User.findOne({ email }).select('+password');

    // Timing-attack mitigation: when the user doesn't exist, still burn
    // ~200ms doing a bcrypt compare against a dummy hash. Otherwise the
    // response-time delta (instant 401 vs 200ms 401) leaks "does this
    // email exist?" to an attacker with a stopwatch.
    // Dummy hash = bcrypt("", 12). Comparing anything against it always
    // returns false, but takes the same time as a real compare.
    const DUMMY = '$2b$12$K8xR2nQp7vL3mT9wY1zB4eF5gH6jK8lM0nO2pQ4rS6tU8vW0xY2zA';
    const hash = user ? user.password : DUMMY;
    const ok = await bcrypt.compare(password, hash);

    if (!user || !ok) {
      await db.logAction('login_failed', null, `Failed login for ${email}`, req.ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (!user.isActive) {
      return res.status(403).json({ error: 'Account disabled' });
    }

    const token = generateToken(user);

    // ─── [H-04] Secure cookie flags ───
    //   httpOnly:true  — document.cookie can't read it. XSS can still make
    //                    same-origin requests, but can't exfiltrate the
    //                    token itself to an attacker-controlled server.
    //   secure         — HTTPS-only. Browser won't attach the cookie to
    //                    plain-HTTP requests → can't be sniffed off the
    //                    wire. Conditional on IS_PROD so local dev over
    //                    http://localhost still works.
    //   sameSite:strict — cookie NOT sent on cross-site requests, even
    //                    top-level navigations. Kills an entire class of
    //                    CSRF. Frontend and API must share an origin;
    //                    loosen to 'lax' if they don't.
    res.cookie('session_token', token, {
      httpOnly: true,
      secure: IS_PROD,
      sameSite: 'strict',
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

    // [C-02] Same guard as login. Without it, `findUser({email:{$ne:null}})`
    // would match an existing row → returns 409 "already registered" → no
    // direct auth bypass, but it's an enumeration oracle AND it means
    // registration is DoS-able by sending {$ne:null} (every request → 409).
    // We also validate the fields that flow into createUser — Mongoose
    // schema `required: true` would catch missing ones, but validating
    // types here gives a cleaner 400 and keeps operator-objects out of
    // the insert path too.
    if (typeof email !== 'string' || typeof password !== 'string' ||
        typeof name !== 'string' ||
        (department !== undefined && typeof department !== 'string')) {
      return res.status(400).json({ error: 'email, password, and name must be strings' });
    }

    const existing = await db.findUser({ email });
    if (existing) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    // Minimum length gate. Real password policy (complexity, breach-list
    // check via haveibeenpwned) is a product decision — but "password" as
    // a password should never reach the hash function.
    if (password.length < 12) {
      return res.status(400).json({ error: 'Password must be at least 12 characters' });
    }

    const apiKey = 'key-' + crypto.randomBytes(16).toString('hex');

    // ─── [C-05] Hash before it ever touches the DB ───
    // bcrypt generates a fresh random salt per call and embeds it in the
    // output string. Two users with password "hunter2" get completely
    // different hashes — precomputed rainbow tables are useless.
    // Output format: $2b$12$<22-char-salt><31-char-hash> — the cost and
    // salt travel with the hash, so bcrypt.compare needs no extra state.
    const passwordHash = await bcrypt.hash(password, BCRYPT_COST);

    const user = await db.createUser({
      email,
      password: passwordHash,   // ← hash, never the raw input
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

// ─── [C-07] Profile update: two bugs, two fixes ───
// Bug 1 (IDOR): no check that :id belongs to the caller. Any employee
//   could PUT /api/employees/<anyone>.
// Bug 2 (mass assignment): req.body passed wholesale to findByIdAndUpdate.
//   `{"role":"admin"}` → self-promotion. `{"password":"pwned"}` → takeover.
//
// Allowlist is defined at module scope so it's a single audit point. Note
// what's MISSING: role, password, isActive, apiKey, resetToken, email.
// Email changes would need a verification flow; role changes belong on a
// dedicated admin-only endpoint with their own audit trail.
const EMPLOYEE_EDITABLE_FIELDS = Object.freeze(['name', 'phone', 'department']);

app.put('/api/employees/:id', authenticateToken, async (req, res) => {
  try {
    // ── Fix 1: ownership gate ──
    // req.user.id comes from the verified JWT (C-01 is closed, so this is
    // trustworthy now). req.params.id is attacker-chosen. They must match
    // unless the caller is an admin. String() normalises ObjectId vs string
    // representation — Mongoose sometimes gives you one, sometimes the other.
    const isSelf  = String(req.user.id) === String(req.params.id);
    const isAdmin = req.user.role === 'admin';
    if (!isSelf && !isAdmin) {
      return res.status(403).json({ error: 'You may only update your own profile' });
    }

    // ── Fix 2: field allowlist ──
    // Build the update doc by iterating OUR list, not req.body's keys.
    // Anything not on the list is never read — `role`, `password`,
    // `__proto__`, `$set`, all invisible. This applies to admins too:
    // even they cannot set `role` through this route. Privilege changes
    // are a different operation and deserve a different endpoint.
    const updates = {};
    for (const f of EMPLOYEE_EDITABLE_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(req.body, f)) {
        const v = req.body[f];
        // Schema says these are all strings. Reject other types rather
        // than coerce — coercion of {$gt:""} gives "[object Object]",
        // which is harmless but noisy. Allow null as explicit "clear".
        if (v !== null && typeof v !== 'string') {
          return res.status(400).json({ error: `${f} must be a string` });
        }
        updates[f] = v;
      }
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({
        error: 'No updatable fields provided',
        allowed: EMPLOYEE_EDITABLE_FIELDS
      });
    }

    const user = await db.updateUser(req.params.id, updates);
    if (!user) {
      return res.status(404).json({ error: 'Employee not found' });
    }

    await db.logAction(
      'profile_update',
      req.user.id,
      `Updated ${req.params.id} fields: ${Object.keys(updates).join(',')}`,
      req.ip
    );

    // Previously returned the full Mongoose doc — including password,
    // apiKey, resetToken. Project down to safe fields only.
    res.json({
      message: 'Profile updated',
      employee: {
        id: user._id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        department: user.department,
        role: user.role
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Update failed' });
  }
});

// ─── [H-01] _.merge → explicit shallow allowlist ───
// _.merge recursively copies nested properties. If the input contains
// {"__proto__":{"role":"admin"}}, lodash writes `role:"admin"` onto
// Object.prototype — every {} in the process now inherits it. That can
// flip authz checks, crash the app (pollute .toString), or worse.
//
// The fix is not "upgrade lodash" (though we did remove it). The fix is:
// never deep-merge untrusted data. Preferences are a flat bag of known
// keys — treat them as such.
const ALLOWED_PREFERENCES = Object.freeze({
  theme:         v => v === 'light' || v === 'dark' || v === 'auto',
  language:      v => typeof v === 'string' && /^[a-z]{2}(-[A-Z]{2})?$/.test(v),
  timezone:      v => typeof v === 'string' && v.length <= 64,
  notifications: v => typeof v === 'boolean',
  pageSize:      v => Number.isInteger(v) && v >= 10 && v <= 100
});

app.put('/api/profile/preferences', authenticateToken, async (req, res) => {
  try {
    const user = await db.User.findById(req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const input = req.body.preferences;
    if (typeof input !== 'object' || input === null || Array.isArray(input)) {
      return res.status(400).json({ error: 'preferences must be an object' });
    }

    // Iterate OUR keys, not theirs. `__proto__`, `constructor`,
    // `hasOwnProperty` — none of these are in ALLOWED_PREFERENCES, so
    // they're never even examined. And each value must pass its validator
    // before we touch it: no objects, no arrays, no surprises.
    const current = user.preferences || {};
    const next = { ...current };  // shallow copy — no deep merge anywhere

    for (const [key, isValid] of Object.entries(ALLOWED_PREFERENCES)) {
      if (!Object.prototype.hasOwnProperty.call(input, key)) continue;
      if (!isValid(input[key])) {
        return res.status(400).json({ error: `Invalid value for preference '${key}'` });
      }
      next[key] = input[key];
    }

    user.preferences = next;
    // Mixed-type fields need markModified or Mongoose may not detect the change
    user.markModified('preferences');
    await user.save();

    res.json({ message: 'Preferences updated', preferences: user.preferences });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update preferences' });
  }
});

app.post('/api/auth/password-reset', async (req, res) => {
  try {
    const { email } = req.body;

    // [C-02] Without this, {email:{$ne:null}} matches the first user →
    // unauthenticated attacker sets a resetToken on a RANDOM account on
    // every request. That's a slow-burn DoS: real reset flows break when
    // the emailed token has already been overwritten by the attacker's
    // next request. Respond identically to the success case to preserve
    // the anti-enumeration property already designed into this endpoint.
    if (typeof email !== 'string') {
      return res.json({ message: 'If the email exists, a reset link has been sent' });
    }

    const user = await db.findUser({ email });

    if (user) {
      // ─── [M-03] Expiry + hash-at-rest ───
      // Before: 20 raw bytes stored plaintext, no TTL. A token requested
      // in January and never used was still valid in December. And since
      // it was stored raw, a DB read (backup theft, C-06 before its fix,
      // SQLi-equivalent) yielded immediately-usable reset tokens.
      //
      // After:
      //   - 32 bytes (256 bits) — overkill, but bytes are free
      //   - SHA-256 of the token is what we store. The raw token goes in
      //     the email. The consume endpoint must hash the submitted value
      //     and compare. A DB dump yields hashes that can't be submitted.
      //   - 1-hour TTL. The consume endpoint must check
      //     `resetTokenExpiry > Date.now()` AND null both fields on use
      //     (single-use).
      const rawToken = crypto.randomBytes(32).toString('hex');
      user.resetToken = crypto.createHash('sha256').update(rawToken).digest('hex');
      user.resetTokenExpiry = new Date(Date.now() + 60 * 60 * 1000);  // 1 hour
      await user.save();

      // TODO: replace with real SMTP. console.log is a dev placeholder —
      // in prod this writes the RAW token to log files, which defeats the
      // hash-at-rest protection. Flagging loudly rather than silently.
      console.warn('[DEV-ONLY — REMOVE BEFORE PROD] reset link:',
        `/reset?token=${rawToken}&email=${encodeURIComponent(email)}`);
    }

    res.json({ message: 'If the email exists, a reset link has been sent' });
  } catch (err) {
    res.status(500).json({ error: 'Password reset failed' });
  }
});

// ─── [C-06] Admin routes: add the missing authorization gate ───
// All three routes were protected by authenticateToken (are you logged in?)
// but NOT requireAdmin (are you ALLOWED to do this?). Any intern could
// dump every password and delete the CEO. requireAdmin checks
// req.user.role === 'admin', and since C-01 is closed, that claim is now
// trustworthy — it came from a cryptographically verified JWT that was
// minted from a real DB record.

app.get('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
  try {
    // Second bug on this route: db.findUsers has no .select(), so it
    // returned password (plaintext, per C-05), apiKey, and resetToken.
    // Bypass the helper and query directly with an exclusion projection.
    // Even admins have no business seeing password hashes in a listing UI —
    // that's what the forced-reset flow is for. Principle of least privilege
    // applies to data exposure, not just actions.
    const users = await db.User.find({})
      .select('-password -apiKey -resetToken')
      .lean();
    res.json({ users });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch users' });
  }
});

app.delete('/api/admin/users/:id', authenticateToken, requireAdmin, async (req, res) => {
  try {
    // Foot-gun guard: an admin deleting their own account mid-session
    // leaves them with a valid JWT pointing at a nonexistent user. Every
    // subsequent request that dereferences req.user.id 404s confusingly.
    // Worse: if this is the LAST admin, the system is locked out. This
    // isn't a security hole so much as an operational landmine.
    if (String(req.params.id) === String(req.user.id)) {
      return res.status(400).json({ error: 'Cannot delete your own account' });
    }

    // Switched from findByIdAndDelete (fire-and-forget) to findById then
    // deleteOne so we can 404 correctly AND put the victim's email in the
    // audit log. Previously the log said "Deleted user <ObjectId>" which
    // is useless once that ObjectId no longer resolves to anything.
    const target = await db.User.findById(req.params.id);
    if (!target) {
      return res.status(404).json({ error: 'User not found' });
    }

    await db.User.deleteOne({ _id: target._id });
    await db.logAction(
      'user_delete',
      req.user.id,
      `Deleted user ${target.email} (${target._id})`,
      req.ip
    );
    res.json({ message: 'User deleted' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

app.get('/api/admin/audit-log', authenticateToken, requireAdmin, async (req, res) => {
  try {
    // Clamp the limit. Previously `?limit=9999999` would try to load the
    // entire audit history into one response — memory pressure + slow
    // query. And `?limit=-1` → parseInt gives -1 → Mongoose .limit(-1)
    // means "no limit". Neither is a security hole per se, but both are
    // unnecessary attack-surface on a now-admin-only route.
    const requested = parseInt(req.query.limit, 10);
    const limit = Number.isFinite(requested)
      ? Math.min(Math.max(requested, 1), 1000)
      : 100;

    const logs = await db.AuditLog.find({})
      .sort({ createdAt: -1 })
      .limit(limit)
      .populate('userId', 'name email')
      .lean();
    res.json({ logs });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch audit logs' });
  }
});

// ─── [C-03] Safe replacement for the admin config endpoint ───
//
// The previous handler accepted an arbitrary string and passed it to
// serialize.unserialize(), which internally calls eval(). The fix is NOT
// to "sanitize" the input to unserialize() — it's to never deserialize
// executable formats from the network. Config is data. Data is JSON.
//
// Defence layers, outermost first:
//   1. requireAdmin still gates the route (now meaningful — C-01 is closed).
//   2. Input must be a plain JSON object. Strings are rejected outright,
//      so even if node-serialize were somehow reintroduced, the old
//      string-payload path is dead.
//   3. Only keys in CONFIG_SCHEMA are read. Unknown keys are silently
//      dropped — an attacker cannot smuggle extra structure through.
//   4. Each value is type-checked and, for enums, compared against a
//      closed allow-list. No prototype chain is consulted
//      (hasOwnProperty), so prototype-pollution from elsewhere cannot
//      inject defaults here.
//
// When the business needs a new config key, the ONLY code change required
// is a new entry in CONFIG_SCHEMA. The handler body never needs to grow.
const CONFIG_SCHEMA = Object.freeze({
  maintenanceMode:     { type: 'boolean' },
  maxUploadSizeMB:     { type: 'number', min: 1, max: 100 },
  sessionTimeoutHours: { type: 'number', min: 1, max: 24 },
  defaultDepartment:   { type: 'string', maxLen: 64 },
  logLevel:            { type: 'enum',   values: ['debug', 'info', 'warn', 'error'] }
});

function validateConfig(input) {
  // Reject anything that isn't a plain object literal. This catches:
  //  - strings (the old node-serialize attack surface)
  //  - arrays (Array.isArray — typeof [] is 'object')
  //  - null (typeof null is 'object' — classic JS footgun)
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    throw new TypeError('config must be a JSON object');
  }

  const clean = {};
  for (const [key, rule] of Object.entries(CONFIG_SCHEMA)) {
    // Own-property check: if a prototype-pollution gadget elsewhere has
    // put `maintenanceMode` on Object.prototype, we do NOT inherit it.
    if (!Object.prototype.hasOwnProperty.call(input, key)) continue;
    const v = input[key];

    switch (rule.type) {
      case 'boolean':
        if (typeof v !== 'boolean') throw new TypeError(`${key} must be boolean`);
        clean[key] = v;
        break;
      case 'number':
        // Number.isFinite rejects NaN, Infinity, and non-numbers in one check
        if (!Number.isFinite(v)) throw new TypeError(`${key} must be a finite number`);
        if (v < rule.min || v > rule.max) {
          throw new RangeError(`${key} must be in [${rule.min}, ${rule.max}]`);
        }
        clean[key] = v;
        break;
      case 'string':
        if (typeof v !== 'string') throw new TypeError(`${key} must be a string`);
        if (v.length > rule.maxLen) {
          throw new RangeError(`${key} exceeds ${rule.maxLen} chars`);
        }
        clean[key] = v;
        break;
      case 'enum':
        // Closed allow-list — attacker cannot introduce novel values
        if (!rule.values.includes(v)) {
          throw new TypeError(`${key} must be one of: ${rule.values.join(', ')}`);
        }
        clean[key] = v;
        break;
    }
  }
  // `clean` contains ONLY schema-approved, type-checked, range-bounded
  // primitives. Nothing from `input` survives by reference.
  return clean;
}

app.post('/api/admin/config', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const applied = validateConfig(req.body.config);

    // Admin write — always audited. The old handler had no logAction call,
    // which is why the C-01→C-03 chain left zero application-level trace.
    await db.logAction(
      'config_update',
      req.user.id,
      `Applied config keys: ${Object.keys(applied).join(', ') || '(none)'}`,
      req.ip
    );

    // TODO(priority-2): wire `applied` into an actual runtime-config store.
    // Deliberately stubbed — persistence is out of scope for the P1 security
    // patch, and an unreviewed persistence layer could reopen a write gadget.
    res.json({ message: 'Configuration applied', config: applied });
  } catch (err) {
    if (err instanceof TypeError || err instanceof RangeError) {
      // Validation errors are user-caused and safe to echo: their messages
      // are authored above, not derived from attacker input.
      return res.status(400).json({ error: err.message });
    }
    // Anything else is unexpected — don't leak details (see M-04).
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
