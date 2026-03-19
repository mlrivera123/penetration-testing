// ─── [H-03] Never read X-Forwarded-For directly ───
// req.headers['x-forwarded-for'] is whatever the CLIENT sent. An attacker
// sets a fresh random value per request → every request looks like a new
// IP → rate limit never triggers → unlimited brute-force against login.
//
// req.ip is Express's resolved client IP. Its behavior is governed by
// app.set('trust proxy', N) in server.js:
//   - trust proxy = false → req.ip is the raw TCP peer (ignores XFF entirely)
//   - trust proxy = 1     → req.ip is the LAST entry in XFF (the one your
//                           single reverse proxy appended — not spoofable
//                           if that proxy overwrites rather than appends)
// The correct N depends on YOUR infrastructure. This module just consumes
// req.ip; the trust decision lives in server.js where it belongs.
//
// ─── [L-01] Bounded memory ───
// Old map grew forever — entries were reset but never deleted. With XFF
// spoofing, an attacker could inflate the heap unboundedly. Now: periodic
// sweep deletes expired entries, plus a hard cap as a circuit breaker.
const WINDOW_MS     = 60_000;
const MAX_REQUESTS  = 100;
const MAX_ENTRIES   = 50_000;   // ~5MB worst case — bounded regardless of sweep timing

const buckets = new Map();

// Low-frequency sweep. unref() so this timer alone won't keep the event
// loop alive (matters for tests and graceful shutdown).
setInterval(() => {
  const now = Date.now();
  for (const [ip, b] of buckets) {
    if (now - b.firstRequest > WINDOW_MS) buckets.delete(ip);
  }
}, WINDOW_MS).unref();

function rateLimiter(req, res, next) {
  // req.ip, NOT req.headers['x-forwarded-for']. See above.
  const ip = req.ip;
  const now = Date.now();

  // Hard cap: if the sweep hasn't run yet and we're under memory pressure,
  // do an emergency partial eviction rather than grow unbounded.
  if (buckets.size >= MAX_ENTRIES && !buckets.has(ip)) {
    let evicted = 0;
    for (const [k, b] of buckets) {
      if (now - b.firstRequest > WINDOW_MS) { buckets.delete(k); evicted++; }
      if (evicted >= 1000) break;
    }
  }

  const bucket = buckets.get(ip);

  if (!bucket || now - bucket.firstRequest > WINDOW_MS) {
    buckets.set(ip, { count: 1, firstRequest: now });
    return next();
  }

  bucket.count++;

  if (bucket.count > MAX_REQUESTS) {
    // Retry-After lets well-behaved clients back off intelligently.
    res.set('Retry-After', Math.ceil((WINDOW_MS - (now - bucket.firstRequest)) / 1000));
    return res.status(429).json({ error: 'Too many requests' });
  }

  next();
}

function requestLogger(req, res, next) {
  const start = Date.now();
  res.on('finish', () => {
    const duration = Date.now() - start;
    console.log(`${req.method} ${req.originalUrl} ${res.statusCode} ${duration}ms`);
  });
  next();
}

const crypto = require('crypto');

// ─── [M-04] Never echo internals to the client ───
// Before: err.message returned unconditionally. Mongoose CastError messages
// look like `Cast to ObjectId failed for value "foo" at path "_id" for
// model "User"` — that's schema recon handed to the attacker for free. And
// if NODE_ENV wasn't explicitly 'production' (the default is undefined, not
// 'production'), full stack traces with absolute filesystem paths went out.
//
// After: client gets an opaque correlation ID. Full detail goes to server
// logs only. The user reports the ID to support; support greps for it.
function errorHandler(err, req, res, next) {
  // Express quirk: if headers already sent, we can't write a new status.
  // Delegate to the default handler which just closes the connection.
  if (res.headersSent) return next(err);

  const errorId = crypto.randomUUID();

  // Server-side: everything. Structured so log aggregators can parse it.
  console.error(JSON.stringify({
    errorId,
    ts: new Date().toISOString(),
    method: req.method,
    path: req.originalUrl,
    message: err.message,
    stack: err.stack
  }));

  // Client-side: nothing but the ID.
  res.status(err.status || 500).json({
    error: 'Internal server error',
    errorId
  });
}

module.exports = {
  rateLimiter,
  requestLogger,
  errorHandler
};
