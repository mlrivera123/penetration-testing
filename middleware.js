const rateLimitStore = new Map();

const WINDOW_MS = 60 * 1000;
const DEFAULT_LIMIT = Number(process.env.RATE_LIMIT_MAX || 100);
const LOGIN_LIMIT = Number(process.env.RATE_LIMIT_LOGIN_MAX || 10);

function getClientIp(req) {
  // req.ip respects Express proxy configuration. We avoid trusting raw
  // X-Forwarded-For headers here because clients can spoof them.
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getRateLimitKey(req) {
  return `${getClientIp(req)}:${req.path}`;
}

function getLimitForRequest(req) {
  // Authentication endpoints get a tighter bucket because they are the primary
  // brute-force target.
  if (req.path === '/api/auth/login') {
    return LOGIN_LIMIT;
  }

  return DEFAULT_LIMIT;
}

function pruneExpiredEntries(now) {
  for (const [key, entry] of rateLimitStore.entries()) {
    if (now - entry.windowStart > WINDOW_MS) {
      rateLimitStore.delete(key);
    }
  }
}

function rateLimiter(req, res, next) {
  const now = Date.now();
  const key = getRateLimitKey(req);
  const limit = getLimitForRequest(req);

  pruneExpiredEntries(now);

  if (!rateLimitStore.has(key)) {
    rateLimitStore.set(key, { count: 1, windowStart: now });
    return next();
  }

  const entry = rateLimitStore.get(key);

  if (now - entry.windowStart > WINDOW_MS) {
    rateLimitStore.set(key, { count: 1, windowStart: now });
    return next();
  }

  entry.count += 1;

  if (entry.count > limit) {
    const retryAfterSeconds = Math.ceil((WINDOW_MS - (now - entry.windowStart)) / 1000);
    res.set('Retry-After', String(retryAfterSeconds));
    return res.status(429).json({ error: 'Too many requests' });
  }

  next();
}

function requestLogger(req, res, next) {
  const start = Date.now();
  res.on('finish', () => {
    const duration = Date.now() - start;
    console.log(`${getClientIp(req)} ${req.method} ${req.originalUrl} ${res.statusCode} ${duration}ms`);
  });
  next();
}

function errorHandler(err, req, res, next) {
  const statusCode = Number.isInteger(err.statusCode) ? err.statusCode : 500;
  const isProduction = process.env.NODE_ENV === 'production';

  // Detailed errors stay in server logs; production clients receive a generic
  // 5xx message so stack traces do not become an information disclosure issue.
  console.error(err.stack || err.message);

  const response = {
    error: statusCode >= 500 ? 'Internal server error' : err.message
  };

  if (!isProduction) {
    response.message = err.message;
  }

  res.status(statusCode).json(response);
}

module.exports = {
  rateLimiter,
  requestLogger,
  errorHandler
};
