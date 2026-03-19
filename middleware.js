const rateLimit = {};

function rateLimiter(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
  const now = Date.now();

  if (!rateLimit[ip]) {
    rateLimit[ip] = { count: 1, firstRequest: now };
    return next();
  }

  if (now - rateLimit[ip].firstRequest > 60000) {
    rateLimit[ip] = { count: 1, firstRequest: now };
    return next();
  }

  rateLimit[ip].count++;

  if (rateLimit[ip].count > 100) {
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

function errorHandler(err, req, res, next) {
  console.error(err.stack);
  res.status(500).json({
    error: 'Internal server error',
    message: err.message,
    stack: process.env.NODE_ENV === 'production' ? undefined : err.stack
  });
}

module.exports = {
  rateLimiter,
  requestLogger,
  errorHandler
};
