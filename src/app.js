const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const { rateLimit } = require('express-rate-limit');

const defaultConfig = require('./config');
const { createDb } = require('./db');
const { createTokenService } = require('./lib/tokens');
const { createAuthRouter } = require('./routes/auth');
const { requireAuth, notFound, errorHandler } = require('./middleware');

function createApp(overrides = {}) {
  const config = { ...defaultConfig, ...overrides };
  const db = overrides.db || createDb(config.dbPath);
  const tokens = createTokenService(db, config);

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', 1);

  app.use(helmet());
  app.use(cors({ origin: config.corsOrigin, credentials: true }));
  app.use(express.json({ limit: '10kb' })); // small bodies only → limits DoS via huge payloads
  app.use(cookieParser());

  const authLimiter = rateLimit({
    windowMs: config.rateLimit.windowMs,
    limit: config.rateLimit.authMax,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: 'Too many requests, please try again later.' },
  });

  app.get('/health', (req, res) => res.json({ status: 'ok' }));

  app.use('/api/auth', createAuthRouter({ db, config, tokens, authLimiter }));

  app.get('/api/users/me', requireAuth(tokens), (req, res) => {
    const user = db
      .prepare('SELECT id, email, totp_enabled AS twoFactorEnabled, created_at AS createdAt FROM users WHERE id = ?')
      .get(req.user.id);
    res.json({ ...user, twoFactorEnabled: Boolean(user.twoFactorEnabled) });
  });

  app.use(notFound);
  app.use(errorHandler);

  app.locals.db = db;
  return app;
}

module.exports = { createApp };
