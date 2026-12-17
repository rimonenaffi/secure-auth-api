require('dotenv').config({ quiet: true });

const env = process.env.NODE_ENV || 'development';
const isProd = env === 'production';

function required(name, fallbackForDev) {
  const value = process.env[name];
  if (value) return value;
  if (isProd) throw new Error(`Missing required environment variable: ${name}`);
  return fallbackForDev;
}

const config = {
  env,
  isProd,
  port: Number(process.env.PORT) || 3000,
  dbPath: process.env.DB_PATH || './data/auth.db',

  jwt: {
    accessSecret: required('JWT_ACCESS_SECRET', 'dev-only-access-secret-change-me-please-32+'),
    mfaSecret: required('JWT_MFA_SECRET', 'dev-only-mfa-secret-change-me-please-32+'),
    accessTtl: process.env.ACCESS_TOKEN_TTL || '15m',
    mfaTtl: '5m',
    issuer: 'secure-auth-api',
    audience: 'secure-auth-api-clients',
  },

  refreshTokenDays: Number(process.env.REFRESH_TOKEN_DAYS) || 7,

  // 32-byte key (64 hex chars) used to encrypt TOTP secrets at rest with AES-256-GCM
  encryptionKey: required('ENCRYPTION_KEY', 'a'.repeat(64)),

  bcryptRounds: Number(process.env.BCRYPT_ROUNDS) || 12,

  lockout: {
    maxAttempts: 5,
    minutes: 15,
  },

  rateLimit: {
    windowMs: 15 * 60 * 1000,
    authMax: Number(process.env.AUTH_RATE_LIMIT) || 20,
  },

  // Set to true when running behind Nginx / a load balancer, so rate limiting sees the real client IP
  trustProxy: process.env.TRUST_PROXY === 'true',

  corsOrigin:process.env.CORS_ORIGIN || 'http://localhost:5173',
};

if (config.isProd) {
  for (const s of [config.jwt.accessSecret, config.jwt.mfaSecret]) {
    if (s.length < 32) throw new Error('JWT secrets must be at least 32 characters');
  }
  if (!/^[0-9a-f]{64}$/i.test(config.encryptionKey)) {
    throw new Error('ENCRYPTION_KEY must be 64 hex characters (32 bytes)');
  }
}

module.exports = config;
