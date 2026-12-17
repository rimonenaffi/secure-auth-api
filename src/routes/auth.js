const express = require('express');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const QRCode = require('qrcode');
const totp = require('../lib/totp');
const { encrypt, decrypt } = require('../lib/crypto');
const { HttpError, validate, requireAuth } = require('../middleware');

const REFRESH_COOKIE = 'refresh_token';

const email = z.string().trim().toLowerCase().email().max(254);
const password = z
  .string()
  .min(12, 'Password must be at least 12 characters')
  // bcrypt silently ignores everything after 72 bytes, so reject longer inputs
  .refine((p) => Buffer.byteLength(p, 'utf8') <= 72, 'Password must be at most 72 bytes')
  .refine((p) => /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p), 'Password needs upper, lower case letters and a number');

const schemas = {
  register: z.object({ email, password }),
  login: z.object({ email, password: z.string().min(1).max(200) }),
  mfa: z.object({ mfaToken: z.string().min(1), code: z.string().regex(/^\d{6}$/, 'Code must be 6 digits') }),
  code: z.object({ code: z.string().regex(/^\d{6}$/, 'Code must be 6 digits') }),
  disable2fa: z.object({ password: z.string().min(1).max(200), code: z.string().regex(/^\d{6}$/) }),
};

function createAuthRouter({ db, config, tokens, authLimiter }) {
  const router = express.Router();
  const auth = requireAuth(tokens);

  // A real hash of a random string: used to keep response time the same
  // whether the email exists or not (prevents user enumeration by timing)
  const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', config.bcryptRounds);

  const audit = (userId, event, req) =>
    db.prepare('INSERT INTO audit_log (user_id, event, ip) VALUES (?, ?, ?)').run(userId, event, req.ip);

  const findUserByEmail = (e) => db.prepare('SELECT * FROM users WHERE email = ?').get(e);
  const findUserById = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);

  function setRefreshCookie(res, token, expiresAt) {
    res.cookie(REFRESH_COOKIE, token, {
      httpOnly: true, // not readable by JavaScript → safe from XSS token theft
      secure: config.isProd,
      sameSite: 'strict', // not sent on cross-site requests → CSRF protection
      path: '/api/auth',
      expires: new Date(expiresAt * 1000),
    });
  }

  function issueSession(res, user) {
    const { token, expiresAt } = tokens.issueRefreshToken(user.id);
    setRefreshCookie(res, token, expiresAt);
    return { accessToken: tokens.signAccessToken(user), tokenType: 'Bearer', expiresIn: config.jwt.accessTtl };
  }

  // ---------- Register ----------
  router.post('/register', authLimiter, validate(schemas.register), async (req, res) => {
    const { email: e, password: p } = req.body;
    const hash = await bcrypt.hash(p, config.bcryptRounds);
    try {
      const info = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)').run(e, hash);
      audit(info.lastInsertRowid, 'register', req);
    } catch (err) {
      if (err.errcode !== 2067) throw err; // 2067 = SQLITE_CONSTRAINT_UNIQUE
      // Same response for existing emails, so attackers can't discover who has an account
    }
    res.status(201).json({ message: 'If this email can be registered, the account is ready. Please log in.' });
  });

  // ---------- Login ----------
  router.post('/login', authLimiter, validate(schemas.login), async (req, res) => {
    const { email: e, password: p } = req.body;
    const user = findUserByEmail(e);
    const now = Math.floor(Date.now() / 1000);

    if (user?.locked_until && user.locked_until > now) {
      throw new HttpError(423, 'Account temporarily locked. Try again later.');
    }

    const ok = await bcrypt.compare(p, user ? user.password_hash : DUMMY_HASH);

    if (!user || !ok) {
      if (user) {
        const attempts = user.failed_attempts + 1;
        const lock = attempts >= config.lockout.maxAttempts ? now + config.lockout.minutes * 60 : null;
        db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(lock ? 0 : attempts, lock, user.id);
        audit(user.id, lock ? 'account_locked' : 'login_failed', req);
      }
      throw new HttpError(401, 'Invalid email or password');
    }

    db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(user.id);

    if (user.totp_enabled) {
      audit(user.id, 'login_password_ok_mfa_pending', req);
      return res.json({ mfaRequired: true, mfaToken: tokens.signMfaToken(user) });
    }

    audit(user.id, 'login_success', req);
    res.json(issueSession(res, user));
  });

  // ---------- Login step 2: TOTP ----------
  router.post('/login/2fa', authLimiter, validate(schemas.mfa), (req, res) => {
    let payload;
    try {
      payload = tokens.verifyMfaToken(req.body.mfaToken);
    } catch {
      throw new HttpError(401, 'Invalid or expired MFA token');
    }
    const user = findUserById(Number(payload.sub));
    if (!user || !user.totp_enabled) throw new HttpError(401, 'Invalid MFA request');

    const secret = decrypt(user.totp_secret_enc, config.encryptionKey);
    const step = totp.verify(secret, req.body.code);
    // Reject codes from a step we already accepted (replay protection)
    if (step === null || (user.totp_last_step !== null && step <= user.totp_last_step)) {
      audit(user.id, 'mfa_failed', req);
      throw new HttpError(401, 'Invalid 2FA code');
    }
    db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, user.id);
    audit(user.id, 'login_success_mfa', req);
    res.json(issueSession(res, user));
  });

  // ---------- Refresh (rotation + reuse detection) ----------
  router.post('/refresh', authLimiter, (req, res) => {
    const token = req.cookies?.[REFRESH_COOKIE];
    if (!token) throw new HttpError(401, 'Missing refresh token');

    const result = tokens.rotateRefreshToken(token);
    if (result.error) {
      res.clearCookie(REFRESH_COOKIE, { path: '/api/auth' });
      if (result.error === 'reused') audit(result.userId, 'refresh_token_reuse_detected', req);
      throw new HttpError(401, 'Invalid refresh token');
    }

    const user = findUserById(result.userId);
    setRefreshCookie(res, result.token, result.expiresAt);
    res.json({ accessToken: tokens.signAccessToken(user), tokenType: 'Bearer', expiresIn: config.jwt.accessTtl });
  });

  // ---------- Logout ----------
  router.post('/logout', (req, res) => {
    const token = req.cookies?.[REFRESH_COOKIE];
    if (token) tokens.revokeRefreshToken(token);
    res.clearCookie(REFRESH_COOKIE, { path: '/api/auth' });
    res.status(204).end();
  });

  router.post('/logout-all', auth, (req, res) => {
    tokens.revokeAllForUser(req.user.id);
    res.clearCookie(REFRESH_COOKIE, { path: '/api/auth' });
    audit(req.user.id, 'logout_all', req);
    res.status(204).end();
  });

  // ---------- 2FA management ----------
  router.post('/2fa/setup', auth, async (req, res) => {
    const user = findUserById(req.user.id);
    if (user.totp_enabled) throw new HttpError(409, '2FA is already enabled');

    const secret = totp.generateSecret();
    db.prepare('UPDATE users SET totp_secret_enc = ? WHERE id = ?').run(encrypt(secret, config.encryptionKey), user.id);

    const uri = totp.otpauthUri(secret, user.email);
    res.json({ secret, otpauthUri: uri, qrCode: await QRCode.toDataURL(uri) });
  });

  router.post('/2fa/enable', auth, validate(schemas.code), (req, res) => {
    const user = findUserById(req.user.id);
    if (!user.totp_secret_enc) throw new HttpError(400, 'Call /2fa/setup first');
    if (user.totp_enabled) throw new HttpError(409, '2FA is already enabled');

    const step = totp.verify(decrypt(user.totp_secret_enc, config.encryptionKey), req.body.code);
    if (step === null) throw new HttpError(400, 'Invalid 2FA code');

    db.prepare('UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?').run(step, user.id);
    audit(user.id, '2fa_enabled', req);
    res.json({ message: '2FA enabled' });
  });

  router.post('/2fa/disable', auth, validate(schemas.disable2fa), async (req, res) => {
    const user = findUserById(req.user.id);
    if (!user.totp_enabled) throw new HttpError(400, '2FA is not enabled');

    const passwordOk = await bcrypt.compare(req.body.password, user.password_hash);
    const step = totp.verify(decrypt(user.totp_secret_enc, config.encryptionKey), req.body.code);
    if (!passwordOk || step === null) throw new HttpError(401, 'Invalid password or 2FA code');

    db.prepare('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?').run(user.id);
    tokens.revokeAllForUser(user.id); // security change → end all other sessions
    audit(user.id, '2fa_disabled', req);
    res.json({ message: '2FA disabled. All sessions were signed out.' });
  });

  return router;
}

module.exports = { createAuthRouter };
