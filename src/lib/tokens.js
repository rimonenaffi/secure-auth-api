const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { sha256, randomToken } = require('./crypto');

function createTokenService(db, config) {
  const { jwt: j } = config;

  function signAccessToken(user) {
    return jwt.sign({ email: user.email }, j.accessSecret, {
      algorithm: 'HS256',
      subject: String(user.id),
      expiresIn: j.accessTtl,
      issuer: j.issuer,
      audience: j.audience,
    });
  }

  function verifyAccessToken(token) {
    // Pinning the algorithm blocks "alg: none" and algorithm-confusion attacks
    return jwt.verify(token, j.accessSecret, {
      algorithms: ['HS256'],
      issuer: j.issuer,
      audience: j.audience,
    });
  }

  function signMfaToken(user) {
    return jwt.sign({ purpose: 'mfa' }, j.mfaSecret, {
      algorithm: 'HS256',
      subject: String(user.id),
      expiresIn: j.mfaTtl,
      issuer: j.issuer,
    });
  }

  function verifyMfaToken(token) {
    const payload = jwt.verify(token, j.mfaSecret, { algorithms: ['HS256'], issuer: j.issuer });
    if (payload.purpose !== 'mfa') throw new Error('Wrong token purpose');
    return payload;
  }

  // Refresh tokens are random strings; only their SHA-256 hash is stored,
  // so a database leak doesn't hand out valid sessions.
  function issueRefreshToken(userId, familyId = crypto.randomUUID()) {
    const token = randomToken();
    const expiresAt = Math.floor(Date.now() / 1000) + config.refreshTokenDays * 86400;
    db.prepare(
      'INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at) VALUES (?, ?, ?, ?)'
    ).run(userId, sha256(token), familyId, expiresAt);
    return { token, expiresAt };
  }

  /**
   * Rotation with reuse detection:
   * every refresh revokes the old token and issues a new one in the same "family".
   * If an already-revoked token is presented again, someone stole it, so the whole family is revoked.
   */
  function rotateRefreshToken(token) {
    const row = db.prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?').get(sha256(token));
    const now = Math.floor(Date.now() / 1000);

    if (!row) return { error: 'invalid' };
    if (row.revoked_at) {
      revokeFamily(row.family_id);
      return { error: 'reused', userId: row.user_id };
    }
    if (row.expires_at < now) return { error: 'expired' };

    db.prepare('UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?').run(now, row.id);
    const next = issueRefreshToken(row.user_id, row.family_id);
    return { userId: row.user_id, ...next };
  }

  function revokeRefreshToken(token) {
    const row = db.prepare('SELECT family_id FROM refresh_tokens WHERE token_hash = ?').get(sha256(token));
    if (row) revokeFamily(row.family_id);
  }

  function revokeFamily(familyId) {
    db.prepare('UPDATE refresh_tokens SET revoked_at = unixepoch() WHERE family_id = ? AND revoked_at IS NULL').run(familyId);
  }

  function revokeAllForUser(userId) {
    db.prepare('UPDATE refresh_tokens SET revoked_at = unixepoch() WHERE user_id = ? AND revoked_at IS NULL').run(userId);
  }

  return {
    signAccessToken,
    verifyAccessToken,
    signMfaToken,
    verifyMfaToken,
    issueRefreshToken,
    rotateRefreshToken,
    revokeRefreshToken,
    revokeAllForUser,
  };
}

module.exports = { createTokenService };
