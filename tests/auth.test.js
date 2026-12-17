const request = require('supertest');
const jwt = require('jsonwebtoken');
const { createApp } = require('../src/app');
const { createDb } = require('../src/db');
const totp = require('../src/lib/totp');

const PASSWORD = 'CorrectHorse9Battery';

function makeApp(extra = {}) {
  return createApp({ db: createDb(':memory:'), bcryptRounds: 4, ...extra });
}

async function registerAndLogin(app, email = 'rimon@example.com') {
  await request(app).post('/api/auth/register').send({ email, password: PASSWORD });
  const res = await request(app).post('/api/auth/login').send({ email, password: PASSWORD });
  return { access: res.body.accessToken, cookie: res.headers['set-cookie'] };
}

describe('registration', () => {
  test('creates an account', async () => {
    const res = await request(makeApp()).post('/api/auth/register').send({ email: 'a@b.com', password: PASSWORD });
    expect(res.status).toBe(201);
  });

  test('rejects weak passwords', async () => {
    const res = await request(makeApp()).post('/api/auth/register').send({ email: 'a@b.com', password: 'short' });
    expect(res.status).toBe(400);
    expect(res.body.details[0].field).toBe('password');
  });

  test('duplicate email returns the same response (no user enumeration)', async () => {
    const app = makeApp();
    const first = await request(app).post('/api/auth/register').send({ email: 'a@b.com', password: PASSWORD });
    const second = await request(app).post('/api/auth/register').send({ email: 'A@B.com', password: PASSWORD });
    expect(second.status).toBe(first.status);
    expect(second.body).toEqual(first.body);
  });

  test('stores a bcrypt hash, never the password', async () => {
    const app = makeApp();
    await request(app).post('/api/auth/register').send({ email: 'a@b.com', password: PASSWORD });
    const row = app.locals.db.prepare('SELECT password_hash FROM users').get();
    expect(row.password_hash).toMatch(/^\$2[aby]\$/);
    expect(row.password_hash).not.toContain(PASSWORD);
  });
});

describe('login', () => {
  test('returns an access token and an httpOnly refresh cookie', async () => {
    const app = makeApp();
    const { access, cookie } = await registerAndLogin(app);
    expect(access).toBeTruthy();
    expect(cookie[0]).toMatch(/HttpOnly/);
    expect(cookie[0]).toMatch(/SameSite=Strict/);
  });

  test('same error for wrong password and unknown email', async () => {
    const app = makeApp();
    await request(app).post('/api/auth/register').send({ email: 'a@b.com', password: PASSWORD });
    const wrongPass = await request(app).post('/api/auth/login').send({ email: 'a@b.com', password: 'nope' });
    const noUser = await request(app).post('/api/auth/login').send({ email: 'x@y.com', password: 'nope' });
    expect(wrongPass.status).toBe(401);
    expect(noUser.status).toBe(401);
    expect(wrongPass.body).toEqual(noUser.body);
  });

  test('locks the account after 5 failed attempts', async () => {
    const app = makeApp();
    await request(app).post('/api/auth/register').send({ email: 'a@b.com', password: PASSWORD });
    for (let i = 0; i < 5; i++) {
      await request(app).post('/api/auth/login').send({ email: 'a@b.com', password: 'wrong' });
    }
    const res = await request(app).post('/api/auth/login').send({ email: 'a@b.com', password: PASSWORD });
    expect(res.status).toBe(423);
  });

  test('rate limits brute-force attempts', async () => {
    const app = makeApp({ rateLimit: { windowMs: 60000, authMax: 3 } });
    const codes = [];
    for (let i = 0; i < 4; i++) {
      const r = await request(app).post('/api/auth/login').send({ email: 'x@y.com', password: 'x' });
      codes.push(r.status);
    }
    expect(codes.at(-1)).toBe(429);
  });
});

describe('protected routes & JWT', () => {
  test('/me works with a valid token', async () => {
    const app = makeApp();
    const { access } = await registerAndLogin(app);
    const res = await request(app).get('/api/users/me').set('Authorization', `Bearer ${access}`);
    expect(res.status).toBe(200);
    expect(res.body.email).toBe('rimon@example.com');
    expect(res.body).not.toHaveProperty('password_hash');
  });

  test('rejects missing token', async () => {
    expect((await request(makeApp()).get('/api/users/me')).status).toBe(401);
  });

  test('rejects "alg: none" forged tokens', async () => {
    const app = makeApp();
    const forged = jwt.sign({ sub: '1', email: 'admin@x.com' }, null, {
      algorithm: 'none',
      issuer: 'secure-auth-api',
      audience: 'secure-auth-api-clients',
    });
    const res = await request(app).get('/api/users/me').set('Authorization', `Bearer ${forged}`);
    expect(res.status).toBe(401);
  });

  test('rejects tokens signed with another secret', async () => {
    const forged = jwt.sign({ sub: '1' }, 'attacker-secret', { issuer: 'secure-auth-api', audience: 'secure-auth-api-clients' });
    const res = await request(makeApp()).get('/api/users/me').set('Authorization', `Bearer ${forged}`);
    expect(res.status).toBe(401);
  });
});

describe('refresh token rotation', () => {
  test('rotates the refresh token', async () => {
    const app = makeApp();
    const { cookie } = await registerAndLogin(app);
    const res = await request(app).post('/api/auth/refresh').set('Cookie', cookie);
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTruthy();
    expect(res.headers['set-cookie'][0]).not.toEqual(cookie[0]);
  });

  test('reusing an old refresh token revokes the whole session family', async () => {
    const app = makeApp();
    const { cookie: oldCookie } = await registerAndLogin(app);
    const first = await request(app).post('/api/auth/refresh').set('Cookie', oldCookie);
    const newCookie = first.headers['set-cookie'];

    // attacker replays the stolen old token
    const replay = await request(app).post('/api/auth/refresh').set('Cookie', oldCookie);
    expect(replay.status).toBe(401);

    // the legitimate new token is now dead too
    const after = await request(app).post('/api/auth/refresh').set('Cookie', newCookie);
    expect(after.status).toBe(401);
  });

  test('logout revokes the refresh token', async () => {
    const app = makeApp();
    const { cookie } = await registerAndLogin(app);
    await request(app).post('/api/auth/logout').set('Cookie', cookie).expect(204);
    expect((await request(app).post('/api/auth/refresh').set('Cookie', cookie)).status).toBe(401);
  });
});

describe('two-factor authentication', () => {
  async function enable2fa(app) {
    const { access } = await registerAndLogin(app);
    const setup = await request(app).post('/api/auth/2fa/setup').set('Authorization', `Bearer ${access}`);
    expect(setup.body.qrCode).toMatch(/^data:image\/png;base64,/);
    const secret = setup.body.secret;
    // use the previous step so the login step below gets a fresh, unused code
    const code = totp.generate(secret, Date.now() - 30000);
    await request(app).post('/api/auth/2fa/enable').set('Authorization', `Bearer ${access}`).send({ code }).expect(200);
    return { secret, access };
  }

  test('login requires a TOTP code once 2FA is enabled', async () => {
    const app = makeApp();
    const { secret } = await enable2fa(app);

    const step1 = await request(app).post('/api/auth/login').send({ email: 'rimon@example.com', password: PASSWORD });
    expect(step1.body.mfaRequired).toBe(true);
    expect(step1.body.accessToken).toBeUndefined();

    const step2 = await request(app)
      .post('/api/auth/login/2fa')
      .send({ mfaToken: step1.body.mfaToken, code: totp.generate(secret) });
    expect(step2.status).toBe(200);
    expect(step2.body.accessToken).toBeTruthy();
  });

  test('rejects a wrong TOTP code', async () => {
    const app = makeApp();
    await enable2fa(app);
    const step1 = await request(app).post('/api/auth/login').send({ email: 'rimon@example.com', password: PASSWORD });
    const res = await request(app).post('/api/auth/login/2fa').send({ mfaToken: step1.body.mfaToken, code: '000000' });
    expect(res.status).toBe(401);
  });

  test('blocks TOTP code replay', async () => {
    const app = makeApp();
    const { secret } = await enable2fa(app);
    const code = totp.generate(secret);

    const a = await request(app).post('/api/auth/login').send({ email: 'rimon@example.com', password: PASSWORD });
    await request(app).post('/api/auth/login/2fa').send({ mfaToken: a.body.mfaToken, code }).expect(200);

    const b = await request(app).post('/api/auth/login').send({ email: 'rimon@example.com', password: PASSWORD });
    const replay = await request(app).post('/api/auth/login/2fa').send({ mfaToken: b.body.mfaToken, code });
    expect(replay.status).toBe(401);
  });

  test('TOTP secret is encrypted at rest', async () => {
    const app = makeApp();
    const { secret } = await enable2fa(app);
    const row = app.locals.db.prepare('SELECT totp_secret_enc FROM users').get();
    expect(row.totp_secret_enc).not.toContain(secret);
  });
});

describe('TOTP implementation', () => {
  // Official test vector from RFC 6238 (secret "12345678901234567890", T=59s → 94287082, 8 digits).
  // Our codes are 6 digits, i.e. the last 6 digits: 287082
  test('matches RFC 6238 test vector', () => {
    const secret = totp.base32Encode(Buffer.from('12345678901234567890'));
    expect(totp.generate(secret, 59 * 1000)).toBe('287082');
  });
});

describe('hardening', () => {
  test('sets security headers and hides X-Powered-By', async () => {
    const res = await request(makeApp()).get('/health');
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  test('rejects oversized payloads', async () => {
    const res = await request(makeApp())
      .post('/api/auth/login')
      .send({ email: 'a@b.com', password: 'x'.repeat(20000) });
    expect(res.status).toBe(413);
  });
});
