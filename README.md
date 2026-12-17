# 🔐 Secure Auth API

![CI](https://github.com/rimonenaffi/secure-auth-api/actions/workflows/ci.yml/badge.svg)
![Node](https://img.shields.io/badge/Node.js-22.13%2B-339933?logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-5-000000?logo=express)
![Tests](https://img.shields.io/badge/tests-22%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

An authentication backend built with security as the main feature, not an afterthought.
It implements the protections real-world login systems need, and each one is covered by an automated test.

> Built as a learning project to understand **how authentication gets attacked** and **how to defend it**.

---

## ✨ Features

| Feature | How it's done |
|---|---|
| Password hashing | **bcrypt** (cost 12), passwords limited to 72 bytes (bcrypt's real limit) |
| Access tokens | Short-lived **JWT** (15 min), algorithm pinned to `HS256`, issuer + audience checked |
| Refresh tokens | Random 384-bit tokens in an **httpOnly, SameSite=Strict cookie**; only the SHA-256 hash is stored |
| Token rotation | Every refresh issues a new token, and **reusing an old token revokes the whole session family** |
| Two-factor auth | **TOTP (RFC 6238) written from scratch**, QR code setup, ±30s drift window, **replay protection** |
| Secrets at rest | TOTP secrets encrypted with **AES-256-GCM** |
| Brute-force defense | **Rate limiting** on auth routes + **account lockout** after 5 failed attempts |
| User enumeration | Same response for existing/unknown emails, and a dummy bcrypt compare keeps timing equal |
| Input validation | **zod** schemas on every body; 10 KB payload limit |
| HTTP hardening | **helmet** security headers, `X-Powered-By` removed, strict CORS |
| Audit log | Logins, failures, lockouts, 2FA changes and token-reuse events are recorded |
| Deployment | **Docker** (non-root, read-only filesystem), **GitHub Actions** CI with tests + `npm audit` |

---

## 🛡️ Threat model: attack → defense

| Attack | Defense in this project | Test |
|---|---|---|
| Password database leak | bcrypt hashes; refresh tokens stored as hashes; TOTP secrets encrypted | ✅ |
| Credential stuffing / brute force | Rate limit (429) + lockout (423) | ✅ |
| Forged JWT (`alg: none`, wrong key) | Algorithm whitelist + signature verification | ✅ |
| Stolen refresh token | Rotation + reuse detection → whole family revoked | ✅ |
| XSS stealing tokens | Refresh token in an `httpOnly` cookie, never in JS | ✅ |
| CSRF on refresh | `SameSite=Strict` cookie scoped to `/api/auth` | ✅ |
| Phished / leaked password | TOTP 2FA as a second factor | ✅ |
| Reused 2FA code | Last accepted time-step stored; older codes rejected | ✅ |
| Account enumeration | Identical responses + constant-time password path | ✅ |
| Large payload DoS | 10 KB JSON limit (413) | ✅ |

---

## 🏗️ Architecture

```
src/
├── server.js            # entry point
├── app.js               # express app factory (middleware, routes)
├── config.js            # env config, refuses to start in prod without secrets
├── db.js                # SQLite schema (users, refresh_tokens, audit_log)
├── lib/
│   ├── totp.js          # RFC 6238 TOTP from scratch (HMAC-SHA1, base32)
│   ├── tokens.js        # JWT + refresh token rotation / reuse detection
│   └── crypto.js        # AES-256-GCM, SHA-256, secure random tokens
├── middleware/index.js  # validation, auth guard, safe error handler
└── routes/auth.js       # register, login, 2FA, refresh, logout
tests/auth.test.js       # 22 tests (Jest + Supertest)
```

### Login flow with 2FA

```mermaid
sequenceDiagram
    participant C as Client
    participant A as API
    C->>A: POST /login (email, password)
    A-->>C: { mfaRequired: true, mfaToken } (valid 5 min)
    C->>A: POST /login/2fa (mfaToken, 6-digit code)
    A-->>C: accessToken (15 min) + refresh cookie (7 days)
    C->>A: GET /users/me (Bearer accessToken)
    A-->>C: user profile
    C->>A: POST /refresh (cookie)
    A-->>C: new accessToken + new refresh cookie (old one revoked)
```

---

## 🚀 Getting started

```bash
git clone https://github.com/rimonenaffi/secure-auth-api.git
cd secure-auth-api
npm install
cp .env.example .env      # then fill in the secrets (commands are inside the file)
npm run dev               # http://localhost:3000
npm test                  # run the test suite
```

### With Docker

```bash
cp .env.example .env      # fill in the secrets
docker compose up --build
```

---

## 📡 API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/auth/register` | – | Create an account |
| `POST` | `/api/auth/login` | – | Log in; returns tokens, or `mfaRequired` |
| `POST` | `/api/auth/login/2fa` | mfaToken | Second step with the TOTP code |
| `POST` | `/api/auth/refresh` | cookie | Rotate the refresh token, get a new access token |
| `POST` | `/api/auth/logout` | cookie | Revoke the current session |
| `POST` | `/api/auth/logout-all` | Bearer | Revoke every session of the user |
| `POST` | `/api/auth/2fa/setup` | Bearer | Get the secret + QR code |
| `POST` | `/api/auth/2fa/enable` | Bearer | Confirm with a code to turn 2FA on |
| `POST` | `/api/auth/2fa/disable` | Bearer | Needs password + code; signs out all sessions |
| `GET` | `/api/users/me` | Bearer | Current user |
| `GET` | `/health` | – | Health check |

Ready-made requests are in [`requests.http`](requests.http) (VS Code REST Client).

---

## ✅ Tests

```
registration      creates account · rejects weak passwords · no enumeration · stores bcrypt hash
login             httpOnly cookie · same error for bad email/password · lockout · rate limit
JWT               /me with valid token · missing token · alg:none forgery · wrong secret
refresh tokens    rotation · reuse detection revokes family · logout revokes
2FA               login needs code · wrong code rejected · replay blocked · secret encrypted
TOTP              matches the official RFC 6238 test vector
hardening         security headers · oversized payload rejected
```

---

## 📚 What I learned

- Why access tokens should be short-lived and refresh tokens should be rotated
- How TOTP actually works: HMAC over a time counter, then dynamic truncation (RFC 4226 / 6238)
- How small details leak information (different error messages, response timing)
- Why the JWT algorithm must be pinned on the server

## 🔭 Roadmap

- [ ] Email verification & password reset (single-use, expiring tokens)
- [ ] Recovery codes for 2FA
- [ ] PostgreSQL + Redis for the rate-limit store
- [ ] Role-based access control (RBAC)

---

Made by **[Rimon](https://github.com/rimonenaffi)** · MIT License
