# Authentication Security Rules

## JWT Security Patterns

### ✅ Secure Practices

```javascript
// Use strong algorithms
const token = jwt.sign(payload, secret, {
  algorithm: 'RS256',  // Prefer RS256 over HS256 for distributed systems
  expiresIn: '15m',    // Short-lived access tokens
  issuer: 'your-app',
  audience: 'your-api'
});

// Verify with explicit algorithm
jwt.verify(token, publicKey, {
  algorithms: ['RS256'],  // ALWAYS specify allowed algorithms
  issuer: 'your-app',
  audience: 'your-api'
});
```

### ❌ Insecure Patterns

```javascript
// VULNERABLE: Algorithm confusion attack
jwt.verify(token, secret);  // No algorithm specified!

// VULNERABLE: Using 'none' algorithm
jwt.sign(payload, '', { algorithm: 'none' });

// VULNERABLE: Weak secret
const secret = 'password123';

// VULNERABLE: Token in URL
app.get('/api/data?token=' + token);

// VULNERABLE: No expiration
jwt.sign(payload, secret);  // Missing expiresIn
```

### JWT Configuration Checklist

- [ ] Use RS256 or ES256 for distributed systems
- [ ] Set short expiration (15 min for access tokens)
- [ ] Implement refresh token rotation
- [ ] Store tokens in httpOnly cookies (not localStorage)
- [ ] Validate `iss`, `aud`, `exp` claims
- [ ] Use strong secrets (256+ bits for HS256)
- [ ] Implement token revocation mechanism

---

## Password Hashing Requirements

### ✅ Secure Hashing

```javascript
// Node.js with bcrypt
const bcrypt = require('bcrypt');
const SALT_ROUNDS = 12;  // Minimum 10, recommended 12+

async function hashPassword(password) {
  return bcrypt.hash(password, SALT_ROUNDS);
}

async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}
```

```python
# Python with argon2
from argon2 import PasswordHasher

ph = PasswordHasher(
    time_cost=3,        # Iterations
    memory_cost=65536,  # 64MB
    parallelism=4
)

hash = ph.hash(password)
ph.verify(hash, password)
```

### ❌ Insecure Patterns

```javascript
// CRITICAL: Plain text storage
user.password = password;

// CRITICAL: MD5/SHA1
const hash = crypto.createHash('md5').update(password).digest('hex');

// HIGH: Insufficient rounds
bcrypt.hash(password, 4);  // Too low!

// HIGH: Custom hashing
const hash = sha256(password + 'static_salt');
```

### Password Requirements

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| Length | 8 chars | 12+ chars |
| Bcrypt rounds | 10 | 12+ |
| Argon2 memory | 32MB | 64MB+ |
| Argon2 iterations | 2 | 3+ |

---

## Session Management

### ✅ Secure Session Configuration

```javascript
// Express session
app.use(session({
  secret: process.env.SESSION_SECRET,  // Strong, unique secret
  name: '__Host-session',              // Secure cookie prefix
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: true,          // HTTPS only
    httpOnly: true,        // No JS access
    sameSite: 'strict',    // CSRF protection
    maxAge: 3600000,       // 1 hour
    domain: undefined,     // Don't set for __Host- prefix
    path: '/'
  },
  store: new RedisStore({ client: redisClient })  // External store
}));
```

### Session Security Checklist

- [ ] Regenerate session ID after login
- [ ] Implement absolute timeout (e.g., 24 hours)
- [ ] Implement idle timeout (e.g., 30 minutes)
- [ ] Use secure, httpOnly, sameSite cookies
- [ ] Store sessions server-side (Redis, database)
- [ ] Invalidate sessions on logout
- [ ] Invalidate all sessions on password change

### Session Invalidation

```javascript
// On password change - invalidate all sessions
async function changePassword(userId, newPassword) {
  await updatePassword(userId, newPassword);
  await sessionStore.destroyAllForUser(userId);
}

// On logout - invalidate current session
app.post('/logout', (req, res) => {
  req.session.destroy();
  res.clearCookie('__Host-session');
});
```

---

## OAuth Security

### ✅ Secure OAuth Implementation

```javascript
// Use state parameter to prevent CSRF
const state = crypto.randomBytes(32).toString('hex');
req.session.oauthState = state;

const authUrl = `https://provider.com/oauth/authorize?
  client_id=${CLIENT_ID}&
  redirect_uri=${encodeURIComponent(REDIRECT_URI)}&
  response_type=code&
  state=${state}&
  scope=openid%20profile%20email`;

// Verify state on callback
app.get('/callback', (req, res) => {
  if (req.query.state !== req.session.oauthState) {
    return res.status(403).send('Invalid state');
  }
  // Exchange code for tokens...
});
```

### OAuth Security Checklist

- [ ] Always use `state` parameter
- [ ] Use PKCE for public clients (mobile, SPA)
- [ ] Validate redirect_uri strictly
- [ ] Store tokens securely (encrypted)
- [ ] Implement token refresh
- [ ] Validate ID token signatures
- [ ] Check `aud` and `iss` claims

### PKCE Implementation

```javascript
// Generate code verifier and challenge
const codeVerifier = crypto.randomBytes(32)
  .toString('base64url');

const codeChallenge = crypto.createHash('sha256')
  .update(codeVerifier)
  .digest('base64url');

// Include in authorization request
const authUrl = `...&code_challenge=${codeChallenge}&code_challenge_method=S256`;

// Include verifier in token request
const tokenResponse = await fetch(tokenEndpoint, {
  method: 'POST',
  body: new URLSearchParams({
    code: authCode,
    code_verifier: codeVerifier,
    // ...
  })
});
```

---

## Two-Factor Authentication (2FA)

### ✅ TOTP Implementation

```javascript
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');

// Generate secret
function generateTOTPSecret(user) {
  const secret = speakeasy.generateSecret({
    name: `YourApp:${user.email}`,
    issuer: 'YourApp'
  });

  // Store secret.base32 encrypted in database
  return {
    secret: secret.base32,
    qrCodeUrl: secret.otpauth_url
  };
}

// Verify token
function verifyTOTP(secret, token) {
  return speakeasy.totp.verify({
    secret: secret,
    encoding: 'base32',
    token: token,
    window: 1  // Allow 1 step tolerance
  });
}
```

### 2FA Security Requirements

- [ ] Generate backup codes (8-10 single-use codes)
- [ ] Encrypt 2FA secrets at rest
- [ ] Rate limit verification attempts
- [ ] Allow 1-step window tolerance max
- [ ] Require 2FA for sensitive operations
- [ ] Provide secure recovery flow

### Backup Codes

```javascript
function generateBackupCodes(count = 10) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    // Generate 8-character alphanumeric codes
    codes.push(crypto.randomBytes(4).toString('hex').toUpperCase());
  }
  // Store hashed versions
  return codes;
}
```

---

## Rate Limiting on Auth Endpoints

### ✅ Secure Rate Limiting

```javascript
const rateLimit = require('express-rate-limit');
const RedisStore = require('rate-limit-redis');

// Strict limiter for login
const loginLimiter = rateLimit({
  store: new RedisStore({ client: redisClient }),
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: 5,                      // 5 attempts
  skipSuccessfulRequests: true,
  keyGenerator: (req) => {
    // Rate limit by IP + username combination
    return `${req.ip}:${req.body.username}`;
  },
  handler: (req, res) => {
    res.status(429).json({
      error: 'Too many login attempts. Please try again later.'
    });
  }
});

// Progressive delays
const progressiveDelay = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  handler: async (req, res) => {
    const attempts = await getFailedAttempts(req.body.username);
    const delay = Math.min(attempts * 1000, 30000);  // Max 30s
    await sleep(delay);
    res.status(429).json({ error: 'Rate limited' });
  }
});

app.post('/login', loginLimiter, progressiveDelay, loginHandler);
app.post('/register', rateLimit({ windowMs: 3600000, max: 3 }));
app.post('/forgot-password', rateLimit({ windowMs: 3600000, max: 3 }));
```

### Rate Limiting Guidelines

| Endpoint | Window | Max Attempts |
|----------|--------|--------------|
| Login | 15 min | 5 |
| Register | 1 hour | 3 |
| Password Reset | 1 hour | 3 |
| 2FA Verify | 5 min | 3 |
| API (authenticated) | 1 min | 100 |
| API (unauthenticated) | 1 min | 20 |

---

## Common Vulnerabilities

### Timing Attacks

```javascript
// VULNERABLE: Early return reveals user existence
if (!user) return res.status(401).send('User not found');
if (!validPassword) return res.status(401).send('Wrong password');

// SECURE: Constant-time comparison
const crypto = require('crypto');

function secureCompare(a, b) {
  if (a.length !== b.length) {
    return crypto.timingSafeEqual(
      Buffer.from(a.padEnd(b.length)),
      Buffer.from(b)
    ) && false;
  }
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

// Always perform all checks
const user = await findUser(username);
const validPassword = user ? await bcrypt.compare(password, user.hash) : false;
if (!user || !validPassword) {
  return res.status(401).json({ error: 'Invalid credentials' });
}
```

### Account Enumeration

```javascript
// VULNERABLE: Different messages
"User not found" vs "Wrong password"

// SECURE: Generic message
"Invalid credentials"

// SECURE: Same response time for both cases
```
