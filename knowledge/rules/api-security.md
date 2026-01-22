# API Security Rules

## Input Validation

### ✅ Secure Validation Patterns

```javascript
// Using Zod for runtime validation
const { z } = require('zod');

const UserSchema = z.object({
  email: z.string().email().max(255),
  username: z.string()
    .min(3)
    .max(30)
    .regex(/^[a-zA-Z0-9_]+$/),
  age: z.number().int().min(0).max(150),
  role: z.enum(['user', 'admin', 'moderator'])
});

// Validate request body
app.post('/users', (req, res) => {
  const result = UserSchema.safeParse(req.body);
  if (!result.success) {
    return res.status(400).json({
      error: 'Validation failed',
      details: result.error.issues
    });
  }
  // Use result.data - guaranteed to be valid
});
```

```python
# Using Pydantic
from pydantic import BaseModel, EmailStr, Field, validator
from typing import Literal

class UserCreate(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=30, regex=r'^[a-zA-Z0-9_]+$')
    age: int = Field(..., ge=0, le=150)
    role: Literal['user', 'admin', 'moderator']

    @validator('username')
    def username_alphanumeric(cls, v):
        if not v.isalnum() and '_' not in v:
            raise ValueError('must be alphanumeric')
        return v
```

### ❌ Insecure Patterns

```javascript
// CRITICAL: No validation
app.post('/users', (req, res) => {
  db.query(`INSERT INTO users VALUES ('${req.body.name}')`);
});

// HIGH: Type coercion issues
if (req.query.admin == true) { /* ... */ }  // '1' == true!

// HIGH: Missing length limits
const search = req.query.q;  // Could be megabytes of data

// MEDIUM: Trusting client data
const userId = req.body.userId;  // Should come from session
```

### Validation Checklist

- [ ] Validate all input (query, body, headers, files)
- [ ] Use allowlist over blocklist
- [ ] Set maximum lengths for all strings
- [ ] Validate file types and sizes
- [ ] Sanitize HTML/Markdown input
- [ ] Validate against business logic

---

## Rate Limiting

### ✅ Comprehensive Rate Limiting

```javascript
const rateLimit = require('express-rate-limit');
const slowDown = require('express-slow-down');
const RedisStore = require('rate-limit-redis');

// Global rate limiter
const globalLimiter = rateLimit({
  store: new RedisStore({ client: redisClient }),
  windowMs: 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.ip,
  skip: (req) => req.path === '/health'
});

// Endpoint-specific limiter
const sensitiveEndpointLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: { error: 'Rate limit exceeded' }
});

// Speed limiter (progressive delay)
const speedLimiter = slowDown({
  windowMs: 60 * 1000,
  delayAfter: 50,
  delayMs: (hits) => hits * 100,
  maxDelayMs: 5000
});

app.use(globalLimiter);
app.use(speedLimiter);
app.use('/api/sensitive', sensitiveEndpointLimiter);
```

### Rate Limit Headers

```
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 45
X-RateLimit-Reset: 1640000000
Retry-After: 60
```

### Rate Limiting by Resource

| Resource Type | Rate Limit | Window |
|---------------|------------|--------|
| Public API | 60/min | 1 min |
| Authenticated API | 1000/min | 1 min |
| File uploads | 10/hour | 1 hour |
| Search | 30/min | 1 min |
| Webhooks | 100/min | 1 min |

---

## CORS Configuration

### ✅ Secure CORS Setup

```javascript
const cors = require('cors');

// Production CORS
const corsOptions = {
  origin: (origin, callback) => {
    const allowedOrigins = [
      'https://app.example.com',
      'https://admin.example.com'
    ];

    // Allow requests with no origin (mobile apps, curl)
    if (!origin) return callback(null, true);

    if (allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('CORS not allowed'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID'],
  exposedHeaders: ['X-RateLimit-Remaining'],
  maxAge: 86400  // 24 hours preflight cache
};

app.use(cors(corsOptions));
```

### ❌ Insecure CORS

```javascript
// CRITICAL: Allow all origins with credentials
app.use(cors({ origin: '*', credentials: true }));  // DANGEROUS!

// CRITICAL: Reflect Origin header
app.use(cors({
  origin: (origin, cb) => cb(null, origin)  // Reflects any origin!
}));

// HIGH: Overly permissive
app.use(cors({ origin: true }));
```

### CORS Security Checklist

- [ ] Explicitly list allowed origins
- [ ] Never use `*` with credentials
- [ ] Limit allowed methods
- [ ] Restrict allowed headers
- [ ] Set appropriate maxAge
- [ ] Validate Origin header server-side

---

## API Key Management

### ✅ Secure API Key Handling

```javascript
// Generate secure API keys
const crypto = require('crypto');

function generateAPIKey() {
  const prefix = 'sk_live_';  // Identifiable prefix
  const key = crypto.randomBytes(32).toString('base64url');
  return prefix + key;
}

// Store hashed keys
async function storeAPIKey(userId, key) {
  const hash = crypto.createHash('sha256').update(key).digest('hex');
  await db.apiKeys.create({
    userId,
    keyHash: hash,
    prefix: key.substring(0, 12),  // For identification
    createdAt: new Date(),
    lastUsed: null
  });
}

// Verify API key
async function verifyAPIKey(key) {
  const hash = crypto.createHash('sha256').update(key).digest('hex');
  const apiKey = await db.apiKeys.findOne({ keyHash: hash });

  if (apiKey) {
    await db.apiKeys.update(apiKey.id, { lastUsed: new Date() });
    return apiKey;
  }
  return null;
}
```

### API Key Middleware

```javascript
async function apiKeyAuth(req, res, next) {
  const key = req.headers['x-api-key'] || req.query.api_key;

  if (!key) {
    return res.status(401).json({ error: 'API key required' });
  }

  const apiKey = await verifyAPIKey(key);
  if (!apiKey) {
    return res.status(401).json({ error: 'Invalid API key' });
  }

  if (apiKey.revokedAt) {
    return res.status(401).json({ error: 'API key revoked' });
  }

  req.apiKey = apiKey;
  next();
}
```

### API Key Best Practices

- [ ] Use cryptographically random keys (32+ bytes)
- [ ] Store hashed keys only
- [ ] Add identifiable prefixes (sk_live_, sk_test_)
- [ ] Implement key rotation
- [ ] Log key usage
- [ ] Support key scoping (read-only, full access)
- [ ] Allow multiple keys per user
- [ ] Implement key expiration

---

## Request/Response Validation

### ✅ Response Filtering

```javascript
// Filter sensitive data from responses
const sensitiveFields = ['password', 'ssn', 'creditCard', 'apiKey'];

function sanitizeResponse(obj) {
  if (Array.isArray(obj)) {
    return obj.map(sanitizeResponse);
  }

  if (obj && typeof obj === 'object') {
    const sanitized = {};
    for (const [key, value] of Object.entries(obj)) {
      if (!sensitiveFields.includes(key)) {
        sanitized[key] = sanitizeResponse(value);
      }
    }
    return sanitized;
  }

  return obj;
}

// Use with responses
app.get('/users/:id', async (req, res) => {
  const user = await User.findById(req.params.id);
  res.json(sanitizeResponse(user));
});
```

### Request Size Limits

```javascript
// Limit request body size
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ limit: '100kb', extended: true }));

// File upload limits
const multer = require('multer');
const upload = multer({
  limits: {
    fileSize: 5 * 1024 * 1024,  // 5MB
    files: 5
  },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'application/pdf'];
    cb(null, allowed.includes(file.mimetype));
  }
});
```

---

## GraphQL Security

### ✅ Secure GraphQL Configuration

```javascript
const { ApolloServer } = require('apollo-server-express');
const depthLimit = require('graphql-depth-limit');
const { createComplexityLimitRule } = require('graphql-validation-complexity');

const server = new ApolloServer({
  typeDefs,
  resolvers,
  validationRules: [
    depthLimit(5),  // Max query depth
    createComplexityLimitRule(1000)  // Max complexity
  ],
  introspection: process.env.NODE_ENV !== 'production',
  playground: process.env.NODE_ENV !== 'production',
  persistedQueries: {
    cache: new RedisCache()
  },
  formatError: (error) => {
    // Don't leak internal errors
    if (error.extensions?.code === 'INTERNAL_SERVER_ERROR') {
      return { message: 'Internal server error' };
    }
    return error;
  }
});
```

### GraphQL Security Checklist

- [ ] Implement query depth limiting
- [ ] Implement query complexity analysis
- [ ] Disable introspection in production
- [ ] Use persisted queries
- [ ] Implement field-level authorization
- [ ] Rate limit by query complexity
- [ ] Validate input arguments
- [ ] Protect against batching attacks

### ❌ Insecure GraphQL

```graphql
# Deeply nested query - DoS attack
query {
  users {
    friends {
      friends {
        friends {
          friends {
            # ... unlimited depth
          }
        }
      }
    }
  }
}

# Batching attack
query {
  user1: user(id: "1") { password }
  user2: user(id: "2") { password }
  # ... thousands more
}
```

---

## API Versioning Security

```javascript
// Version validation
app.use('/api/:version', (req, res, next) => {
  const validVersions = ['v1', 'v2'];
  if (!validVersions.includes(req.params.version)) {
    return res.status(400).json({ error: 'Invalid API version' });
  }
  next();
});

// Deprecation headers
app.use('/api/v1', (req, res, next) => {
  res.set('Deprecation', 'true');
  res.set('Sunset', 'Sat, 01 Jan 2025 00:00:00 GMT');
  res.set('Link', '</api/v2>; rel="successor-version"');
  next();
});
```

---

## Error Handling

### ✅ Secure Error Responses

```javascript
// Global error handler
app.use((err, req, res, next) => {
  // Log full error internally
  logger.error({
    error: err.message,
    stack: err.stack,
    requestId: req.id,
    userId: req.user?.id
  });

  // Return safe error to client
  const statusCode = err.statusCode || 500;
  const message = statusCode === 500
    ? 'Internal server error'
    : err.message;

  res.status(statusCode).json({
    error: message,
    requestId: req.id  // For support reference
  });
});
```

### ❌ Insecure Error Handling

```javascript
// CRITICAL: Leaking stack traces
app.use((err, req, res, next) => {
  res.status(500).json({
    error: err.message,
    stack: err.stack,  // NEVER expose!
    query: req.query   // NEVER expose!
  });
});
```
