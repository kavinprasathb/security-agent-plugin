/**
 * Rate Limiting Middleware for Express.js
 *
 * Provides both Redis-based (distributed) and in-memory (single instance) rate limiting.
 *
 * Features:
 * - Configurable windows and limits
 * - Multiple limiter types (general, auth, API)
 * - Sliding window algorithm
 * - Custom key generation
 * - Skip conditions
 * - Standard rate limit headers
 *
 * @example
 * const { createRateLimiter, authLimiter } = require('./rate-limiter');
 * app.use('/api/', createRateLimiter());
 * app.use('/auth/login', authLimiter);
 */

const rateLimit = require('express-rate-limit');

// ============================================================
// REDIS-BASED RATE LIMITER (Recommended for production)
// ============================================================

/**
 * Create Redis-based rate limiter for distributed systems
 * @param {Object} redisClient - ioredis client instance
 * @param {Object} options - Rate limiter options
 */
function createRedisRateLimiter(redisClient, options = {}) {
  const RedisStore = require('rate-limit-redis');

  const defaults = {
    windowMs: 60 * 1000, // 1 minute
    max: 100,            // 100 requests per window
    standardHeaders: true,
    legacyHeaders: false,
    skipFailedRequests: false,
    skipSuccessfulRequests: false,
  };

  const config = { ...defaults, ...options };

  return rateLimit({
    ...config,
    store: new RedisStore({
      sendCommand: (...args) => redisClient.call(...args),
      prefix: options.prefix || 'rl:',
    }),
    keyGenerator: options.keyGenerator || ((req) => {
      // Use X-Forwarded-For if behind proxy, otherwise use IP
      return req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip;
    }),
    handler: (req, res, next, options) => {
      res.status(429).json({
        error: 'Too many requests',
        message: `Rate limit exceeded. Try again in ${Math.ceil(options.windowMs / 1000)} seconds.`,
        retryAfter: Math.ceil((req.rateLimit.resetTime - Date.now()) / 1000),
      });
    },
  });
}

// ============================================================
// IN-MEMORY RATE LIMITER (Development / Single instance)
// ============================================================

/**
 * Create in-memory rate limiter
 * Suitable for development or single-instance deployments
 * @param {Object} options - Rate limiter options
 */
function createMemoryRateLimiter(options = {}) {
  const defaults = {
    windowMs: 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
  };

  return rateLimit({
    ...defaults,
    ...options,
    keyGenerator: options.keyGenerator || ((req) => {
      return req.headers['x-forwarded-for']?.split(',')[0].trim() || req.ip;
    }),
    handler: (req, res) => {
      res.status(429).json({
        error: 'Too many requests',
        retryAfter: Math.ceil((req.rateLimit.resetTime - Date.now()) / 1000),
      });
    },
  });
}

// ============================================================
// SLIDING WINDOW RATE LIMITER
// ============================================================

/**
 * Custom sliding window rate limiter with Redis
 * More accurate than fixed window for preventing bursts
 */
class SlidingWindowRateLimiter {
  constructor(redisClient, options = {}) {
    this.redis = redisClient;
    this.windowMs = options.windowMs || 60000;
    this.max = options.max || 100;
    this.prefix = options.prefix || 'swrl:';
  }

  middleware() {
    return async (req, res, next) => {
      const key = this.prefix + (req.ip || 'unknown');
      const now = Date.now();
      const windowStart = now - this.windowMs;

      try {
        // Remove old entries and count current window
        const multi = this.redis.multi();
        multi.zremrangebyscore(key, 0, windowStart);
        multi.zcard(key);
        multi.zadd(key, now, `${now}-${Math.random()}`);
        multi.expire(key, Math.ceil(this.windowMs / 1000));

        const results = await multi.exec();
        const count = results[1][1];

        // Set rate limit headers
        res.set('X-RateLimit-Limit', this.max);
        res.set('X-RateLimit-Remaining', Math.max(0, this.max - count - 1));
        res.set('X-RateLimit-Reset', Math.ceil((now + this.windowMs) / 1000));

        if (count >= this.max) {
          return res.status(429).json({
            error: 'Too many requests',
            retryAfter: Math.ceil(this.windowMs / 1000),
          });
        }

        next();
      } catch (error) {
        console.error('Rate limiter error:', error);
        // Fail open - allow request if rate limiter fails
        next();
      }
    };
  }
}

// ============================================================
// PRE-CONFIGURED LIMITERS
// ============================================================

/**
 * General API rate limiter
 * 100 requests per minute
 */
const apiLimiter = createMemoryRateLimiter({
  windowMs: 60 * 1000,
  max: 100,
  message: { error: 'API rate limit exceeded' },
});

/**
 * Authentication rate limiter (strict)
 * 5 failed attempts per 15 minutes
 */
const authLimiter = createMemoryRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5,
  skipSuccessfulRequests: true, // Only count failed attempts
  keyGenerator: (req) => {
    // Rate limit by IP + username combination
    const username = req.body?.username || req.body?.email || '';
    return `${req.ip}:${username}`;
  },
  message: {
    error: 'Too many login attempts',
    message: 'Account temporarily locked. Try again in 15 minutes.',
  },
});

/**
 * Password reset rate limiter
 * 3 requests per hour
 */
const passwordResetLimiter = createMemoryRateLimiter({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 3,
  keyGenerator: (req) => {
    return req.body?.email || req.ip;
  },
  message: {
    error: 'Too many password reset requests',
  },
});

/**
 * Account creation rate limiter
 * 3 accounts per hour per IP
 */
const registrationLimiter = createMemoryRateLimiter({
  windowMs: 60 * 60 * 1000,
  max: 3,
  message: {
    error: 'Too many accounts created',
  },
});

/**
 * File upload rate limiter
 * 10 uploads per hour
 */
const uploadLimiter = createMemoryRateLimiter({
  windowMs: 60 * 60 * 1000,
  max: 10,
  message: {
    error: 'Upload limit exceeded',
  },
});

/**
 * Search/expensive operation limiter
 * 30 requests per minute
 */
const searchLimiter = createMemoryRateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  message: {
    error: 'Search rate limit exceeded',
  },
});

// ============================================================
// PROGRESSIVE DELAY (Slow down repeated requests)
// ============================================================

const slowDown = require('express-slow-down');

/**
 * Progressive delay middleware
 * Adds increasing delay after threshold
 */
const progressiveDelay = slowDown({
  windowMs: 60 * 1000,
  delayAfter: 50,         // Start delaying after 50 requests
  delayMs: (hits) => hits * 100, // Add 100ms per request over limit
  maxDelayMs: 5000,       // Max 5 second delay
});

// ============================================================
// DYNAMIC RATE LIMITER (Based on user tier)
// ============================================================

/**
 * Create rate limiter with user-tier support
 * @param {Function} getTier - Function to get user's tier from request
 */
function createTieredRateLimiter(getTier) {
  const tiers = {
    free: { windowMs: 60000, max: 20 },
    basic: { windowMs: 60000, max: 100 },
    premium: { windowMs: 60000, max: 500 },
    enterprise: { windowMs: 60000, max: 2000 },
  };

  return async (req, res, next) => {
    const tier = await getTier(req);
    const limits = tiers[tier] || tiers.free;

    const limiter = createMemoryRateLimiter(limits);
    limiter(req, res, next);
  };
}

// ============================================================
// EXPORTS
// ============================================================

module.exports = {
  // Factory functions
  createRedisRateLimiter,
  createMemoryRateLimiter,
  createTieredRateLimiter,

  // Classes
  SlidingWindowRateLimiter,

  // Pre-configured limiters
  apiLimiter,
  authLimiter,
  passwordResetLimiter,
  registrationLimiter,
  uploadLimiter,
  searchLimiter,
  progressiveDelay,
};

// ============================================================
// USAGE EXAMPLES
// ============================================================

/*
// Basic usage
const express = require('express');
const { apiLimiter, authLimiter } = require('./rate-limiter');

const app = express();

// Apply to all API routes
app.use('/api/', apiLimiter);

// Apply to auth routes
app.use('/auth/login', authLimiter);
app.use('/auth/register', registrationLimiter);
app.use('/auth/forgot-password', passwordResetLimiter);

// Redis-based for production
const Redis = require('ioredis');
const redis = new Redis(process.env.REDIS_URL);

const productionLimiter = createRedisRateLimiter(redis, {
  windowMs: 60000,
  max: 100,
  prefix: 'myapp:rl:',
});

app.use('/api/', productionLimiter);

// Tiered rate limiting
const tieredLimiter = createTieredRateLimiter(async (req) => {
  const user = await User.findById(req.user?.id);
  return user?.tier || 'free';
});

app.use('/api/', tieredLimiter);
*/
