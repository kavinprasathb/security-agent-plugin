/**
 * JWT Authentication Middleware
 *
 * Secure JWT verification with best practices:
 * - Algorithm specification to prevent confusion attacks
 * - Proper token extraction
 * - Refresh token rotation
 * - Token blacklisting support
 *
 * @example
 * const { authMiddleware, generateTokens } = require('./jwt-middleware');
 * app.use('/api/protected', authMiddleware);
 */

const jwt = require('jsonwebtoken');
const crypto = require('crypto');

// ============================================================
// CONFIGURATION
// ============================================================

const config = {
  accessToken: {
    secret: process.env.JWT_ACCESS_SECRET || generateFallbackSecret('access'),
    expiresIn: process.env.JWT_ACCESS_EXPIRES || '15m',
    algorithm: 'HS256',
  },
  refreshToken: {
    secret: process.env.JWT_REFRESH_SECRET || generateFallbackSecret('refresh'),
    expiresIn: process.env.JWT_REFRESH_EXPIRES || '7d',
    algorithm: 'HS256',
  },
  issuer: process.env.JWT_ISSUER || 'your-app',
  audience: process.env.JWT_AUDIENCE || 'your-api',
};

// Warn if using fallback secrets in production
function generateFallbackSecret(type) {
  if (process.env.NODE_ENV === 'production') {
    console.error(`WARNING: Using generated ${type} secret. Set JWT_${type.toUpperCase()}_SECRET in production!`);
  }
  return crypto.randomBytes(64).toString('hex');
}

// ============================================================
// TOKEN GENERATION
// ============================================================

/**
 * Generate access token
 * @param {Object} payload - Token payload (userId, roles, etc.)
 */
function generateAccessToken(payload) {
  const tokenPayload = {
    ...payload,
    type: 'access',
  };

  return jwt.sign(tokenPayload, config.accessToken.secret, {
    algorithm: config.accessToken.algorithm,
    expiresIn: config.accessToken.expiresIn,
    issuer: config.issuer,
    audience: config.audience,
  });
}

/**
 * Generate refresh token
 * @param {Object} payload - Token payload
 * @param {string} tokenId - Unique token identifier for revocation
 */
function generateRefreshToken(payload, tokenId = crypto.randomUUID()) {
  const tokenPayload = {
    ...payload,
    type: 'refresh',
    jti: tokenId,  // JWT ID for revocation tracking
  };

  return {
    token: jwt.sign(tokenPayload, config.refreshToken.secret, {
      algorithm: config.refreshToken.algorithm,
      expiresIn: config.refreshToken.expiresIn,
      issuer: config.issuer,
      audience: config.audience,
    }),
    tokenId,
  };
}

/**
 * Generate both access and refresh tokens
 * @param {Object} user - User object with id, email, roles
 */
function generateTokens(user) {
  const payload = {
    userId: user.id,
    email: user.email,
    roles: user.roles || ['user'],
  };

  const accessToken = generateAccessToken(payload);
  const { token: refreshToken, tokenId } = generateRefreshToken(payload);

  return {
    accessToken,
    refreshToken,
    tokenId,
    expiresIn: parseExpiration(config.accessToken.expiresIn),
  };
}

/**
 * Parse expiration string to seconds
 */
function parseExpiration(exp) {
  const match = exp.match(/^(\d+)([smhd])$/);
  if (!match) return 900; // Default 15 minutes

  const [, num, unit] = match;
  const multipliers = { s: 1, m: 60, h: 3600, d: 86400 };
  return parseInt(num) * multipliers[unit];
}

// ============================================================
// TOKEN VERIFICATION
// ============================================================

/**
 * Verify access token
 * @param {string} token - JWT token
 */
function verifyAccessToken(token) {
  try {
    return jwt.verify(token, config.accessToken.secret, {
      algorithms: [config.accessToken.algorithm],  // CRITICAL: Prevent algorithm confusion
      issuer: config.issuer,
      audience: config.audience,
    });
  } catch (error) {
    return null;
  }
}

/**
 * Verify refresh token
 * @param {string} token - JWT refresh token
 */
function verifyRefreshToken(token) {
  try {
    return jwt.verify(token, config.refreshToken.secret, {
      algorithms: [config.refreshToken.algorithm],
      issuer: config.issuer,
      audience: config.audience,
    });
  } catch (error) {
    return null;
  }
}

/**
 * Decode token without verification (for inspection only)
 * @param {string} token - JWT token
 */
function decodeToken(token) {
  return jwt.decode(token, { complete: true });
}

// ============================================================
// TOKEN BLACKLIST (In-memory - use Redis in production)
// ============================================================

const tokenBlacklist = new Set();
const refreshTokenStore = new Map(); // In production, use Redis or database

/**
 * Blacklist a token (on logout)
 * @param {string} tokenId - JWT ID (jti claim)
 */
function blacklistToken(tokenId) {
  tokenBlacklist.add(tokenId);

  // Also remove from refresh token store
  refreshTokenStore.delete(tokenId);
}

/**
 * Check if token is blacklisted
 * @param {string} tokenId - JWT ID
 */
function isTokenBlacklisted(tokenId) {
  return tokenBlacklist.has(tokenId);
}

/**
 * Store refresh token for user
 */
function storeRefreshToken(userId, tokenId) {
  const userTokens = refreshTokenStore.get(userId) || [];
  userTokens.push(tokenId);
  refreshTokenStore.set(userId, userTokens);
}

/**
 * Invalidate all refresh tokens for user (on password change)
 */
function invalidateAllUserTokens(userId) {
  const tokens = refreshTokenStore.get(userId) || [];
  tokens.forEach(tokenId => tokenBlacklist.add(tokenId));
  refreshTokenStore.delete(userId);
}

// ============================================================
// MIDDLEWARE
// ============================================================

/**
 * Extract token from request
 * Supports: Authorization header, cookies, query param
 */
function extractToken(req) {
  // Check Authorization header first
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith('Bearer ')) {
    return authHeader.slice(7);
  }

  // Check cookies
  if (req.cookies?.accessToken) {
    return req.cookies.accessToken;
  }

  // Check query param (not recommended, for websockets)
  if (req.query?.token) {
    return req.query.token;
  }

  return null;
}

/**
 * Main authentication middleware
 */
function authMiddleware(req, res, next) {
  const token = extractToken(req);

  if (!token) {
    return res.status(401).json({
      error: 'Authentication required',
      code: 'NO_TOKEN',
    });
  }

  const payload = verifyAccessToken(token);

  if (!payload) {
    return res.status(401).json({
      error: 'Invalid or expired token',
      code: 'INVALID_TOKEN',
    });
  }

  // Check token type
  if (payload.type !== 'access') {
    return res.status(401).json({
      error: 'Invalid token type',
      code: 'WRONG_TOKEN_TYPE',
    });
  }

  // Attach user info to request
  req.user = {
    id: payload.userId,
    email: payload.email,
    roles: payload.roles,
  };

  next();
}

/**
 * Optional authentication (doesn't fail if no token)
 */
function optionalAuth(req, res, next) {
  const token = extractToken(req);

  if (token) {
    const payload = verifyAccessToken(token);
    if (payload) {
      req.user = {
        id: payload.userId,
        email: payload.email,
        roles: payload.roles,
      };
    }
  }

  next();
}

/**
 * Require specific roles
 * @param {...string} requiredRoles - Required roles (any of)
 */
function requireRoles(...requiredRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    const hasRole = requiredRoles.some(role => req.user.roles.includes(role));

    if (!hasRole) {
      return res.status(403).json({
        error: 'Insufficient permissions',
        required: requiredRoles,
      });
    }

    next();
  };
}

/**
 * Require all specified roles
 * @param {...string} requiredRoles - All required roles
 */
function requireAllRoles(...requiredRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    const hasAllRoles = requiredRoles.every(role => req.user.roles.includes(role));

    if (!hasAllRoles) {
      return res.status(403).json({
        error: 'Insufficient permissions',
        required: requiredRoles,
      });
    }

    next();
  };
}

// ============================================================
// REFRESH TOKEN ROTATION
// ============================================================

/**
 * Refresh tokens endpoint handler
 * Implements refresh token rotation
 */
async function handleRefreshToken(req, res) {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(400).json({ error: 'Refresh token required' });
  }

  const payload = verifyRefreshToken(refreshToken);

  if (!payload) {
    return res.status(401).json({
      error: 'Invalid refresh token',
      code: 'INVALID_REFRESH_TOKEN',
    });
  }

  // Check if blacklisted
  if (isTokenBlacklisted(payload.jti)) {
    // Potential token reuse attack - invalidate all tokens for user
    invalidateAllUserTokens(payload.userId);
    return res.status(401).json({
      error: 'Token has been revoked',
      code: 'TOKEN_REVOKED',
    });
  }

  // Blacklist old refresh token (rotation)
  blacklistToken(payload.jti);

  // Generate new tokens
  const tokens = generateTokens({
    id: payload.userId,
    email: payload.email,
    roles: payload.roles,
  });

  // Store new refresh token
  storeRefreshToken(payload.userId, tokens.tokenId);

  res.json(tokens);
}

// ============================================================
// LOGOUT HANDLER
// ============================================================

/**
 * Handle logout - blacklist current tokens
 */
function handleLogout(req, res) {
  const accessToken = extractToken(req);

  if (accessToken) {
    const payload = verifyAccessToken(accessToken);
    if (payload?.jti) {
      blacklistToken(payload.jti);
    }
  }

  // Also blacklist refresh token if provided
  const { refreshToken } = req.body;
  if (refreshToken) {
    const refreshPayload = verifyRefreshToken(refreshToken);
    if (refreshPayload?.jti) {
      blacklistToken(refreshPayload.jti);
    }
  }

  // Clear cookies
  res.clearCookie('accessToken');
  res.clearCookie('refreshToken');

  res.json({ message: 'Logged out successfully' });
}

// ============================================================
// EXPORTS
// ============================================================

module.exports = {
  // Token generation
  generateAccessToken,
  generateRefreshToken,
  generateTokens,

  // Token verification
  verifyAccessToken,
  verifyRefreshToken,
  decodeToken,

  // Blacklist management
  blacklistToken,
  isTokenBlacklisted,
  invalidateAllUserTokens,

  // Middleware
  authMiddleware,
  optionalAuth,
  requireRoles,
  requireAllRoles,

  // Route handlers
  handleRefreshToken,
  handleLogout,

  // Utilities
  extractToken,
  config,
};

// ============================================================
// USAGE EXAMPLES
// ============================================================

/*
const express = require('express');
const {
  authMiddleware,
  requireRoles,
  generateTokens,
  handleRefreshToken,
  handleLogout,
} = require('./jwt-middleware');

const app = express();
app.use(express.json());

// Login endpoint
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;

  // Validate credentials...
  const user = await validateCredentials(email, password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // Generate tokens
  const tokens = generateTokens(user);

  // Set cookies (optional, alternative to JSON response)
  res.cookie('accessToken', tokens.accessToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: tokens.expiresIn * 1000,
  });

  res.json(tokens);
});

// Refresh token endpoint
app.post('/auth/refresh', handleRefreshToken);

// Logout endpoint
app.post('/auth/logout', authMiddleware, handleLogout);

// Protected routes
app.get('/api/profile', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// Admin only route
app.get('/api/admin', authMiddleware, requireRoles('admin'), (req, res) => {
  res.json({ message: 'Admin area' });
});

// Multiple roles (any of)
app.get('/api/manage', authMiddleware, requireRoles('admin', 'manager'), (req, res) => {
  res.json({ message: 'Management area' });
});
*/
