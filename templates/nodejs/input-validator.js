/**
 * Input Validation and Sanitization Module
 *
 * Provides comprehensive input validation using Zod and custom sanitizers.
 *
 * Features:
 * - Type-safe validation schemas
 * - Custom sanitization functions
 * - Express middleware integration
 * - Common validation patterns
 * - XSS and injection prevention
 *
 * @example
 * const { validateBody, schemas } = require('./input-validator');
 * app.post('/users', validateBody(schemas.userCreate), createUser);
 */

const { z } = require('zod');
const validator = require('validator');
const xss = require('xss');

// ============================================================
// SANITIZATION FUNCTIONS
// ============================================================

/**
 * Sanitize string to prevent XSS
 */
function sanitizeHtml(input) {
  if (typeof input !== 'string') return input;
  return xss(input, {
    whiteList: {},         // No HTML tags allowed
    stripIgnoreTag: true,
    stripIgnoreTagBody: ['script', 'style'],
  });
}

/**
 * Sanitize string for SQL (use parameterized queries instead when possible)
 */
function sanitizeSql(input) {
  if (typeof input !== 'string') return input;
  return input.replace(/['";\\]/g, '');
}

/**
 * Sanitize object recursively
 */
function sanitizeObject(obj, sanitizer = sanitizeHtml) {
  if (typeof obj !== 'object' || obj === null) {
    return typeof obj === 'string' ? sanitizer(obj) : obj;
  }

  if (Array.isArray(obj)) {
    return obj.map(item => sanitizeObject(item, sanitizer));
  }

  const sanitized = {};
  for (const [key, value] of Object.entries(obj)) {
    sanitized[key] = sanitizeObject(value, sanitizer);
  }
  return sanitized;
}

/**
 * Remove MongoDB operators from object (NoSQL injection prevention)
 */
function sanitizeMongoInput(obj) {
  if (typeof obj !== 'object' || obj === null) {
    return obj;
  }

  if (Array.isArray(obj)) {
    return obj.map(sanitizeMongoInput);
  }

  const sanitized = {};
  for (const [key, value] of Object.entries(obj)) {
    // Skip keys starting with $
    if (key.startsWith('$')) continue;
    sanitized[key] = sanitizeMongoInput(value);
  }
  return sanitized;
}

/**
 * Sanitize filename to prevent path traversal
 */
function sanitizeFilename(filename) {
  if (typeof filename !== 'string') return '';

  return filename
    .replace(/\.\./g, '')           // Remove ..
    .replace(/[/\\]/g, '')          // Remove slashes
    .replace(/[<>:"|?*]/g, '')      // Remove invalid chars
    .replace(/^\.+/, '')            // Remove leading dots
    .substring(0, 255);             // Limit length
}

// ============================================================
// CUSTOM ZOD TYPES
// ============================================================

/**
 * Safe string that sanitizes HTML
 */
const safeString = z.string().transform(sanitizeHtml);

/**
 * Email with normalization
 */
const email = z.string()
  .email('Invalid email address')
  .max(255)
  .transform(val => validator.normalizeEmail(val) || val);

/**
 * Strong password validation
 */
const strongPassword = z.string()
  .min(8, 'Password must be at least 8 characters')
  .max(128, 'Password must be at most 128 characters')
  .refine(
    (val) => /[A-Z]/.test(val),
    'Password must contain at least one uppercase letter'
  )
  .refine(
    (val) => /[a-z]/.test(val),
    'Password must contain at least one lowercase letter'
  )
  .refine(
    (val) => /[0-9]/.test(val),
    'Password must contain at least one number'
  )
  .refine(
    (val) => /[^A-Za-z0-9]/.test(val),
    'Password must contain at least one special character'
  );

/**
 * Username validation
 */
const username = z.string()
  .min(3, 'Username must be at least 3 characters')
  .max(30, 'Username must be at most 30 characters')
  .regex(/^[a-zA-Z0-9_]+$/, 'Username can only contain letters, numbers, and underscores')
  .transform(val => val.toLowerCase());

/**
 * UUID validation
 */
const uuid = z.string().uuid('Invalid ID format');

/**
 * MongoDB ObjectId validation
 */
const objectId = z.string()
  .regex(/^[a-fA-F0-9]{24}$/, 'Invalid ID format');

/**
 * URL validation (http/https only)
 */
const safeUrl = z.string()
  .url('Invalid URL')
  .refine(
    (val) => {
      try {
        const url = new URL(val);
        return ['http:', 'https:'].includes(url.protocol);
      } catch {
        return false;
      }
    },
    'URL must use http or https protocol'
  );

/**
 * Phone number validation (E.164 format)
 */
const phoneNumber = z.string()
  .regex(/^\+[1-9]\d{1,14}$/, 'Invalid phone number format (use E.164 format)');

/**
 * Date string validation
 */
const dateString = z.string()
  .refine(
    (val) => !isNaN(Date.parse(val)),
    'Invalid date format'
  )
  .transform(val => new Date(val));

/**
 * Positive integer
 */
const positiveInt = z.number()
  .int('Must be an integer')
  .positive('Must be positive');

/**
 * Pagination parameters
 */
const pagination = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  sort: z.string().optional(),
  order: z.enum(['asc', 'desc']).default('asc'),
});

// ============================================================
// COMMON SCHEMAS
// ============================================================

const schemas = {
  // User registration
  userCreate: z.object({
    email: email,
    username: username,
    password: strongPassword,
    name: safeString.min(1).max(100).optional(),
  }),

  // User login
  userLogin: z.object({
    email: z.string().email(),
    password: z.string().min(1, 'Password is required'),
  }),

  // User update
  userUpdate: z.object({
    name: safeString.min(1).max(100).optional(),
    email: email.optional(),
    bio: safeString.max(500).optional(),
  }),

  // Password change
  passwordChange: z.object({
    currentPassword: z.string().min(1),
    newPassword: strongPassword,
    confirmPassword: z.string(),
  }).refine(
    (data) => data.newPassword === data.confirmPassword,
    { message: 'Passwords do not match', path: ['confirmPassword'] }
  ),

  // Password reset request
  passwordReset: z.object({
    email: email,
  }),

  // Search query
  search: z.object({
    q: safeString.min(1).max(200),
    ...pagination.shape,
  }),

  // File upload metadata
  fileUpload: z.object({
    filename: z.string().transform(sanitizeFilename),
    description: safeString.max(500).optional(),
  }),

  // Contact form
  contactForm: z.object({
    name: safeString.min(1).max(100),
    email: email,
    subject: safeString.min(1).max(200),
    message: safeString.min(10).max(5000),
  }),

  // API key params
  apiParams: z.object({
    id: uuid.or(objectId),
  }),
};

// ============================================================
// EXPRESS MIDDLEWARE
// ============================================================

/**
 * Create validation middleware for request body
 * @param {z.ZodSchema} schema - Zod schema to validate against
 */
function validateBody(schema) {
  return async (req, res, next) => {
    try {
      // First sanitize, then validate
      const sanitized = sanitizeObject(req.body);
      const result = await schema.safeParseAsync(sanitized);

      if (!result.success) {
        return res.status(400).json({
          error: 'Validation failed',
          details: result.error.flatten(),
        });
      }

      req.body = result.data;
      next();
    } catch (error) {
      next(error);
    }
  };
}

/**
 * Create validation middleware for query params
 * @param {z.ZodSchema} schema - Zod schema to validate against
 */
function validateQuery(schema) {
  return async (req, res, next) => {
    try {
      const sanitized = sanitizeObject(req.query);
      const result = await schema.safeParseAsync(sanitized);

      if (!result.success) {
        return res.status(400).json({
          error: 'Invalid query parameters',
          details: result.error.flatten(),
        });
      }

      req.query = result.data;
      next();
    } catch (error) {
      next(error);
    }
  };
}

/**
 * Create validation middleware for URL params
 * @param {z.ZodSchema} schema - Zod schema to validate against
 */
function validateParams(schema) {
  return async (req, res, next) => {
    try {
      const result = await schema.safeParseAsync(req.params);

      if (!result.success) {
        return res.status(400).json({
          error: 'Invalid URL parameters',
          details: result.error.flatten(),
        });
      }

      req.params = result.data;
      next();
    } catch (error) {
      next(error);
    }
  };
}

/**
 * Combined validation middleware
 */
function validate({ body, query, params }) {
  return async (req, res, next) => {
    try {
      if (body) {
        const sanitized = sanitizeObject(req.body);
        const result = await body.safeParseAsync(sanitized);
        if (!result.success) {
          return res.status(400).json({
            error: 'Validation failed',
            field: 'body',
            details: result.error.flatten(),
          });
        }
        req.body = result.data;
      }

      if (query) {
        const sanitized = sanitizeObject(req.query);
        const result = await query.safeParseAsync(sanitized);
        if (!result.success) {
          return res.status(400).json({
            error: 'Validation failed',
            field: 'query',
            details: result.error.flatten(),
          });
        }
        req.query = result.data;
      }

      if (params) {
        const result = await params.safeParseAsync(req.params);
        if (!result.success) {
          return res.status(400).json({
            error: 'Validation failed',
            field: 'params',
            details: result.error.flatten(),
          });
        }
        req.params = result.data;
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

// ============================================================
// UTILITY FUNCTIONS
// ============================================================

/**
 * Validate and throw on error
 */
async function validateOrThrow(schema, data) {
  const result = await schema.safeParseAsync(data);
  if (!result.success) {
    const error = new Error('Validation failed');
    error.statusCode = 400;
    error.details = result.error.flatten();
    throw error;
  }
  return result.data;
}

/**
 * Check if value matches common dangerous patterns
 */
function containsDangerousPatterns(value) {
  if (typeof value !== 'string') return false;

  const dangerousPatterns = [
    /<script/i,
    /javascript:/i,
    /on\w+=/i,             // Event handlers
    /\$\{.*\}/,            // Template literals
    /\{\{.*\}\}/,          // Template injection
    /\beval\b/i,
    /\bunion\b.*\bselect\b/i, // SQL injection
    /\$where/i,            // NoSQL injection
    /\$gt|\$lt|\$ne/i,     // MongoDB operators
  ];

  return dangerousPatterns.some(pattern => pattern.test(value));
}

// ============================================================
// EXPORTS
// ============================================================

module.exports = {
  // Sanitizers
  sanitizeHtml,
  sanitizeSql,
  sanitizeObject,
  sanitizeMongoInput,
  sanitizeFilename,

  // Zod types
  safeString,
  email,
  strongPassword,
  username,
  uuid,
  objectId,
  safeUrl,
  phoneNumber,
  dateString,
  positiveInt,
  pagination,

  // Common schemas
  schemas,

  // Middleware
  validateBody,
  validateQuery,
  validateParams,
  validate,

  // Utilities
  validateOrThrow,
  containsDangerousPatterns,

  // Re-export zod for convenience
  z,
};

// ============================================================
// USAGE EXAMPLES
// ============================================================

/*
const express = require('express');
const { validateBody, validateQuery, schemas, z } = require('./input-validator');

const app = express();
app.use(express.json());

// User registration
app.post('/users', validateBody(schemas.userCreate), async (req, res) => {
  // req.body is validated and sanitized
  const user = await User.create(req.body);
  res.json(user);
});

// Search with pagination
app.get('/search', validateQuery(schemas.search), async (req, res) => {
  const { q, page, limit } = req.query;
  const results = await search(q, { page, limit });
  res.json(results);
});

// Custom schema
const customSchema = z.object({
  title: z.string().min(1).max(100),
  content: z.string().min(10),
  tags: z.array(z.string()).max(5),
});

app.post('/posts', validateBody(customSchema), async (req, res) => {
  // ...
});

// Combined validation
app.put('/users/:id',
  validate({
    params: z.object({ id: uuid }),
    body: schemas.userUpdate,
  }),
  async (req, res) => {
    // ...
  }
);
*/
