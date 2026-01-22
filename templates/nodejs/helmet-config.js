/**
 * Security Headers Configuration with Helmet
 *
 * Comprehensive security headers setup for Express.js applications.
 * Implements OWASP security headers recommendations.
 *
 * Features:
 * - Content Security Policy (CSP)
 * - HTTP Strict Transport Security (HSTS)
 * - X-Frame-Options (Clickjacking protection)
 * - X-Content-Type-Options
 * - Referrer Policy
 * - Permissions Policy
 *
 * @example
 * const { securityHeaders, cspConfig } = require('./helmet-config');
 * app.use(securityHeaders);
 */

const helmet = require('helmet');
const crypto = require('crypto');

// ============================================================
// NONCE GENERATION FOR CSP
// ============================================================

/**
 * Generate CSP nonce for inline scripts
 * Use this nonce in your script tags: <script nonce="{{nonce}}">
 */
function generateNonce() {
  return crypto.randomBytes(16).toString('base64');
}

/**
 * Middleware to generate nonce for each request
 */
function nonceMiddleware(req, res, next) {
  res.locals.nonce = generateNonce();
  next();
}

// ============================================================
// CSP CONFIGURATIONS
// ============================================================

/**
 * Strict CSP for production (recommended)
 */
const strictCspConfig = {
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: [
      "'self'",
      // Use nonces for inline scripts
      (req, res) => `'nonce-${res.locals.nonce}'`,
    ],
    styleSrc: [
      "'self'",
      // Allow inline styles with nonce
      (req, res) => `'nonce-${res.locals.nonce}'`,
    ],
    imgSrc: ["'self'", "data:", "https:"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    connectSrc: ["'self'"],
    mediaSrc: ["'self'"],
    objectSrc: ["'none'"],
    frameSrc: ["'none'"],
    childSrc: ["'none'"],
    workerSrc: ["'self'"],
    frameAncestors: ["'none'"],
    formAction: ["'self'"],
    baseUri: ["'self'"],
    manifestSrc: ["'self'"],
    upgradeInsecureRequests: [],
    blockAllMixedContent: [],
  },
  reportOnly: false,
};

/**
 * Development CSP (more permissive)
 */
const developmentCspConfig = {
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],  // For hot reload
    styleSrc: ["'self'", "'unsafe-inline'"],
    imgSrc: ["'self'", "data:", "https:", "http:"],
    fontSrc: ["'self'", "data:", "https:"],
    connectSrc: ["'self'", "ws:", "wss:", "http://localhost:*"],  // WebSocket for HMR
    objectSrc: ["'none'"],
    frameSrc: ["'self'"],
    frameAncestors: ["'self'"],
  },
};

/**
 * CSP with third-party services
 */
const thirdPartyCspConfig = {
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: [
      "'self'",
      (req, res) => `'nonce-${res.locals.nonce}'`,
      "https://www.google-analytics.com",
      "https://www.googletagmanager.com",
      "https://cdn.jsdelivr.net",
    ],
    styleSrc: [
      "'self'",
      "'unsafe-inline'",  // Required for some UI libraries
      "https://fonts.googleapis.com",
      "https://cdn.jsdelivr.net",
    ],
    imgSrc: [
      "'self'",
      "data:",
      "https:",
      "https://www.google-analytics.com",
    ],
    fontSrc: [
      "'self'",
      "https://fonts.gstatic.com",
    ],
    connectSrc: [
      "'self'",
      "https://www.google-analytics.com",
      "https://api.example.com",  // Your API
    ],
    frameSrc: [
      "'self'",
      "https://www.youtube.com",
      "https://player.vimeo.com",
    ],
    objectSrc: ["'none'"],
    frameAncestors: ["'none'"],
    formAction: ["'self'"],
    baseUri: ["'self'"],
    upgradeInsecureRequests: [],
  },
};

// ============================================================
// HELMET CONFIGURATION
// ============================================================

/**
 * Full security headers configuration
 */
function createSecurityHeaders(options = {}) {
  const isProd = process.env.NODE_ENV === 'production';
  const cspConfig = options.csp || (isProd ? strictCspConfig : developmentCspConfig);

  return helmet({
    // Content Security Policy
    contentSecurityPolicy: cspConfig,

    // Cross-Origin-Embedder-Policy
    crossOriginEmbedderPolicy: options.coep ?? false,  // Can break some resources

    // Cross-Origin-Opener-Policy
    crossOriginOpenerPolicy: {
      policy: options.coop ?? "same-origin",
    },

    // Cross-Origin-Resource-Policy
    crossOriginResourcePolicy: {
      policy: options.corp ?? "same-origin",
    },

    // DNS Prefetch Control
    dnsPrefetchControl: {
      allow: false,
    },

    // Expect-CT (deprecated but still useful)
    // expectCt removed in newer helmet versions

    // X-Frame-Options
    frameguard: {
      action: options.frameOptions ?? "deny",
    },

    // Strict-Transport-Security
    hsts: {
      maxAge: options.hstsMaxAge ?? 31536000,  // 1 year
      includeSubDomains: true,
      preload: isProd,
    },

    // X-Content-Type-Options
    noSniff: true,

    // Origin-Agent-Cluster
    originAgentCluster: true,

    // X-Permitted-Cross-Domain-Policies
    permittedCrossDomainPolicies: {
      permittedPolicies: "none",
    },

    // Referrer-Policy
    referrerPolicy: {
      policy: options.referrerPolicy ?? ["strict-origin-when-cross-origin"],
    },

    // X-XSS-Protection (legacy, but doesn't hurt)
    xssFilter: true,
  });
}

// ============================================================
// PERMISSIONS POLICY
// ============================================================

/**
 * Permissions Policy middleware
 * Controls browser feature access
 */
function permissionsPolicy(options = {}) {
  const defaultPolicy = {
    accelerometer: [],
    ambientLightSensor: [],
    autoplay: ['self'],
    battery: [],
    camera: [],
    displayCapture: [],
    documentDomain: [],
    encryptedMedia: ['self'],
    fullscreen: ['self'],
    geolocation: [],
    gyroscope: [],
    magnetometer: [],
    microphone: [],
    midi: [],
    payment: [],
    pictureInPicture: ['self'],
    publickeyCreds: ['self'],
    screenWakeLock: [],
    syncXhr: [],
    usb: [],
    webShare: ['self'],
    xrSpatialTracking: [],
  };

  const policy = { ...defaultPolicy, ...options };

  const policyString = Object.entries(policy)
    .map(([key, value]) => {
      const directive = key.replace(/([A-Z])/g, '-$1').toLowerCase();
      if (value.length === 0) {
        return `${directive}=()`;
      }
      const values = value.map(v => v === 'self' ? 'self' : `"${v}"`).join(' ');
      return `${directive}=(${values})`;
    })
    .join(', ');

  return (req, res, next) => {
    res.setHeader('Permissions-Policy', policyString);
    next();
  };
}

// ============================================================
// ADDITIONAL SECURITY HEADERS
// ============================================================

/**
 * Additional security headers not covered by Helmet
 */
function additionalHeaders(options = {}) {
  return (req, res, next) => {
    // Cache-Control for API responses
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
      res.setHeader('Surrogate-Control', 'no-store');
    }

    // Prevent MIME type sniffing
    res.setHeader('X-Content-Type-Options', 'nosniff');

    // IE-specific
    res.setHeader('X-Download-Options', 'noopen');

    // Request ID for tracking
    if (!res.getHeader('X-Request-ID')) {
      res.setHeader('X-Request-ID', req.id || crypto.randomUUID());
    }

    next();
  };
}

// ============================================================
// CSP REPORT HANDLER
// ============================================================

/**
 * CSP violation report handler
 */
function cspReportHandler(req, res) {
  const report = req.body;

  // Log CSP violations
  console.warn('CSP Violation:', {
    documentUri: report['document-uri'],
    violatedDirective: report['violated-directive'],
    blockedUri: report['blocked-uri'],
    sourceFile: report['source-file'],
    lineNumber: report['line-number'],
    columnNumber: report['column-number'],
  });

  // In production, send to logging service
  // await logService.logCspViolation(report);

  res.status(204).end();
}

// ============================================================
// COMBINED MIDDLEWARE
// ============================================================

/**
 * Combined security middleware with all headers
 */
function securityHeaders(options = {}) {
  const middleware = [
    nonceMiddleware,
    createSecurityHeaders(options),
    permissionsPolicy(options.permissions),
    additionalHeaders(options),
  ];

  return (req, res, next) => {
    let index = 0;
    const runNext = () => {
      if (index < middleware.length) {
        middleware[index++](req, res, runNext);
      } else {
        next();
      }
    };
    runNext();
  };
}

// ============================================================
// PRESETS
// ============================================================

/**
 * Preset for API-only applications
 */
const apiPreset = {
  csp: {
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
  frameOptions: 'deny',
  referrerPolicy: 'no-referrer',
};

/**
 * Preset for single-page applications
 */
const spaPreset = {
  csp: thirdPartyCspConfig,
  frameOptions: 'sameorigin',
  referrerPolicy: 'strict-origin-when-cross-origin',
};

/**
 * Preset for embedding allowed (widgets)
 */
const embedPreset = {
  csp: {
    ...strictCspConfig,
    directives: {
      ...strictCspConfig.directives,
      frameAncestors: ['https://trusted-site.com'],
    },
  },
  frameOptions: false,  // Use frame-ancestors instead
};

// ============================================================
// EXPORTS
// ============================================================

module.exports = {
  // Main middleware
  securityHeaders,
  createSecurityHeaders,

  // Individual middleware
  nonceMiddleware,
  permissionsPolicy,
  additionalHeaders,
  cspReportHandler,

  // CSP configurations
  strictCspConfig,
  developmentCspConfig,
  thirdPartyCspConfig,

  // Presets
  apiPreset,
  spaPreset,
  embedPreset,

  // Utilities
  generateNonce,
};

// ============================================================
// USAGE EXAMPLES
// ============================================================

/*
const express = require('express');
const {
  securityHeaders,
  cspReportHandler,
  apiPreset,
} = require('./helmet-config');

const app = express();

// Basic usage
app.use(securityHeaders());

// With custom options
app.use(securityHeaders({
  hstsMaxAge: 63072000,  // 2 years
  frameOptions: 'sameorigin',
  permissions: {
    geolocation: ['self'],  // Allow geolocation
    camera: ['self'],       // Allow camera
  },
}));

// API-only application
app.use(securityHeaders(apiPreset));

// CSP report endpoint
app.post('/csp-report',
  express.json({ type: 'application/csp-report' }),
  cspReportHandler
);

// Access nonce in templates
app.get('/', (req, res) => {
  res.render('index', { nonce: res.locals.nonce });
});

// In your template (EJS example):
// <script nonce="<%= nonce %>">
//   // Your inline script
// </script>
*/
