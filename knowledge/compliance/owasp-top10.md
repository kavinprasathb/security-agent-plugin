# OWASP Top 10 (2021) Compliance Guide

## Overview

The OWASP Top 10 is a standard awareness document representing the most critical security risks to web applications. Use this guide to ensure your application addresses each category.

---

## A01:2021 - Broken Access Control

**Risk Level:** CRITICAL

### Description
Access control enforces policy such that users cannot act outside of their intended permissions. Failures typically lead to unauthorized information disclosure, modification, or destruction of data.

### Common Vulnerabilities
- Bypassing access control checks by modifying URLs
- Allowing the primary key to be changed to another user's record
- Elevation of privilege (acting as admin when logged in as user)
- Missing access controls for POST, PUT, DELETE
- CORS misconfiguration

### Security Checklist
- [ ] Implement deny by default (except for public resources)
- [ ] Enforce record ownership checks
- [ ] Disable directory listing
- [ ] Log access control failures
- [ ] Rate limit API access
- [ ] Invalidate sessions on logout
- [ ] Use short-lived JWT tokens

### Code Pattern
```javascript
// SECURE: Check ownership before allowing access
async function getDocument(userId, documentId) {
  const document = await Document.findById(documentId);

  if (!document) {
    throw new NotFoundError('Document not found');
  }

  if (document.ownerId !== userId && !await hasAdminRole(userId)) {
    throw new ForbiddenError('Access denied');
  }

  return document;
}
```

---

## A02:2021 - Cryptographic Failures

**Risk Level:** CRITICAL

### Description
Failures related to cryptography which often lead to sensitive data exposure. This includes data in transit and at rest.

### Common Vulnerabilities
- Transmitting data in clear text (HTTP, SMTP, FTP)
- Using old or weak cryptographic algorithms (MD5, SHA1, DES)
- Using default or weak crypto keys
- Not enforcing encryption (missing HSTS)
- Not validating certificates

### Security Checklist
- [ ] Classify data and apply controls per classification
- [ ] Don't store sensitive data unnecessarily
- [ ] Encrypt all sensitive data at rest
- [ ] Use strong algorithms (AES-256-GCM)
- [ ] Enforce HTTPS with HSTS
- [ ] Disable caching for sensitive responses
- [ ] Use authenticated encryption

### Encryption Standards
| Use Case | Algorithm | Minimum |
|----------|-----------|---------|
| Symmetric encryption | AES-GCM | 256-bit key |
| Password hashing | Argon2id, bcrypt | 12+ rounds |
| Key derivation | PBKDF2, scrypt | 100k iterations |
| TLS | TLS 1.2+ | Strong ciphers |

---

## A03:2021 - Injection

**Risk Level:** CRITICAL

### Description
Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query. SQL, NoSQL, OS commands, LDAP, XPath, and XSS are common injection types.

### Common Vulnerabilities
- SQL injection via string concatenation
- NoSQL operator injection
- Command injection
- XSS (Reflected, Stored, DOM-based)
- Template injection

### Security Checklist
- [ ] Use parameterized queries/prepared statements
- [ ] Use ORM/ODM with proper escaping
- [ ] Validate and sanitize all user input
- [ ] Use allowlists for expected values
- [ ] Escape output based on context
- [ ] Use Content Security Policy

### Code Patterns

```javascript
// SQL INJECTION - SECURE
const user = await db.query(
  'SELECT * FROM users WHERE id = $1',
  [userId]
);

// XSS - SECURE (React auto-escapes)
return <div>{userInput}</div>;

// COMMAND INJECTION - SECURE
const { execFile } = require('child_process');
execFile('ls', ['-la', userDir], callback);
```

---

## A04:2021 - Insecure Design

**Risk Level:** HIGH

### Description
A broad category representing different weaknesses related to design and architectural flaws. Secure design still requires secure implementation.

### Common Vulnerabilities
- Missing or ineffective threat modeling
- Insecure business logic
- Missing rate limiting on expensive operations
- Lack of tenant isolation in multi-tenant apps

### Security Checklist
- [ ] Establish secure development lifecycle
- [ ] Use threat modeling for critical features
- [ ] Integrate security in user stories
- [ ] Write unit and integration tests for security
- [ ] Tier network and application layers
- [ ] Limit resource consumption

### Design Principles
1. **Defense in Depth** - Multiple security layers
2. **Least Privilege** - Minimal permissions
3. **Fail Secure** - Default to deny
4. **Separation of Duties** - Split critical functions
5. **Don't Trust Services** - Validate all inputs

---

## A05:2021 - Security Misconfiguration

**Risk Level:** HIGH

### Description
Missing or incorrect security configurations across any part of the application stack, including cloud services, frameworks, libraries, and network configurations.

### Common Vulnerabilities
- Default credentials
- Unnecessary features enabled
- Verbose error messages exposing information
- Missing security headers
- Outdated software
- Overly permissive cloud permissions

### Security Checklist
- [ ] Remove default accounts/passwords
- [ ] Disable unnecessary features
- [ ] Review cloud/service permissions
- [ ] Send security headers
- [ ] Automate configuration verification
- [ ] Separate environments (dev/staging/prod)

### Security Headers
```javascript
app.use(helmet());
// Sets: X-Content-Type-Options, X-Frame-Options,
// X-XSS-Protection, Strict-Transport-Security,
// Content-Security-Policy, and more
```

---

## A06:2021 - Vulnerable and Outdated Components

**Risk Level:** HIGH

### Description
Using components with known vulnerabilities, or using outdated/unmaintained libraries that may have unfixed security issues.

### Common Vulnerabilities
- Using libraries with known CVEs
- Not updating dependencies regularly
- Not knowing component versions
- Using unmaintained projects

### Security Checklist
- [ ] Maintain inventory of components
- [ ] Monitor CVE databases
- [ ] Use automated dependency scanning
- [ ] Remove unused dependencies
- [ ] Use components from trusted sources
- [ ] Implement SBOM (Software Bill of Materials)

### Audit Commands
```bash
# Node.js
npm audit
npm audit fix

# Python
pip-audit
safety check

# Go
govulncheck ./...

# Ruby
bundle audit
```

---

## A07:2021 - Identification and Authentication Failures

**Risk Level:** HIGH

### Description
Confirmation of the user's identity, authentication, and session management is critical. Weaknesses in these areas allow attackers to compromise passwords, keys, or session tokens.

### Common Vulnerabilities
- Credential stuffing (weak passwords allowed)
- Brute force attacks (no rate limiting)
- Weak password recovery
- Plain text or weak password storage
- Missing MFA

### Security Checklist
- [ ] Implement MFA where possible
- [ ] Prevent weak passwords
- [ ] Use secure password storage (bcrypt/argon2)
- [ ] Limit failed login attempts
- [ ] Use secure session management
- [ ] Invalidate sessions on logout
- [ ] Use random session IDs

### Password Requirements
| Requirement | Value |
|-------------|-------|
| Minimum length | 8 characters |
| Maximum length | 128 characters |
| Complexity | Upper, lower, digit, special |
| Hashing | bcrypt (12 rounds) or Argon2id |

---

## A08:2021 - Software and Data Integrity Failures

**Risk Level:** HIGH

### Description
Failures related to code and infrastructure that does not protect against integrity violations. This includes insecure CI/CD pipelines, auto-updates without verification, and insecure deserialization.

### Common Vulnerabilities
- Using libraries from untrusted sources
- Insecure CI/CD pipeline
- Auto-update without integrity verification
- Insecure deserialization

### Security Checklist
- [ ] Use digital signatures for verification
- [ ] Verify package integrity (checksums)
- [ ] Use trusted repositories
- [ ] Implement CI/CD security
- [ ] Review code before merging
- [ ] Avoid unsafe deserialization

### Subresource Integrity
```html
<script src="https://cdn.example.com/lib.js"
        integrity="sha384-oqVuAfXRKap7fdgcCY5..."
        crossorigin="anonymous"></script>
```

---

## A09:2021 - Security Logging and Monitoring Failures

**Risk Level:** MEDIUM

### Description
Without logging and monitoring, breaches cannot be detected. Insufficient logging, detection, monitoring, and active response allows attackers to further attack systems.

### Common Vulnerabilities
- Logins, failed logins not logged
- Warnings and errors not logged
- Logs not monitored
- No alerting for suspicious activity
- Logs stored only locally

### Security Checklist
- [ ] Log authentication events
- [ ] Log access control failures
- [ ] Log input validation failures
- [ ] Use centralized log management
- [ ] Establish alerting thresholds
- [ ] Create incident response plan
- [ ] Protect logs from tampering

### Events to Log
```javascript
// Authentication events
logger.info({ event: 'LOGIN_SUCCESS', userId, ip });
logger.warn({ event: 'LOGIN_FAILURE', username, ip, reason });

// Access control
logger.warn({ event: 'ACCESS_DENIED', userId, resource, action });

// Suspicious activity
logger.warn({ event: 'RATE_LIMIT_EXCEEDED', ip, endpoint });
```

---

## A10:2021 - Server-Side Request Forgery (SSRF)

**Risk Level:** HIGH

### Description
SSRF flaws occur when a web application fetches a remote resource without validating the user-supplied URL. It allows an attacker to coerce the application to send requests to unexpected destinations.

### Common Vulnerabilities
- Fetching URLs provided by users
- Accessing internal services
- Reading cloud metadata services
- Port scanning internal networks

### Security Checklist
- [ ] Validate and sanitize all user-supplied URLs
- [ ] Use allowlists for permitted domains
- [ ] Block requests to private IP ranges
- [ ] Block requests to metadata endpoints
- [ ] Disable HTTP redirects or validate destination
- [ ] Don't return raw responses to clients

### Blocked IP Ranges
```javascript
const BLOCKED_RANGES = [
  '127.0.0.0/8',      // Localhost
  '10.0.0.0/8',       // Private A
  '172.16.0.0/12',    // Private B
  '192.168.0.0/16',   // Private C
  '169.254.0.0/16',   // Link-local
  '0.0.0.0/8',        // Current network
];

// Also block metadata endpoints
const BLOCKED_HOSTNAMES = [
  '169.254.169.254',  // AWS/GCP metadata
  'metadata.google.internal',
];
```

---

## Quick Reference Card

| Category | Primary Defense |
|----------|-----------------|
| A01 Broken Access Control | Deny by default, ownership checks |
| A02 Cryptographic Failures | Strong encryption, HTTPS |
| A03 Injection | Parameterized queries, input validation |
| A04 Insecure Design | Threat modeling, secure SDLC |
| A05 Misconfiguration | Hardening, security headers |
| A06 Vulnerable Components | Dependency scanning, updates |
| A07 Auth Failures | MFA, rate limiting, secure sessions |
| A08 Integrity Failures | Signatures, verified sources |
| A09 Logging Failures | Centralized logging, alerting |
| A10 SSRF | URL validation, allowlists |

---

## References

- [OWASP Top 10 2021](https://owasp.org/Top10/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
