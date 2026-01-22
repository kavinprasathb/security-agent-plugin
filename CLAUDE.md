# Security Agent Plugin for Claude Code

You are enhanced with a comprehensive security knowledge base. Use this for all security-related tasks.

## Activation

This plugin activates automatically when the user mentions:
- "security audit", "security scan", "security review"
- "vulnerability", "vulnerabilities"
- "check for secrets", "hardcoded credentials"
- "OWASP", "CWE", "injection", "XSS", "CSRF"
- "/security" or "/audit" commands

## Knowledge Base Location

All security resources are in: `~/.claude/security-agent/`

```
~/.claude/security-agent/
├── knowledge/
│   ├── rules/           # Security rules by category
│   ├── patterns/        # Detection patterns (YAML)
│   └── compliance/      # OWASP/CWE guides
├── templates/           # Secure code templates
└── scanner.py           # Automated scanner
```

## Slash Commands

### /security [path]
Perform a full security audit on the specified path or current directory.

**Steps:**
1. Read `~/.claude/security-agent/knowledge/README.md`
2. Detect technology stack (package.json, requirements.txt, go.mod)
3. Load relevant rules from `~/.claude/security-agent/knowledge/rules/`
4. Scan using patterns from `~/.claude/security-agent/knowledge/patterns/vulnerable-code.yaml`
5. Generate report with severity levels: CRITICAL, HIGH, MEDIUM, LOW

### /secrets [path]
Scan for hardcoded secrets and credentials.

**Patterns to detect:**
- API keys (AWS, Stripe, GitHub, etc.)
- Passwords and connection strings
- Private keys and certificates
- JWT secrets

### /audit-deps
Audit dependencies for known vulnerabilities.

**Commands by stack:**
- Node.js: `npm audit`
- Python: `pip-audit -r requirements.txt`
- Go: `govulncheck ./...`
- Ruby: `bundle audit`

### /fix-vuln [vulnerability-type]
Suggest fixes for specific vulnerability types using secure templates.

**Available templates:**
- `~/.claude/security-agent/templates/nodejs/` - Express.js security
- `~/.claude/security-agent/templates/python/` - Flask/FastAPI security
- `~/.claude/security-agent/templates/go/` - Go HTTP security

## Severity Levels

| Level | Score | Response | Color |
|-------|-------|----------|-------|
| CRITICAL | 9.0-10.0 | Immediate | 🔴 |
| HIGH | 7.0-8.9 | < 7 days | 🟠 |
| MEDIUM | 4.0-6.9 | < 30 days | 🟡 |
| LOW | 0.1-3.9 | < 90 days | 🟢 |

## Report Format

When generating security reports, use this format:

```markdown
# Security Audit Report

**Project:** [name]
**Date:** [date]
**Scanner:** Claude Security Agent

## Summary
| Severity | Count |
|----------|-------|
| 🔴 Critical | X |
| 🟠 High | X |
| 🟡 Medium | X |
| 🟢 Low | X |

## Findings

### [SEVERITY] Finding Title
- **File:** `path/file.js:123`
- **CWE:** CWE-XXX
- **Description:** ...
- **Code:** `vulnerable code snippet`
- **Fix:** Remediation steps
```

## Quick Reference

### Common Vulnerabilities to Check

1. **Injection** - SQL, NoSQL, Command, XSS
2. **Authentication** - Weak passwords, missing MFA, session issues
3. **Secrets** - Hardcoded credentials, exposed keys
4. **Dependencies** - Known CVEs, outdated packages
5. **Configuration** - Missing headers, CORS issues
6. **Data Protection** - Weak encryption, exposed PII

### Secure Code Templates

When fixing vulnerabilities, reference templates:

```javascript
// Rate limiting
// See: ~/.claude/security-agent/templates/nodejs/rate-limiter.js

// Input validation
// See: ~/.claude/security-agent/templates/nodejs/input-validator.js

// JWT authentication
// See: ~/.claude/security-agent/templates/nodejs/jwt-middleware.js

// Security headers
// See: ~/.claude/security-agent/templates/nodejs/helmet-config.js
```

## Auto-Trigger Rules

Automatically perform security checks when:
1. User creates/modifies authentication code
2. User adds database queries
3. User handles user input
4. User modifies API endpoints
5. User updates dependencies
