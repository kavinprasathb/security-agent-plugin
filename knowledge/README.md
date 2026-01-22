# Security Agent Knowledge Base

> A comprehensive security knowledge base for Claude Code to perform security audits, identify vulnerabilities, and recommend secure coding practices.

## Quick Usage Commands

```bash
# Full security audit
"Perform a security audit on this codebase using ~/security-agent knowledge base"

# Specific vulnerability scan
"Check for SQL injection vulnerabilities using security-agent patterns"

# Compliance check
"Verify OWASP Top 10 compliance using security-agent rules"

# Generate secure code
"Create a rate limiter using security-agent templates"
```

## How Claude Code Should Use This Knowledge Base

### 1. Security Audits

When performing a security audit, Claude should:

1. **Load relevant rules** from `knowledge/rules/` based on the technology stack
2. **Apply patterns** from `knowledge/patterns/vulnerable-code.yaml` to scan for issues
3. **Cross-reference** findings with compliance requirements
4. **Suggest fixes** using templates from `templates/`

### 2. Audit Workflow

```
┌─────────────────┐
│  Identify Stack │ (Node.js, Python, Go, etc.)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Load Rules     │ (authentication.md, api-security.md, etc.)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Scan Patterns  │ (vulnerable-code.yaml regex patterns)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Generate Report│ (Categorized by severity)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Suggest Fixes  │ (Using secure templates)
└─────────────────┘
```

### 3. File Reference Guide

| File | Purpose |
|------|---------|
| `rules/authentication.md` | JWT, passwords, sessions, OAuth, 2FA |
| `rules/api-security.md` | Input validation, rate limiting, CORS |
| `rules/injection-attacks.md` | SQL/NoSQL/Command injection, XSS, CSRF |
| `rules/data-protection.md` | Encryption, PII, key management |
| `rules/frontend-security.md` | XSS, CSP, clickjacking |
| `rules/dependencies.md` | Supply chain, audit commands |
| `rules/infrastructure.md` | Secrets, HTTPS, containers |
| `patterns/vulnerable-code.yaml` | Regex patterns for vulnerability detection |
| `patterns/secure-code.yaml` | Secure implementation patterns |

---

## Severity Levels

### 🔴 CRITICAL (Score: 9.0-10.0)

**Immediate action required. System compromise possible.**

- Remote Code Execution (RCE)
- SQL Injection with data exfiltration
- Authentication bypass
- Hardcoded production credentials
- Unauthenticated admin access

**Response Time:** Immediate (< 24 hours)

### 🟠 HIGH (Score: 7.0-8.9)

**Significant risk. Exploitation likely.**

- Stored XSS
- Privilege escalation
- Sensitive data exposure
- Insecure deserialization
- Missing authentication on sensitive endpoints

**Response Time:** < 7 days

### 🟡 MEDIUM (Score: 4.0-6.9)

**Moderate risk. Exploitation requires specific conditions.**

- Reflected XSS
- CSRF on non-critical functions
- Information disclosure
- Missing rate limiting
- Weak password policies

**Response Time:** < 30 days

### 🟢 LOW (Score: 0.1-3.9)

**Minor risk. Limited impact.**

- Missing security headers
- Verbose error messages
- Outdated dependencies (no known exploits)
- Cookie without secure flag (non-sensitive)

**Response Time:** < 90 days

---

## Report Format

When generating security reports, use this format:

```markdown
# Security Audit Report

**Project:** [Name]
**Date:** [Date]
**Auditor:** Claude Code Security Agent

## Executive Summary
- Total Issues: X
- Critical: X | High: X | Medium: X | Low: X

## Findings

### [CRITICAL] Issue Title
- **Location:** `file.js:123`
- **Description:** Brief description of the vulnerability
- **Impact:** What an attacker could achieve
- **Evidence:** Code snippet showing the issue
- **Remediation:** How to fix it
- **Reference:** CWE/OWASP reference

## Recommendations
1. Priority fixes
2. Long-term improvements
```

---

## Integration with Claude Code

### Automatic Detection

Claude should automatically reference this knowledge base when:
- User mentions "security audit" or "security review"
- Scanning for "vulnerabilities" or "security issues"
- Reviewing authentication/authorization code
- Checking API endpoints
- Reviewing dependency files (package.json, requirements.txt)

### Context Loading

```
# When user requests security audit:
1. Read ~/security-agent/knowledge/README.md (this file)
2. Identify relevant rule files based on codebase
3. Load ~/security-agent/knowledge/patterns/vulnerable-code.yaml
4. Scan codebase using patterns
5. Generate report with findings
```

---

## Compliance Mappings

| Issue Type | OWASP Top 10 | CWE |
|------------|--------------|-----|
| SQL Injection | A03:2021 | CWE-89 |
| XSS | A03:2021 | CWE-79 |
| Broken Auth | A07:2021 | CWE-287 |
| Sensitive Data | A02:2021 | CWE-311 |
| Security Misconfig | A05:2021 | CWE-16 |
| CSRF | A01:2021 | CWE-352 |
| SSRF | A10:2021 | CWE-918 |

---

## Quick Reference Commands

```bash
# Scan specific file
"Scan src/auth.js for security issues using security-agent"

# Check authentication
"Review authentication implementation against security-agent/rules/authentication.md"

# Dependency audit
"Check dependencies for vulnerabilities using security-agent guidelines"

# Generate secure code
"Create JWT middleware using security-agent/templates/nodejs/jwt-middleware.js as reference"
```
