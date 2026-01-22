# 🔐 Security Agent Plugin for Claude Code

A comprehensive security knowledge base and scanner plugin for Claude Code that helps you find vulnerabilities, audit dependencies, and write secure code.

## Features

- **🔍 Vulnerability Detection** - Scan for SQL injection, XSS, command injection, and more
- **🔑 Secret Scanning** - Find hardcoded API keys, passwords, and credentials
- **📦 Dependency Auditing** - Check npm, pip, and go packages for CVEs
- **📝 Secure Templates** - Production-ready security code for Node.js, Python, and Go
- **📋 Compliance Guides** - OWASP Top 10 and CWE Top 25 references

## Quick Install

### macOS / Linux

```bash
git clone https://github.com/YOUR_USERNAME/security-agent-plugin.git
cd security-agent-plugin
bash install.sh
```

### Windows (PowerShell)

```powershell
git clone https://github.com/YOUR_USERNAME/security-agent-plugin.git
cd security-agent-plugin
.\install.ps1
```

### Manual Install

1. Copy all files to `~/.claude/security-agent/`
2. Add the CLAUDE.md content to your `~/.claude/CLAUDE.md`

## Usage

### In Claude Code

Just ask naturally:

```
"Run a security audit on this project"
"Check for hardcoded secrets"
"Scan dependencies for vulnerabilities"
"Fix the SQL injection in auth.js"
"Add rate limiting to my Express app"
```

### Command Line

```bash
# Full security scan
python ~/.claude/security-agent/scanner.py /path/to/project

# Quick scan current directory
~/.claude/security-agent/scan .
```

## What's Included

```
~/.claude/security-agent/
├── knowledge/
│   ├── README.md                 # Audit instructions
│   ├── rules/
│   │   ├── authentication.md     # JWT, passwords, sessions, OAuth
│   │   ├── api-security.md       # Input validation, rate limiting
│   │   ├── injection-attacks.md  # SQL/NoSQL/XSS/CSRF prevention
│   │   ├── data-protection.md    # Encryption, PII handling
│   │   ├── frontend-security.md  # CSP, clickjacking, DOM XSS
│   │   ├── dependencies.md       # Supply chain security
│   │   └── infrastructure.md     # Secrets, containers, cloud
│   ├── patterns/
│   │   ├── vulnerable-code.yaml  # 30+ detection regex patterns
│   │   └── secure-code.yaml      # Secure implementation examples
│   └── compliance/
│       ├── owasp-top10.md        # OWASP Top 10 (2021)
│       └── cwe-top25.md          # CWE Top 25
├── templates/
│   ├── nodejs/
│   │   ├── rate-limiter.js       # Express rate limiting
│   │   ├── input-validator.js    # Zod validation
│   │   ├── jwt-middleware.js     # JWT authentication
│   │   └── helmet-config.js      # Security headers
│   ├── python/
│   │   ├── rate_limiter.py       # Flask/FastAPI limiting
│   │   ├── input_validator.py    # Pydantic validation
│   │   └── jwt_middleware.py     # JWT for Python
│   └── go/
│       └── middleware.go         # Complete Go security middleware
├── scanner.py                    # Automated vulnerability scanner
└── quick-audit.sh                # Quick audit script
```

## Vulnerability Detection

The scanner detects:

| Category | Examples |
|----------|----------|
| **Injection** | SQL, NoSQL, Command, XSS, CSRF |
| **Secrets** | API keys, passwords, private keys |
| **Authentication** | Weak JWT, missing auth, session issues |
| **Cryptography** | Weak hashing, static IVs, ECB mode |
| **Data Exposure** | PII in logs, verbose errors |

## Severity Levels

| Level | CVSS | Action Required |
|-------|------|-----------------|
| 🔴 CRITICAL | 9.0-10.0 | Immediate fix |
| 🟠 HIGH | 7.0-8.9 | Fix within 7 days |
| 🟡 MEDIUM | 4.0-6.9 | Fix within 30 days |
| 🟢 LOW | 0.1-3.9 | Fix within 90 days |

## Example Report

```markdown
# Security Audit Report

**Project:** my-app
**Date:** 2024-01-22
**Findings:** 3 Critical, 5 High, 12 Medium

## 🔴 CRITICAL

### [SEC-001] Hardcoded AWS Access Key
- **File:** `config/aws.js:15`
- **Code:** `const key = 'AKIA...'`
- **Fix:** Move to environment variables
```

## Contributing

1. Fork this repository
2. Add new patterns to `knowledge/patterns/vulnerable-code.yaml`
3. Add secure examples to `knowledge/patterns/secure-code.yaml`
4. Submit a pull request

## License

MIT License - Use freely, contribute back!

## Credits

Built for the Claude Code community 🤖
