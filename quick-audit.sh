#!/bin/bash
#
# Quick Security Audit Script
#
# This script provides instructions for Claude Code to perform
# a comprehensive security audit on a codebase.
#
# Usage:
#   ./quick-audit.sh [path]
#   ./quick-audit.sh .
#   source quick-audit.sh && audit_project /path/to/project
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Default path
TARGET_PATH="${1:-.}"

print_header() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║           SECURITY AGENT - QUICK AUDIT                       ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

print_section() {
    echo -e "\n${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${GREEN}▶ $1${NC}"
    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"
}

check_tech_stack() {
    print_section "Detecting Technology Stack"

    echo "Checking for project files..."

    if [ -f "package.json" ]; then
        echo -e "${GREEN}✓${NC} Node.js project detected (package.json)"
        echo "  Run: npm audit"
    fi

    if [ -f "requirements.txt" ] || [ -f "Pipfile" ] || [ -f "pyproject.toml" ]; then
        echo -e "${GREEN}✓${NC} Python project detected"
        echo "  Run: pip-audit -r requirements.txt"
    fi

    if [ -f "go.mod" ]; then
        echo -e "${GREEN}✓${NC} Go project detected (go.mod)"
        echo "  Run: govulncheck ./..."
    fi

    if [ -f "Gemfile" ]; then
        echo -e "${GREEN}✓${NC} Ruby project detected (Gemfile)"
        echo "  Run: bundle audit"
    fi

    if [ -f "Cargo.toml" ]; then
        echo -e "${GREEN}✓${NC} Rust project detected (Cargo.toml)"
        echo "  Run: cargo audit"
    fi

    if [ -f "composer.json" ]; then
        echo -e "${GREEN}✓${NC} PHP project detected (composer.json)"
        echo "  Run: composer audit"
    fi
}

generate_claude_prompt() {
    print_section "Claude Code Security Audit Instructions"

    cat << 'CLAUDE_INSTRUCTIONS'

Copy and paste the following prompt to Claude Code:

────────────────────────────────────────────────────────────────
SECURITY AUDIT REQUEST
────────────────────────────────────────────────────────────────

Please perform a comprehensive security audit on this codebase using
the security-agent knowledge base at ~/security-agent/

Follow these steps:

1. LOAD KNOWLEDGE BASE
   - Read ~/security-agent/knowledge/README.md for audit instructions
   - Load relevant rules from ~/security-agent/knowledge/rules/

2. DETECT TECHNOLOGY STACK
   - Identify languages, frameworks, and package managers
   - Note any infrastructure configurations (Docker, CI/CD)

3. SCAN FOR VULNERABILITIES
   Check for patterns from ~/security-agent/knowledge/patterns/vulnerable-code.yaml:

   a) HARDCODED SECRETS
      - API keys, passwords, tokens
      - Private keys
      - Connection strings

   b) INJECTION VULNERABILITIES
      - SQL injection
      - NoSQL injection
      - Command injection
      - XSS

   c) AUTHENTICATION ISSUES
      - JWT misconfigurations
      - Weak password handling
      - Missing rate limiting

   d) DATA PROTECTION
      - Encryption issues
      - PII exposure
      - Insecure data storage

4. RUN DEPENDENCY AUDITS
   Execute appropriate commands based on detected stack:
   - npm audit (Node.js)
   - pip-audit (Python)
   - govulncheck (Go)

5. GENERATE REPORT
   Create SECURITY_REPORT.md with:
   - Executive summary
   - Findings by severity (CRITICAL, HIGH, MEDIUM, LOW)
   - Remediation recommendations
   - Code examples from ~/security-agent/templates/

────────────────────────────────────────────────────────────────

CLAUDE_INSTRUCTIONS
}

run_python_scanner() {
    print_section "Running Python Security Scanner"

    if command -v python3 &> /dev/null; then
        if [ -f "$SCRIPT_DIR/scanner.py" ]; then
            echo "Running security scanner..."
            python3 "$SCRIPT_DIR/scanner.py" "$TARGET_PATH"
        else
            echo -e "${YELLOW}Scanner script not found at $SCRIPT_DIR/scanner.py${NC}"
            echo "You can run the scanner manually:"
            echo "  python3 ~/security-agent/scanner.py ."
        fi
    else
        echo -e "${YELLOW}Python 3 not found. Skipping automated scanner.${NC}"
    fi
}

quick_grep_scan() {
    print_section "Quick Pattern Scan"

    echo "Scanning for potential secrets..."

    # Hardcoded secrets patterns
    echo -e "\n${YELLOW}Potential API Keys/Secrets:${NC}"
    grep -rn --include="*.js" --include="*.ts" --include="*.py" --include="*.go" --include="*.java" \
        -E "(api[_-]?key|secret[_-]?key|password|passwd)\\s*[:=]\\s*['\"][^'\"]+['\"]" \
        "$TARGET_PATH" 2>/dev/null | grep -v "node_modules" | grep -v ".git" | head -20 || echo "  None found"

    echo -e "\n${YELLOW}Potential AWS Keys:${NC}"
    grep -rn --include="*.js" --include="*.ts" --include="*.py" --include="*.go" --include="*.java" --include="*.env*" \
        -E "AKIA[0-9A-Z]{16}" \
        "$TARGET_PATH" 2>/dev/null | grep -v "node_modules" | grep -v ".git" | head -10 || echo "  None found"

    echo -e "\n${YELLOW}Potential Private Keys:${NC}"
    grep -rn --include="*" \
        -E "-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----" \
        "$TARGET_PATH" 2>/dev/null | grep -v "node_modules" | grep -v ".git" | head -10 || echo "  None found"

    echo -e "\n${YELLOW}Potential SQL Injection:${NC}"
    grep -rn --include="*.js" --include="*.ts" --include="*.py" \
        -E "(query|execute)\\s*\\(.*\\+|f['\"]SELECT|f['\"]INSERT|f['\"]UPDATE|f['\"]DELETE" \
        "$TARGET_PATH" 2>/dev/null | grep -v "node_modules" | grep -v ".git" | head -10 || echo "  None found"

    echo -e "\n${YELLOW}Potential Command Injection:${NC}"
    grep -rn --include="*.js" --include="*.ts" --include="*.py" \
        -E "(exec|system|popen|subprocess)\\s*\\(" \
        "$TARGET_PATH" 2>/dev/null | grep -v "node_modules" | grep -v ".git" | head -10 || echo "  Requires manual review"
}

show_resources() {
    print_section "Security Agent Resources"

    echo "Knowledge Base Location: ~/security-agent/knowledge/"
    echo ""
    echo "Available Resources:"
    echo "  📚 Rules:"
    echo "     - authentication.md    JWT, passwords, sessions"
    echo "     - api-security.md      Input validation, rate limiting"
    echo "     - injection-attacks.md SQL/XSS/Command injection"
    echo "     - data-protection.md   Encryption, PII handling"
    echo "     - frontend-security.md XSS, CSP, CORS"
    echo "     - dependencies.md      Supply chain security"
    echo "     - infrastructure.md    Secrets, containers"
    echo ""
    echo "  🔍 Patterns:"
    echo "     - vulnerable-code.yaml Regex patterns for detection"
    echo "     - secure-code.yaml     Secure implementation examples"
    echo ""
    echo "  📝 Templates:"
    echo "     - nodejs/              Express.js security middleware"
    echo "     - python/              Flask/FastAPI security utilities"
    echo ""
    echo "  🛠️ Tools:"
    echo "     - scanner.py           Automated security scanner"
}

# Main function
audit_project() {
    local path="${1:-.}"
    TARGET_PATH="$path"

    print_header

    echo -e "Target: ${GREEN}$(realpath "$TARGET_PATH")${NC}"
    echo -e "Date:   $(date)"

    cd "$TARGET_PATH" 2>/dev/null || {
        echo -e "${RED}Error: Cannot access $TARGET_PATH${NC}"
        exit 1
    }

    check_tech_stack
    quick_grep_scan
    show_resources
    generate_claude_prompt

    print_section "Next Steps"

    echo "1. Review the quick scan results above"
    echo "2. Copy the Claude Code prompt and run a full audit"
    echo "3. Or run the Python scanner:"
    echo "   python3 ~/security-agent/scanner.py ."
    echo ""
    echo -e "${GREEN}Happy secure coding! 🔐${NC}"
}

# Run if executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    audit_project "$@"
fi
