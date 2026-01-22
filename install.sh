#!/bin/bash
#
# Security Agent Plugin Installer for Claude Code
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/YOUR_USERNAME/security-agent-plugin/main/install.sh | bash
#
#   Or locally:
#   bash install.sh
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}"
echo "╔════════════════════════════════════════════════════════════╗"
echo "║     Security Agent Plugin Installer for Claude Code        ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Determine install location
INSTALL_DIR="$HOME/.claude/security-agent"
CLAUDE_DIR="$HOME/.claude"

echo -e "${YELLOW}Installing to: ${INSTALL_DIR}${NC}"

# Create directories
echo -e "\n${GREEN}[1/4]${NC} Creating directories..."
mkdir -p "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR/knowledge/rules"
mkdir -p "$INSTALL_DIR/knowledge/patterns"
mkdir -p "$INSTALL_DIR/knowledge/compliance"
mkdir -p "$INSTALL_DIR/templates/nodejs"
mkdir -p "$INSTALL_DIR/templates/python"
mkdir -p "$INSTALL_DIR/templates/go"

# Check if we're running from the plugin directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -d "$SCRIPT_DIR/knowledge" ]; then
    echo -e "\n${GREEN}[2/4]${NC} Copying files from local source..."
    cp -r "$SCRIPT_DIR/knowledge/"* "$INSTALL_DIR/knowledge/"
    cp -r "$SCRIPT_DIR/templates/"* "$INSTALL_DIR/templates/"
    cp "$SCRIPT_DIR/scanner.py" "$INSTALL_DIR/" 2>/dev/null || true
    cp "$SCRIPT_DIR/quick-audit.sh" "$INSTALL_DIR/" 2>/dev/null || true
else
    echo -e "\n${GREEN}[2/4]${NC} Downloading files..."

    # If you host this on GitHub, replace with actual URLs:
    # BASE_URL="https://raw.githubusercontent.com/YOUR_USERNAME/security-agent-plugin/main"
    # curl -fsSL "$BASE_URL/knowledge/README.md" -o "$INSTALL_DIR/knowledge/README.md"
    # ... etc

    echo -e "${YELLOW}Note: Run this script from the plugin directory to copy files.${NC}"
    echo -e "${YELLOW}Or update this script with your GitHub repository URL.${NC}"
fi

# Copy CLAUDE.md to make commands available
echo -e "\n${GREEN}[3/4]${NC} Setting up Claude Code integration..."

# Create or append to global CLAUDE.md
GLOBAL_CLAUDE_MD="$CLAUDE_DIR/CLAUDE.md"

if [ ! -f "$GLOBAL_CLAUDE_MD" ]; then
    echo "# Claude Code Global Configuration" > "$GLOBAL_CLAUDE_MD"
    echo "" >> "$GLOBAL_CLAUDE_MD"
fi

# Check if security agent is already configured
if ! grep -q "security-agent" "$GLOBAL_CLAUDE_MD" 2>/dev/null; then
    cat >> "$GLOBAL_CLAUDE_MD" << 'EOF'

## Security Agent Plugin

Security knowledge base is available at `~/.claude/security-agent/`

### Commands
- `/security` - Full security audit
- `/secrets` - Scan for hardcoded secrets
- `/audit-deps` - Check dependency vulnerabilities
- `/fix-vuln` - Get secure code fixes

### Auto-activate on keywords
security, audit, vulnerability, OWASP, injection, XSS, secrets

### Reference
- Rules: `~/.claude/security-agent/knowledge/rules/`
- Patterns: `~/.claude/security-agent/knowledge/patterns/`
- Templates: `~/.claude/security-agent/templates/`
EOF
    echo -e "${GREEN}Added security agent to global CLAUDE.md${NC}"
else
    echo -e "${YELLOW}Security agent already configured in CLAUDE.md${NC}"
fi

# Create convenience alias script
echo -e "\n${GREEN}[4/4]${NC} Creating convenience scripts..."

cat > "$INSTALL_DIR/scan" << 'EOF'
#!/bin/bash
# Quick security scan wrapper
python3 ~/.claude/security-agent/scanner.py "${1:-.}"
EOF
chmod +x "$INSTALL_DIR/scan"

# Summary
echo -e "\n${GREEN}════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}✅ Installation complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"

echo -e "\n${BLUE}Installed to:${NC} $INSTALL_DIR"

echo -e "\n${YELLOW}Usage in Claude Code:${NC}"
echo "  • Type: 'Run a security audit on this project'"
echo "  • Type: 'Check for hardcoded secrets'"
echo "  • Type: 'Scan dependencies for vulnerabilities'"

echo -e "\n${YELLOW}Command line:${NC}"
echo "  • python3 ~/.claude/security-agent/scanner.py /path/to/project"
echo "  • ~/.claude/security-agent/scan ."

echo -e "\n${YELLOW}To uninstall:${NC}"
echo "  rm -rf ~/.claude/security-agent"

echo -e "\n${GREEN}Happy secure coding! 🔐${NC}"
