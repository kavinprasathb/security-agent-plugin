#!/bin/bash
#
# Uninstall Security Agent Plugin
#

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

INSTALL_DIR="$HOME/.claude/security-agent"

echo -e "${YELLOW}Uninstalling Security Agent Plugin...${NC}"

if [ -d "$INSTALL_DIR" ]; then
    rm -rf "$INSTALL_DIR"
    echo -e "${GREEN}✓ Removed $INSTALL_DIR${NC}"
else
    echo -e "${YELLOW}Directory not found: $INSTALL_DIR${NC}"
fi

# Remove from CLAUDE.md
CLAUDE_MD="$HOME/.claude/CLAUDE.md"
if [ -f "$CLAUDE_MD" ]; then
    # Create backup
    cp "$CLAUDE_MD" "$CLAUDE_MD.backup"

    # Remove security agent section (basic removal)
    sed -i '/## Security Agent Plugin/,/Templates:.*security-agent/d' "$CLAUDE_MD" 2>/dev/null || true

    echo -e "${GREEN}✓ Cleaned up CLAUDE.md (backup at CLAUDE.md.backup)${NC}"
fi

echo -e "${GREEN}✅ Uninstall complete${NC}"
