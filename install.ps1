# Security Agent Plugin Installer for Claude Code (Windows PowerShell)
#
# Usage:
#   .\install.ps1
#
#   Or from web:
#   iwr -useb https://raw.githubusercontent.com/YOUR_USERNAME/security-agent-plugin/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "╔════════════════════════════════════════════════════════════╗" -ForegroundColor Blue
Write-Host "║     Security Agent Plugin Installer for Claude Code        ║" -ForegroundColor Blue
Write-Host "╚════════════════════════════════════════════════════════════╝" -ForegroundColor Blue
Write-Host ""

# Determine install location
$INSTALL_DIR = "$env:USERPROFILE\.claude\security-agent"
$CLAUDE_DIR = "$env:USERPROFILE\.claude"

Write-Host "Installing to: $INSTALL_DIR" -ForegroundColor Yellow

# Create directories
Write-Host "`n[1/4] Creating directories..." -ForegroundColor Green
$dirs = @(
    "$INSTALL_DIR\knowledge\rules",
    "$INSTALL_DIR\knowledge\patterns",
    "$INSTALL_DIR\knowledge\compliance",
    "$INSTALL_DIR\templates\nodejs",
    "$INSTALL_DIR\templates\python",
    "$INSTALL_DIR\templates\go"
)

foreach ($dir in $dirs) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

# Check if running from plugin directory
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path "$SCRIPT_DIR\knowledge") {
    Write-Host "`n[2/4] Copying files from local source..." -ForegroundColor Green

    Copy-Item -Path "$SCRIPT_DIR\knowledge\*" -Destination "$INSTALL_DIR\knowledge\" -Recurse -Force
    Copy-Item -Path "$SCRIPT_DIR\templates\*" -Destination "$INSTALL_DIR\templates\" -Recurse -Force

    if (Test-Path "$SCRIPT_DIR\scanner.py") {
        Copy-Item -Path "$SCRIPT_DIR\scanner.py" -Destination "$INSTALL_DIR\" -Force
    }
    if (Test-Path "$SCRIPT_DIR\quick-audit.sh") {
        Copy-Item -Path "$SCRIPT_DIR\quick-audit.sh" -Destination "$INSTALL_DIR\" -Force
    }
} else {
    Write-Host "`n[2/4] Note: Run from plugin directory to copy files" -ForegroundColor Yellow
}

# Setup Claude Code integration
Write-Host "`n[3/4] Setting up Claude Code integration..." -ForegroundColor Green

$GLOBAL_CLAUDE_MD = "$CLAUDE_DIR\CLAUDE.md"

if (!(Test-Path $GLOBAL_CLAUDE_MD)) {
    "# Claude Code Global Configuration`n" | Out-File -FilePath $GLOBAL_CLAUDE_MD -Encoding utf8
}

$content = Get-Content $GLOBAL_CLAUDE_MD -Raw -ErrorAction SilentlyContinue
if ($content -notmatch "security-agent") {
    $addition = @"

## Security Agent Plugin

Security knowledge base is available at ``~/.claude/security-agent/``

### Commands
- ``/security`` - Full security audit
- ``/secrets`` - Scan for hardcoded secrets
- ``/audit-deps`` - Check dependency vulnerabilities
- ``/fix-vuln`` - Get secure code fixes

### Auto-activate on keywords
security, audit, vulnerability, OWASP, injection, XSS, secrets

### Reference
- Rules: ``~/.claude/security-agent/knowledge/rules/``
- Patterns: ``~/.claude/security-agent/knowledge/patterns/``
- Templates: ``~/.claude/security-agent/templates/``
"@
    Add-Content -Path $GLOBAL_CLAUDE_MD -Value $addition
    Write-Host "Added security agent to global CLAUDE.md" -ForegroundColor Green
} else {
    Write-Host "Security agent already configured in CLAUDE.md" -ForegroundColor Yellow
}

# Create batch file for easy scanning
Write-Host "`n[4/4] Creating convenience scripts..." -ForegroundColor Green

$batchContent = @"
@echo off
python "%USERPROFILE%\.claude\security-agent\scanner.py" %*
"@
$batchContent | Out-File -FilePath "$INSTALL_DIR\scan.bat" -Encoding ascii

# Summary
Write-Host ""
Write-Host "════════════════════════════════════════════════════════════" -ForegroundColor Green
Write-Host "✅ Installation complete!" -ForegroundColor Green
Write-Host "════════════════════════════════════════════════════════════" -ForegroundColor Green

Write-Host "`nInstalled to:" -ForegroundColor Blue
Write-Host "  $INSTALL_DIR"

Write-Host "`nUsage in Claude Code:" -ForegroundColor Yellow
Write-Host "  • Type: 'Run a security audit on this project'"
Write-Host "  • Type: 'Check for hardcoded secrets'"
Write-Host "  • Type: 'Scan dependencies for vulnerabilities'"

Write-Host "`nCommand line:" -ForegroundColor Yellow
Write-Host "  • python ~/.claude/security-agent/scanner.py ."
Write-Host "  • ~/.claude/security-agent/scan.bat ."

Write-Host "`nTo uninstall:" -ForegroundColor Yellow
Write-Host "  Remove-Item -Recurse ~/.claude/security-agent"

Write-Host "`nHappy secure coding! 🔐" -ForegroundColor Green
