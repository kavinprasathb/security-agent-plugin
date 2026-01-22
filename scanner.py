#!/usr/bin/env python3
"""
Security Scanner for Codebases

A comprehensive security scanner that:
- Detects technology stack
- Scans for hardcoded secrets
- Checks for vulnerable patterns
- Runs dependency audits
- Generates security reports

Usage:
    python scanner.py [path]
    python scanner.py --help

Example:
    python scanner.py /path/to/project
    python scanner.py .
    python scanner.py --output report.md
"""

import os
import sys
import re
import json
import yaml
import argparse
import subprocess
import hashlib
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple, Any
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

# ============================================================
# CONFIGURATION
# ============================================================

SCRIPT_DIR = Path(__file__).parent
KNOWLEDGE_DIR = SCRIPT_DIR / "knowledge"
PATTERNS_DIR = KNOWLEDGE_DIR / "patterns"

# File extensions to scan
SCANNABLE_EXTENSIONS = {
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',  # JavaScript/TypeScript
    '.py', '.pyw',                                   # Python
    '.go',                                           # Go
    '.java',                                         # Java
    '.rb',                                           # Ruby
    '.php',                                          # PHP
    '.cs',                                           # C#
    '.vue', '.svelte',                               # Frontend frameworks
    '.html', '.htm',                                 # HTML
    '.sql',                                          # SQL
    '.sh', '.bash',                                  # Shell
    '.yaml', '.yml', '.json', '.xml', '.toml',       # Config
    '.env', '.env.example',                          # Environment
    '.dockerfile', 'dockerfile',                     # Docker
}

# Files/directories to skip
SKIP_PATTERNS = {
    'node_modules', 'venv', '.venv', 'env', '.env',
    '__pycache__', '.git', '.svn', '.hg',
    'dist', 'build', 'target', 'bin', 'obj',
    '.next', '.nuxt', '.output',
    'vendor', 'packages', '.bundle',
    'coverage', '.nyc_output',
    '.idea', '.vscode', '.vs',
    '*.min.js', '*.min.css', '*.map',
    'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
    'poetry.lock', 'Pipfile.lock', 'Gemfile.lock',
}

# ============================================================
# DATA STRUCTURES
# ============================================================

@dataclass
class Finding:
    """Security finding"""
    id: str
    name: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    file: str
    line: int
    column: int = 0
    code_snippet: str = ""
    description: str = ""
    remediation: str = ""
    cwe: str = ""
    owasp: str = ""

    @property
    def severity_order(self) -> int:
        return {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}.get(self.severity, 4)


@dataclass
class TechStack:
    """Detected technology stack"""
    languages: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    databases: List[str] = field(default_factory=list)
    package_managers: List[str] = field(default_factory=list)
    has_docker: bool = False
    has_ci: bool = False


@dataclass
class ScanResult:
    """Complete scan result"""
    path: str
    timestamp: str
    tech_stack: TechStack
    findings: List[Finding]
    dependency_issues: List[Dict]
    summary: Dict[str, int]


# ============================================================
# PATTERN LOADING
# ============================================================

def load_vulnerable_patterns() -> Dict[str, List[Dict]]:
    """Load vulnerability patterns from YAML"""
    patterns_file = PATTERNS_DIR / "vulnerable-code.yaml"

    if not patterns_file.exists():
        print(f"Warning: Patterns file not found at {patterns_file}")
        return {}

    try:
        with open(patterns_file, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
            return data.get('patterns', {})
    except Exception as e:
        print(f"Warning: Failed to load patterns: {e}")
        return {}


# ============================================================
# TECH STACK DETECTION
# ============================================================

def detect_tech_stack(path: Path) -> TechStack:
    """Detect the technology stack of a project"""
    stack = TechStack()

    # Check for package managers and languages
    files_to_check = {
        'package.json': ('JavaScript/TypeScript', 'npm'),
        'yarn.lock': ('JavaScript/TypeScript', 'yarn'),
        'pnpm-lock.yaml': ('JavaScript/TypeScript', 'pnpm'),
        'requirements.txt': ('Python', 'pip'),
        'Pipfile': ('Python', 'pipenv'),
        'pyproject.toml': ('Python', 'poetry/pip'),
        'setup.py': ('Python', 'pip'),
        'go.mod': ('Go', 'go modules'),
        'Cargo.toml': ('Rust', 'cargo'),
        'Gemfile': ('Ruby', 'bundler'),
        'composer.json': ('PHP', 'composer'),
        'pom.xml': ('Java', 'maven'),
        'build.gradle': ('Java/Kotlin', 'gradle'),
        'pubspec.yaml': ('Dart', 'pub'),
    }

    for filename, (lang, pm) in files_to_check.items():
        if (path / filename).exists():
            if lang not in stack.languages:
                stack.languages.append(lang)
            if pm not in stack.package_managers:
                stack.package_managers.append(pm)

    # Detect frameworks from package.json
    package_json = path / 'package.json'
    if package_json.exists():
        try:
            with open(package_json, 'r') as f:
                pkg = json.load(f)
                deps = {**pkg.get('dependencies', {}), **pkg.get('devDependencies', {})}

                frameworks_map = {
                    'react': 'React',
                    'next': 'Next.js',
                    'vue': 'Vue.js',
                    'nuxt': 'Nuxt.js',
                    'angular': 'Angular',
                    'svelte': 'Svelte',
                    'express': 'Express.js',
                    'fastify': 'Fastify',
                    'koa': 'Koa',
                    'nestjs': 'NestJS',
                    'electron': 'Electron',
                }

                for pkg_name, framework in frameworks_map.items():
                    if any(pkg_name in d.lower() for d in deps.keys()):
                        if framework not in stack.frameworks:
                            stack.frameworks.append(framework)
        except Exception:
            pass

    # Detect frameworks from requirements.txt / pyproject.toml
    requirements = path / 'requirements.txt'
    if requirements.exists():
        try:
            with open(requirements, 'r') as f:
                content = f.read().lower()
                if 'django' in content:
                    stack.frameworks.append('Django')
                if 'flask' in content:
                    stack.frameworks.append('Flask')
                if 'fastapi' in content:
                    stack.frameworks.append('FastAPI')
                if 'sqlalchemy' in content:
                    stack.databases.append('SQLAlchemy')
        except Exception:
            pass

    # Check for Docker
    if (path / 'Dockerfile').exists() or (path / 'docker-compose.yml').exists():
        stack.has_docker = True

    # Check for CI
    ci_paths = ['.github/workflows', '.gitlab-ci.yml', '.circleci', 'Jenkinsfile', '.travis.yml']
    for ci_path in ci_paths:
        if (path / ci_path).exists():
            stack.has_ci = True
            break

    return stack


# ============================================================
# SECRET DETECTION
# ============================================================

SECRET_PATTERNS = [
    # API Keys
    (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']', 'API Key', 'CRITICAL'),
    (r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']', 'Secret Key', 'CRITICAL'),

    # AWS
    (r'AKIA[0-9A-Z]{16}', 'AWS Access Key ID', 'CRITICAL'),
    (r'(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["\']([a-zA-Z0-9/+=]{40})["\']', 'AWS Secret Access Key', 'CRITICAL'),

    # GitHub
    (r'ghp_[A-Za-z0-9_]{36}', 'GitHub Personal Access Token', 'CRITICAL'),
    (r'gho_[A-Za-z0-9_]{36}', 'GitHub OAuth Token', 'CRITICAL'),
    (r'ghu_[A-Za-z0-9_]{36}', 'GitHub User Token', 'CRITICAL'),
    (r'ghs_[A-Za-z0-9_]{36}', 'GitHub Server Token', 'CRITICAL'),
    (r'ghr_[A-Za-z0-9_]{36}', 'GitHub Refresh Token', 'CRITICAL'),

    # Stripe
    (r'sk_live_[a-zA-Z0-9]{24,}', 'Stripe Live Secret Key', 'CRITICAL'),
    (r'pk_live_[a-zA-Z0-9]{24,}', 'Stripe Live Publishable Key', 'HIGH'),
    (r'rk_live_[a-zA-Z0-9]{24,}', 'Stripe Live Restricted Key', 'CRITICAL'),

    # Slack
    (r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}', 'Slack Token', 'CRITICAL'),

    # Private Keys
    (r'-----BEGIN (RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----', 'Private Key', 'CRITICAL'),
    (r'-----BEGIN PGP PRIVATE KEY BLOCK-----', 'PGP Private Key', 'CRITICAL'),

    # Passwords in config
    (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})["\']', 'Hardcoded Password', 'HIGH'),
    (r'(?i)(db_pass|database_password|mysql_password|postgres_password)\s*[:=]\s*["\']([^"\']+)["\']', 'Database Password', 'CRITICAL'),

    # Connection strings
    (r'mongodb://[^:]+:[^@]+@[^\s]+', 'MongoDB Connection String', 'CRITICAL'),
    (r'postgres://[^:]+:[^@]+@[^\s]+', 'PostgreSQL Connection String', 'CRITICAL'),
    (r'mysql://[^:]+:[^@]+@[^\s]+', 'MySQL Connection String', 'CRITICAL'),
    (r'redis://:[^@]+@[^\s]+', 'Redis Connection String', 'CRITICAL'),

    # JWT
    (r'(?i)(jwt[_-]?secret|jwt[_-]?key)\s*[:=]\s*["\']([^"\']{16,})["\']', 'JWT Secret', 'CRITICAL'),

    # Generic tokens
    (r'(?i)(bearer|token|auth[_-]?token)\s*[:=]\s*["\']([a-zA-Z0-9_\-\.]{32,})["\']', 'Authentication Token', 'HIGH'),
]


def scan_for_secrets(file_path: Path, content: str) -> List[Finding]:
    """Scan content for hardcoded secrets"""
    findings = []

    # Skip if it looks like a test file or example
    if any(x in str(file_path).lower() for x in ['test', 'spec', 'example', 'sample', 'mock', 'fixture']):
        return findings

    lines = content.split('\n')

    for pattern, name, severity in SECRET_PATTERNS:
        for match in re.finditer(pattern, content):
            # Find line number
            line_start = content.count('\n', 0, match.start()) + 1
            line_content = lines[line_start - 1] if line_start <= len(lines) else ""

            # Skip if it looks like a placeholder
            matched_text = match.group(0)
            if any(placeholder in matched_text.lower() for placeholder in
                   ['example', 'your-', 'xxx', 'placeholder', 'changeme', 'todo', 'fixme']):
                continue

            # Skip if referencing environment variable
            if 'process.env' in line_content or 'os.environ' in line_content or 'os.getenv' in line_content:
                continue

            findings.append(Finding(
                id=f"SEC-{hashlib.md5(matched_text.encode()).hexdigest()[:8].upper()}",
                name=f"Hardcoded {name}",
                severity=severity,
                file=str(file_path),
                line=line_start,
                code_snippet=line_content.strip()[:100],
                description=f"Found potential hardcoded {name.lower()} in source code.",
                remediation="Move this secret to environment variables or a secret manager.",
                cwe="CWE-798"
            ))

    return findings


# ============================================================
# VULNERABILITY PATTERN SCANNING
# ============================================================

def scan_for_vulnerabilities(file_path: Path, content: str, patterns: Dict) -> List[Finding]:
    """Scan content for vulnerability patterns"""
    findings = []
    lines = content.split('\n')
    file_ext = file_path.suffix.lower()

    # Map extensions to languages
    ext_to_lang = {
        '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
        '.ts': 'typescript', '.tsx': 'typescript',
        '.py': 'python', '.pyw': 'python',
        '.go': 'go',
        '.java': 'java',
        '.rb': 'ruby',
        '.php': 'php',
    }

    file_lang = ext_to_lang.get(file_ext, '')

    for category, pattern_list in patterns.items():
        for pattern_def in pattern_list:
            # Check if pattern applies to this file type
            pattern_langs = pattern_def.get('languages', [])
            if pattern_langs and file_lang not in pattern_langs and 'all' not in pattern_langs:
                continue

            # Check each pattern
            for pattern in pattern_def.get('patterns', []):
                try:
                    for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                        line_num = content.count('\n', 0, match.start()) + 1
                        line_content = lines[line_num - 1] if line_num <= len(lines) else ""

                        # Check exclude patterns
                        exclude_patterns = pattern_def.get('exclude_patterns', [])
                        if any(re.search(ep, line_content, re.IGNORECASE) for ep in exclude_patterns):
                            continue

                        findings.append(Finding(
                            id=pattern_def.get('id', f"VULN-{category.upper()[:4]}"),
                            name=pattern_def.get('name', category),
                            severity=pattern_def.get('severity', 'MEDIUM'),
                            file=str(file_path),
                            line=line_num,
                            code_snippet=line_content.strip()[:100],
                            description=pattern_def.get('example_vulnerable', ''),
                            remediation=pattern_def.get('remediation', ''),
                            cwe=pattern_def.get('cwe', ''),
                            owasp=pattern_def.get('owasp', '')
                        ))
                except re.error:
                    continue

    return findings


# ============================================================
# DEPENDENCY AUDITING
# ============================================================

def run_npm_audit(path: Path) -> List[Dict]:
    """Run npm audit"""
    issues = []
    package_json = path / 'package.json'

    if not package_json.exists():
        return issues

    try:
        result = subprocess.run(
            ['npm', 'audit', '--json'],
            cwd=path,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.stdout:
            data = json.loads(result.stdout)
            vulnerabilities = data.get('vulnerabilities', {})

            for name, vuln in vulnerabilities.items():
                issues.append({
                    'package': name,
                    'severity': vuln.get('severity', 'unknown').upper(),
                    'title': vuln.get('via', [{}])[0].get('title', 'Unknown') if isinstance(vuln.get('via', [{}])[0], dict) else str(vuln.get('via', ['Unknown'])[0]),
                    'fix_available': vuln.get('fixAvailable', False),
                    'type': 'npm'
                })
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        pass

    return issues


def run_pip_audit(path: Path) -> List[Dict]:
    """Run pip-audit"""
    issues = []
    requirements = path / 'requirements.txt'

    if not requirements.exists():
        return issues

    try:
        result = subprocess.run(
            ['pip-audit', '-r', str(requirements), '-f', 'json'],
            cwd=path,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.stdout:
            data = json.loads(result.stdout)
            for vuln in data:
                issues.append({
                    'package': vuln.get('name', 'Unknown'),
                    'severity': vuln.get('vulns', [{}])[0].get('severity', 'UNKNOWN').upper() if vuln.get('vulns') else 'UNKNOWN',
                    'title': vuln.get('vulns', [{}])[0].get('id', 'Unknown') if vuln.get('vulns') else 'Unknown',
                    'fix_available': bool(vuln.get('vulns', [{}])[0].get('fix_versions')) if vuln.get('vulns') else False,
                    'type': 'pip'
                })
    except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
        pass

    return issues


def run_go_vulnerability_check(path: Path) -> List[Dict]:
    """Run govulncheck"""
    issues = []
    go_mod = path / 'go.mod'

    if not go_mod.exists():
        return issues

    try:
        result = subprocess.run(
            ['govulncheck', '-json', './...'],
            cwd=path,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.stdout:
            for line in result.stdout.split('\n'):
                if line.strip():
                    try:
                        data = json.loads(line)
                        if 'vulnerability' in data:
                            vuln = data['vulnerability']
                            issues.append({
                                'package': vuln.get('module_path', 'Unknown'),
                                'severity': 'HIGH',  # govulncheck doesn't provide severity
                                'title': vuln.get('id', 'Unknown'),
                                'fix_available': bool(vuln.get('fixed_version')),
                                'type': 'go'
                            })
                    except json.JSONDecodeError:
                        continue
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return issues


def audit_dependencies(path: Path, tech_stack: TechStack) -> List[Dict]:
    """Run all relevant dependency audits"""
    all_issues = []

    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = []

        if 'npm' in tech_stack.package_managers or 'yarn' in tech_stack.package_managers:
            futures.append(executor.submit(run_npm_audit, path))

        if 'pip' in tech_stack.package_managers or 'pipenv' in tech_stack.package_managers:
            futures.append(executor.submit(run_pip_audit, path))

        if 'go modules' in tech_stack.package_managers:
            futures.append(executor.submit(run_go_vulnerability_check, path))

        for future in as_completed(futures):
            try:
                issues = future.result()
                all_issues.extend(issues)
            except Exception:
                pass

    return all_issues


# ============================================================
# FILE SCANNING
# ============================================================

def should_scan_file(file_path: Path) -> bool:
    """Check if file should be scanned"""
    # Check extension
    if file_path.suffix.lower() not in SCANNABLE_EXTENSIONS:
        # Check for special filenames
        if file_path.name.lower() not in ['dockerfile', '.env', '.env.example']:
            return False

    # Check skip patterns
    parts = file_path.parts
    for pattern in SKIP_PATTERNS:
        if pattern.startswith('*'):
            if file_path.name.endswith(pattern[1:]):
                return False
        elif pattern in parts:
            return False

    return True


def scan_file(file_path: Path, patterns: Dict) -> Tuple[List[Finding], List[Finding]]:
    """Scan a single file for secrets and vulnerabilities"""
    secret_findings = []
    vuln_findings = []

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

            # Skip very large files
            if len(content) > 1_000_000:  # 1MB
                return [], []

            secret_findings = scan_for_secrets(file_path, content)
            vuln_findings = scan_for_vulnerabilities(file_path, content, patterns)

    except Exception:
        pass

    return secret_findings, vuln_findings


def scan_directory(path: Path, patterns: Dict) -> List[Finding]:
    """Scan entire directory"""
    all_findings = []
    files_to_scan = []

    # Collect files to scan
    for file_path in path.rglob('*'):
        if file_path.is_file() and should_scan_file(file_path):
            files_to_scan.append(file_path)

    print(f"Scanning {len(files_to_scan)} files...")

    # Scan files in parallel
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as executor:
        future_to_file = {
            executor.submit(scan_file, fp, patterns): fp
            for fp in files_to_scan
        }

        for future in as_completed(future_to_file):
            try:
                secret_findings, vuln_findings = future.result()
                all_findings.extend(secret_findings)
                all_findings.extend(vuln_findings)
            except Exception:
                pass

    return all_findings


# ============================================================
# REPORT GENERATION
# ============================================================

def generate_report(result: ScanResult, output_path: Optional[Path] = None) -> str:
    """Generate security report in Markdown format"""

    # Sort findings by severity
    sorted_findings = sorted(result.findings, key=lambda f: f.severity_order)

    report = f"""# Security Audit Report

**Project:** {result.path}
**Date:** {result.timestamp}
**Scanner:** Security Agent v1.0

---

## Executive Summary

| Severity | Count |
|----------|-------|
| 🔴 Critical | {result.summary.get('CRITICAL', 0)} |
| 🟠 High | {result.summary.get('HIGH', 0)} |
| 🟡 Medium | {result.summary.get('MEDIUM', 0)} |
| 🟢 Low | {result.summary.get('LOW', 0)} |
| **Total** | **{sum(result.summary.values())}** |

---

## Technology Stack

**Languages:** {', '.join(result.tech_stack.languages) or 'Not detected'}
**Frameworks:** {', '.join(result.tech_stack.frameworks) or 'Not detected'}
**Package Managers:** {', '.join(result.tech_stack.package_managers) or 'Not detected'}
**Docker:** {'Yes' if result.tech_stack.has_docker else 'No'}
**CI/CD:** {'Yes' if result.tech_stack.has_ci else 'No'}

---

## Findings

"""

    if not sorted_findings:
        report += "*No security issues found.*\n"
    else:
        current_severity = None
        for finding in sorted_findings:
            if finding.severity != current_severity:
                current_severity = finding.severity
                severity_emoji = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(current_severity, '⚪')
                report += f"\n### {severity_emoji} {current_severity}\n\n"

            report += f"""#### [{finding.id}] {finding.name}

- **File:** `{finding.file}:{finding.line}`
- **CWE:** {finding.cwe or 'N/A'}
- **OWASP:** {finding.owasp or 'N/A'}

```
{finding.code_snippet}
```

**Remediation:** {finding.remediation or 'See documentation for secure patterns.'}

---

"""

    # Dependency issues
    if result.dependency_issues:
        report += "\n## Dependency Vulnerabilities\n\n"
        report += "| Package | Severity | Issue | Fix Available |\n"
        report += "|---------|----------|-------|---------------|\n"

        for issue in sorted(result.dependency_issues, key=lambda x: {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}.get(x.get('severity', 'UNKNOWN'), 4)):
            fix = '✅' if issue.get('fix_available') else '❌'
            report += f"| {issue['package']} | {issue['severity']} | {issue['title']} | {fix} |\n"

    report += f"""

---

## Recommendations

1. **Immediate Actions:**
   - Address all CRITICAL severity findings
   - Rotate any exposed credentials
   - Update vulnerable dependencies with available fixes

2. **Short-term (1 week):**
   - Address HIGH severity findings
   - Review authentication and authorization code
   - Implement missing security headers

3. **Long-term:**
   - Address MEDIUM and LOW findings
   - Implement automated security scanning in CI/CD
   - Conduct regular security training

---

*Generated by Security Agent - {datetime.now().isoformat()}*
"""

    # Write to file if output path provided
    if output_path:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"Report written to: {output_path}")

    return report


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description='Security Scanner for Codebases',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py .
  python scanner.py /path/to/project
  python scanner.py . --output SECURITY_REPORT.md
  python scanner.py . --json
        """
    )

    parser.add_argument('path', nargs='?', default='.', help='Path to scan (default: current directory)')
    parser.add_argument('-o', '--output', help='Output file path (default: SECURITY_REPORT.md)')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--no-deps', action='store_true', help='Skip dependency audit')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')

    args = parser.parse_args()

    scan_path = Path(args.path).resolve()
    if not scan_path.exists():
        print(f"Error: Path does not exist: {scan_path}")
        sys.exit(1)

    print(f"🔍 Security Scanner")
    print(f"📁 Scanning: {scan_path}")
    print("-" * 50)

    # Load patterns
    patterns = load_vulnerable_patterns()

    # Detect tech stack
    print("📋 Detecting technology stack...")
    tech_stack = detect_tech_stack(scan_path)
    if args.verbose:
        print(f"   Languages: {tech_stack.languages}")
        print(f"   Frameworks: {tech_stack.frameworks}")
        print(f"   Package Managers: {tech_stack.package_managers}")

    # Scan for vulnerabilities
    print("🔎 Scanning for vulnerabilities...")
    findings = scan_directory(scan_path, patterns)
    print(f"   Found {len(findings)} potential issues")

    # Audit dependencies
    dependency_issues = []
    if not args.no_deps:
        print("📦 Auditing dependencies...")
        dependency_issues = audit_dependencies(scan_path, tech_stack)
        print(f"   Found {len(dependency_issues)} dependency issues")

    # Calculate summary
    summary = defaultdict(int)
    for finding in findings:
        summary[finding.severity] += 1

    # Create result
    result = ScanResult(
        path=str(scan_path),
        timestamp=datetime.now().isoformat(),
        tech_stack=tech_stack,
        findings=findings,
        dependency_issues=dependency_issues,
        summary=dict(summary)
    )

    # Generate output
    if args.json:
        import dataclasses
        output = json.dumps(dataclasses.asdict(result), indent=2, default=str)
        print(output)
    else:
        output_path = Path(args.output) if args.output else scan_path / 'SECURITY_REPORT.md'
        report = generate_report(result, output_path)

        print("\n" + "=" * 50)
        print("📊 SUMMARY")
        print("=" * 50)
        print(f"🔴 Critical: {summary.get('CRITICAL', 0)}")
        print(f"🟠 High:     {summary.get('HIGH', 0)}")
        print(f"🟡 Medium:   {summary.get('MEDIUM', 0)}")
        print(f"🟢 Low:      {summary.get('LOW', 0)}")
        print(f"📦 Dependencies: {len(dependency_issues)}")
        print("=" * 50)
        print(f"\n✅ Report saved to: {output_path}")


if __name__ == '__main__':
    main()
