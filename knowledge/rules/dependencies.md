# Dependency Security Rules

## Audit Commands

### Node.js (npm/yarn/pnpm)

```bash
# npm audit
npm audit                    # Check for vulnerabilities
npm audit --json             # JSON output for automation
npm audit fix                # Auto-fix compatible updates
npm audit fix --force        # Force major updates (use with caution)
npm audit --production       # Only production dependencies

# yarn
yarn audit                   # Check vulnerabilities
yarn audit --json            # JSON output
yarn audit --level high      # Only high+ severity

# pnpm
pnpm audit                   # Check vulnerabilities
pnpm audit --fix             # Auto-fix

# Check outdated packages
npm outdated
yarn outdated
pnpm outdated
```

### Python

```bash
# pip-audit (recommended)
pip install pip-audit
pip-audit                           # Audit installed packages
pip-audit -r requirements.txt       # Audit from requirements
pip-audit --fix                     # Auto-fix vulnerabilities
pip-audit -f json                   # JSON output

# safety (alternative)
pip install safety
safety check                        # Check installed packages
safety check -r requirements.txt    # Check from requirements

# Check outdated
pip list --outdated
```

### Go

```bash
# govulncheck (official tool)
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...                   # Scan current module

# nancy (alternative)
go install github.com/sonatype-nexus-community/nancy@latest
go list -json -m all | nancy sleuth
```

### Ruby

```bash
# bundler-audit
gem install bundler-audit
bundle audit                        # Check Gemfile.lock
bundle audit check --update         # Update database first
bundle audit --format json          # JSON output
```

### Rust

```bash
# cargo-audit
cargo install cargo-audit
cargo audit                         # Audit dependencies
cargo audit --json                  # JSON output
```

---

## Supply Chain Security

### Package Verification

```javascript
// Verify package authenticity
// package.json - use exact versions
{
  "dependencies": {
    "express": "4.18.2",  // Exact, not "^4.18.2"
    "lodash": "4.17.21"
  }
}

// Enable npm package signature verification
// .npmrc
//registry=https://registry.npmjs.org/
//audit=true
//fund=false
//package-lock=true
```

### NPM Security Configuration

```ini
# .npmrc security settings
audit=true
ignore-scripts=true          # Prevent postinstall attacks
package-lock=true
save-exact=true              # Save exact versions
```

### Dependency Review Checklist

Before adding a new dependency:

- [ ] Check npm/PyPI download trends (popularity)
- [ ] Review GitHub stars and recent activity
- [ ] Check last publish date (stale = risk)
- [ ] Review open issues and security advisories
- [ ] Inspect package.json scripts (postinstall)
- [ ] Review dependency tree depth
- [ ] Check maintainer reputation
- [ ] Look for known typosquatting variants

```bash
# Inspect package before install
npm pack <package-name> --dry-run
npm view <package-name> scripts
npm view <package-name> dependencies

# Check package stats
npx npm-check-updates
```

---

## Lock File Requirements

### Why Lock Files Matter

Lock files ensure:
- Reproducible builds across environments
- Protection against supply chain attacks
- Consistent dependency resolution

### Lock File Best Practices

```bash
# ALWAYS commit lock files
git add package-lock.json    # npm
git add yarn.lock            # yarn
git add pnpm-lock.yaml       # pnpm
git add Pipfile.lock         # pipenv
git add poetry.lock          # poetry
git add Gemfile.lock         # bundler
git add go.sum               # Go modules
git add Cargo.lock           # Rust

# Use CI to verify lock file integrity
npm ci                       # Clean install from lock (faster, stricter)
yarn install --frozen-lockfile
pnpm install --frozen-lockfile
```

### Lock File Security Checks

```yaml
# GitHub Actions - verify lock file
- name: Verify lock file
  run: |
    if [ -f package-lock.json ]; then
      npm ci
    elif [ -f yarn.lock ]; then
      yarn install --frozen-lockfile
    fi
```

---

## Typosquatting Detection

### Common Typosquatting Patterns

| Legitimate | Typosquat Examples |
|------------|-------------------|
| `lodash` | `lodahs`, `1odash`, `lodash-utils` |
| `express` | `expres`, `expresss`, `express-js` |
| `react` | `reactjs`, `react-dom-core`, `reac` |
| `axios` | `axois`, `axi0s`, `axios-http` |

### Detection Tools

```bash
# npm - socket.dev
npx socket npm info <package>

# Check for typosquatting
npx @pimterry/npm-typosquatting lodash

# Manual checks
npm view <package> --json | jq '.name, .maintainers, .repository'
```

### Automated Detection Script

```javascript
// typosquat-check.js
const commonPackages = [
  'lodash', 'express', 'react', 'axios', 'moment',
  'request', 'chalk', 'commander', 'debug', 'uuid'
];

const typosquatPatterns = [
  (name) => name.replace(/[a-z]/g, (c, i) => i === 0 ? c : c === 'l' ? '1' : c === 'o' ? '0' : c),
  (name) => name + 's',
  (name) => name + '-js',
  (name) => name.slice(0, -1),
  (name) => name.split('').reverse().join('').slice(0, name.length)
];

function checkDependencies(packageJson) {
  const allDeps = {
    ...packageJson.dependencies,
    ...packageJson.devDependencies
  };

  const suspicious = [];

  for (const dep of Object.keys(allDeps)) {
    // Check if it's similar to a common package
    for (const common of commonPackages) {
      if (dep !== common && levenshtein(dep, common) <= 2) {
        suspicious.push({ dep, similarTo: common });
      }
    }
  }

  return suspicious;
}
```

---

## Package Verification

### Verifying Package Integrity

```bash
# npm - check package integrity
npm pack <package-name>
shasum -a 256 <package-tarball>

# Compare with registry
npm view <package-name> dist.shasum

# Verify signatures (npm 8.5.0+)
npm audit signatures
```

### Provenance Verification

```bash
# Check npm provenance (if available)
npm view <package-name> --json | jq '.dist.attestations'

# sigstore verification
npm install --foreground-scripts=false <package>
```

### Private Registry Security

```ini
# .npmrc for private registry
@myorg:registry=https://npm.mycompany.com/
//npm.mycompany.com/:_authToken=${NPM_TOKEN}
always-auth=true
```

---

## Automated Security Scanning

### GitHub Actions Workflow

```yaml
# .github/workflows/security.yml
name: Security Audit

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 0 * * *'  # Daily

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'npm'

      - name: Install dependencies
        run: npm ci

      - name: Run npm audit
        run: npm audit --audit-level=high

      - name: Run Snyk
        uses: snyk/actions/node@master
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
        with:
          args: --severity-threshold=high

  python-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install pip-audit
        run: pip install pip-audit

      - name: Run pip-audit
        run: pip-audit -r requirements.txt
```

### Pre-commit Hooks

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: npm-audit
        name: npm audit
        entry: npm audit --audit-level=high
        language: system
        pass_filenames: false
        files: package-lock.json
```

---

## Vulnerability Response

### Severity Levels

| Severity | CVSS Score | Response Time |
|----------|------------|---------------|
| Critical | 9.0-10.0 | Immediate |
| High | 7.0-8.9 | 24-48 hours |
| Medium | 4.0-6.9 | 1 week |
| Low | 0.1-3.9 | Next release |

### Response Process

```bash
# 1. Identify affected packages
npm audit --json | jq '.vulnerabilities | keys'

# 2. Check if fix available
npm audit fix --dry-run

# 3. If no automatic fix, check alternatives
npm view <package> versions
npm info <package> dependencies

# 4. Apply fix
npm audit fix                # Safe updates
npm audit fix --force        # Breaking updates (test thoroughly)

# 5. If no fix available, consider:
# - Pinning to last safe version
# - Finding alternative package
# - Forking and patching
# - Accepting risk with documentation
```

### Dependency Update Policy

```javascript
// renovate.json - automated dependency updates
{
  "extends": ["config:base"],
  "vulnerabilityAlerts": {
    "enabled": true,
    "labels": ["security"]
  },
  "packageRules": [
    {
      "matchUpdateTypes": ["patch"],
      "automerge": true
    },
    {
      "matchUpdateTypes": ["minor"],
      "automerge": true,
      "matchPackagePatterns": ["^@types/"]
    }
  ],
  "schedule": ["before 6am on monday"]
}
```

---

## Software Bill of Materials (SBOM)

### Generating SBOM

```bash
# npm - generate SBOM
npm sbom --sbom-format cyclonedx

# Using syft
syft . -o cyclonedx-json > sbom.json
syft . -o spdx-json > sbom-spdx.json

# Python
pip install cyclonedx-bom
cyclonedx-py -r requirements.txt -o sbom.xml
```

### SBOM Best Practices

- Generate SBOM for every release
- Include both direct and transitive dependencies
- Store SBOM with release artifacts
- Monitor SBOM against vulnerability databases
- Share SBOM with customers (compliance)
