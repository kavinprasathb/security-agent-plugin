# Infrastructure Security Rules

## Environment Variables

### ✅ Secure Environment Variable Handling

```javascript
// Load from .env file (development only)
if (process.env.NODE_ENV !== 'production') {
  require('dotenv').config();
}

// Validate required environment variables
const requiredEnvVars = [
  'DATABASE_URL',
  'JWT_SECRET',
  'API_KEY'
];

for (const envVar of requiredEnvVars) {
  if (!process.env[envVar]) {
    console.error(`Missing required environment variable: ${envVar}`);
    process.exit(1);
  }
}

// Type-safe config
const config = {
  port: parseInt(process.env.PORT, 10) || 3000,
  database: {
    url: process.env.DATABASE_URL,
    poolSize: parseInt(process.env.DB_POOL_SIZE, 10) || 10
  },
  jwt: {
    secret: process.env.JWT_SECRET,
    expiresIn: process.env.JWT_EXPIRES_IN || '15m'
  }
};

// Freeze config to prevent modification
Object.freeze(config);
module.exports = config;
```

### ❌ Insecure Patterns

```javascript
// CRITICAL: Hardcoded secrets
const API_KEY = 'sk-1234567890abcdef';
const DB_PASSWORD = 'password123';

// CRITICAL: Secrets in code comments
// TODO: Change this before production
// const secret = 'temporary_secret_12345';

// HIGH: Logging secrets
console.log('Config:', process.env);
console.log('JWT Secret:', config.jwtSecret);

// HIGH: Secrets in error messages
throw new Error(`Auth failed with key: ${apiKey}`);
```

### .env File Best Practices

```bash
# .env.example (commit this)
NODE_ENV=development
PORT=3000
DATABASE_URL=postgres://localhost:5432/myapp
JWT_SECRET=your-secret-here
API_KEY=your-api-key-here

# .env (NEVER commit)
NODE_ENV=production
DATABASE_URL=postgres://user:pass@prod-db:5432/myapp
JWT_SECRET=real-256-bit-secret-key-here
API_KEY=sk-live-actual-api-key
```

```gitignore
# .gitignore
.env
.env.local
.env.*.local
*.pem
*.key
secrets/
```

---

## Secret Management

### Cloud Secret Managers

```javascript
// AWS Secrets Manager
const AWS = require('aws-sdk');
const secretsManager = new AWS.SecretsManager();

async function getSecret(secretName) {
  const data = await secretsManager.getSecretValue({
    SecretId: secretName
  }).promise();

  return JSON.parse(data.SecretString);
}

// Usage
const dbCreds = await getSecret('prod/database');
const connection = await db.connect({
  host: dbCreds.host,
  user: dbCreds.username,
  password: dbCreds.password
});
```

```javascript
// HashiCorp Vault
const vault = require('node-vault')({
  endpoint: process.env.VAULT_ADDR,
  token: process.env.VAULT_TOKEN
});

async function getSecret(path) {
  const result = await vault.read(path);
  return result.data.data;
}

// Usage
const apiKey = await getSecret('secret/data/api-keys');
```

### Secret Rotation

```javascript
// Automated secret rotation pattern
class SecretRotator {
  constructor(secretManager) {
    this.secretManager = secretManager;
    this.cache = new Map();
    this.ttl = 3600000; // 1 hour
  }

  async getSecret(name) {
    const cached = this.cache.get(name);
    if (cached && Date.now() < cached.expiry) {
      return cached.value;
    }

    const value = await this.secretManager.getSecret(name);
    this.cache.set(name, {
      value,
      expiry: Date.now() + this.ttl
    });

    return value;
  }

  async rotateSecret(name, newValue) {
    // Update in secret manager
    await this.secretManager.updateSecret(name, newValue);

    // Invalidate cache
    this.cache.delete(name);

    // Log rotation (not the secret!)
    console.log(`Secret ${name} rotated at ${new Date().toISOString()}`);
  }
}
```

### Secret Management Checklist

- [ ] Never commit secrets to version control
- [ ] Use secret managers in production
- [ ] Rotate secrets regularly
- [ ] Use different secrets per environment
- [ ] Audit secret access
- [ ] Encrypt secrets at rest
- [ ] Limit secret scope (least privilege)

---

## HTTPS Enforcement

### Server Configuration

```javascript
// Express HTTPS redirect
app.use((req, res, next) => {
  if (process.env.NODE_ENV === 'production') {
    if (req.headers['x-forwarded-proto'] !== 'https') {
      return res.redirect(301, `https://${req.hostname}${req.url}`);
    }
  }
  next();
});

// HSTS header
app.use((req, res, next) => {
  res.setHeader(
    'Strict-Transport-Security',
    'max-age=31536000; includeSubDomains; preload'
  );
  next();
});
```

### TLS Configuration

```javascript
// Node.js HTTPS server with strong TLS
const https = require('https');
const fs = require('fs');

const options = {
  key: fs.readFileSync('/path/to/private.key'),
  cert: fs.readFileSync('/path/to/certificate.crt'),
  ca: fs.readFileSync('/path/to/ca-bundle.crt'),

  // TLS 1.2 minimum
  minVersion: 'TLSv1.2',

  // Strong ciphers only
  ciphers: [
    'ECDHE-ECDSA-AES256-GCM-SHA384',
    'ECDHE-RSA-AES256-GCM-SHA384',
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    'ECDHE-RSA-CHACHA20-POLY1305',
    'ECDHE-ECDSA-AES128-GCM-SHA256',
    'ECDHE-RSA-AES128-GCM-SHA256'
  ].join(':'),

  honorCipherOrder: true,

  // Disable session tickets for forward secrecy
  // (or rotate session ticket keys)
  secureOptions: require('constants').SSL_OP_NO_TICKET
};

https.createServer(options, app).listen(443);
```

### Nginx TLS Configuration

```nginx
# /etc/nginx/conf.d/ssl.conf
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers on;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;

ssl_session_timeout 1d;
ssl_session_cache shared:SSL:50m;
ssl_session_tickets off;

ssl_stapling on;
ssl_stapling_verify on;

add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
```

---

## Container Security

### Secure Dockerfile

```dockerfile
# Use specific version, not latest
FROM node:20.10.0-alpine

# Create non-root user
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001 -G nodejs

# Set working directory
WORKDIR /app

# Copy package files first (better caching)
COPY package*.json ./

# Install dependencies
RUN npm ci --only=production && \
    npm cache clean --force

# Copy application code
COPY --chown=nodejs:nodejs . .

# Don't run as root
USER nodejs

# Expose port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node healthcheck.js

# Start application
CMD ["node", "server.js"]
```

### Container Security Scanning

```bash
# Trivy scanner
trivy image myapp:latest
trivy image --severity HIGH,CRITICAL myapp:latest

# Snyk container scanning
snyk container test myapp:latest

# Docker Scout
docker scout quickview myapp:latest
docker scout cves myapp:latest
```

### Kubernetes Security

```yaml
# pod-security.yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1001
    fsGroup: 1001
    seccompProfile:
      type: RuntimeDefault

  containers:
  - name: app
    image: myapp:latest
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
          - ALL
    resources:
      limits:
        cpu: "500m"
        memory: "128Mi"
      requests:
        cpu: "100m"
        memory: "64Mi"
    volumeMounts:
    - name: tmp
      mountPath: /tmp

  volumes:
  - name: tmp
    emptyDir: {}
```

### Container Security Checklist

- [ ] Use minimal base images (Alpine, distroless)
- [ ] Don't run as root
- [ ] Use specific image versions
- [ ] Scan images for vulnerabilities
- [ ] Sign and verify images
- [ ] Use read-only filesystems
- [ ] Limit container resources
- [ ] No secrets in images
- [ ] Regular image updates

---

## Cloud Misconfigurations

### AWS Security Checks

```bash
# AWS Security Hub
aws securityhub get-findings --filters '{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}'

# S3 bucket public access
aws s3api get-bucket-acl --bucket mybucket
aws s3api get-public-access-block --bucket mybucket

# IAM policy analysis
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::123456789:role/MyRole \
  --action-names s3:GetObject \
  --resource-arns arn:aws:s3:::mybucket/*
```

### Common Cloud Misconfigurations

| Service | Misconfiguration | Risk |
|---------|-----------------|------|
| S3 | Public bucket | Data exposure |
| RDS | Public access | Database breach |
| IAM | Overly permissive | Privilege escalation |
| Security Groups | 0.0.0.0/0 access | Network exposure |
| Lambda | Excessive permissions | Blast radius |
| CloudTrail | Disabled logging | No audit trail |
| KMS | Key exposure | Data decryption |

### Infrastructure as Code Security

```yaml
# Terraform security (example .tfsec.yml)
checks:
  - code: AWS001
    description: S3 bucket has public access
    severity: HIGH
  - code: AWS002
    description: Security group allows 0.0.0.0/0
    severity: CRITICAL
```

```bash
# Scan Terraform
tfsec .
checkov -d .
terrascan scan -t aws
```

---

## Firewall Rules

### Application Firewall (Express)

```javascript
// IP-based access control
const ipFilter = require('express-ipfilter').IpFilter;

// Allowlist mode
const allowedIPs = ['192.168.1.0/24', '10.0.0.1'];
app.use('/admin', ipFilter(allowedIPs, { mode: 'allow' }));

// Blocklist mode
const blockedIPs = ['1.2.3.4'];
app.use(ipFilter(blockedIPs, { mode: 'deny' }));
```

### Cloud Firewall Rules (AWS Security Group)

```json
{
  "SecurityGroupIngress": [
    {
      "IpProtocol": "tcp",
      "FromPort": 443,
      "ToPort": 443,
      "CidrIp": "0.0.0.0/0",
      "Description": "HTTPS from anywhere"
    },
    {
      "IpProtocol": "tcp",
      "FromPort": 22,
      "ToPort": 22,
      "CidrIp": "10.0.0.0/8",
      "Description": "SSH from internal only"
    }
  ],
  "SecurityGroupEgress": [
    {
      "IpProtocol": "tcp",
      "FromPort": 443,
      "ToPort": 443,
      "CidrIp": "0.0.0.0/0",
      "Description": "HTTPS outbound"
    }
  ]
}
```

### Firewall Rule Best Practices

- [ ] Default deny all
- [ ] Allow only required ports
- [ ] Use CIDR ranges, not 0.0.0.0/0
- [ ] Separate rules per service
- [ ] Document all rules
- [ ] Regular rule audits
- [ ] Log denied connections
- [ ] Use security groups per tier

---

## Logging and Monitoring

### Secure Logging

```javascript
// Structured logging with redaction
const winston = require('winston');

const redactSecrets = winston.format((info) => {
  const sensitiveFields = ['password', 'token', 'apiKey', 'secret', 'authorization'];

  const redact = (obj) => {
    if (typeof obj !== 'object' || obj === null) return obj;

    const result = Array.isArray(obj) ? [] : {};
    for (const [key, value] of Object.entries(obj)) {
      if (sensitiveFields.some(f => key.toLowerCase().includes(f))) {
        result[key] = '[REDACTED]';
      } else if (typeof value === 'object') {
        result[key] = redact(value);
      } else {
        result[key] = value;
      }
    }
    return result;
  };

  return redact(info);
});

const logger = winston.createLogger({
  format: winston.format.combine(
    redactSecrets(),
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'app.log' })
  ]
});
```

### Security Event Logging

```javascript
// Security audit logger
const securityLogger = {
  authSuccess: (userId, ip) => {
    logger.info({
      event: 'AUTH_SUCCESS',
      userId,
      ip,
      timestamp: new Date().toISOString()
    });
  },

  authFailure: (username, ip, reason) => {
    logger.warn({
      event: 'AUTH_FAILURE',
      username,
      ip,
      reason,
      timestamp: new Date().toISOString()
    });
  },

  privilegedAction: (userId, action, resource) => {
    logger.info({
      event: 'PRIVILEGED_ACTION',
      userId,
      action,
      resource,
      timestamp: new Date().toISOString()
    });
  },

  suspiciousActivity: (ip, description) => {
    logger.warn({
      event: 'SUSPICIOUS_ACTIVITY',
      ip,
      description,
      timestamp: new Date().toISOString()
    });
  }
};
```

### Monitoring Checklist

- [ ] Log all authentication events
- [ ] Log all authorization failures
- [ ] Log privileged actions
- [ ] Monitor for anomalies
- [ ] Set up alerts for security events
- [ ] Centralize logs (SIEM)
- [ ] Protect log integrity
- [ ] Comply with retention requirements
