# Data Protection Rules

## Encryption at Rest

### ✅ Secure Encryption Patterns

```javascript
const crypto = require('crypto');

// AES-256-GCM encryption
class EncryptionService {
  constructor(masterKey) {
    // masterKey should be 32 bytes for AES-256
    this.masterKey = Buffer.from(masterKey, 'hex');
  }

  encrypt(plaintext) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.masterKey, iv);

    let encrypted = cipher.update(plaintext, 'utf8', 'hex');
    encrypted += cipher.final('hex');

    const authTag = cipher.getAuthTag();

    // Return iv:authTag:ciphertext
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted}`;
  }

  decrypt(ciphertext) {
    const [ivHex, authTagHex, encrypted] = ciphertext.split(':');

    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');

    const decipher = crypto.createDecipheriv('aes-256-gcm', this.masterKey, iv);
    decipher.setAuthTag(authTag);

    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    return decrypted;
  }
}
```

```python
# Python with cryptography library
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# Using Fernet (AES-128-CBC with HMAC)
key = Fernet.generate_key()
fernet = Fernet(key)
encrypted = fernet.encrypt(b"sensitive data")
decrypted = fernet.decrypt(encrypted)

# Using AES-GCM directly
key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)
nonce = os.urandom(12)
encrypted = aesgcm.encrypt(nonce, plaintext, associated_data)
decrypted = aesgcm.decrypt(nonce, encrypted, associated_data)
```

### ❌ Insecure Patterns

```javascript
// CRITICAL: ECB mode
crypto.createCipheriv('aes-256-ecb', key, null);

// CRITICAL: Weak algorithms
crypto.createCipher('des', password);
crypto.createCipher('rc4', password);

// CRITICAL: Static IV
const iv = Buffer.alloc(16, 0);  // Never use static IV!

// HIGH: CBC without authentication
crypto.createCipheriv('aes-256-cbc', key, iv);  // Needs HMAC

// HIGH: Weak key derivation
const key = crypto.createHash('sha256').update(password).digest();
```

### Encryption Standards

| Use Case | Algorithm | Key Size |
|----------|-----------|----------|
| Symmetric encryption | AES-GCM | 256 bits |
| Password hashing | Argon2id, bcrypt | N/A |
| Key derivation | PBKDF2, scrypt | 256+ bits |
| Asymmetric | RSA-OAEP, ECDH | 2048+, P-256+ |
| Signing | Ed25519, ECDSA | P-256+ |

---

## Encryption in Transit

### ✅ Secure TLS Configuration

```javascript
// Node.js HTTPS server
const https = require('https');
const fs = require('fs');

const options = {
  key: fs.readFileSync('private-key.pem'),
  cert: fs.readFileSync('certificate.pem'),

  // TLS 1.2 minimum
  minVersion: 'TLSv1.2',

  // Strong cipher suites
  ciphers: [
    'ECDHE-ECDSA-AES128-GCM-SHA256',
    'ECDHE-RSA-AES128-GCM-SHA256',
    'ECDHE-ECDSA-AES256-GCM-SHA384',
    'ECDHE-RSA-AES256-GCM-SHA384'
  ].join(':'),

  // HSTS
  honorCipherOrder: true
};

const server = https.createServer(options, app);
```

### HTTPS Enforcement

```javascript
// Redirect HTTP to HTTPS
app.use((req, res, next) => {
  if (!req.secure && req.get('x-forwarded-proto') !== 'https') {
    return res.redirect(301, `https://${req.get('host')}${req.url}`);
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

### Certificate Pinning

```javascript
// Node.js certificate pinning
const https = require('https');

const options = {
  hostname: 'api.example.com',
  port: 443,
  path: '/data',
  method: 'GET',
  checkServerIdentity: (host, cert) => {
    const pinnedCert = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    const certFingerprint = `sha256/${cert.fingerprint256.replace(/:/g, '')}`;

    if (certFingerprint !== pinnedCert) {
      throw new Error('Certificate pinning failed');
    }
  }
};
```

---

## PII Handling

### Data Classification

| Category | Examples | Handling |
|----------|----------|----------|
| **Highly Sensitive** | SSN, credit cards, health records | Encrypt, strict access, audit logs |
| **Sensitive** | Email, phone, address | Encrypt, access controls |
| **Internal** | User IDs, preferences | Access controls |
| **Public** | Username, avatar | Standard protection |

### ✅ Secure PII Handling

```javascript
// Mask PII in logs
function maskPII(data) {
  return {
    ...data,
    email: data.email ? `${data.email[0]}***@***` : undefined,
    phone: data.phone ? `***-***-${data.phone.slice(-4)}` : undefined,
    ssn: data.ssn ? `***-**-${data.ssn.slice(-4)}` : undefined,
    creditCard: data.creditCard ? `****-****-****-${data.creditCard.slice(-4)}` : undefined
  };
}

// Encrypt PII at rest
const encryptedSSN = encryptionService.encrypt(ssn);

// Field-level encryption in database
const userSchema = new mongoose.Schema({
  email: String,
  ssn: {
    type: String,
    set: (v) => encryptionService.encrypt(v),
    get: (v) => v ? encryptionService.decrypt(v) : v
  }
});

// Audit PII access
async function accessPII(userId, field, accessor) {
  await auditLog.create({
    action: 'PII_ACCESS',
    targetUser: userId,
    field: field,
    accessedBy: accessor,
    timestamp: new Date(),
    justification: 'Customer support request #12345'
  });
}
```

### PII Security Checklist

- [ ] Identify and classify all PII
- [ ] Encrypt sensitive PII at rest
- [ ] Mask PII in logs and error messages
- [ ] Implement access controls
- [ ] Maintain audit logs for PII access
- [ ] Implement data subject rights (GDPR)
- [ ] Regular PII inventory audits

---

## Data Retention Policies

### Implementation

```javascript
// Automated data retention
class DataRetentionService {
  constructor() {
    this.policies = {
      'user_sessions': { days: 30, action: 'delete' },
      'audit_logs': { days: 365, action: 'archive' },
      'deleted_users': { days: 90, action: 'purge' },
      'temp_files': { days: 7, action: 'delete' }
    };
  }

  async enforceRetention() {
    for (const [dataType, policy] of Object.entries(this.policies)) {
      const cutoffDate = new Date();
      cutoffDate.setDate(cutoffDate.getDate() - policy.days);

      switch (policy.action) {
        case 'delete':
          await this.deleteOldRecords(dataType, cutoffDate);
          break;
        case 'archive':
          await this.archiveOldRecords(dataType, cutoffDate);
          break;
        case 'purge':
          await this.secureDelete(dataType, cutoffDate);
          break;
      }
    }
  }
}

// Schedule retention enforcement
const cron = require('node-cron');
cron.schedule('0 2 * * *', () => {  // Daily at 2 AM
  retentionService.enforceRetention();
});
```

### Retention Guidelines

| Data Type | Retention Period | Justification |
|-----------|------------------|---------------|
| Active user data | Account lifetime | Service provision |
| Deleted accounts | 30-90 days | Recovery grace period |
| Session logs | 30 days | Security analysis |
| Audit logs | 1-7 years | Compliance |
| Backups | 90 days | Disaster recovery |
| Analytics | 2 years | Business intelligence |

---

## Secure Deletion

### ✅ Secure Deletion Patterns

```javascript
// Secure file deletion
const crypto = require('crypto');
const fs = require('fs');

async function secureDelete(filePath) {
  const stats = fs.statSync(filePath);
  const size = stats.size;

  // Overwrite with random data 3 times
  for (let i = 0; i < 3; i++) {
    const randomData = crypto.randomBytes(size);
    fs.writeFileSync(filePath, randomData);
  }

  // Then delete
  fs.unlinkSync(filePath);
}

// Database soft delete with eventual purge
async function softDeleteUser(userId) {
  await User.update(
    { id: userId },
    {
      deletedAt: new Date(),
      email: `deleted_${userId}@purged.local`,
      name: 'Deleted User',
      // Nullify PII
      phone: null,
      address: null
    }
  );
}

// Hard delete after retention period
async function purgeDeletedUsers() {
  const cutoff = new Date();
  cutoff.setDate(cutoff.getDate() - 90);

  await User.destroy({
    where: {
      deletedAt: { [Op.lt]: cutoff }
    }
  });
}
```

### Deletion Verification

```javascript
// Verify deletion across all systems
async function verifyDeletion(userId) {
  const checks = [
    { name: 'primary_db', fn: () => db.users.findById(userId) },
    { name: 'cache', fn: () => redis.get(`user:${userId}`) },
    { name: 'search_index', fn: () => elastic.get('users', userId) },
    { name: 'backups', fn: () => checkBackups(userId) }
  ];

  const results = await Promise.all(
    checks.map(async (check) => ({
      name: check.name,
      exists: !!(await check.fn())
    }))
  );

  return results;
}
```

---

## Backup Security

### ✅ Secure Backup Practices

```javascript
// Encrypted backups
const { spawn } = require('child_process');
const crypto = require('crypto');

async function createEncryptedBackup(dbName) {
  const timestamp = Date.now();
  const backupFile = `/backups/${dbName}_${timestamp}.sql`;
  const encryptedFile = `${backupFile}.enc`;

  // Create backup
  await exec(`pg_dump ${dbName} > ${backupFile}`);

  // Encrypt backup
  const key = crypto.scryptSync(
    process.env.BACKUP_PASSWORD,
    process.env.BACKUP_SALT,
    32
  );
  const iv = crypto.randomBytes(16);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

  const input = fs.createReadStream(backupFile);
  const output = fs.createWriteStream(encryptedFile);

  // Write IV at start
  output.write(iv);
  input.pipe(cipher).pipe(output);

  // Secure delete unencrypted backup
  await secureDelete(backupFile);

  return encryptedFile;
}
```

### Backup Security Checklist

- [ ] Encrypt all backups
- [ ] Store backup keys separately from backups
- [ ] Test backup restoration regularly
- [ ] Implement backup access controls
- [ ] Maintain backup audit logs
- [ ] Use separate credentials for backup systems
- [ ] Secure backup transmission (TLS)
- [ ] Implement backup retention policies

---

## Key Management

### ✅ Secure Key Management

```javascript
// Key hierarchy
const KEY_HIERARCHY = {
  masterKey: process.env.MASTER_KEY,  // From HSM/KMS
  dataEncryptionKeys: {},

  async generateDEK() {
    const dek = crypto.randomBytes(32);
    const encryptedDek = this.encrypt(dek, this.masterKey);
    const keyId = crypto.randomUUID();

    await keyStore.save(keyId, encryptedDek);
    return keyId;
  },

  async getDEK(keyId) {
    const encryptedDek = await keyStore.get(keyId);
    return this.decrypt(encryptedDek, this.masterKey);
  }
};

// AWS KMS example
const AWS = require('aws-sdk');
const kms = new AWS.KMS();

async function encryptWithKMS(plaintext) {
  const params = {
    KeyId: process.env.KMS_KEY_ID,
    Plaintext: Buffer.from(plaintext)
  };

  const result = await kms.encrypt(params).promise();
  return result.CiphertextBlob.toString('base64');
}

async function decryptWithKMS(ciphertext) {
  const params = {
    CiphertextBlob: Buffer.from(ciphertext, 'base64')
  };

  const result = await kms.decrypt(params).promise();
  return result.Plaintext.toString();
}
```

### Key Rotation

```javascript
// Automated key rotation
class KeyRotationService {
  async rotateKey(keyId) {
    // Generate new key
    const newKeyId = await KEY_HIERARCHY.generateDEK();
    const newKey = await KEY_HIERARCHY.getDEK(newKeyId);
    const oldKey = await KEY_HIERARCHY.getDEK(keyId);

    // Re-encrypt all data
    const records = await db.find({ keyId });
    for (const record of records) {
      const decrypted = decrypt(record.data, oldKey);
      const reencrypted = encrypt(decrypted, newKey);

      await db.update(record.id, {
        data: reencrypted,
        keyId: newKeyId
      });
    }

    // Mark old key as deprecated
    await keyStore.deprecate(keyId);

    return newKeyId;
  }
}
```

### Key Management Best Practices

- [ ] Use HSM or cloud KMS for master keys
- [ ] Implement key hierarchy (MEK → DEK)
- [ ] Automate key rotation
- [ ] Maintain key versioning
- [ ] Implement key access controls
- [ ] Audit all key operations
- [ ] Separate key storage from encrypted data
- [ ] Plan for key recovery/escrow
