# CWE Top 25 Most Dangerous Software Weaknesses

## Overview

The CWE (Common Weakness Enumeration) Top 25 represents the most dangerous and prevalent software weaknesses that can lead to serious vulnerabilities.

---

## CWE-787: Out-of-bounds Write

**Rank: 1 | CVSS: 9.8**

Writing data past the end or before the beginning of a buffer.

### Impact
- Code execution
- System crash
- Data corruption

### Prevention
- Use memory-safe languages (Rust, Go, managed languages)
- Use bounds-checking functions
- Validate array indices

---

## CWE-79: Cross-site Scripting (XSS)

**Rank: 2 | CVSS: 6.1**

Improper neutralization of input during web page generation.

### Impact
- Session hijacking
- Credential theft
- Malware distribution

### Prevention
```javascript
// Escape output
element.textContent = userInput;  // Safe
element.innerHTML = DOMPurify.sanitize(userInput);  // If HTML needed

// Use CSP
Content-Security-Policy: default-src 'self'; script-src 'self'
```

---

## CWE-89: SQL Injection

**Rank: 3 | CVSS: 9.8**

Improper neutralization of special elements in SQL commands.

### Impact
- Data breach
- Data modification
- Authentication bypass

### Prevention
```javascript
// Use parameterized queries
const result = await db.query(
  'SELECT * FROM users WHERE id = $1',
  [userId]
);

// Use ORM
const user = await User.findById(userId);
```

---

## CWE-416: Use After Free

**Rank: 4 | CVSS: 8.1**

Referencing memory after it has been freed.

### Impact
- Code execution
- System crash

### Prevention
- Use memory-safe languages
- Set pointers to NULL after freeing
- Use smart pointers (C++)

---

## CWE-78: OS Command Injection

**Rank: 5 | CVSS: 9.8**

Improper neutralization of special elements in OS commands.

### Impact
- Full system compromise
- Data theft
- Malware installation

### Prevention
```javascript
// Use execFile instead of exec
const { execFile } = require('child_process');
execFile('ls', ['-la', userDir], callback);

// Python: shell=False
subprocess.run(['ls', '-la', directory], shell=False)
```

---

## CWE-20: Improper Input Validation

**Rank: 6 | CVSS: Variable**

Not validating or incorrectly validating input.

### Impact
- Varies by context
- Enables other attacks

### Prevention
```javascript
// Use schema validation
const schema = z.object({
  email: z.string().email(),
  age: z.number().int().min(0).max(150),
});

const validated = schema.parse(input);
```

---

## CWE-125: Out-of-bounds Read

**Rank: 7 | CVSS: 7.5**

Reading data past the end or before the beginning of a buffer.

### Impact
- Information disclosure
- System crash

### Prevention
- Bounds checking
- Memory-safe languages
- Use safe string functions

---

## CWE-22: Path Traversal

**Rank: 8 | CVSS: 7.5**

Improper limitation of pathname to a restricted directory.

### Impact
- Arbitrary file read
- Arbitrary file write
- Code execution

### Prevention
```javascript
const path = require('path');

function safePath(baseDir, userPath) {
  const resolved = path.resolve(baseDir, userPath);
  if (!resolved.startsWith(path.resolve(baseDir) + path.sep)) {
    throw new Error('Path traversal detected');
  }
  return resolved;
}
```

---

## CWE-352: Cross-Site Request Forgery (CSRF)

**Rank: 9 | CVSS: 8.0**

Not verifying that a request was intentionally sent by the user.

### Impact
- Unauthorized actions
- Data modification

### Prevention
```javascript
// Use CSRF tokens
app.use(csrf());

// Use SameSite cookies
res.cookie('session', value, {
  sameSite: 'strict',
  secure: true,
  httpOnly: true
});
```

---

## CWE-434: Unrestricted File Upload

**Rank: 10 | CVSS: 9.8**

Allowing upload of dangerous file types.

### Impact
- Code execution
- System compromise

### Prevention
```javascript
const allowedTypes = ['image/jpeg', 'image/png', 'application/pdf'];
const allowedExts = ['.jpg', '.jpeg', '.png', '.pdf'];

// Validate MIME type
if (!allowedTypes.includes(file.mimetype)) {
  throw new Error('Invalid file type');
}

// Validate extension
if (!allowedExts.includes(path.extname(file.name).toLowerCase())) {
  throw new Error('Invalid file extension');
}

// Generate safe filename
const safeName = crypto.randomUUID() + allowedExts[0];
```

---

## CWE-862: Missing Authorization

**Rank: 11 | CVSS: 7.5**

Not performing authorization checks.

### Impact
- Unauthorized access
- Privilege escalation

### Prevention
```javascript
app.delete('/api/posts/:id', authMiddleware, async (req, res) => {
  const post = await Post.findById(req.params.id);

  // Check ownership
  if (post.authorId !== req.user.id && !req.user.isAdmin) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  await post.delete();
});
```

---

## CWE-476: NULL Pointer Dereference

**Rank: 12 | CVSS: 7.5**

Dereferencing a NULL pointer.

### Impact
- System crash
- Denial of service

### Prevention
- Check pointers before use
- Use optional types
- Use null-safe languages

---

## CWE-287: Improper Authentication

**Rank: 13 | CVSS: 9.8**

Not properly verifying user identity.

### Impact
- Account takeover
- Unauthorized access

### Prevention
```javascript
// Verify password with constant-time comparison
const valid = await bcrypt.compare(password, user.passwordHash);

// Use MFA
if (user.mfaEnabled) {
  const validOTP = speakeasy.totp.verify({
    secret: user.mfaSecret,
    token: otpCode,
    window: 1
  });
}
```

---

## CWE-190: Integer Overflow

**Rank: 14 | CVSS: 8.1**

Integer overflow or wraparound.

### Impact
- Buffer overflow
- Logic errors

### Prevention
- Check bounds before arithmetic
- Use safe math libraries
- Use languages with overflow detection

---

## CWE-502: Deserialization of Untrusted Data

**Rank: 15 | CVSS: 9.8**

Deserializing untrusted data without verification.

### Impact
- Remote code execution
- Data tampering

### Prevention
```python
# UNSAFE
data = pickle.loads(user_input)

# SAFE - Use JSON
data = json.loads(user_input)

# SAFE - Use safe_load for YAML
data = yaml.safe_load(user_yaml)
```

---

## CWE-798: Hardcoded Credentials

**Rank: 16 | CVSS: 9.8**

Using hardcoded passwords or keys.

### Impact
- Unauthorized access
- Data breach

### Prevention
```javascript
// UNSAFE
const API_KEY = 'sk-1234567890abcdef';

// SAFE
const API_KEY = process.env.API_KEY;
```

---

## CWE-918: Server-Side Request Forgery (SSRF)

**Rank: 17 | CVSS: 8.6**

Fetching remote resources without URL validation.

### Impact
- Internal network access
- Credential theft

### Prevention
```javascript
const allowedDomains = ['api.example.com'];

function validateURL(urlString) {
  const url = new URL(urlString);

  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Invalid protocol');
  }

  if (!allowedDomains.includes(url.hostname)) {
    throw new Error('Domain not allowed');
  }

  // Block private IPs
  // ...
}
```

---

## CWE-306: Missing Auth for Critical Function

**Rank: 18 | CVSS: 9.8**

Not requiring authentication for sensitive operations.

### Impact
- Unauthorized access
- Data breach

### Prevention
```javascript
// Always use auth middleware for sensitive routes
app.post('/api/admin/users', authMiddleware, requireRole('admin'), createUser);
app.delete('/api/admin/users/:id', authMiddleware, requireRole('admin'), deleteUser);
```

---

## CWE-77: Command Injection

**Rank: 19 | CVSS: 9.8**

Improper neutralization of special elements in commands.

### Impact
- System compromise
- Data theft

### Prevention
```javascript
// Use parameterized execution
const { execFile } = require('child_process');
execFile('convert', [inputFile, '-resize', '100x100', outputFile]);
```

---

## CWE-119: Buffer Overflow

**Rank: 20 | CVSS: 9.8**

Operations on memory buffer without proper bounds checking.

### Impact
- Code execution
- System crash

### Prevention
- Use memory-safe languages
- Use safe functions (strncpy vs strcpy)
- Enable compiler protections

---

## Quick Reference

| CWE | Name | Primary Defense |
|-----|------|-----------------|
| 787 | Out-of-bounds Write | Memory-safe languages, bounds checking |
| 79 | XSS | Output encoding, CSP |
| 89 | SQL Injection | Parameterized queries |
| 416 | Use After Free | Smart pointers, memory-safe languages |
| 78 | OS Command Injection | Avoid shell, use execFile |
| 20 | Input Validation | Schema validation |
| 125 | Out-of-bounds Read | Bounds checking |
| 22 | Path Traversal | Path validation |
| 352 | CSRF | Tokens, SameSite cookies |
| 434 | File Upload | Type validation, safe naming |
| 862 | Missing Authorization | Ownership checks |
| 287 | Auth Failures | MFA, secure sessions |
| 502 | Deserialization | Use JSON, safe_load |
| 798 | Hardcoded Credentials | Environment variables |
| 918 | SSRF | URL allowlists |

---

## References

- [CWE Top 25](https://cwe.mitre.org/top25/)
- [CWE Database](https://cwe.mitre.org/)
