# Frontend Security Rules

## XSS Prevention

### ✅ Secure Patterns

```javascript
// React - auto-escapes by default
function UserProfile({ user }) {
  return (
    <div>
      <h1>{user.name}</h1>  {/* Safe: auto-escaped */}
      <p>{user.bio}</p>
    </div>
  );
}

// When HTML is needed, use DOMPurify
import DOMPurify from 'dompurify';

function RichContent({ html }) {
  const clean = DOMPurify.sanitize(html, {
    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a', 'p'],
    ALLOWED_ATTR: ['href']
  });

  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

// URL validation
function SafeLink({ url, children }) {
  const isValidUrl = (url) => {
    try {
      const parsed = new URL(url);
      return ['http:', 'https:'].includes(parsed.protocol);
    } catch {
      return false;
    }
  };

  if (!isValidUrl(url)) {
    return <span>{children}</span>;
  }

  return <a href={url} rel="noopener noreferrer">{children}</a>;
}
```

### ❌ Dangerous Patterns

```javascript
// CRITICAL: dangerouslySetInnerHTML without sanitization
<div dangerouslySetInnerHTML={{ __html: userContent }} />

// CRITICAL: eval with user data
eval(userInput);
new Function(userInput);

// CRITICAL: Direct DOM manipulation
document.getElementById('output').innerHTML = userInput;

// HIGH: Unsafe URL handling
<a href={userUrl}>Click</a>  // Could be javascript:alert(1)

// HIGH: Dynamic script injection
const script = document.createElement('script');
script.src = userUrl;
document.body.appendChild(script);
```

### XSS Context-Specific Escaping

```javascript
// HTML context
const escapeHtml = (str) => {
  const escapeMap = {
    '&': '&amp;', '<': '&lt;', '>': '&gt;',
    '"': '&quot;', "'": '&#x27;'
  };
  return str.replace(/[&<>"']/g, char => escapeMap[char]);
};

// JavaScript string context
const escapeJs = (str) => {
  return str.replace(/[\\'"]/g, '\\$&')
            .replace(/\n/g, '\\n')
            .replace(/\r/g, '\\r');
};

// URL parameter context
const escapeUrl = (str) => encodeURIComponent(str);

// CSS context
const escapeCss = (str) => {
  return str.replace(/[^a-zA-Z0-9]/g, char =>
    `\\${char.charCodeAt(0).toString(16)} `
  );
};
```

---

## Content Security Policy (CSP)

### ✅ Strong CSP Configuration

```javascript
// Express helmet configuration
const helmet = require('helmet');

app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", "'nonce-{{NONCE}}'"],  // Use nonces
    styleSrc: ["'self'", "'unsafe-inline'"],  // Consider nonces for styles too
    imgSrc: ["'self'", "data:", "https:"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    connectSrc: ["'self'", "https://api.example.com"],
    frameSrc: ["'none'"],
    objectSrc: ["'none'"],
    baseUri: ["'self'"],
    formAction: ["'self'"],
    frameAncestors: ["'none'"],
    upgradeInsecureRequests: []
  }
}));

// With nonces
app.use((req, res, next) => {
  res.locals.nonce = crypto.randomBytes(16).toString('base64');
  next();
});

// In template
<script nonce="{{nonce}}">
  // Inline script allowed
</script>
```

### CSP Directives Reference

| Directive | Purpose | Recommended |
|-----------|---------|-------------|
| `default-src` | Fallback for other directives | `'self'` |
| `script-src` | JavaScript sources | `'self'` + nonces |
| `style-src` | CSS sources | `'self'` or nonces |
| `img-src` | Image sources | `'self' data: https:` |
| `connect-src` | XHR/Fetch/WebSocket | `'self'` + API domains |
| `frame-src` | iframe sources | `'none'` |
| `object-src` | Plugin sources | `'none'` |
| `base-uri` | Base URL | `'self'` |
| `form-action` | Form submission targets | `'self'` |
| `frame-ancestors` | Who can embed this page | `'none'` |

### Report-Only Mode

```javascript
// Start with report-only to test
app.use(helmet.contentSecurityPolicy({
  directives: { /* ... */ },
  reportOnly: true,
  reportUri: '/csp-report'
}));

// Collect violation reports
app.post('/csp-report', express.json({ type: 'application/csp-report' }), (req, res) => {
  console.log('CSP Violation:', req.body);
  res.status(204).end();
});
```

---

## CORS (Frontend Perspective)

### ✅ Secure CORS Requests

```javascript
// Fetch with credentials
const response = await fetch('https://api.example.com/data', {
  method: 'POST',
  credentials: 'include',  // Include cookies
  headers: {
    'Content-Type': 'application/json',
  },
  body: JSON.stringify(data)
});

// Handle CORS errors gracefully
try {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
} catch (error) {
  if (error.message.includes('CORS')) {
    console.error('CORS error - check server configuration');
  }
}
```

### CORS Security Considerations

- Never send credentials to untrusted origins
- Validate Origin header on server
- Use specific origins, not wildcards with credentials
- Be cautious with preflight-exempt requests

---

## Clickjacking Protection

### ✅ X-Frame-Options and CSP

```javascript
// X-Frame-Options header
app.use((req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY');
  // or 'SAMEORIGIN' if you need same-origin framing
  next();
});

// CSP frame-ancestors (modern approach)
app.use(helmet.contentSecurityPolicy({
  directives: {
    frameAncestors: ["'none'"]  // or ["'self'"]
  }
}));
```

### Frame-Busting Script (Legacy Fallback)

```html
<style id="antiClickjack">body{display:none !important;}</style>
<script>
  if (self === top) {
    var antiClickjack = document.getElementById("antiClickjack");
    antiClickjack.parentNode.removeChild(antiClickjack);
  } else {
    top.location = self.location;
  }
</script>
```

---

## Subresource Integrity (SRI)

### ✅ Using SRI for External Resources

```html
<!-- CDN scripts with SRI -->
<script
  src="https://cdn.example.com/library.min.js"
  integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"
  crossorigin="anonymous">
</script>

<!-- Multiple hash algorithms -->
<link
  rel="stylesheet"
  href="https://cdn.example.com/styles.css"
  integrity="sha256-abc123... sha384-def456..."
  crossorigin="anonymous">
```

### Generating SRI Hashes

```bash
# Generate SHA-384 hash
openssl dgst -sha384 -binary file.js | openssl base64 -A

# Using Node.js
const crypto = require('crypto');
const fs = require('fs');

const fileContent = fs.readFileSync('library.js');
const hash = crypto.createHash('sha384').update(fileContent).digest('base64');
console.log(`sha384-${hash}`);
```

### SRI Best Practices

- [ ] Use SRI for all CDN resources
- [ ] Include `crossorigin="anonymous"` attribute
- [ ] Generate hashes during build process
- [ ] Monitor for SRI failures
- [ ] Have fallback for SRI failures

---

## DOM-Based Vulnerabilities

### ✅ Safe DOM Manipulation

```javascript
// Use textContent instead of innerHTML
element.textContent = userInput;

// Create elements properly
const link = document.createElement('a');
link.href = sanitizeUrl(url);
link.textContent = linkText;
parent.appendChild(link);

// Safe attribute setting
element.setAttribute('data-id', encodeURIComponent(userId));

// Use DOMParser for HTML
const parser = new DOMParser();
const doc = parser.parseFromString(html, 'text/html');
// Then extract only what you need
```

### ❌ Dangerous DOM APIs

```javascript
// CRITICAL: Avoid these with user input
document.write(userInput);
document.writeln(userInput);
element.innerHTML = userInput;
element.outerHTML = userInput;
element.insertAdjacentHTML('beforeend', userInput);

// HIGH: URL-based sinks
location = userInput;
location.href = userInput;
location.assign(userInput);
location.replace(userInput);
window.open(userInput);

// HIGH: JavaScript execution sinks
eval(userInput);
setTimeout(userInput);
setInterval(userInput);
new Function(userInput);
```

### DOM Clobbering Prevention

```javascript
// Vulnerable to DOM clobbering
const config = window.config || {};

// Safe approach
const config = Object.hasOwn(window, 'config')
  && typeof window.config === 'object'
  && window.config !== null
  && !(window.config instanceof HTMLElement)
  ? window.config
  : {};
```

---

## Secure Cookie Handling

```javascript
// Setting secure cookies from frontend
document.cookie = `session=${value}; Secure; SameSite=Strict; Path=/`;

// Reading cookies safely
function getCookie(name) {
  const value = `; ${document.cookie}`;
  const parts = value.split(`; ${name}=`);
  if (parts.length === 2) {
    return parts.pop().split(';').shift();
  }
  return null;
}

// Cookie security attributes
const cookieOptions = {
  secure: true,          // HTTPS only
  sameSite: 'strict',    // CSRF protection
  httpOnly: true,        // No JS access (server-side only)
  path: '/',
  maxAge: 3600           // 1 hour
};
```

---

## Local Storage Security

### ✅ Safe Local Storage Usage

```javascript
// Never store sensitive data
// ❌ localStorage.setItem('token', jwt);
// ❌ localStorage.setItem('password', password);

// OK for non-sensitive preferences
localStorage.setItem('theme', 'dark');
localStorage.setItem('language', 'en');

// Validate data from localStorage
function getStoredPreferences() {
  try {
    const prefs = JSON.parse(localStorage.getItem('preferences'));

    // Validate structure
    if (typeof prefs !== 'object') return defaults;
    if (!['light', 'dark'].includes(prefs.theme)) return defaults;

    return prefs;
  } catch {
    return defaults;
  }
}
```

### Storage Security Guidelines

| Data Type | Storage Method |
|-----------|----------------|
| Session tokens | httpOnly cookies |
| Refresh tokens | httpOnly cookies |
| CSRF tokens | httpOnly cookies or memory |
| User preferences | localStorage |
| Temporary data | sessionStorage |
| Sensitive PII | Never store client-side |

---

## PostMessage Security

### ✅ Secure PostMessage

```javascript
// Sending messages - specify target origin
iframe.contentWindow.postMessage(data, 'https://trusted-domain.com');

// Receiving messages - validate origin
window.addEventListener('message', (event) => {
  // Always validate origin
  if (event.origin !== 'https://trusted-domain.com') {
    return;
  }

  // Validate message structure
  if (typeof event.data !== 'object') return;
  if (!['action1', 'action2'].includes(event.data.type)) return;

  // Process message
  handleMessage(event.data);
});
```

### ❌ Insecure PostMessage

```javascript
// CRITICAL: No origin validation
window.addEventListener('message', (event) => {
  eval(event.data);  // Double bad!
});

// CRITICAL: Wildcard target
window.postMessage(sensitiveData, '*');
```

---

## Security Headers Summary

```javascript
// Complete security headers middleware
app.use((req, res, next) => {
  // Prevent XSS
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  // Prevent clickjacking
  res.setHeader('X-Frame-Options', 'DENY');

  // HTTPS
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');

  // Referrer policy
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  // Permissions policy
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');

  // CSP (customize as needed)
  res.setHeader('Content-Security-Policy', "default-src 'self'");

  next();
});
```
