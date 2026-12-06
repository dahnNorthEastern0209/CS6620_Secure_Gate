# SAST Scanner

A Static Application Security Testing (SAST) scanner for Node.js applications. This scanner detects common security vulnerabilities in JavaScript/Node.js source code.

## Vulnerabilities Detected

| ID | Name | Severity | Description |
|----|------|----------|-------------|
| HARDCODED_SECRET | Hardcoded Secrets | HIGH | API keys, passwords, tokens in source code |
| SQL_INJECTION | SQL Injection Risk | HIGH | String concatenation in SQL queries |
| HARDCODED_IP | Hardcoded IP Address | MEDIUM | IP addresses that should be configurable |
| INSECURE_FUNCTION | Insecure Function Usage | HIGH | Dangerous functions like eval(), exec() |
| SECURITY_TODO | Security TODO/FIXME | LOW | Security-related comments needing attention |
| WEAK_CRYPTO | Weak Cryptography | MEDIUM | MD5, SHA1, or deprecated crypto functions |

## Setup

```bash
# Install dependencies
npm install

# Start the server
node server.js
```

The server will start on port 3000 (or PORT environment variable).

## API Endpoints

### Health Check
```
GET /health
```
Returns server status.

### List Vulnerability Types
```
GET /vulnerabilities
```
Returns all supported vulnerability checks.

### Scan Code Snippet
```
POST /scan/code
Content-Type: application/json

{
  "code": "const password = 'secret123';",
  "filename": "app.js"
}
```

### Scan a File

Scans an existing file accessible to the scanner server.
Use only authorized files in a controlled environment.

```json
{
  "filepath": "./scanner.js"
}
```

Endpoint: `POST /scan/file`

### Scan a Directory
```
POST /scan/directory
Content-Type: application/json

{
  "dirpath": "./src"
}
```

## Example Response

```json
{
  "success": true,
  "filename": "app.js",
  "scannedAt": "2026-01-15T10:30:00.000Z",
  "summary": {
    "totalVulnerabilities": 3,
    "high": 2,
    "medium": 1,
    "low": 0
  },
  "vulnerabilities": [
    {
      "id": "HARDCODED_SECRET",
      "name": "Hardcoded Secret",
      "severity": "HIGH",
      "description": "Hardcoded password",
      "message": "Hardcoded secret detected. Move secrets to environment variables.",
      "file": "app.js",
      "line": 5,
      "column": 7,
      "evidence": "const password = 'secret123';"
    }
  ]
}
```

## Testing

The CI/CD pipeline generates clean and intentionally vulnerable
JavaScript samples to verify scanner behavior and security gate
enforcement.

### Manual Scanner Testing

The original comprehensive vulnerability fixture is preserved on
the dedicated `test/scanner-vulnerability-fixture` branch.

It is intentionally excluded from the deployable implementation
to prevent vulnerable demonstration code from being packaged into
the scanner container.

The original fixture can also be retrieved from commit `05fe339`
for authorized local testing:

```bash
git show 05fe339:scanner/test-vulnerable.js > /tmp/test-vulnerable.js
```

Do not commit the extracted vulnerable fixture to the main branch.

Automated positive and negative security tests remain enabled.
No security scanning exemptions are required.

## Project Structure

```text
scanner/
├── server.js            # Express API server
├── scanner.js           # Core vulnerability detection logic
├── middleware/
│   └── guards.js        # Authentication and request protection
├── routes/
│   └── reports.js       # Secure S3 report submission
├── package.json         # Dependencies and scripts
├── package-lock.json    # Locked dependency versions
├── Dockerfile           # Scanner container build
├── .dockerignore        # Docker build exclusions
└── Readme.md            # Scanner documentation
```
