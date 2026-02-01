# headercheck

A pure Python CLI tool for analyzing HTTP security headers. Zero dependencies — stdlib only.

## Why?

Websites often have misconfigured or missing security headers. Mozilla Observatory and securityheaders.com exist as web services, but there's no lightweight pure-Python CLI tool that you can run offline, in CI pipelines, or as part of security audits.

## Installation

```bash
pip install headercheck
```

Or run directly:

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/headercheck/main/headercheck.py
chmod +x headercheck.py
./headercheck.py https://example.com
```

## Usage

```bash
# Basic analysis
headercheck https://example.com

# Verbose output with recommendations
headercheck https://example.com --verbose

# JSON output
headercheck https://example.com --json

# CI mode: exit 1 if grade below B
headercheck https://example.com --check

# CI mode: exit 1 if grade below A
headercheck https://example.com --check A

# List all checked headers
headercheck --list

# Custom timeout
headercheck https://slow-site.com --timeout 30
```

## Example Output

```
headercheck v1.0.0 — HTTP Security Header Analyzer

Target: https://example.com
Grade: B

✅ Strict-Transport-Security: max-age=31536000; includeSubDomains
✅ X-Content-Type-Options: nosniff
✅ X-Frame-Options: DENY
❌ Content-Security-Policy: MISSING
   → Add CSP to prevent XSS attacks. Start with: default-src 'self'
⚠️  Referrer-Policy: MISSING
   → Add Referrer-Policy: strict-origin-when-cross-origin
⚠️  Permissions-Policy: MISSING
   → Restrict browser features: Permissions-Policy: camera=(), microphone=()
ℹ️  Server: nginx/1.21.6
   → Consider removing version info to reduce attack surface
ℹ️  X-Powered-By: not present (good)

Summary: 3 passed, 1 failed, 2 warnings, 2 info
```

## Checked Headers

### Critical (missing = major security risk)
- **Strict-Transport-Security (HSTS)** — Force HTTPS connections
- **Content-Security-Policy (CSP)** — XSS protection
- **X-Content-Type-Options** — Prevent MIME sniffing
- **X-Frame-Options** — Clickjacking protection

### Important (recommended)
- **Referrer-Policy** — Control referrer info leakage
- **Permissions-Policy** — Control browser feature access
- **X-XSS-Protection** — Legacy XSS filter (deprecated but still checked)
- **Cross-Origin-Opener-Policy (COOP)** — Process isolation
- **Cross-Origin-Resource-Policy (CORP)** — Resource isolation
- **Cross-Origin-Embedder-Policy (COEP)** — Embedding policy

### Informational
- **Server** — Server identification (check for version leaks)
- **X-Powered-By** — Technology disclosure (should not be present)
- **Cache-Control** — Caching policy

## Grading System

- **A+**: All critical + important headers present and well-configured
- **A**: All critical headers present, most important ones too
- **B**: All critical headers present, some important missing
- **C**: Some critical headers missing
- **D**: Most critical headers missing
- **F**: No security headers at all

## Use Cases

### Security Audits
```bash
headercheck https://myapp.com --verbose > security-report.txt
```

### CI/CD Integration
```yaml
# GitHub Actions example
- name: Check security headers
  run: |
    pip install headercheck
    headercheck https://staging.myapp.com --check A
```

### Batch Checking
```bash
for url in $(cat urls.txt); do
  headercheck "$url" --json >> results.jsonl
done
```

## Requirements

- Python 3.7+
- No external dependencies (uses only stdlib)

## License

MIT License - see LICENSE file

## Contributing

Contributions welcome! Open an issue or PR at https://github.com/kriskimmerle/headercheck

## Author

Built by [@kriskimmerle](https://github.com/kriskimmerle)
