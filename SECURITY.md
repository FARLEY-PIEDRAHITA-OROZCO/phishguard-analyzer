# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | ✅ |
| < 1.0   | ❌ |

## Reporting a Vulnerability

We take security seriously. If you discover a security vulnerability, please follow these steps:

### DO NOT

- Open a public GitHub issue
- Discuss in public forums
- Disclose to unauthorized parties

### DO

1. Email: `security@phishguard.dev`
2. Include detailed description of the vulnerability
3. Include steps to reproduce
4. Include potential impact assessment
5. Include suggested fix (if available)

### Response Timeline

- **24 hours**: Initial acknowledgment
- **7 days**: Status update with fix timeline
- **30 days**: Patch release (for critical issues)

---

## Security Features

### Built-in Protections

- **Input Validation**: All user inputs strictly validated and sanitized via `InputValidator`
- **Rate Limiting**: Per-IP rate limiting (60 req/min, 1000 req/hour), configurable via env vars
- **File Upload Security**: MIME type validation, 10MB size limit, encoding validation, suspicious pattern detection
- **XSS Prevention**: Content sanitization, CSP headers enforced via middleware
- **CSRF Protection**: Token-based protection on all state-changing operations
- **SQL Injection Prevention**: Parameterized queries via SQLAlchemy ORM
- **SSRF Protection**: URL validation, restricted outbound network access, configurable timeouts
- **Secure Headers**: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection via `SecurityHeadersMiddleware`
- **CORS**: Strict origin validation via `CORSMiddleware`
- **Trusted Hosts**: `TrustedHostMiddleware` prevents host header injection
- **Exception Handling**: Centralized `ExceptionHandlerMiddleware` prevents information leakage
- **Logging**: No sensitive data in logs, structured JSON format
- **Secrets Management**: Environment-based configuration via Pydantic Settings, never hardcoded
- **Audit Trail**: Complete audit log for all operations (CRUD, analyses)
- **Soft Delete**: Analyses use soft-delete pattern to prevent data loss
- **Secure Defaults**: Debug mode disabled by default, docs hidden in production

### Recommended Deployment Security

1. Use **HTTPS only** (TLS 1.2+)
2. Set a **strong random SECRET_KEY** (not the default)
3. Configure **strong database passwords**
4. Use **network isolation** (Docker networks, firewalls)
5. Enable **audit logging** (`ENABLE_AUDIT_LOG=true`)
6. Regular **dependency updates** (Dependabot configured)
7. Use a **WAF** (Web Application Firewall) in production
8. Implement **IP whitelisting** for admin endpoints
9. Regular **security scanning** and penetration testing
10. Rotate **threat intelligence API keys** periodically

---

## Dependency Security

We use automated dependency scanning:

- **Dependabot**: Automated dependency updates (weekly)
- **GitHub Security Advisories**: Vulnerability alerts
- **Pre-commit hooks**: ruff, mypy, black enforce code quality
- **CI pipeline**: Lint and test runs on every PR

---

## Known Security Considerations

- Threat intelligence API keys are stored in `.env` and should be treated as sensitive
- Uploaded email files are stored temporarily in `UPLOAD_DIR` and are not automatically deleted (set up a cleanup cron job in production)
- No PII is stored beyond what is in the uploaded email content
- Rate limiting prevents abuse of analysis endpoints
- The `ENVIRONMENT=development` flag exposes Swagger docs — disable in production
- Celery tasks run with the same permissions as the backend — consider worker isolation

---

## Data Protection

- All database connections use parameterized queries
- Redis connections are not encrypted by default — use TLS in production
- Uploaded files are stored on the filesystem — ensure `UPLOAD_DIR` has proper permissions
- No secrets are logged (filtered by the logging configuration)

---

Thank you for helping keep PhishGuard Analyzer secure.
