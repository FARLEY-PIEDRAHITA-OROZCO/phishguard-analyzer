# Security Guide

## Overview

PhishGuard Analyzer implements defense-in-depth across the application stack. This document outlines security measures, configurations, and best practices.

## Authentication & Authorization

- **API Key Authentication**: Optional `X-API-Key` header for service-to-service communication
- **Rate Limiting**: Per-IP rate limiting via Nginx (30 req/s burst 20) and application-level limits (60/min, 1000/hour)
- **Session Security**: JWT-based sessions with secure, HttpOnly cookies in production

## Transport Security

- **TLS 1.2/1.3**: Enforced in production via Nginx reverse proxy
- **HSTS**: Enabled with 6-month max-age
- **Secure Headers**: X-Frame-Options DENY, X-Content-Type-Options nosniff, X-XSS-Protection, Referrer-Policy strict-origin-when-cross-origin

## Input Validation

- **File Uploads**: Only `.eml` and `.txt` allowed, max 10MB, content-size and extension checks
- **Header Sanitization**: Raw headers validated via `InputValidator` before processing
- **Text Analysis**: Max 50,000 characters, empty content rejected
- **SQL Injection**: Prevented via SQLAlchemy ORM parameterized queries

## Data Protection

- **Encryption at Rest**: Database encryption via PostgreSQL TDE (production)
- **Encryption in Transit**: TLS for all external communications
- **Secrets Management**: Sensitive keys stored in environment variables, never committed
- **Soft Deletes**: Analysis records use `is_deleted` flag to prevent data loss

## API Security

- **CORS**: Restricted to configured origins (default: `localhost:3000`)
- **Rate Limiting**: Two-tier (Nginx + application) to prevent abuse
- **Error Handling**: Generic error messages in production, no stack traces exposed
- **OpenAPI Docs**: Disabled in production (`DEBUG=false`)

## Dependency Security

- **Regular Updates**: Dependencies should be kept current via Dependabot
- **Minimal Base Images**: Python 3.12-slim and Node 20-alpine in production
- **Non-Root Users**: All containers run as non-root (`phishguard` or `nextjs`)

## Monitoring & Auditing

- **Audit Log**: Configurable audit log for sensitive operations
- **Health Checks**: Endpoint health monitoring for all services
- **Security Headers**: Nginx adds security headers to all responses

## Reporting Vulnerabilities

Report security issues to the project maintainers via the issue tracker. Do not disclose vulnerabilities publicly before they are addressed.
