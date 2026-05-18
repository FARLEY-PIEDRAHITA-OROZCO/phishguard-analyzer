# PhishGuard Analyzer

> **Advanced Email Phishing Analysis & Threat Intelligence Platform**

![Version](https://img.shields.io/badge/version-1.0.3-blue)
![Python](https://img.shields.io/badge/python-3.11+-green)
![Next.js](https://img.shields.io/badge/next.js-14-000000)
![License](https://img.shields.io/badge/license-MIT-blue)
![Security](https://img.shields.io/badge/security-enterprise-grade-red)

---

## Overview

PhishGuard Analyzer is a **professional-grade cybersecurity platform** for analyzing suspicious emails, detecting phishing attempts, and providing comprehensive threat intelligence. Built with enterprise architecture principles, it offers deep analysis of email headers, URLs, DNS authentication records, sender reputation, attachment scanning, and multi-provider threat intelligence enrichment.

### Key Capabilities

- **Header Analysis** — SPF, DKIM, DMARC validation with forgery detection and authentication chain analysis
- **URL Intelligence** — Extract, normalize, and analyze URLs for phishing indicators (punycode, homoglyphs, typosquatting, shorteners)
- **DNS Validation** — Full DNS record inspection (SPF, DKIM with selector support, DMARC, MX) via `aiodns`
- **Sender Analysis** — Known/blocked sender management, domain reputation tracking, impersonation detection, typosquat detection
- **Threat Scoring** — Weighted risk model with 75+ finding types, configurable rules, severity thresholds (safe/low/medium/high/critical)
- **Threat Intelligence** — Modular multi-provider system: VirusTotal, AbuseIPDB, AlienVault OTX, Spamhaus DNSBL, Phishtank, Google Safe Browsing, URLScan.io
- **Attachment Analysis** — Suspicious extension detection, MIME type mismatch analysis
- **Async Processing** — Celery-based background task execution with Redis broker
- **Reporting** — JSON exports with comprehensive IOC summaries and risk breakdowns
- **Audit Logging** — Complete audit trail for all platform operations

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                    Presentation Layer (Frontend)                  │
│  Next.js 14 · App Router · React 18 · TailwindCSS · Framer Motion│
│  Zustand (State) · TanStack Query (API) · Recharts (Charts)     │
└───────────────────────────┬──────────────────────────────────────┘
                            │ REST API (JSON)
┌───────────────────────────▼──────────────────────────────────────┐
│                       API Layer (FastAPI)                         │
│  /api/v1/analyses · /api/v1/senders · /health                    │
│  Pydantic v2 Validation · Rate Limiting · Security Headers       │
└───────┬───────────────────────────────┬──────────────────────────┘
        │                               │
┌───────▼───────────────────┐  ┌───────▼──────────────────────────┐
│    Analysis Engine Layer  │  │    Threat Intelligence Layer     │
│  · HeaderAnalyzer         │  │  · VirusTotal                    │
│  · URLAnalyzer            │  │  · AbuseIPDB                     │
│  · DNSValidator (aiodns)  │  │  · AlienVault OTX                │
│  · SenderAnalyzer         │  │  · Spamhaus DNSBL                │
│  · AttachmentAnalyzer     │  │  · Phishtank                     │
│  · ScoringEngine          │  │  · Google Safe Browsing          │
└───────┬───────────────────┘  │  · URLScan.io                    │
        │                      └───────┬──────────────────────────┘
        │                              │
┌───────▼──────────────────────────────▼──────────────────────────┐
│                     Persistence Layer                             │
│  PostgreSQL 16 · SQLAlchemy 2.0 (async) · Alembic Migrations     │
│  Redis 7 (Cache + Celery Broker) · Celery Workers                │
└──────────────────────────────────────────────────────────────────┘
```

### Design Principles

- **Clean Architecture** — Dependencies point inward; domain logic is isolated
- **SOLID** — Single responsibility, open-closed, Liskov substitution, interface segregation, dependency inversion
- **Security by Design** — Input validation, rate limiting, secure headers, parameterized queries at every layer
- **Testability** — Mock-friendly interfaces, SQLite in-memory test database, comprehensive test suite
- **Async-Native** — Full async/await across the stack (FastAPI, SQLAlchemy, aiodns, aiohttp)

---

## Technology Stack

| Layer | Technology |
|-------|-----------|
| **Frontend** | Next.js 14 (App Router), React 18, TypeScript, TailwindCSS, Framer Motion, Zustand, TanStack Query, Recharts, Radix UI, Zod, Sonner |
| **Backend** | Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2.0 (async), Alembic, Celery, aiodns, aiohttp |
| **Database** | PostgreSQL 16 |
| **Cache & Queue** | Redis 7, Celery |
| **Security** | Input validation, rate limiting (per-IP), secure headers (CSP, HSTS, X-Frame-Options), CORS, TrustedHost |
| **Infrastructure** | Docker, Docker Compose, Nginx (reverse proxy + TLS), GitHub Actions CI/CD |

---

## Quick Start

### Prerequisites

- [Docker](https://docs.docker.com/get-docker/) & [Docker Compose](https://docs.docker.com/compose/install/)
- Python 3.11+ (for local development)
- Node.js 20+ (for local development)

### Using Docker (Recommended)

```bash
# Clone the repository
git clone https://github.com/your-org/phishguard-analyzer.git
cd phishguard-analyzer

# Copy environment configuration
cp .env.example .env
# Edit .env with your API keys (optional but recommended)

# Start all services
docker compose up -d

# Access the platform
# Frontend:  http://localhost:3000
# API:       http://localhost:8000
# API Docs:  http://localhost:8000/docs
```

### Local Development

#### Backend

```bash
cd backend

# Create virtual environment
python -m venv venv
# Windows: .\venv\Scripts\activate
# Linux/macOS: source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start PostgreSQL and Redis (Docker)
docker compose up -d postgres redis

# Run migrations
alembic upgrade head

# Start development server
uvicorn app.main:app --reload --port 8000
```

#### Frontend

```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm run dev
# Opens at http://localhost:3000
```

#### Celery Worker (optional, for async processing)

```bash
cd backend
celery -A app.core.celery_app worker --loglevel=info --concurrency=4
```

---

## Project Structure

```
phishguard-analyzer/
├── frontend/                               # Next.js 14 application
│   ├── src/
│   │   ├── app/                            # App Router pages
│   │   │   ├── dashboard/                  # Dashboard, stats, history
│   │   │   ├── analysis/[id]/              # Analysis detail view
│   │   │   ├── analysis/upload/            # File upload page
│   │   │   ├── analysis/headers/           # Raw headers paste page
│   │   │   ├── analysis/urls/              # URL analysis page
│   │   │   ├── senders/                    # Sender management
│   │   │   └── (auth)/                     # Auth route group (login, register stubs)
│   │   ├── components/
│   │   │   ├── layout/                     # Sidebar, Header, Providers
│   │   │   ├── analysis/                   # UploadForm, HeadersForm
│   │   │   ├── dashboard/                  # QuickStats, RiskScoreCard, FindingsList,
│   │   │   │                               # DnsPanel, UrlList, ThreatIntelPanel,
│   │   │   │                               # HelpHub, ProviderCard, RemediationPlan
│   │   │   ├── ui/                         # Badge, Button, Card, Dialog, Progress,
│   │   │   │                               # Skeleton, Toast, Tooltip
│   │   │   ├── charts/                     # (empty placeholder)
│   │   │   ├── common/                     # (empty placeholder)
│   │   │   └── reports/                    # (empty placeholder)
│   │   ├── hooks/                          # useAnalysis (TanStack Query)
│   │   ├── lib/                            # ApiClient, utils
│   │   ├── store/                          # Zustand analysis store
│   │   ├── types/                          # TypeScript types (analysis, sender)
│   │   ├── styles/                         # Tailwind globals, dark theme, animations
│   │   ├── modules/                        # (empty stubs for future feature modules)
│   │   ├── services/                       # (empty placeholder)
│   │   └── tests/                          # (empty stubs: e2e, integration, unit)
│   ├── tailwind.config.ts                  # Custom theme, threat colors, animations
│   ├── next.config.mjs                     # API rewrites, security headers
│   └── package.json
│
├── backend/                                # FastAPI application
│   ├── app/
│   │   ├── main.py                         # FastAPI entry point with lifespan
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── router.py               # API router aggregation
│   │   │   │   └── endpoints/
│   │   │   │       ├── analysis.py          # Analysis CRUD + report download
│   │   │   │       ├── senders.py           # Sender management endpoints
│   │   │   │       └── findings.py          # Finding feedback + provider stats
│   │   │   └── deps/                        # Dependencies (DB, rate limiting)
│   │   ├── analyzers/
│   │   │   ├── header/                      # HeaderAnalyzer (SPF/DKIM/DMARC)
│   │   │   ├── url/                         # URLAnalyzer (punycode, homoglyph, typosquat)
│   │   │   ├── dns/                         # DNSValidator (SPF, DKIM, DMARC, MX)
│   │   │   ├── sender/                      # SenderAnalyzer (reputation, impersonation)
│   │   │   └── attachment/                  # AttachmentAnalyzer (extensions, MIME)
│   │   ├── scoring/                         # ScoringEngine (75+ weighted finding types)
│   │   ├── services/                        # AnalysisService, SenderService,
│   │   │                                   # ReportService, ThreatIntelService
│   │   ├── models/                          # SQLAlchemy models (analysis, sender, base)
│   │   ├── schemas/                         # Pydantic v2 schemas (analysis, sender, api)
│   │   ├── parsers/                         # EmailParser (.eml raw content parsing)
│   │   ├── middleware/                      # SecurityHeaders, ExceptionHandler
│   │   ├── security/                        # InputValidator, InMemoryRateLimiter
│   │   ├── core/                            # Config, Database, Redis, Celery,
│   │   │                                   # Logging, Exceptions
│   │   ├── workers/tasks/                   # Celery async tasks (analysis, threat intel)
│   │   └── tests/                           # Unit + integration tests (+ conftest, fixtures)
│   ├── migrations/                          # Alembic database migrations
│   ├── Dockerfile / Dockerfile.celery       # Multi-stage Docker builds
│   ├── pytest.ini                           # Pytest async loop scope config
│   └── requirements.txt
│
├── infrastructure/
│   ├── nginx/                               # Nginx reverse proxy + TLS config
│   │   ├── nginx.conf                       # Gzip, logging, timeouts
│   │   └── sites/default.conf               # HTTP→HTTPS redirect, API proxy
│   ├── monitoring/                          # (empty placeholder)
│   └── scripts/                             # (empty placeholder)
├── docker/                                  # (empty placeholder dirs: backend, frontend, nginx)
├── docker-compose.yml                       # 6-service orchestration
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                           # Lint, test, build on push/PR
│   │   └── deploy.yml                       # Docker build+push + SSH deploy on tag
│   ├── ISSUE_TEMPLATE/                      # Bug report + feature request templates
│   └── pull_request_template.md
├── docs/
│   ├── architecture/overview.md             # 6-layer architecture, data flow, decisions
│   ├── api/endpoints.md                     # Complete API reference (719 lines)
│   ├── deployment/guide.md                  # Docker/manual deployment, SSL, CI/CD, scaling
│   └── security/                            # (empty placeholder)
├── scripts/                                 # (empty placeholder)
├── .env / .env.example                      # Environment configuration
├── .pre-commit-config.yaml                  # Black, Ruff, isort, mypy, Prettier
├── .dockerignore / .gitignore
├── *.eml / *.pdf                            # Sample email files (root)
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── README.md
```

---

## API Documentation

### Base URL

- **Development:** `http://localhost:8000/api/v1`
- **Production:** `https://your-domain.com/api/v1`
- **Interactive Docs:** `http://localhost:8000/docs` (Swagger UI, dev only)

### System Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Health check (status, version, uptime, environment) |
| `GET` | `/api/v1/` | Root info (app name, version, docs link) |

### Analysis Endpoints (`/api/v1/analyses`)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/upload` | Upload .eml or .txt file for full analysis |
| `POST` | `/headers` | Paste raw email headers for analysis |
| `POST` | `/text` | Analyze plain text content for suspicious URLs |
| `GET` | `/{analysis_id}` | Get full analysis results with all findings |
| `GET` | `/` | List analyses (paginated, filterable by status) |
| `DELETE` | `/{analysis_id}` | Soft-delete an analysis |

### Sender Endpoints (`/api/v1/senders`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/reputation/{email}` | Check sender reputation (known, blocked, domain, history) |
| `POST` | `/known` | Add a trusted/known sender |
| `GET` | `/known` | List known senders (paginated, searchable) |
| `DELETE` | `/known/{sender_id}` | Remove a known sender |
| `POST` | `/known/{sender_id}/confirm` | Confirm/verify a known sender |
| `POST` | `/blocked` | Block a sender (exact, domain, or wildcard pattern) |
| `GET` | `/blocked` | List blocked senders (paginated, filterable) |
| `DELETE` | `/blocked/{sender_id}` | Deactivate a blocked sender |

### Finding Endpoints (`/api/v1/findings`)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/{finding_id}/feedback` | Submit positive/negative feedback on a finding |
| `GET` | `/feedback/provider-stats` | Get provider reliability stats based on feedback |

### Response Format

All endpoints return a consistent envelope:

```json
{
  "success": true,
  "data": { ... },
  "error": null,
  "error_code": null
}
```

Paginated endpoints return:

```json
{
  "success": true,
  "data": [ ... ],
  "total": 42,
  "page": 1,
  "page_size": 20,
  "total_pages": 3
}
```

### Analysis Response Example

```json
{
  "success": true,
  "data": {
    "id": "a1b2c3d4-...",
    "status": "completed",
    "source_type": "eml",
    "original_filename": "phishing.eml",
    "risk_score": 85.5,
    "risk_level": "high",
    "confidence_score": 0.88,
    "summary": { "risk_score": 85.5, "risk_level": "high", ... },
    "findings": [
      {
        "id": "...",
        "category": "header",
        "finding_type": "dmarc_fail",
        "severity": "high",
        "title": "DMARC Authentication Failed",
        "description": "Email failed DMARC authentication check",
        "recommendation": "...",
        "score_impact": 30.0,
        "is_ioc": false
      }
    ],
    "urls": [ ... ],
    "dns_validations": [ ... ],
    "threat_intel": [ ... ],
    "email_headers": [ ... ],
    "created_at": "2026-05-11T12:00:00Z",
    "completed_at": "2026-05-11T12:00:01Z",
    "analysis_duration_ms": 1234
  }
}
```

---

## Analysis Pipeline

When an email is submitted, the platform runs a comprehensive analysis pipeline:

```
Email/Pasted Headers/Text
        │
        ▼
┌─────────────────┐
│ EmailParser     │──► Extract headers, body, attachments, URLs
└────────┬────────┘
         │
         ▼
┌──────────────────┐
│ HeaderAnalyzer   │──► SPF/DKIM/DMARC results, forgery detection,
│                   │    Reply-To / Return-Path mismatch, Received chain
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ URLAnalyzer      │──► Punycode, homoglyph, typosquatting detection,
│                   │    shortened URL expansion, suspicious TLDs, IP URLs
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ SenderAnalyzer   │──► Known/blocked sender check, domain reputation,
│                   │    impersonation detection, typosquat detection
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ DNSValidator     │──► Live SPF/DKIM/DMARC/MX lookups via aiodns
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ AttachmentAnalyzer│──► Suspicious extensions, MIME type mismatches
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ ThreatIntelService│──► Multi-provider parallel indicator checks
│ (7 providers)    │    (IP, domain, URL, hash)
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ ScoringEngine    │──► 75+ weighted finding types
│                   │    Aggregated risk score (0-100)
│                   │    Risk level & confidence calculation
└────────┬─────────┘
         │
         ▼
    Results persisted to PostgreSQL
         │
         ▼
    Response returned to frontend
```

---

## Security Features

| Category | Protections |
|----------|-------------|
| **Input Validation** | Strict validation of all user inputs (file uploads, headers, text) |
| **Rate Limiting** | Per-IP: 60 req/min, 1000 req/hour (configurable) |
| **File Security** | MIME type checking, 10MB max size, encoding validation, suspicious pattern detection |
| **XSS Prevention** | Content sanitization, CSP headers |
| **SSRF Protection** | URL validation, restricted outbound network access |
| **Security Headers** | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection |
| **SQL Injection** | Parameterized queries via SQLAlchemy |
| **CSRF** | Token-based protection on state-changing operations |
| **Logging** | No secrets in logs, structured JSON format |
| **Secrets Management** | Environment-based configuration, never hardcoded |
| **Audit Trail** | Complete audit log for all operations (CRUD, analysis) |

---

## Threat Intelligence Providers

| Provider | Indicator Types | API Key Required |
|----------|----------------|:----------------:|
| **VirusTotal** | IP, Domain, URL, File Hash | Yes |
| **AbuseIPDB** | IP | Yes |
| **AlienVault OTX** | IP, Domain, URL, File Hash | Yes |
| **Spamhaus DNSBL** | IP, Domain (DNS-based) | No |
| **Phishtank** | URL | No |
| **Google Safe Browsing** | URL | Yes |
| **URLScan.io** | URL | Yes |

---

## Scoring Engine

The scoring engine uses a weighted risk model with:

- **75+ finding types**, each with custom weights ranging from -15 (safe signals) to +40 (critical threats)
- **5 risk levels**: Safe (0-9), Low (10-24), Medium (25-49), High (50-79), Critical (80-100)
- **Confidence scoring** per finding type (0.0 - 1.0)
- **Severity-based base scores**: Critical (40), High (20), Medium (10), Low (3), Info (0)
- **Custom weight loading** from JSON files
- **Dynamic weight updates** at runtime

### Sample Weights

| Finding Type | Weight |
|-------------|:------:|
| `dmarc_fail` | +30 |
| `missing_from` | +35 |
| `known_malicious_ip` | +40 |
| `sender_in_blocklist` | +40 |
| `homoglyph_detected` | +20 |
| `dmarc_pass` | -15 |
| `spf_pass` | -10 |

---

## Testing

### Backend Tests

```bash
cd backend

# Run all tests with coverage
pytest app/tests/ -v --cov=app/ --cov-report=term

# Run unit tests only
pytest app/tests/unit/ -v

# Run integration tests only
pytest app/tests/integration/ -v

# Specific test file
pytest app/tests/unit/test_header_analyzer.py -v

# Coverage enforcement (85% minimum)
pytest --cov=app/ --cov-fail-under=85
```

### Backend Test Coverage

| Test Suite | Tests | Description |
|-----------|:-----:|-------------|
| Header Analyzer | 8 | SPF/DKIM/DMARC, forgery, edge cases |
| URL Analyzer | 10 | Punycode, homoglyph, typosquat, shorteners, edge cases |
| Scoring Engine | 6 | Empty findings, critical, thresholds, breakdown |
| API Integration | 16 | Full API flow, EML upload, error cases |

### Frontend Tests

```bash
cd frontend

# Run unit tests
npm run test

# Run unit tests with watch
npm run test:watch

# Run e2e tests (Playwright)
npm run test:e2e

# Run with coverage
npm run coverage
```

---

## Linting & Type Checking

### Backend

```bash
cd backend
ruff check app/           # Lint
mypy app/                 # Type check
black --check app/        # Format check
```

### Frontend

```bash
cd frontend
npm run lint              # ESLint + Prettier check
npm run format            # Prettier format
npm run typecheck         # TypeScript check (tsc --noEmit)
```

---

## Docker Services

| Service | Port | Dependencies |
|---------|:----:|--------------|
| **PostgreSQL** | 5432 | — |
| **Redis** | 6379 | — |
| **Backend API** | 8000 | PostgreSQL, Redis |
| **Celery Worker** | — | PostgreSQL, Redis, Backend |
| **Frontend** | 3000 | Backend |
| **Nginx** | 80/443 | Backend, Frontend |

---

## CI/CD Pipeline

### Continuous Integration (`.github/workflows/ci.yml`)

Triggers on push to `main`/`develop` and PRs to `main`:

| Job | Tools |
|-----|-------|
| **backend-lint** | Ruff, mypy, Black --check |
| **backend-tests** | pytest with coverage, PostgreSQL 16 + Redis 7 |
| **frontend-lint** | ESLint, tsc --noEmit |
| **frontend-tests** | Vitest with coverage |
| **docker-build** | docker compose build --parallel |

### Deployment (`.github/workflows/deploy.yml`)

Triggers on tags matching `v*`:
1. Build and push Docker images to Docker Hub
2. SSH to production server
3. Pull new images and `docker compose up -d`
4. Prune old Docker images

---

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) for details on GitFlow, commit conventions, and the PR process.

## Security

For security vulnerabilities, read [SECURITY.md](SECURITY.md) and report to `security@phishguard.dev`.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history.

## License

This project is licensed under the MIT License.

---

**Built with dedication to making email security accessible to everyone.**
