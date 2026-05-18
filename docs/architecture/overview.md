# Architecture Overview

## System Architecture

PhishGuard Analyzer follows a modular, clean architecture pattern with clear separation of concerns across six layers.

```

                        ┌─────────────────────────────────────┐
                        │      Presentation Layer (Frontend)    │
                        │  Next.js 14 · App Router · React 18  │
                        │  TailwindCSS · Framer Motion         │
                        │  Zustand · TanStack Query · Recharts │
                        └───────────────┬─────────────────────┘
                                        │ REST API (JSON)
                        ┌───────────────▼─────────────────────┐
                        │         API Layer (FastAPI)          │
                        │  /api/v1/analyses / /api/v1/senders  │
                        │  Pydantic v2 · Rate Limiting         │
                        │  Security Headers · CORS · Auth      │
                        └───────┬───────────────────┬─────────┘
                                │                   │
              ┌─────────────────▼───┐   ┌───────────▼─────────────┐
              │   Service Layer     │   │  Threat Intelligence    │
              │  AnalysisService    │   │  Layer                  │
              │  SenderService      │   │  VirusTotal / AbuseIPDB │
              │  ReportService      │   │  AlienVault / Spamhaus  │
              │  Celery Workers     │   │  Phishtank / URLScan    │
              └─────────────────┬───┘   │  Google Safe Browsing  │
                                │       └───────────┬─────────────┘
              ┌─────────────────▼───────────────────▼─────────────┐
              │             Analysis Engine Layer                  │
              │  HeaderAnalyzer · URLAnalyzer · DNSValidator       │
              │  SenderAnalyzer · AttachmentAnalyzer               │
              │  ScoringEngine (75+ weighted finding types)        │
              └───────────────────────┬───────────────────────────┘
                                      │
              ┌───────────────────────▼───────────────────────────┐
              │             Persistence Layer                      │
              │  PostgreSQL (SQLAlchemy 2.0 async)                 │
              │  Redis (Cache + Celery Broker)                     │
              │  Alembic (Migrations)                              │
              └───────────────────────────────────────────────────┘
```

---

## Layer Details

### 1. Presentation Layer (Frontend)

- **Framework**: Next.js 14 with App Router
- **Rendering**: Server-side rendering for initial loads, client-side interactivity with React 18
- **State Management**: Zustand for client state, TanStack Query for server state (caching, auto-refetch)
- **Styling**: TailwindCSS with custom dark theme, glassmorphism effects, threat-level color system
- **UI Components**: Radix UI primitives (accordion, dialog, dropdown, select, tabs, toast, tooltip)
- **Charts**: Recharts for risk score visualization and statistics
- **Animations**: Framer Motion for micro-interactions and page transitions
- **Forms**: react-hook-form with Zod validation
- **HTTP Client**: Axios via custom ApiClient class with typed responses

**Key Pages:**
- `/dashboard` — Overview with quick stats, risk score card, recent analyses
- `/analysis/upload` — Drag-and-drop file upload (.eml, .txt)
- `/analysis/headers` — Raw email headers paste form
- `/analysis/[id]` — Full analysis detail: findings, URLs, DNS, headers, sender, threat intel
- `/senders` — Known and blocked sender management

### 2. API Layer (Backend)

- **Framework**: FastAPI with async support (uvicorn)
- **API Versioning**: `/api/v1/` prefix for all endpoints
- **Auto-documentation**: Swagger UI (`/docs`) and ReDoc (`/redoc`) in development mode
- **Validation**: Pydantic v2 models for request/response validation
- **Dependency Injection**: FastAPI's `Depends` system for database sessions, rate limiting, authentication
- **Middleware Stack**: CORS → SecurityHeaders → ExceptionHandler → TrustedHost

### 3. Service Layer

Orchestrates business logic and coordinates between analyzers, threat intel, and persistence.

| Service | Responsibility |
|---------|---------------|
| **AnalysisService** | Full analysis pipeline: parse → analyze headers → URLs → DNS → sender → attachments → threat intel → score → persist |
| **SenderService** | Known/blocked sender CRUD, reputation checks, sender analysis |
| **ReportService** | JSON report generation with IOC extraction and risk summaries |
| **ThreatIntelService** | Abstract multi-provider parallel indicator checking |

### 4. Analysis Engine Layer

Each analyzer is an independent, composable module with a consistent interface.

#### HeaderAnalyzer

Parses and validates email authentication headers:

- **SPF**: Validates `spf=` result in Authentication-Results header
- **DKIM**: Validates `dkim=` result and signing domain
- **DMARC**: Validates `dmarc=` result and policy alignment
- **Header Anomalies**:
  - Missing `From` header (critical severity)
  - Return-Path vs From domain mismatch
  - Reply-To domain mismatch with From
  - Missing Message-ID, missing Date
  - Date in future or too old
  - Missing or suspicious Received chain
  - Empty Return-Path
  - Known provider spoof detection

#### URLAnalyzer

Extracts and analyzes URLs from email content:

- **Punycode detection**: Internationalized domain names with potential spoofing
- **Homoglyph detection**: Visually similar character substitution (e.g., `g00gle.com`)
- **Typosquatting detection**: Known brand impersonation (e.g., `rnicrosoft.com`)
- **URL shortener detection**: 50+ known shortener domains
- **Suspicious TLDs**: High-risk TLDs (.tk, .ml, .ga, .cf, etc.)
- **IP address URLs**: Direct IP links bypassing domain reputation
- **@ symbol in URL**: User info authentication bypass attempts
- **Encoded redirects**: Suspicious URL encoding patterns
- **Sensitive parameters**: Passwords, tokens in URL query strings
- **Excessively long URLs**: Potential buffer overflow / log evasion

#### DNSValidator

Performs live DNS record lookups via `aiodns`:

- **SPF records**: Validates syntax and redirect mechanisms
- **DKIM records**: Supports custom selectors (default: `default` and `google`)
- **DMARC records**: Parses policy (none/quarantine/reject), reporting addresses
- **MX records**: Validates mail exchange configuration
- Response time tracking for performance monitoring

#### SenderAnalyzer

Evaluates sender identity and reputation:

- **Known sender check**: Matches against trusted contacts database
- **Blocked sender check**: Exact email, domain, wildcard patterns
- **Impersonation detection**: Common name-based impersonation patterns
- **Domain typosquatting**: Known brand domain lookalikes
- **Domain reputation**: Historical trust scoring
- **First contact detection**: Alerts on new senders

#### AttachmentAnalyzer

Scans email attachments for threats:

- **Suspicious extensions**: .exe, .scr, .bat, .vbs, .js, .jar, .msi, .ps1, etc.
- **MIME type mismatch**: Extension vs actual content type
- **Double extensions**: `document.pdf.exe` evasion attempts
- **Empty files**: Minimal-content attachments
- **Large files**: Oversized attachments (>10MB)

#### ScoringEngine

Aggregates all findings into a unified risk score:

- **75+ weighted finding types** with configurable weights (-15 to +40)
- **Confidence scoring** per finding type (0.0 to 1.0)
- **Risk level thresholds**:

| Level | Score Range | Description |
|-------|:-----------:|-------------|
| Safe | 0-9 | No suspicious indicators |
| Low | 10-24 | Minor anomalies, likely legitimate |
| Medium | 25-49 | Multiple suspicious signals |
| High | 50-79 | Strong phishing indicators |
| Critical | 80-100 | Confirmed malicious characteristics |

- **Score breakdown** per finding with individual impact
- **Custom weight loading** from external JSON files
- **Severity-based base scores**: critical=40, high=20, medium=10, low=3, info=0

### 5. Threat Intelligence Layer

Abstract multi-provider architecture supporting parallel indicator checks:

```
                    ┌──────────────────────┐
                    │ ThreatIntelService   │
                    │ check_indicator()    │
                    └──────┬───────────────┘
                           │
           ┌───────────────┼───────────────┐
           │               │               │
    ┌──────▼──────┐ ┌──────▼──────┐ ┌──────▼──────┐
    │ VirusTotal  │ │  AbuseIPDB  │ │ AlienVault  │
    │ IP/Domain/  │ │  IP only    │ │ IP/Domain/  │
    │ URL/Hash    │ │             │ │ URL/Hash    │
    └─────────────┘ └─────────────┘ └─────────────┘
           │               │               │
    ┌──────▼──────┐ ┌──────▼──────┐ ┌──────▼──────┐
    │  Spamhaus   │ │  Phishtank  │ │ Google Safe │
    │  DNSBL      │ │  URL only   │ │ Browsing    │
    │  IP/Domain  │ │             │ │ URL only    │
    └─────────────┘ └─────────────┘ └─────────────┘
                           │
                    ┌──────▼──────┐
                    │  URLScan.io │
                    │  URL only   │
                    └─────────────┘
```

- All providers implement a common interface
- Parallel execution via `asyncio.gather()`
- Configurable timeouts (default: 30s) and retries (default: 3)
- Normalized response format across all providers
- Graceful degradation if providers are unavailable

### 6. Persistence Layer

#### PostgreSQL (SQLAlchemy 2.0 async)

- **10 tables**: `analyses`, `findings`, `analyzed_urls`, `dns_validations`, `email_headers`, `threat_intel_results`, `audit_logs`, `known_senders`, `blocked_senders`, `domain_reputation`, `sender_history`
- **Soft delete pattern**: `is_deleted` + `deleted_at` columns
- **UUID primary keys** throughout
- **JSON columns** for flexible data storage (detail, meta, raw_records, etc.)
- **TimestampMixin**: `created_at`, `updated_at` on all tables
- **Relationship loading**: `selectinload` for eager loading of related entities

#### Redis

- **Celery broker**: Task queue for background analysis
- **Celery result backend**: Async task result storage
- **Rate limiting**: IP-based counters with TTL

#### Alembic Migrations

- Async migration support
- Migration 1: Core tables (analyses, findings, URLs, DNS, headers, threat intel, audit logs)
- Migration 2: Sender reputation tables (`known_senders`, `blocked_senders`, `domain_reputation`, `sender_history`)

---

## Data Flow: Email Analysis

```
User Uploads .eml File
        │
        ▼
┌──────────────────────────────────────────────┐
│ 1. Frontend: ApiClient.uploadEmail(file)      │
│    POST /api/v1/analyses/upload               │
└───────────────────┬──────────────────────────┘
                    │
┌───────────────────▼──────────────────────────┐
│ 2. Backend: InputValidator.validate_file()    │
│    File size, extension, encoding, patterns   │
└───────────────────┬──────────────────────────┘
                    │
┌───────────────────▼──────────────────────────┐
│ 3. AnalysisService.create_analysis()          │
│    Stores file, creates DB record (pending)    │
└───────────────────┬──────────────────────────┘
                    │
┌───────────────────▼──────────────────────────┐
│ 4. AnalysisService.run_analysis()             │
│                                              │
│    a. EmailParser.parse()                    │
│       Headers, body, attachments, URLs       │
│                                              │
│    b. HeaderAnalyzer.analyze()               │
│       SPF/DKIM/DMARC, anomalies             │
│                                              │
│    c. URLAnalyzer.analyze()                  │
│       URL extraction + phishing checks      │
│                                              │
│    d. DNSValidator.validate_all()            │
│       Live SPF/DKIM/DMARC/MX lookups        │
│                                              │
│    e. AttachmentAnalyzer.analyze()           │
│       Extensions, MIME types                │
│                                              │
│    f. SenderService.analyze_sender()         │
│       Known/blocked/impersonation checks    │
│                                              │
│    g. ThreatIntelService.check_indicator()   │
│       Multi-provider parallel checks        │
│                                              │
│    h. ScoringEngine.calculate_score()        │
│       Aggregates all findings → risk score   │
└───────────────────┬──────────────────────────┘
                    │
┌───────────────────▼──────────────────────────┐
│ 5. Results persisted to PostgreSQL            │
│    Status → "completed" or "failed"           │
└───────────────────┬──────────────────────────┘
                    │
┌───────────────────▼──────────────────────────┐
│ 6. Response returned to frontend              │
│    { id, status: "completed" }                │
└───────────────────┬──────────────────────────┘
                    │
┌───────────────────▼──────────────────────────┐
│ 7. Frontend: useAnalysis(id) hook             │
│    Auto-refetches until status != processing  │
│    Renders: RiskScoreCard, FindingsList,      │
│    URLList, DNSPanel, EmailHeaders            │
└──────────────────────────────────────────────┘
```

---

## Design Principles

- **Clean Architecture**: Dependencies point inward; domain logic has no external dependencies
- **SOLID**: Single responsibility, Open-closed, Liskov substitution, Interface segregation, Dependency inversion
- **Separation of Concerns**: Each module has a single, well-defined purpose
- **Domain-Driven**: Business logic encapsulated in domain modules (analyzers, scoring)
- **Security by Design**: Security built into every layer, from input validation to audit logging
- **Testability**: Mock-friendly interfaces, SQLite in-memory test database, comprehensive test suite
- **Async-Native**: Full async/await across the entire stack

---

## Scalability Considerations

- **Horizontal scaling**: Multiple backend instances behind Nginx load balancer
- **Async processing**: Celery workers for heavy/threat intel tasks, decoupled from API response
- **Caching**: Redis for rate limiting, session data, temporary state
- **Database**: Indexed queries, connection pooling via SQLAlchemy, async drivers
- **Stateless API**: No server-side sessions, all state in database
- **Containerization**: Docker Compose for consistent environments, easy scaling
- **Health checks**: All services have health check endpoints for orchestration

---

## Key Architectural Decisions

| Decision | Rationale |
|----------|-----------|
| FastAPI over Flask | Native async, automatic OpenAPI, Pydantic integration |
| SQLAlchemy async over sync | Non-blocking DB access, better throughput |
| Separate Celery workers | Heavy analysis doesn't block API responses |
| Analyzer pattern (composable) | Easy to add/modify analysis modules independently |
| Pydantic v2 over v1 | Faster validation, better type hints, strict mode |
| Zustand over Redux | Simpler, less boilerplate, TypeScript-native |
| TanStack Query over SWR | Better caching, auto-refetch, pagination support |
| Radix UI over Material UI | Accessible, unstyled primitives, better design control |

---

## Code Organization

```
backend/app/
├── main.py            # App factory, middleware, lifespan events
├── api/               # Route definitions and dependencies
├── analyzers/         # Independent analysis modules
├── scoring/           # Risk scoring engine
├── services/          # Business logic orchestration
├── models/            # SQLAlchemy ORM models
├── schemas/           # Pydantic request/response models
├── parsers/           # Email file parsers
├── security/          # Validation and rate limiting
├── middleware/        # FastAPI middleware
├── core/              # Configuration, database, Redis, Celery, logging
└── workers/           # Background task definitions
```

---

## Related Documentation

- [API Endpoints](../api/endpoints.md) — Complete API reference
- [Deployment Guide](../deployment/guide.md) — Production deployment instructions
- [Security Details](../security/README.md) — Security architecture
- [README.md](../../README.md) — Project overview and quick start
