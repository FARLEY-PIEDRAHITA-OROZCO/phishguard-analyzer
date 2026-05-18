# Changelog

## [1.1.0] - 2026-05-12

### Fixed
- **SQLAlchemy `not` operator misuse in soft-delete filters**: Replaced `not Analysis.is_deleted` (Python `not` on a `Column` object always evaluates to `False`, causing all queries to return zero rows) with `Analysis.is_deleted == False` in 3 endpoints (`get_analysis`, `list_analyses`, `download_analysis_report`) — fixes report visibility bug
- **UnboundLocalError for `parsed` variable in `run_analysis()`**: The `parsed` variable was only assigned in the `eml`/`txt` branch but used unconditionally in `sender_service.analyze_sender(parsed, ...)`, causing text and raw-header analyses to fail with `"cannot access local variable 'parsed'"` — initialized with a default empty dict and assigned in the `else` branch
- **Nginx `limit_req` crash**: Added missing `limit_req_zone $binary_remote_addr zone=api:10m rate=30r/s` definition to `nginx.conf` http block — the `default.conf` referenced `zone=api` but the zone was never defined, causing nginx to fail on startup
- **Missing SSL volume mounts in docker-compose**: Added `./infrastructure/nginx/ssl:/etc/nginx/ssl` volume mount to the nginx service — SSL cert paths in `default.conf` had no corresponding bind mount

### Added
- Findings API endpoint documentation in README (`POST /findings/{id}/feedback`, `GET /findings/feedback/provider-stats`)
- **Sender reputation database migration**: Implemented `e5262e15978b_add_sender_reputation_tables.py` with `upgrade()`/`downgrade()` creating 4 tables: `known_senders`, `blocked_senders`, `domain_reputation`, `sender_history` — replaces the previous no-op stub
- **Complete `.env.example`**: Added all missing environment variables from `backend/app/core/config.py` (`API_KEY`, `ENCRYPTION_KEY`, `HOST`, `PORT`, `MAX_UPLOAD_SIZE`, `THREAT_INTEL_TIMEOUT`, `THREAT_INTEL_RETRIES`, `PHISHTANK_API_KEY`, `GOOGLE_SAFEBROWSING_KEY`, `ANALYSIS_TIMEOUT`, `MAX_CONCURRENT_ANALYSES`, `DEFAULT_DNS_TIMEOUT`, `DEFAULT_HTTP_TIMEOUT`, `DATA_DIR`, `UPLOAD_DIR`, `REPORT_DIR`, `ENABLE_AUDIT_LOG`, `ENABLE_METRICS`, `ENABLE_HEALTH_CHECK`)
- **Celery tasks implemented**: `enrich_with_threat_intel` now calls ThreatIntelService and persists results via `ThreatIntelResult` model; `generate_report_background` now loads analysis, generates JSON report via `ReportService`, and writes to `REPORT_DIR`
- **URL Scanner page connected**: `frontend/src/app/analysis/urls/page.tsx` now calls `api.analyzeText(url)` on submit and navigates to the analysis result page
- **Mobile menu implemented**: Header now renders a slide-in navigation panel with all sidebar links, backdrop overlay, and close button
- **`test_risk_level_thresholds` completed**: Fixed test now properly verifies all 5 boundary scores map to correct risk levels (0→safe, 10→low, 25→medium, 50→high, 80→critical) using custom scoring weights
- **Test infrastructure configured**: Created `vitest.config.ts`, `playwright.config.ts`, and `src/test-setup.ts` for frontend testing
- **Backend unit tests added**: 16 tests for `SenderAnalyzer` (extraction, known/blocked/impersonation/typosquat detection) and 10 tests for `AttachmentAnalyzer` (extensions, MIME mismatches, empty/large files)
- **Backend integration tests added**: 12 tests for sender API (CRUD + reputation) and findings API (feedback + provider stats)
- **Frontend component test added**: Button component test (render, click, disabled, variant, size)
- **Fixed 4 backend bugs discovered during testing**:
  - `confirm_known_sender` and `remove_known_sender` endpoints used `str` for UUID path params causing SQLite failures — changed to `uuid.UUID` type
  - Missing `POST /senders/blocked/{sender_id}/deactivate` endpoint — added to match frontend expectations
  - `get_provider_reliability_stats` used invalid `func.cast(... , func.Integer)` syntax — replaced with `cast(..., Integer)`

## [1.2.0] - 2026-05-12

### Added
- **DNS Validator standalone page**: New `POST /api/v1/analyses/dns/validate` endpoint, DNS form component, and `/analysis/dns` frontend page with detailed SPF/DKIM/DMARC/MX results display
- **Dashboard advanced filters**: Search by filename, status dropdown, risk level dropdown in History tab — applied server-side via updated `list_analyses` endpoint
- **PDF Report export**: New `GET /api/v1/analyses/{id}/report/pdf` endpoint using reportlab, PDF download button on analysis detail page alongside JSON export
- **Redis-based rate limiter**: `RedisRateLimiter` class using sorted sets for multi-worker support, auto-falls back to `InMemoryRateLimiter` when Redis is unavailable
- **Authentication system (full stack)**:
  - Backend: `User` model, `passlib` bcrypt password hashing, JWT tokens via `python-jose`, register/login/me endpoints at `/api/v1/auth/*`
  - Database migration: `d891f2a3b4c5_add_users_table.py`
  - Frontend: Auth context/provider, login/register pages, JWT token management with `axios` interceptor for `Authorization: Bearer` header
- **`passlib`, `python-jose`, `bcrypt`, `reportlab`** added to `requirements.txt`

### Changed
- **Repository pattern implemented**: Created `BaseRepository` (generic CRUD), `AnalysisRepository`, `FindingRepository`, `FindingFeedbackRepository`, `KnownSenderRepository`, `BlockedSenderRepository`, `DomainReputationRepository`, `SenderHistoryRepository` — refactored `sender_service.py` and endpoint direct queries to use repositories
- **`list_analyses` endpoint**: Added `risk_level` and `search` query parameters
- **Sidebar**: Added DNS Validator navigation link
- **Dashboard**: Added DNS Validator quick action card
- **Providers**: Wrapped app in `AuthProvider` for auth state management
- **API client**: Added `setToken()` method for JWT-based auth

### Fixed
- **Asyncpg missing**: Installed during dev workflow to enable test suite
- **Aiosqlite missing**: Installed during dev workflow to enable test suite

### Added
- **API endpoint docs completed**: Added 4 missing endpoints to `docs/api/endpoints.md` — report download, provider reliability stats, finding feedback, blocked sender deactivate
- **Security guide created**: `docs/security/README.md` covers auth, transport security, input validation, data protection, API security, and vulnerability reporting
- **Scoring weights reference created**: `docs/scoring-weights.md` documents severity base scores, category weights, score calculation formula, and risk level thresholds
- **Project tooling files added**: `.editorconfig` (cross-editor consistency), `Makefile` (common dev commands), `.github/dependabot.yml` (automated dependency updates for pip, npm, Docker, GitHub Actions)
- **`.dockerignore` improved**: Added exclusions for virtual envs, logs, editor files, IDE configs, database files, and runtime data directories
- **`backend/.env.example` synced**: Added all missing variables to match `config.py`

## [1.0.2] - 2026-05-12

### Added
- **Comprehensive API documentation**: Created `docs/api/endpoints.md` with complete endpoint reference, request/response schemas, error codes, and data types
- **Production deployment guide**: Created `docs/deployment/guide.md` with Docker/manual deployment, SSL/TLS, CI/CD setup, monitoring, scaling, backup/recovery, and troubleshooting

### Changed
- **README.md**: Complete rewrite with up-to-date architecture diagram, full API table, analysis pipeline diagram, detailed security features, threat provider matrix, scoring engine details, testing commands, linting instructions, Docker services table, and CI/CD pipeline documentation
- **CONTRIBUTING.md**: Expanded with GitFlow details, conventional commit format, quality gates checklist, code style examples (Python/TypeScript), testing requirements matrix, module architecture overview, and guides for adding new analyzers/threat intel providers
- **SECURITY.md**: Enhanced with complete security features table, recommended deployment security checklist, data protection considerations, and architecture details
- **docs/architecture/overview.md**: Complete rewrite with detailed layer descriptions, all analyzer specifications, complete data flow diagram, scalability considerations, architectural decisions rationale, and code organization guide

## [1.0.1] - 2026-05-11

### Fixed
- **Dependency override in tests**: Override `get_analysis_db` instead of `get_db` in `conftest.py` — the endpoints depend on `get_analysis_db`, which called `get_db()` directly (not via `Depends`), so FastAPI's `dependency_overrides` was never consulted, causing tests to connect to PostgreSQL instead of the in-memory SQLite database
- **CORS parsing**: Renamed `CORS_ORIGINS` field to `CORS_ORIGINS_STR` in `Settings` to avoid pydantic-settings parsing issues with comma-separated values into `list[str]`. Exposed typed `list[str]` via a `@property`
- **SQLAlchemy model compatibility**: Renamed `metadata` column → `meta` to avoid SQLAlchemy reserved name conflict; replaced all `JSONB` (PostgreSQL-only) with `JSON` for SQLite compatibility
- **URL typosquatting detection**: Fixed `_detect_typosquatting()` to use `parts[-2]` (registered domain) instead of `parts[0]` ("www" for subdomain-prefixed domains); added early return when domain matches a known brand exactly
- **Python 3.11 syntax fix**: Replaced `**f.to_dict() if ... else f` dict literal syntax (invalid in Python 3.11) with a helper function `_findings_with_category()`

### Added
- `pytest.ini` with `asyncio_default_fixture_loop_scope = function` to suppress `pytest-asyncio` deprecation warning

### Changed
- `backend/.env.example`: Already had `CORS_ORIGINS_STR`; updated root `.env` and `.env.example` to match
- Python version requirement updated to 3.11+ (verified working on 3.11.8)

## [1.0.0] - 2026-05-11

### Added

#### Core Platform
- Complete FastAPI backend with modular architecture
- Next.js 14 frontend with App Router
- PostgreSQL database with SQLAlchemy 2.0 async ORM
- Alembic database migrations
- Redis caching and Celery async task queue
- Docker Compose orchestration (backend, frontend, worker, redis, postgres, nginx)

#### Analysis Engines
- **Header Analyzer**: SPF, DKIM, DMARC validation with forgery detection
- **URL Analyzer**: Extraction, normalization, homoglyph/punycode/typosquatting detection
- **DNS Validator**: Full SPF, DKIM (with selectors), DMARC, MX record checking
- **Attachment Analyzer**: Suspicious file extension and MIME type detection
- **Scoring Engine**: Weighted risk model with configurable rules (0-100 scale)

#### API Endpoints
- `POST /api/v1/analyses/upload` — .eml file upload and analysis
- `POST /api/v1/analyses/headers` — Raw header analysis
- `POST /api/v1/analyses/text` — Text content analysis
- `GET /api/v1/analyses/{id}` — Detailed analysis results
- `GET /api/v1/analyses/` — Paginated analysis listing
- `DELETE /api/v1/analyses/{id}` — Soft-delete analysis
- `GET /health` — Health check endpoint

#### Security
- Input validation and sanitization
- Rate limiting (per-minute and per-hour)
- Security headers middleware (CSP, HSTS, X-Frame-Options)
- File upload validation (MIME type, size, encoding)
- XSS and SSRF prevention
- Secure logging (no secrets in logs)

#### Threat Intelligence
- Modular provider architecture
- VirusTotal integration (IP, domain, URL, file hash checks)
- AbuseIPDB integration (IP reputation)
- AlienVault OTX integration (indicator pulse checks)
- Extensible provider system for future integrations

#### Reporting
- JSON report generation
- IOC extraction and summary
- Risk assessment summaries
- Finding severity breakdowns

#### Frontend Dashboard
- Modern dark theme with glassmorphism
- Risk score visualization with animated progress
- Findings list with expandable details and severity badges
- URL analysis panel with risk indicators
- DNS validation status panel
- Email header viewer with suspicious detection
- Quick stats cards
- Analysis history list
- Upload form with drag-and-drop
- Raw header paste form
- Responsive layout with sidebar navigation

#### DevOps
- Multi-stage Docker builds
- Docker Compose with health checks
- Nginx reverse proxy configuration
- GitHub Actions CI/CD pipeline
- Pre-commit hooks (Black, Ruff, isort, mypy, Prettier)
- Coverage enforcement (85% minimum)

#### Documentation
- Professional README with architecture overview
- CONTRIBUTING.md with GitFlow and commit conventions
- SECURITY.md with vulnerability reporting process
- CHANGELOG.md with version history

### Security
- All user inputs strictly validated and sanitized
- File uploads restricted to .eml and .txt (10MB max)
- Rate limiting: 60 req/min, 1000 req/hour per IP
- Security headers enforced on all responses
- Database queries use parameterized statements
- No secrets in logs or error messages
- Secure secret management via environment variables

### Notes
- This is the initial release of PhishGuard Analyzer
- Threat intelligence requires API keys (optional)
- Production deployment requires HTTPS configuration
- Database migrations included for schema setup
