# PhishGuard Analyzer — Roadmap

## Phase 1 — Critical Bugs (1-2 days)

- [x] Fix nginx `limit_req_zone` + SSL volume mounts
- [x] Implement sender reputation migration tables
- [x] Investigate double `/api` in Next.js rewrite (not a bug)
- [ ] Rotate compromised API keys (security)

## Phase 2 — Complete Functional Stubs (3-5 days)

- [x] Implement `enrich_with_threat_intel` and `generate_report_background` in Celery tasks
- [x] Connect URL Scanner page to backend (`POST /analyses/text` with extracted URLs)
- [x] Implement mobile menu in header
- [x] Complete `test_risk_level_thresholds`

## Phase 3 — Testing (3-5 days)

- [x] Configure vitest + Playwright (missing config files)
- [x] Write missing unit tests (sender, findings, DNS, attachment endpoints)
- [x] Write integration tests for sender + findings endpoints
- [x] Write frontend component tests (Testing Library)

## Phase 4 — Documentation + Infra (2-3 days)

- [x] Update `docs/api/endpoints.md` with 4 missing endpoints (report download, provider-stats, finding feedback, deactivate blocked)
- [x] Create `docs/security/README.md`
- [x] Create `docs/scoring-weights.md`
- [x] Complete `.env.example` with all `config.py` variables
- [x] Add `.editorconfig`, `Makefile`, `dependabot.yml`
- [x] Improve `.dockerignore` to exclude large files

## Phase 5 — Features (1-2 weeks)

- [x] Implement authentication (login/register with JWT, bcrypt, User model, auth context)
- [x] Implement frontend modules (DNS Validator standalone page)
- [x] Dashboard: advanced filters (search, risk level, status filters)
- [x] Export: PDF reports in addition to JSON (reportlab)
- [x] Rate limiter: Redis-based version for multi-worker (with in-memory fallback)
- [x] Repository pattern: implement `app/repositories/`
