# Contributing to PhishGuard Analyzer

## Code of Conduct

This project adheres to a code of conduct. By participating, you agree to maintain a respectful and inclusive environment.

---

## Development Process

### 1. Branch Strategy (GitFlow)

```
main          Production-ready code
├── develop   Integration branch
│   ├── feature/*    New features (feat: ...)
│   ├── fix/*        Bug fixes (fix: ...)
│   ├── refactor/*   Code restructuring (refactor: ...)
│   └── docs/*       Documentation updates (docs: ...)
└── release/*  Release preparation
```

- Always branch from `develop`
- Merge back to `develop` via pull request
- `main` receives only releases via `release/*` branches

### 2. Commit Convention (Conventional Commits)

```
feat: add URL homoglyph detection
fix: correct SPF parsing for redirect mechanisms
docs: update API documentation
refactor: extract scoring engine to separate module
test: add header analyzer edge case tests
chore: update dependencies
style: format code with black
perf: optimize threat intel parallel requests
ci: add dependabot configuration
```

Format: `<type>(<scope>): <description>`

Types: `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `style`, `perf`, `ci`

### 3. Pull Request Process

1. **Fork** the repository
2. Create a **feature branch** from `develop`: `git checkout -b feature/your-feature develop`
3. Write **tests** for your changes (unit + integration as applicable)
4. Ensure **all tests pass**: `pytest app/tests/ -v && npm run test`
5. Run **linting and type checks**: `ruff check app/ && mypy app/ && npm run lint && npm run typecheck`
6. **Update documentation** (API docs, README, etc.)
7. Submit a **PR to `develop`** with a clear description of changes

### 4. Development Setup

```bash
# Clone and enter directory
git clone https://github.com/your-org/phishguard-analyzer.git
cd phishguard-analyzer

# Backend setup
cd backend
python -m venv venv
# Windows: .\venv\Scripts\activate
# Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
pre-commit install

# Start infrastructure (PostgreSQL + Redis)
docker compose up -d postgres redis

# Run database migrations
alembic upgrade head

# Frontend setup (separate terminal)
cd frontend
npm install
```

### 5. Quality Gates

All of the following must pass before merging:

- [ ] All tests pass (pytest + vitest)
- [ ] Code coverage >= 85%
- [ ] Ruff linting passes (no errors)
- [ ] mypy type checking passes (no errors)
- [ ] Black formatting applied
- [ ] ESLint passes (frontend)
- [ ] TypeScript compiles (`tsc --noEmit`)
- [ ] No secrets committed
- [ ] Documentation updated
- [ ] Changelog updated (if applicable)

### 6. Code Style

#### Python

- Follow **PEP 8**
- **Type hints** required for all function signatures
- Max line length: **100 characters**
- Use **async/await** for all I/O operations
- Use `from __future__ import annotations` in all files
- Prefer Pydantic v2 models over raw dicts
- Use `pathlib` over `os.path`

```python
from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class FindingResult(BaseModel):
    finding_type: str
    severity: str
    title: str
    description: str | None = None
```

#### TypeScript

- **Strict mode** enabled
- Prefer **interfaces** over types for object shapes
- Use **named exports** (no default exports)
- Follow existing component patterns
- Use Zod schemas for runtime validation

```typescript
export interface Finding {
  id: string;
  category: FindingCategory;
  findingType: string;
  severity: Severity;
  title: string;
  description: string | null;
}

// Hooks must use TanStack Query pattern
export function useAnalysis(id: string) {
  return useQuery({
    queryKey: ["analysis", id],
    queryFn: () => api.getAnalysis(id),
    refetchInterval: (query) =>
      query.state.data?.status === "pending" ||
      query.state.data?.status === "processing"
        ? 2000
        : false,
  });
}
```

### 7. Testing Requirements

| Change Type | Tests Required |
|-------------|----------------|
| New analyzer/module | Unit tests + integration tests |
| New API endpoint | Integration tests |
| Bug fix | Regression test |
| Frontend component | Component test (Vitest + Testing Library) |
| Security change | Security-specific tests |
| Configuration change | Smoke test |

### 8. Project Architecture Overview

```
backend/
├── analyzers/      # Analysis modules (header, url, dns, sender, attachment)
├── scoring/        # Scoring engine with weighted rules
├── services/       # Business logic orchestration
├── api/            # REST endpoints
├── models/         # SQLAlchemy database models
├── schemas/        # Pydantic request/response schemas
├── core/           # Config, database, redis, celery, logging
├── security/       # Validation, rate limiting
├── middleware/     # Security headers, exception handling
└── workers/        # Celery background tasks

frontend/src/
├── app/            # Next.js App Router pages
├── components/     # Reusable UI components
├── hooks/          # TanStack Query hooks
├── lib/            # API client and utilities
├── store/          # Zustand state management
└── types/          # TypeScript type definitions
```

### 9. Adding a New Analyzer

1. Create `backend/app/analyzers/<name>/` with `__init__.py`, `analyzer.py`, `models.py`
2. Implement the analyzer class with an `analyze()` method
3. Define finding types in the models module
4. Register findings in `ScoringEngine.DEFAULT_WEIGHTS`
5. Add analyzer call in `AnalysisService.run_analysis()`
6. Add save logic for findings in `AnalysisService`
7. Write unit tests in `backend/app/tests/unit/`
8. Add integration test if applicable
9. Document new finding types in `docs/scoring-weights.md`

### 10. Adding a New Threat Intel Provider

1. Add provider class in `backend/app/services/threat_intel_service.py`
2. Implement the `check_indicator()` method
3. Add configuration variables in `Settings` class
4. Register API key in `.env.example`
5. Add provider to `get_configured_providers()`
6. Test with real API calls (integration test)

---

## Security

- Never commit API keys or secrets
- Use environment variables for all configuration
- Report vulnerabilities to `security@phishguard.dev`
- Run `pre-commit` hooks before every commit

---

## Need Help?

- Open a discussion on GitHub
- Check existing issues and PRs
- Review the architecture documentation in `docs/`

---

Thank you for contributing to making email security accessible to everyone!
