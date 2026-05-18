# Deployment Guide

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Docker Deployment (Recommended)](#docker-deployment-recommended)
3. [Manual Deployment](#manual-deployment)
4. [Production Configuration](#production-configuration)
5. [SSL/TLS Setup](#ssltls-setup)
6. [Database](#database)
7. [CI/CD Pipeline](#cicd-pipeline)
8. [Monitoring](#monitoring)
9. [Backup & Recovery](#backup--recovery)
10. [Troubleshooting](#troubleshooting)

---

## Prerequisites

### Hardware Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 2 cores | 4+ cores |
| RAM | 4 GB | 8+ GB |
| Disk | 20 GB | 50+ GB SSD |
| Network | 100 Mbps | 1 Gbps |

### Software Requirements

- **Docker** 24+ and **Docker Compose** v2.20+
- **Git** (for cloning repository)
- **Python** 3.11+ (for local management scripts)

---

## Docker Deployment (Recommended)

### 1. Clone the Repository

```bash
git clone https://github.com/your-org/phishguard-analyzer.git
cd phishguard-analyzer
```

### 2. Configure Environment

```bash
cp .env.example .env
```

Edit `.env` with production values:

```env
# --- Required ---
SECRET_KEY=<generate-a-64-char-random-string>

# --- Database (change passwords!) ---
POSTGRES_PASSWORD=<strong-random-password>

# --- Threat Intelligence API Keys (optional) ---
VIRUSTOTAL_API_KEY=<your-key>
ABUSEIPDB_API_KEY=<your-key>
PHISHTANK_API_KEY=<your-key>
ALIENVAULT_OTX_KEY=<your-key>
URLSCAN_API_KEY=<your-key>
#GOOGLE_SAFEBROWSING_KEY=<your-key>

# --- Production Settings ---
ENVIRONMENT=production
DEBUG=false
LOG_LEVEL=WARNING
```

### 3. Generate Secrets

```bash
# Generate a secure SECRET_KEY
python -c "import secrets; print(secrets.token_hex(32))"

# Generate a secure database password
python -c "import secrets; print(secrets.token_urlsafe(20))"
```

### 4. Deploy with Docker Compose

```bash
# Pull latest images and start services
docker compose up -d

# Check service status
docker compose ps

# View logs
docker compose logs -f

# Verify health
curl http://localhost:8000/health
```

### 5. Run Database Migrations

```bash
# If the backend container doesn't auto-migrate:
docker compose exec backend alembic upgrade head
```

### 6. Access the Platform

| Service | URL |
|---------|-----|
| Frontend | `http://localhost:3000` |
| API | `http://localhost:8000` |
| API Docs | `http://localhost:8000/docs` |

---

## Manual Deployment

### Backend

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install production dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with production values

# Run migrations
alembic upgrade head

# Start with Gunicorn + Uvicorn workers
gunicorn app.main:app \
  --worker-class uvicorn.workers.UvicornWorker \
  --workers 4 \
  --bind 0.0.0.0:8000 \
  --timeout 120 \
  --access-logfile - \
  --error-logfile -
```

### Frontend

```bash
cd frontend

# Install dependencies
npm ci --production

# Build
npm run build

# Start production server
npm run start
# Serves on http://localhost:3000
```

### Celery Worker

```bash
cd backend
celery -A app.core.celery_app worker \
  --loglevel=warning \
  --concurrency=4 \
  --max-tasks-per-child=100
```

---

## Production Configuration

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SECRET_KEY` | Yes | — | 64-char random string for JWT/session signing |
| `POSTGRES_PASSWORD` | Yes | — | Strong database password |
| `ENVIRONMENT` | Yes | `production` | Set to `production` |
| `DEBUG` | No | `false` | Must be `false` in production |
| `LOG_LEVEL` | No | `WARNING` | Log level: `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `CORS_ORIGINS_STR` | No | `http://localhost:3000` | Comma-separated allowed origins |
| `RATE_LIMIT_PER_MINUTE` | No | `60` | Max requests per minute per IP |
| `RATE_LIMIT_PER_HOUR` | No | `1000` | Max requests per hour per IP |
| `MAX_UPLOAD_SIZE` | No | `10485760` | Max upload size in bytes (10MB) |

### Security Checklist

- [ ] `SECRET_KEY` is a long, random string (not the default)
- [ ] `DEBUG=false`
- [ ] `ENVIRONMENT=production`
- [ ] Database password is strong and unique
- [ ] All threat intel API keys use production (not test) keys
- [ ] HTTPS is configured (see SSL/TLS section)
- [ ] Rate limiting is enabled
- [ ] Audit logging is enabled (`ENABLE_AUDIT_LOG=true`)
- [ ] Regular backup schedule is configured

---

## SSL/TLS Setup

### Option 1: Let's Encrypt with Nginx (Recommended)

The included Nginx configuration supports TLS. To set up with Let's Encrypt:

```bash
# Install certbot
sudo apt install certbot python3-certbot-nginx

# Obtain certificate
sudo certbot --nginx -d your-domain.com -d www.your-domain.com

# The Nginx config in infrastructure/nginx/sites/ will be updated
# Reload Nginx
docker compose exec nginx nginx -s reload
```

### Option 2: Self-Signed Certificate (Testing Only)

```bash
mkdir -p infrastructure/nginx/ssl
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout infrastructure/nginx/ssl/privkey.pem \
  -out infrastructure/nginx/ssl/fullchain.pem \
  -subj "/CN=your-domain.com"
```

### Option 3: External Reverse Proxy

If using a cloud load balancer (AWS ALB, Cloudflare, etc.):

1. Terminate TLS at the load balancer
2. Forward HTTP traffic to the Docker host on ports 80/443
3. Ensure the load balancer sets `X-Forwarded-Proto: https` header

---

## Database

### PostgreSQL

#### Connection Pool Configuration

Default SQLAlchemy pool settings work well for most deployments. For high-traffic environments:

```env
# Backend .env
DB_POOL_SIZE=20
DB_MAX_OVERFLOW=40
DB_POOL_TIMEOUT=30
```

#### Migration Management

```bash
# Create a new migration
alembic revision --autogenerate -m "description"

# Apply migrations
alembic upgrade head

# Rollback one step
alembic downgrade -1

# View migration history
alembic history
```

#### Backup

```bash
# Docker-based backup
docker compose exec postgres pg_dump -U phishguard phishguard > backup_$(date +%Y%m%d).sql

# Automated backup cron (add to crontab)
0 3 * * * cd /path/to/phishguard && docker compose exec -T postgres pg_dump -U phishguard phishguard > backups/$(date +\%Y\%m\%d).sql && gzip backups/$(date +\%Y\%m\%d).sql
```

#### Restore

```bash
cat backup.sql | docker compose exec -T postgres psql -U phishguard -d phishguard
```

---

## CI/CD Pipeline

### GitHub Actions

The project includes two workflows:

#### CI Workflow (`.github/workflows/ci.yml`)

Runs on every push to `main`/`develop` and PRs to `main`:

```yaml
jobs:
  backend-lint:     # ruff, mypy, black --check
  backend-tests:   # pytest with coverage (PostgreSQL + Redis services)
  frontend-lint:   # eslint, tsc --noEmit
  frontend-tests:  # vitest with coverage
  docker-build:    # docker compose build --parallel
```

#### Deploy Workflow (`.github/workflows/deploy.yml`)

Runs on tags matching `v*`:

```yaml
jobs:
  deploy:
    steps:
      - Build Docker images
      - Push to Docker Hub (or your registry)
      - SSH to production server
      - Pull new images and restart services
```

### Setting Up CI/CD

1. **Configure secrets in GitHub**:
   - `DOCKER_USERNAME` / `DOCKER_PASSWORD` — Docker Hub credentials
   - `SSH_HOST` / `SSH_USERNAME` / `SSH_KEY` — Production server access
   - `DEPLOY_PATH` — Path to compose file on server

2. **Production server preparation**:
   ```bash
   # Install Docker and Docker Compose
   # Clone the repository
   git clone https://github.com/your-org/phishguard-analyzer.git
   cd phishguard-analyzer
   cp .env.example .env
   # Edit .env with production values
   
   # Initial deployment
   docker compose up -d
   ```

3. **Tag a release to trigger deploy**:
   ```bash
   git tag v1.0.1
   git push origin v1.0.1
   ```

---

## Monitoring

### Health Check Endpoint

```bash
curl http://localhost:8000/health
# {"status":"healthy","version":"1.0.0","uptime_seconds":12345.67,"environment":"production"}
```

### Docker Health Checks

All services have built-in health checks:
- **PostgreSQL**: `pg_isready`
- **Redis**: `redis-cli ping`
- **Backend**: HTTP GET `/health`
- **Frontend**: TCP check on port 3000

### Logging

```bash
# View all logs
docker compose logs

# Follow specific service
docker compose logs -f backend

# View last 100 lines
docker compose logs --tail=100 frontend

# Search logs
docker compose logs backend | grep "ERROR"
```

### Resource Monitoring

```bash
# Container resource usage
docker stats

# Disk usage
docker system df

# PostgreSQL monitoring (requires psql)
docker compose exec postgres psql -U phishguard -c "SELECT * FROM pg_stat_activity;"
```

### Prometheus/Grafana (Optional)

You can add monitoring by extending `docker-compose.yml`:

```yaml
services:
  prometheus:
    image: prom/prometheus
    volumes:
      - ./infrastructure/prometheus:/etc/prometheus
    ports:
      - "9090:9090"

  grafana:
    image: grafana/grafana
    ports:
      - "3001:3000"
    depends_on:
      - prometheus
```

---

## Scaling

### Horizontal Scaling

```bash
# Scale API instances
docker compose up -d --scale backend=3

# Scale Celery workers
docker compose up -d --scale celery_worker=5
```

### Load Balancing

The included Nginx reverse proxy handles load balancing across multiple backend instances:

```nginx
upstream backend_cluster {
    server backend:8000;
    server backend:8001;
    server backend:8002;
}
```

### Database Connection Pooling

For high concurrency, increase the connection pool:

```env
DB_POOL_SIZE=40
DB_MAX_OVERFLOW=80
```

---

## Backup & Recovery

### What to Back Up

| Item | Method | Frequency |
|------|--------|-----------|
| PostgreSQL database | `pg_dump` | Daily |
| `.env` file | File copy | On change |
| Uploaded files (`UPLOAD_DIR`) | File copy | Weekly |
| Docker volumes | Volume backup | Weekly |

### Backup Script

```bash
#!/bin/bash
# backup.sh - Run daily via cron

BACKUP_DIR="/backups/phishguard"
DATE=$(date +%Y%m%d_%H%M%S)
mkdir -p $BACKUP_DIR

# Database backup
docker compose exec -T postgres pg_dump -U phishguard phishguard | gzip > $BACKUP_DIR/db_$DATE.sql.gz

# Environment backup
cp .env $BACKUP_DIR/env_$DATE.backup

# Clean old backups (keep 30 days)
find $BACKUP_DIR -name "*.sql.gz" -mtime +30 -delete
find $BACKUP_DIR -name "*.backup" -mtime +30 -delete

echo "Backup completed: $DATE"
```

### Recovery

```bash
# Restore database
gunzip -c backups/db_20260511_030000.sql.gz | docker compose exec -T postgres psql -U phishguard -d phishguard

# Restore environment
cp backups/env_20260511_030000.backup .env
```

---

## Troubleshooting

### Common Issues

#### Backend won't start

```bash
# Check logs
docker compose logs backend

# Verify database connection
docker compose exec backend python -c "from app.core.database import check_connection; import asyncio; asyncio.run(check_connection())"

# Verify Redis connection
docker compose exec backend python -c "import asyncio; from app.core.redis import get_redis; r = asyncio.run(get_redis()); print(r.ping())"
```

#### Database connection refused

```bash
# Check if PostgreSQL is running
docker compose ps postgres

# Check PostgreSQL logs
docker compose logs postgres

# Verify credentials
docker compose exec postgres psql -U phishguard -d phishguard -c "SELECT 1;"
```

#### File upload fails

```bash
# Check upload directory permissions
docker compose exec backend ls -la /tmp/uploads

# Check disk space
df -h

# Check upload size limit in .env
grep MAX_UPLOAD_SIZE .env
```

#### Celery tasks not processing

```bash
# Check Redis connection
docker compose exec redis redis-cli ping

# Check Celery worker logs
docker compose logs celery_worker

# Check Celery queue status
docker compose exec backend celery -A app.core.celery_app inspect active
```

### Performance Optimization

1. **Increase backend workers**: `--scale backend=3` in docker-compose
2. **Increase Celery concurrency**: `--concurrency=8`
3. **Tune PostgreSQL**: Increase `shared_buffers` and `work_mem` in postgres config
4. **Add Redis persistence**: Enable AOF in redis config
5. **Enable Nginx caching**: Add proxy_cache directives to nginx config

### Security Hardening

1. **Firewall**: Allow only ports 80, 443, and SSH
2. **Fail2ban**: Install to block brute-force attempts
3. **Docker security**: Use non-root users (already configured in Dockerfiles)
4. **Read-only filesystem**: Mount backend container filesystem as read-only where possible
5. **Network isolation**: Ensure services are on isolated Docker networks
6. **Regular updates**: Keep base images and dependencies updated

---

## Architecture Diagram (Production)

```
                         Internet
                            |
                       ┌────▼────┐
                       │  CDN /  │
                       │  WAF    │
                       └────┬────┘
                            |
                       ┌────▼────┐
                       │  Nginx  │
                       │  (TLS)  │
                       └────┬────┘
                            |
              ┌─────────────┼─────────────┐
              │             │             │
         ┌────▼────┐  ┌────▼────┐  ┌────▼────┐
         │ Backend │  │ Backend │  │ Backend │
         │  API    │  │  API    │  │  API    │
         └────┬────┘  └────┬────┘  └────┬────┘
              │             │             │
              └─────────────┼─────────────┘
                            │
              ┌─────────────┼─────────────┐
              │             │             │
         ┌────▼────┐  ┌────▼────┐  ┌────▼────┐
         │PostgreSQL│  │  Redis  │  │ Celery  │
         │  16      │  │   7     │  │ Workers │
         └─────────┘  └─────────┘  └─────────┘
              │             │             │
              └─────────────┼─────────────┘
                            │
                       ┌────▼────┐
                       │ Frontend│
                       │(Next.js)│
                       └─────────┘
```
