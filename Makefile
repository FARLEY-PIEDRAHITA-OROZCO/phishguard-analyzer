.PHONY: help install dev lint format test test-watch clean build up down migrate db-shell

help:
	@echo "PhishGuard Analyzer - Makefile"
	@echo ""
	@echo "Usage:"
	@echo "  make install          Install backend dependencies"
	@echo "  make dev              Run backend in development mode"
	@echo "  make lint             Run linters (ruff)"
	@echo "  make format           Format code (ruff format)"
	@echo "  make test             Run all tests"
	@echo "  make test-watch       Run tests in watch mode"
	@echo "  make clean            Clean cache and build artifacts"
	@echo "  make build            Build Docker images"
	@echo "  make up               Start all services with Docker Compose"
	@echo "  make down             Stop all services"
	@echo "  make migrate          Run database migrations"
	@echo "  make db-shell         Connect to PostgreSQL shell"

BACKEND_DIR = backend
FRONTEND_DIR = frontend
DOCKER_COMPOSE = docker compose

install:
	cd $(BACKEND_DIR) && pip install -r requirements.txt

dev:
	cd $(BACKEND_DIR) && uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

lint:
	cd $(BACKEND_DIR) && ruff check app/
	cd $(BACKEND_DIR) && ruff check tests/

format:
	cd $(BACKEND_DIR) && ruff format app/ tests/

test:
	cd $(BACKEND_DIR) && python -m pytest tests/ -v

test-watch:
	cd $(BACKEND_DIR) && python -m pytest tests/ -v --looponfail

clean:
	rm -rf $(BACKEND_DIR)/__pycache__
	rm -rf $(BACKEND_DIR)/**/__pycache__
	rm -rf $(BACKEND_DIR)/.pytest_cache
	rm -rf $(FRONTEND_DIR)/.next
	rm -rf $(FRONTEND_DIR)/node_modules

build:
	$(DOCKER_COMPOSE) build

up:
	$(DOCKER_COMPOSE) up -d

down:
	$(DOCKER_COMPOSE) down

migrate:
	cd $(BACKEND_DIR) && alembic upgrade head

db-shell:
	psql -h localhost -U phishguard -d phishguard
