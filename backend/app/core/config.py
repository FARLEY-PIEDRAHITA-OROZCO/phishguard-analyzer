from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "PhishGuard Analyzer"
    VERSION: str = "1.0.0"
    DEBUG: bool = False
    ENVIRONMENT: str = Field(default="production")

    API_V1_PREFIX: str = "/api/v1"
    API_KEY: str | None = None

    HOST: str = "0.0.0.0"
    PORT: int = 8000

    CORS_ORIGINS_STR: str = "http://localhost:3000"

    POSTGRES_SERVER: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "phishguard"
    POSTGRES_PASSWORD: str = "phishguard"
    POSTGRES_DB: str = "phishguard"

    REDIS_URL: str = "redis://localhost:6379"

    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"

    SECRET_KEY: str
    ENCRYPTION_KEY: str | None = None

    MAX_UPLOAD_SIZE: int = 10 * 1024 * 1024

    RATE_LIMIT_PER_MINUTE: int = 60
    RATE_LIMIT_PER_HOUR: int = 1000

    THREAT_INTEL_TIMEOUT: int = 30
    THREAT_INTEL_RETRIES: int = 3

    VIRUSTOTAL_API_KEY: str | None = None
    ABUSEIPDB_API_KEY: str | None = None
    PHISHTANK_API_KEY: str | None = None
    ALIENVAULT_OTX_KEY: str | None = None
    URLSCAN_API_KEY: str | None = None
    GOOGLE_SAFEBROWSING_KEY: str | None = None

    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    ENABLE_AUDIT_LOG: bool = True
    ENABLE_METRICS: bool = True
    ENABLE_HEALTH_CHECK: bool = True

    ANALYSIS_TIMEOUT: int = 300
    MAX_CONCURRENT_ANALYSES: int = 10

    DEFAULT_DNS_TIMEOUT: float = 5.0
    DEFAULT_HTTP_TIMEOUT: float = 10.0

    DATA_DIR: str = "/data"
    UPLOAD_DIR: str = "/tmp/uploads"
    REPORT_DIR: str = "/data/reports"

    @property
    def CORS_ORIGINS(self) -> list[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS_STR.split(",")]

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    @property
    def database_url_sync(self) -> str:
        return (
            f"postgresql://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

settings = Settings()
