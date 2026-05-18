from __future__ import annotations

from typing import Any


class PhishGuardError(Exception):
    status_code: int = 500
    detail: str = "Internal server error"
    error_code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        detail: str | None = None,
        error_code: str | None = None,
        status_code: int | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        self.detail = detail or self.detail
        self.error_code = error_code or self.error_code
        if status_code is not None:
            self.status_code = status_code
        self.context = context or {}

    def __str__(self) -> str:
        return f"[{self.error_code}] {self.detail}"


class AnalysisError(PhishGuardError):
    status_code = 422
    error_code = "ANALYSIS_ERROR"


class ParsingError(PhishGuardError):
    status_code = 422
    error_code = "PARSING_ERROR"


class ValidationError(PhishGuardError):
    status_code = 400
    error_code = "VALIDATION_ERROR"


class SecurityError(PhishGuardError):
    status_code = 403
    error_code = "SECURITY_ERROR"


class RateLimitError(PhishGuardError):
    status_code = 429
    error_code = "RATE_LIMIT_ERROR"


class NotFoundError(PhishGuardError):
    status_code = 404
    error_code = "NOT_FOUND"


class ThreatIntelError(PhishGuardError):
    status_code = 502
    error_code = "THREAT_INTEL_ERROR"


class FileValidationError(PhishGuardError):
    status_code = 400
    error_code = "FILE_VALIDATION_ERROR"


class DNSError(PhishGuardError):
    status_code = 502
    error_code = "DNS_ERROR"


class ConfigurationError(PhishGuardError):
    status_code = 500
    error_code = "CONFIGURATION_ERROR"
