from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.exceptions import FileValidationError, SecurityError


class InputValidator:
    MAX_HEADER_SIZE = 1024 * 1024
    MAX_RAW_LENGTH = 5 * 1024 * 1024
    @staticmethod
    def validate_file_upload(filename: str, content: bytes) -> Path:
        extension = Path(filename).suffix.lower()
        if extension not in {".eml", ".txt"}:
            raise FileValidationError(
                detail=f"File extension '{extension}' is not allowed. Supported: .eml, .txt"
            )

        if len(content) == 0:
            raise FileValidationError(detail="Uploaded file is empty")

        if len(content) > settings.MAX_UPLOAD_SIZE:
            raise FileValidationError(
                detail=f"File too large. Maximum size: {settings.MAX_UPLOAD_SIZE // (1024*1024)}MB"
            )

        try:
            text_content = content.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            try:
                text_content = content.decode("latin-1", errors="strict")
            except UnicodeDecodeError:
                raise FileValidationError(detail="File encoding not supported. Use UTF-8 or Latin-1.")

        suspicious_patterns = [
            r"Content-Disposition:\s*attachment;\s*filename=.*\.(exe|bat|cmd|ps1|vbs|js|jar|scr)",
            r"Content-Type:\s*application/x-msdownload",
            r"Content-Type:\s*application/x-msdos-program",
        ]
        for pattern in suspicious_patterns:
            if re.search(pattern, text_content, re.IGNORECASE):
                raise SecurityError(detail="File contains potentially malicious attachment types")

        return Path(filename)

    @staticmethod
    def validate_raw_headers(headers: str) -> str:
        if not headers or not headers.strip():
            raise FileValidationError(detail="Raw headers cannot be empty")

        if len(headers) > InputValidator.MAX_RAW_LENGTH:
            raise FileValidationError(detail="Raw headers too large")

        sanitized = headers.strip()
        sanitized = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", sanitized)

        return sanitized

    @staticmethod
    def sanitize_filename(filename: str) -> str:
        sanitized = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", filename)
        sanitized = sanitized.strip(". ")
        if not sanitized:
            sanitized = "upload"
        return sanitized[:255]

    @staticmethod
    def validate_email(email: str) -> bool:
        pattern = re.compile(
            r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9]"
            r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9]"
            r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$"
        )
        return bool(pattern.match(email))

    @staticmethod
    def validate_domain(domain: str) -> bool:
        pattern = re.compile(
            r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
        )
        return bool(pattern.match(domain))

    @staticmethod
    def sanitize_html_output(content: str) -> str:
        import html
        return html.escape(content, quote=True)
