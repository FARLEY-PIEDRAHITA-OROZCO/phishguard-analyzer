from __future__ import annotations

import os
from pathlib import Path

import pytest
from httpx import AsyncClient


SAMPLE_EML = """Return-Path: <sender@example.com>
Received: from mail.example.com (192.168.1.1) by mx.example.com (Postfix)
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector1;
From: "Sender" <sender@example.com>
To: recipient@example.com
Subject: Test Email
Date: Mon, 01 Jan 2024 12:00:00 +0000
Message-ID: <abc123@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"

This is a test email body."""

SAMPLE_TXT_EMAIL = """From: sender@example.com
To: recipient@example.com
Subject: Text file with headers
Date: Mon, 01 Jan 2024 12:00:00 +0000

This is an email saved as .txt."""

SAMPLE_MULTIPART_EML = """From: multipart@example.com
To: recipient@example.com
Subject: Multipart Test
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="boundary123"

--boundary123
Content-Type: text/plain; charset="UTF-8"

Plain text body
--boundary123
Content-Type: text/html; charset="UTF-8"

<html><body><b>HTML</b> body</body></html>
--boundary123--"""

SAMPLE_LATIN1_EML = "From: l1@example.com\r\nSubject: Latin-1 test\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nHasta luego \xf3".encode(
    "latin-1"
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent.parent
REAL_EML_PATH = PROJECT_ROOT / "Bono de dotaci\u00f3n - Abril 2026.eml"


@pytest.mark.asyncio
class TestAnalysisAPI:
    async def test_health_check(self, client: AsyncClient):
        response = await client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"

    async def test_root_endpoint(self, client: AsyncClient):
        response = await client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert "name" in data
        assert "version" in data

    async def test_analyze_headers_empty(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/headers",
            data={"raw_headers": ""},
        )
        assert response.status_code == 400

    async def test_analyze_headers_success(self, client: AsyncClient):
        headers_content = """Return-Path: <test@example.com>
Received: from mail.example.com (192.168.1.1)
From: "Test User" <test@example.com>
To: recipient@example.com
Subject: Test Email
Date: Mon, 01 Jan 2024 12:00:00 +0000
Message-ID: <abc123@example.com>
Authentication-Results: spf=pass; dkim=pass; dmarc=pass"""
        response = await client.post(
            "/api/v1/analyses/headers",
            data={"raw_headers": headers_content},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"] is not None
        assert data["data"]["id"] is not None

    async def test_analyze_text_empty(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/text",
            data={"text": ""},
        )
        assert response.status_code == 400

    async def test_analyze_text_success(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/text",
            data={"text": "This is some text with a url https://example.com"},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["status"] == "completed"

    async def test_get_analysis_not_found(self, client: AsyncClient):
        response = await client.get(
            "/api/v1/analyses/00000000-0000-0000-0000-000000000000"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is False

    async def test_list_analyses(self, client: AsyncClient):
        response = await client.get("/api/v1/analyses/")
        assert response.status_code == 200
        data = response.json()
        assert "data" in data
        assert "total" in data

    async def test_upload_eml_success(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("test.eml", SAMPLE_EML, "message/rfc822")},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["status"] == "completed"

    async def test_upload_eml_multipart(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("multi.eml", SAMPLE_MULTIPART_EML, "message/rfc822")},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["status"] == "completed"

    async def test_upload_txt_with_headers(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("email.txt", SAMPLE_TXT_EMAIL, "text/plain")},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["status"] == "completed"

    async def test_upload_txt_without_headers_returns_422(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("plain.txt", "This is plain text without email headers", "text/plain")},
        )
        assert response.status_code == 422
        data = response.json()
        assert data["success"] is False

    async def test_upload_eml_latin1_content(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("latin1.eml", SAMPLE_LATIN1_EML, "message/rfc822")},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["status"] == "completed"

    async def test_upload_eml_empty_file_rejected(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("empty.eml", b"", "message/rfc822")},
        )
        assert response.status_code == 400

    async def test_upload_rejects_invalid_extension(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("malware.exe", b"fakecontent", "application/octet-stream")},
        )
        assert response.status_code == 400

    async def test_upload_eml_real_file(self, client: AsyncClient):
        if not REAL_EML_PATH.exists():
            pytest.skip(f"Real .eml file not found at {REAL_EML_PATH}")
        content = REAL_EML_PATH.read_bytes()
        response = await client.post(
            "/api/v1/analyses/upload",
            files={
                "file": (
                    REAL_EML_PATH.name,
                    content,
                    "message/rfc822",
                )
            },
        )
        assert response.status_code == 201, response.text
        data = response.json()
        assert data["success"] is True
        assert data["data"]["status"] == "completed"

    async def test_get_analysis_detail_with_urls_and_headers(self, client: AsyncClient):
        upload_resp = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("test.eml", SAMPLE_EML, "message/rfc822")},
        )
        assert upload_resp.status_code == 201
        analysis_id = upload_resp.json()["data"]["id"]

        detail_resp = await client.get(f"/api/v1/analyses/{analysis_id}")
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["success"] is True
        assert detail["data"]["id"] == analysis_id
        assert "risk_score" in detail["data"]
        assert "risk_level" in detail["data"]
        assert "findings" in detail["data"]
        assert isinstance(detail["data"]["findings"], list)

    # --- Sender integration tests ---

    async def test_check_sender_reputation(self, client: AsyncClient):
        response = await client.get(
            "/api/v1/senders/reputation/test@example.com"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert data["data"]["email"] == "test@example.com"

    async def test_add_known_sender(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/senders/known",
            json={"email": "trusted@example.com", "display_name": "Trusted Sender"},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["email"] == "trusted@example.com"

    async def test_list_known_senders(self, client: AsyncClient):
        await client.post(
            "/api/v1/senders/known",
            json={"email": "friend@example.com"},
        )
        response = await client.get("/api/v1/senders/known")
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert len(data["data"]) >= 1

    async def test_confirm_known_sender(self, client: AsyncClient):
        create_resp = await client.post(
            "/api/v1/senders/known",
            json={"email": "confirm@example.com"},
        )
        sender_id = create_resp.json()["data"]["id"]
        response = await client.post(f"/api/v1/senders/known/{sender_id}/confirm")
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert data["data"]["is_verified"] is True

    async def test_delete_known_sender(self, client: AsyncClient):
        create_resp = await client.post(
            "/api/v1/senders/known",
            json={"email": "delete@example.com"},
        )
        sender_id = create_resp.json()["data"]["id"]
        response = await client.delete(f"/api/v1/senders/known/{sender_id}")
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True

    async def test_add_blocked_sender(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/senders/blocked",
            json={
                "email": "spammer@example.com",
                "pattern_type": "exact",
                "reason": "Known spammer",
            },
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["email"] == "spammer@example.com"

    async def test_list_blocked_senders(self, client: AsyncClient):
        await client.post(
            "/api/v1/senders/blocked",
            json={
                "email": "blocked@example.com",
                "pattern_type": "exact",
                "reason": "Testing",
            },
        )
        response = await client.get("/api/v1/senders/blocked")
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert len(data["data"]) >= 1

    async def test_deactivate_blocked_sender(self, client: AsyncClient):
        create_resp = await client.post(
            "/api/v1/senders/blocked",
            json={
                "email": "deactivate@example.com",
                "pattern_type": "exact",
                "reason": "Testing deactivation",
            },
        )
        sender_id = create_resp.json()["data"]["id"]
        response = await client.post(f"/api/v1/senders/blocked/{sender_id}/deactivate")
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True

    async def test_sender_reputation_reflects_known_sender(self, client: AsyncClient):
        await client.post(
            "/api/v1/senders/known",
            json={"email": "reputest@example.com", "display_name": "Reputation Test"},
        )
        response = await client.get(
            "/api/v1/senders/reputation/reputest@example.com"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert data["data"]["is_known_sender"] is True

    async def test_sender_reputation_reflects_blocked_sender(self, client: AsyncClient):
        await client.post(
            "/api/v1/senders/blocked",
            json={
                "email": "blocked-rep@example.com",
                "pattern_type": "exact",
                "reason": "Blocked reputation test",
            },
        )
        response = await client.get(
            "/api/v1/senders/reputation/blocked-rep@example.com"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert data["data"]["is_blocked"] is True

    # --- Findings integration tests ---

    async def test_finding_feedback_submit(self, client: AsyncClient):
        create_resp = await client.post(
            "/api/v1/analyses/upload",
            files={"file": ("test.eml", SAMPLE_EML, "message/rfc822")},
        )
        assert create_resp.status_code == 201
        analysis_id = create_resp.json()["data"]["id"]

        detail_resp = await client.get(f"/api/v1/analyses/{analysis_id}")
        assert detail_resp.status_code == 200
        findings = detail_resp.json()["data"].get("findings", [])
        if not findings:
            pytest.skip("No findings generated for test email")
        finding_id = findings[0]["id"]

        feedback_resp = await client.post(
            f"/api/v1/findings/{finding_id}/feedback",
            json={"is_positive": True},
        )
        assert feedback_resp.status_code == 200
        data = feedback_resp.json()
        assert data["success"] is True
        assert data["data"]["is_positive"] is True

    async def test_provider_reliability_stats(self, client: AsyncClient):
        response = await client.get("/api/v1/findings/feedback/provider-stats")
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert "providers" in data["data"]
