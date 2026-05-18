from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.analyzers.sender import SenderAnalyzer
from app.models.sender import BlockedSender, DomainReputation, KnownSender


def _make_known_sender(
    email: str = "trusted@example.com",
    domain: str = "example.com",
    display_name: str | None = "Trusted Sender",
    is_verified: bool = True,
    source: str = "manual",
) -> KnownSender:
    return KnownSender(
        id=uuid4(),
        email=email,
        display_name=display_name,
        domain=domain,
        source=source,
        is_verified=is_verified,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


def _make_blocked_sender(
    email: str | None = "attacker@evil.com",
    domain: str | None = None,
    pattern_type: str = "exact",
    is_active: bool = True,
    reason: str | None = "Known malicious sender",
    source: str = "manual",
) -> BlockedSender:
    return BlockedSender(
        id=uuid4(),
        email=email,
        domain=domain,
        pattern_type=pattern_type,
        reason=reason,
        source=source,
        is_active=is_active,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


def _make_domain_reputation(
    domain: str = "malicious.com",
    category: str = "malicious",
    reputation_score: float = 20.0,
    suspicious_count: int = 5,
    malicious_count: int = 10,
) -> DomainReputation:
    return DomainReputation(
        id=uuid4(),
        domain=domain,
        category=category,
        reputation_score=reputation_score,
        suspicious_count=suspicious_count,
        malicious_count=malicious_count,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


class TestSenderAnalyzer:
    def test_empty_parsed_data(self):
        analyzer = SenderAnalyzer({}, [], [], None, 0)
        result = analyzer.analyze()
        assert result.risk_score == 0.0
        assert result.risk_level == "safe"
        assert result.findings == []

    def test_extract_sender_from_from_header(self):
        parsed = {"headers": {"from": "user@example.com"}}
        analyzer = SenderAnalyzer(parsed, [], [], None, 0)
        result = analyzer.analyze()
        assert result.sender_email == "user@example.com"
        assert result.sender_domain == "example.com"

    def test_extract_sender_with_display_name(self):
        parsed = {"headers": {"from": '"John" <john@example.com>'}}
        analyzer = SenderAnalyzer(parsed, [], [], None, 0)
        result = analyzer.analyze()
        assert result.sender_email == "john@example.com"
        assert result.sender_name == "John"

    def test_known_sender_detected(self):
        known = [_make_known_sender(email="trusted@example.com")]
        parsed = {"headers": {"from": "trusted@example.com"}}
        analyzer = SenderAnalyzer(parsed, known, [], None, 0)
        result = analyzer.analyze()
        assert result.is_known_sender is True
        assert any(f.finding_type == "sender_in_contacts" for f in result.findings)

    def test_known_sender_reduces_risk(self):
        known = [_make_known_sender(email="trusted@example.com")]
        parsed = {"headers": {"from": "trusted@example.com"}}
        analyzer = SenderAnalyzer(parsed, known, [], None, 0)
        result = analyzer.analyze()
        assert result.risk_level == "safe"

    def test_unknown_sender_is_first_contact(self):
        parsed = {"headers": {"from": "unknown@example.com"}}
        analyzer = SenderAnalyzer(parsed, [], [], None, 0)
        result = analyzer.analyze()
        assert result.is_first_contact is True
        assert any(f.finding_type == "sender_first_contact" for f in result.findings)

    def test_blocked_sender_exact_match(self):
        blocked = [_make_blocked_sender(email="attacker@evil.com")]
        parsed = {"headers": {"from": "attacker@evil.com"}}
        analyzer = SenderAnalyzer(parsed, [], blocked, None, 0)
        result = analyzer.analyze()
        assert result.is_blocked is True
        assert any(f.finding_type == "sender_in_blocklist" for f in result.findings)
        assert result.risk_score >= 40.0

    def test_blocked_sender_domain_match(self):
        blocked = [_make_blocked_sender(email=None, domain="evil.com", pattern_type="domain")]
        parsed = {"headers": {"from": "anyone@evil.com"}}
        analyzer = SenderAnalyzer(parsed, [], blocked, None, 0)
        result = analyzer.analyze()
        assert result.is_blocked is True
        assert result.risk_score >= 40.0

    def test_blocked_sender_wildcard_match(self):
        blocked = [_make_blocked_sender(email="*@evil.com", pattern_type="wildcard")]
        parsed = {"headers": {"from": "user@evil.com"}}
        analyzer = SenderAnalyzer(parsed, [], blocked, None, 0)
        result = analyzer.analyze()
        assert result.is_blocked is True

    def test_inactive_blocked_sender_not_matched(self):
        blocked = [_make_blocked_sender(email="attacker@evil.com", is_active=False)]
        parsed = {"headers": {"from": "attacker@evil.com"}}
        analyzer = SenderAnalyzer(parsed, [], blocked, None, 0)
        result = analyzer.analyze()
        assert result.is_blocked is False
        assert not any(f.finding_type == "sender_in_blocklist" for f in result.findings)

    def test_malicious_domain_reputation(self):
        rep = _make_domain_reputation(
            domain="malicious.com", category="malicious", reputation_score=15.0
        )
        parsed = {"headers": {"from": "user@malicious.com"}}
        analyzer = SenderAnalyzer(parsed, [], [], rep, 0)
        result = analyzer.analyze()
        assert any(f.finding_type == "sender_domain_malicious" for f in result.findings)

    def test_suspicious_domain_reputation(self):
        rep = _make_domain_reputation(
            domain="suspicious.com", category="suspicious", reputation_score=50.0
        )
        parsed = {"headers": {"from": "user@suspicious.com"}}
        analyzer = SenderAnalyzer(parsed, [], [], rep, 0)
        result = analyzer.analyze()
        assert any(f.finding_type == "sender_domain_suspicious" for f in result.findings)

    def test_impersonation_detected(self):
        known = [_make_known_sender(
            email="ceo@realcorp.com",
            domain="realcorp.com",
            display_name="John Smith",
        )]
        parsed = {"headers": {"from": '"John Smith" <ceo@fakecorp.com>'}}
        analyzer = SenderAnalyzer(parsed, known, [], None, 0)
        result = analyzer.analyze()
        assert result.impersonation_risk is True
        assert any(f.finding_type == "sender_impersonation" for f in result.findings)

    def test_domain_typosquat_detected(self):
        known = [_make_known_sender(
            email="contact@realcorp.com",
            domain="realcorp.com",
            display_name="Real Corp",
        )]
        parsed = {"headers": {"from": "user@realcorp.co"}}
        analyzer = SenderAnalyzer(parsed, known, [], None, 0)
        result = analyzer.analyze()
        assert result.typosquat_risk is True
        assert any(f.finding_type == "sender_domain_typosquat" for f in result.findings)

    def test_no_false_positive_known_sender(self):
        known = [_make_known_sender(
            email="friend@example.com",
            domain="example.com",
            display_name="Friend",
        )]
        parsed = {"headers": {"from": "friend@example.com"}}
        analyzer = SenderAnalyzer(parsed, known, [], None, 5)
        result = analyzer.analyze()
        assert result.is_known_sender is True
        assert result.is_first_contact is False
        assert result.is_blocked is False
        assert result.risk_level == "safe"

    def test_reply_to_extracted(self):
        parsed = {
            "headers": {
                "from": "user@example.com",
                "reply-to": "reply@other.com",
            }
        }
        analyzer = SenderAnalyzer(parsed, [], [], None, 0)
        result = analyzer.analyze()
        assert result.reply_to == "reply@other.com"
