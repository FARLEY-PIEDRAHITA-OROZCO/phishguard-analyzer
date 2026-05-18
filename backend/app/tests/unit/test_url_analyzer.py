from __future__ import annotations

import pytest

from app.analyzers.url import URLAnalyzer


class TestURLAnalyzer:
    def test_empty_urls(self):
        analyzer = URLAnalyzer([])
        result = analyzer.analyze()
        assert result.urls_analyzed == 0
        assert result.suspicious_count == 0

    def test_legitimate_url(self):
        analyzer = URLAnalyzer(["https://www.google.com"])
        result = analyzer.analyze()
        assert result.urls_analyzed == 1
        assert result.suspicious_count == 0

    def test_punycode_detection(self):
        analyzer = URLAnalyzer(["https://xn--80ak6aa92e.com"])
        result = analyzer.analyze()
        assert result.suspicious_count > 0
        punycode_findings = [
            f for f in result.findings if f.finding_type == "punycode_url"
        ]
        assert len(punycode_findings) > 0

    def test_shortened_url(self):
        analyzer = URLAnalyzer(["https://bit.ly/3xyzABC"])
        result = analyzer.analyze()
        assert result.urls_analyzed == 1
        shortened = result.analyzed_urls[0].get("is_shortened")
        assert shortened is True

    def test_suspicious_tld(self):
        analyzer = URLAnalyzer(["https://malware.tk"])
        result = analyzer.analyze()
        suspicious = result.analyzed_urls[0].get("is_suspicious")
        assert suspicious is True

    def test_ip_address_url(self):
        analyzer = URLAnalyzer(["http://192.168.1.1/admin"])
        result = analyzer.analyze()
        assert result.urls_analyzed == 1

    def test_url_with_at_symbol(self):
        analyzer = URLAnalyzer(["https://real.com@evil.com"])
        result = analyzer.analyze()
        assert result.analyzed_urls[0].get("is_suspicious") is True

    def test_typosquatting(self):
        analyzer = URLAnalyzer(["https://www.gooogle.com"])
        result = analyzer.analyze()
        assert result.analyzed_urls[0].get("is_typosquatted") is True

    def test_mixed_urls(self):
        urls = [
            "https://www.google.com",
            "https://bit.ly/3short",
            "https://xn--80ak6aa92e.com",
            "https://secure-paypal-login.tk",
        ]
        analyzer = URLAnalyzer(urls)
        result = analyzer.analyze()
        assert result.urls_analyzed == 4
        assert result.suspicious_count > 0

    def test_multiple_findings_per_url(self):
        analyzer = URLAnalyzer(["https://xn--pypal-4ve.com@evil.tk"])
        result = analyzer.analyze()
        url_data = result.analyzed_urls[0]
        risk_factors = url_data.get("risk_factors", [])
        assert len(risk_factors) >= 2


class TestURLAnalyzerEdgeCases:
    def test_malformed_url(self):
        analyzer = URLAnalyzer(["not-a-url"])
        result = analyzer.analyze()
        assert result.urls_analyzed == 1

    def test_very_long_url(self):
        long_url = "https://example.com/" + "a" * 1000
        analyzer = URLAnalyzer([long_url])
        result = analyzer.analyze()
        assert result.urls_analyzed == 1
