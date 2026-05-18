from __future__ import annotations

import re
import urllib.parse
from typing import Any

from app.analyzers.url.models import URLAnalysisResult, URLFinding
from app.core.logging import get_logger

logger = get_logger(__name__)

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "tiny.cc", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "shorturl.at", "cli.gs", "url4.eu", "snipr.com",
    "snipurl.com", "short.to", "su.pr", "x.co", "bc.vc", "bud.url",
    "cutt.ly", "rebrand.ly", "rb.gy", "bl.ink", "short.cm",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "work",
    "date", "men", "loan", "download", "review", "stream",
    "xyz", "club", "online", "site", "live", "click",
}

HOMOGLYPH_MAP: dict[str, str] = {
    "а": "a", "е": "e", "е": "e", "і": "i", "о": "o", "р": "p",
    "с": "c", "у": "y", "х": "x", "а": "a", "Ь": "b",
    "ӏ": "l", "ӧ": "o", "ӓ": "a",
}

COMMON_BRANDS = {
    "google", "facebook", "microsoft", "apple", "amazon", "netflix",
    "paypal", "bank", "chase", "wellsfargo", "dropbox", "linkedin",
    "twitter", "instagram", "whatsapp", "spotify", "adobe", "github",
    "bitcoin", "blockchain", "coinbase", "metamask",
}


class URLAnalyzer:
    def __init__(self, urls: list[str]) -> None:
        self.urls = urls
        self.findings: list[URLFinding] = []
        self.analyzed_urls: list[dict[str, Any]] = []

    def analyze(self) -> URLAnalysisResult:
        try:
            for url in self.urls:
                result = self._analyze_single(url)
                self.analyzed_urls.append(result)
        except Exception as e:
            logger.error(f"URL analysis error: {e}", exc_info=True)

        return URLAnalysisResult(
            urls_analyzed=len(self.urls),
            suspicious_count=sum(
                1 for u in self.analyzed_urls if u.get("is_suspicious")
            ),
            analyzed_urls=self.analyzed_urls,
            findings=self.findings,
        )

    def _analyze_single(self, url: str) -> dict[str, Any]:
        result: dict[str, Any] = {
            "original_url": url,
            "normalized_url": None,
            "domain": None,
            "tld": None,
            "registered_domain": None,
            "is_suspicious": False,
            "risk_score": 0.0,
            "risk_factors": [],
            "is_shortened": False,
            "has_punycode": False,
            "has_homoglyph": False,
            "is_typosquatted": False,
            "threat_type": None,
        }

        try:
            parsed = urllib.parse.urlparse(url)
            if not parsed.scheme:
                url = "http://" + url
                parsed = urllib.parse.urlparse(url)

            result["normalized_url"] = parsed.geturl()
            domain = parsed.netloc.lower()

            if ":" in domain:
                domain = domain.split(":")[0]

            result["domain"] = domain

            if domain.startswith("xn--"):
                result["has_punycode"] = True
                result["is_suspicious"] = True
                result["risk_factors"].append("punycode")
                self._add_finding(
                    finding_type="punycode_url",
                    severity="high",
                    title="Punycode Detected in URL",
                    description=f"URL uses punycode encoding: {domain}",
                    detail={"url": url, "domain": domain},
                    recommendation="Punycode is used to obfuscate domain names in phishing attacks.",
                )

            homoglyph_detected = self._detect_homoglyphs(domain)
            if homoglyph_detected:
                result["has_homoglyph"] = True
                result["is_suspicious"] = True
                result["risk_factors"].append("homoglyph")
                result["threat_type"] = "homoglyph_attack"
                self._add_finding(
                    finding_type="homoglyph_detected",
                    severity="high",
                    title="Homoglyph Characters Detected",
                    description=f"URL domain contains visually similar characters: {domain}",
                    detail={"url": url, "domain": domain},
                    recommendation="Homoglyph attacks use lookalike characters to impersonate legitimate domains.",
                )

            typosquat = self._detect_typosquatting(domain)
            if typosquat:
                result["is_typosquatted"] = True
                result["is_suspicious"] = True
                result["risk_factors"].append("typosquatting")
                result["threat_type"] = "typosquatting"
                self._add_finding(
                    finding_type="typosquatting_detected",
                    severity="high",
                    title="Possible Typosquatting Domain",
                    description=f"Domain '{domain}' resembles known brands: {', '.join(typosquat[:3])}",
                    detail={"url": url, "domain": domain, "matched_brands": typosquat},
                    recommendation="Typosquatting domains mimic legitimate brands to trick users.",
                )

            is_short = self._is_shortened(url)
            if is_short:
                result["is_shortened"] = True
                result["risk_factors"].append("shortened_url")
                self._add_finding(
                    finding_type="shortened_url",
                    severity="low" if not result["is_suspicious"] else "medium",
                    title="URL Shortened",
                    description=f"URL uses a shortening service: {url}",
                    detail={"url": url},
                    recommendation="Shortened URLs can hide the final destination.",
                )

            tld = domain.split(".")[-1] if "." in domain else ""
            result["tld"] = tld
            if tld in SUSPICIOUS_TLDS:
                result["is_suspicious"] = True
                result["risk_factors"].append("suspicious_tld")
                self._add_finding(
                    finding_type="suspicious_tld",
                    severity="high",
                    title="Suspicious TLD Detected",
                    description=f"URL uses suspicious top-level domain: .{tld}",
                    detail={"url": url, "tld": tld},
                    recommendation="Free TLDs are commonly used in phishing campaigns.",
                )

            suspicious_patterns = self._check_suspicious_patterns(url, parsed)
            if suspicious_patterns:
                result["is_suspicious"] = True
                result["risk_factors"].extend(suspicious_patterns)

            result["risk_score"] = self._calculate_url_risk(result)

        except Exception as e:
            logger.warning(f"Could not analyze URL {url}: {e}")
            result["risk_factors"].append("parse_error")

        return result

    def _detect_homoglyphs(self, domain: str) -> bool:
        for homoglyph, _ in HOMOGLYPH_MAP.items():
            if homoglyph in domain:
                ascii_found = False
                for c in domain:
                    if ord(c) > 127:
                        ascii_found = True
                        break
                return ascii_found
        return False

    def _detect_typosquatting(self, domain: str) -> list[str]:
        parts = domain.split(".")
        domain_clean = parts[-2].lower() if len(parts) >= 2 else parts[0].lower()
        matched: list[str] = []

        if domain_clean in COMMON_BRANDS:
            return matched

        for brand in COMMON_BRANDS:
            if brand in domain_clean:
                if domain_clean != brand:
                    matched.append(brand)
                continue

            if self._levenshtein_distance(domain_clean, brand) <= 2:
                if len(domain_clean) > 3 and len(brand) > 3:
                    matched.append(brand)

        return matched

    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]

    def _is_shortened(self, url: str) -> bool:
        try:
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc.lower()
            if ":" in domain:
                domain = domain.split(":")[0]
            for shortener in KNOWN_SHORTENERS:
                if shortener in domain or domain.endswith("." + shortener):
                    return True
            return False
        except Exception:
            return False

    def _check_suspicious_patterns(self, url: str, parsed: Any) -> list[str]:
        patterns: list[str] = []

        if parsed.path and re.search(r"[\\u2013\\u2014\\u2015]", url):
            patterns.append("unicode_dash")

        at_count = url.count("@")
        if at_count > 0:
            patterns.append("contains_at_symbol")
            self._add_finding(
                finding_type="url_contains_at",
                severity="high",
                title="URL Contains @ Symbol",
                description=f"URL contains @ which can hide the real destination: {url}",
                detail={"url": url},
                recommendation="@ in URLs is used to hide the true domain from users.",
            )

        dash_count = domain_count = url.count("-")
        if dash_count > 3:
            patterns.append("excessive_hyphens")

        if parsed.path:
            path_parts = parsed.path.split("/")
            suspicious_extensions = {".exe", ".scr", ".docm", ".xlsm", ".pptm", ".js", ".vbs", ".ps1"}
            for part in path_parts:
                ext = (part.split(".")[-1]).lower() if "." in part else ""
                if f".{ext}" in suspicious_extensions:
                    patterns.append(f"suspicious_extension_{ext}")
                    self._add_finding(
                        finding_type="suspicious_file_extension",
                        severity="high",
                        title="Suspicious File Extension in URL",
                        description=f"URL points to a potentially malicious file: .{ext}",
                        detail={"url": url, "extension": ext},
                    )
                    break

        if parsed.query:
            if re.search(r"(?:%3D|=)(?:\s*)(?:%3A|:)(?:\s*)(?:%2F|\/)", url, re.IGNORECASE):
                patterns.append("encoded_redirect")

        if parsed.query:
            sensitive_params = {"password", "passwd", "secret", "token", "auth", "key", "api"}
            params = urllib.parse.parse_qs(parsed.query)
            for param in params:
                if param.lower() in sensitive_params:
                    patterns.append("sensitive_param_in_url")

        if len(url) > 500:
            patterns.append("excessively_long_url")

        if re.search(r"\d+\.\d+\.\d+\.\d+", parsed.netloc):
            domain_part = parsed.netloc.split(":")[0]
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain_part):
                patterns.append("ip_address_url")
                self._add_finding(
                    finding_type="ip_address_url",
                    severity="medium",
                    title="URL Uses IP Address Instead of Domain",
                    description=f"URL uses raw IP address: {domain_part}",
                    detail={"url": url, "ip": domain_part},
                    recommendation="Legitimate services typically use domain names, not raw IPs.",
                )

        return patterns

    def _calculate_url_risk(self, result: dict[str, Any]) -> float:
        risk_weights: dict[str, float] = {
            "punycode": 25.0,
            "homoglyph": 30.0,
            "typosquatting": 20.0,
            "shortened_url": 5.0,
            "suspicious_tld": 20.0,
            "contains_at_symbol": 25.0,
            "ip_address_url": 15.0,
            "suspicious_extension_exe": 35.0,
            "suspicious_extension_scr": 35.0,
            "encrypted_redirect": 15.0,
            "sensitive_param_in_url": 10.0,
            "excessively_long_url": 5.0,
            "excessive_hyphens": 5.0,
            "unicode_dash": 5.0,
        }

        total = 0.0
        for factor in result.get("risk_factors", []):
            total += risk_weights.get(factor, 5.0)

        return min(total, 100.0)

    def _add_finding(
        self,
        finding_type: str,
        severity: str,
        title: str,
        description: str | None = None,
        detail: dict[str, Any] | None = None,
        recommendation: str | None = None,
    ) -> None:
        self.findings.append(URLFinding(
            category="url",
            finding_type=finding_type,
            severity=severity,
            title=title,
            description=description,
            detail=detail,
            recommendation=recommendation,
        ))
