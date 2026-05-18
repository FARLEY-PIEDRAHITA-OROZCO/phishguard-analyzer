from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Any, ClassVar

import aiohttp

from app.core.config import settings
from app.core.exceptions import ThreatIntelError
from app.core.logging import get_logger

logger = get_logger(__name__)


class BaseThreatIntelProvider(ABC):
    name: str = ""
    base_url: str = ""
    api_key_attr: str = ""
    requires_api_key: bool = True
    timeout: int = 30

    def __init__(self) -> None:
        key = getattr(settings, self.api_key_attr, None) if self.api_key_attr else None
        self.api_key = key if key else None

    @abstractmethod
    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        pass

    def normalize_result(self, is_malicious: bool, confidence: float, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "is_malicious": is_malicious,
            "confidence": confidence,
            "severity": "high" if is_malicious and confidence > 0.7 else "medium" if is_malicious else "info",
            "raw_response": raw,
            "normalized_data": self._extract_data(raw),
        }

    @abstractmethod
    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        pass


class VirusTotalProvider(BaseThreatIntelProvider):
    name = "virustotal"
    base_url = "https://www.virustotal.com/api/v3"
    api_key_attr = "VIRUSTOTAL_API_KEY"

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if not self.api_key:
            return {"error": "API key not configured"}

        if indicator_type == "url":
            try:
                submit_resp = await session.post(
                    f"{self.base_url}/urls",
                    headers={"x-apikey": self.api_key},
                    data={"url": indicator},
                )
                if submit_resp.status != 200:
                    return {"error": f"VirusTotal submit returned {submit_resp.status}"}
                submit_json = await submit_resp.json()
                analysis_id = (
                    submit_json.get("data", {}).get("id", "")
                    or submit_json.get("analysis_id", "")
                )
                if not analysis_id:
                    return self.normalize_result(False, 0.0, submit_json)

                for attempt in range(5):
                    await asyncio.sleep(2 ** attempt)
                    async with session.get(
                        f"{self.base_url}/analyses/{analysis_id}",
                        headers={"x-apikey": self.api_key},
                    ) as poll_resp:
                        if poll_resp.status != 200:
                            continue
                        poll_json = await poll_resp.json()
                        attributes = poll_json.get("data", {}).get("attributes", {})
                        status = attributes.get("status", "")
                        if status == "completed":
                            stats = attributes.get("stats", {})
                            malicious = stats.get("malicious", 0)
                            total = sum(stats.values()) or 1
                            is_malicious = malicious > 0
                            confidence = malicious / total
                            return self.normalize_result(is_malicious, confidence, poll_json)

                return self.normalize_result(False, 0.0, {"error": "VT analysis did not complete in time"})
            except Exception as e:
                return {"error": str(e)}

        endpoint = f"{self.base_url}/{indicator_type}s/{indicator}"
        try:
            async with session.get(endpoint, headers={"x-apikey": self.api_key}) as resp:
                if resp.status == 200:
                    json_resp = await resp.json()
                    stats = json_resp.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious = stats.get("malicious", 0)
                    total = stats.get("total", 1) or 1
                    is_malicious = malicious > 0
                    confidence = malicious / total
                    return self.normalize_result(is_malicious, confidence, json_resp)
                return {"error": f"VirusTotal returned {resp.status}"}
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        data = raw.get("data", {})
        attributes = data.get("attributes", {})
        if "stats" in attributes:
            return {"analysis_stats": attributes.get("stats"), "status": attributes.get("status")}
        return {
            "reputation": attributes.get("reputation"),
            "last_analysis_stats": attributes.get("last_analysis_stats"),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "categories": attributes.get("categories"),
        }


class AbuseIPDBProvider(BaseThreatIntelProvider):
    name = "abuseipdb"
    base_url = "https://api.abuseipdb.com/api/v2"
    api_key_attr = "ABUSEIPDB_API_KEY"

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if not self.api_key:
            return {"error": "API key not configured"}
        if indicator_type != "ip":
            return {"error": "AbuseIPDB only supports IP addresses"}

        params = {"ipAddress": indicator, "maxAgeInDays": "90"}
        headers = {"Key": self.api_key, "Accept": "application/json"}
        try:
            async with session.get(f"{self.base_url}/check", headers=headers, params=params) as resp:
                if resp.status == 200:
                    json_resp = await resp.json()
                    data = json_resp.get("data", {})
                    confidence = data.get("abuseConfidenceScore", 0) / 100.0
                    is_malicious = confidence > 0.5
                    return self.normalize_result(is_malicious, confidence, json_resp)
                return {"error": f"AbuseIPDB returned {resp.status}"}
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        data = raw.get("data", {})
        return {
            "ip_address": data.get("ipAddress"),
            "is_public": data.get("isPublic"),
            "is_whitelisted": data.get("isWhitelisted"),
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "country_code": data.get("countryCode"),
            "domain": data.get("domain"),
            "total_reports": data.get("totalReports"),
            "last_reported_at": data.get("lastReportedAt"),
        }


class AlienVaultOTXProvider(BaseThreatIntelProvider):
    name = "alienvault_otx"
    base_url = "https://otx.alienvault.com/api/v1"
    api_key_attr = "ALIENVAULT_OTX_KEY"

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if not self.api_key:
            return {"error": "API key not configured"}

        type_map = {"ip": "IPv4", "domain": "domain", "url": "url", "hash": "file"}
        otx_type = type_map.get(indicator_type, indicator_type)
        endpoint = f"{self.base_url}/indicators/{otx_type}/{indicator}/general"
        try:
            async with session.get(endpoint, headers={"X-OTX-API-KEY": self.api_key}) as resp:
                if resp.status == 200:
                    json_resp = await resp.json()
                    pulse_count = json_resp.get("pulse_info", {}).get("count", 0)
                    is_malicious = pulse_count > 0
                    confidence = min(pulse_count / 10, 1.0)
                    return self.normalize_result(is_malicious, confidence, json_resp)
                return {"error": f"AlienVault returned {resp.status}"}
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        pulse_info = raw.get("pulse_info", {})
        return {
            "pulse_count": pulse_info.get("count"),
            "pulses": [
                {
                    "name": p.get("name"),
                    "description": p.get("description"),
                    "threat_type": p.get("threat_type"),
                    "severity": p.get("severity"),
                }
                for p in (pulse_info.get("pulses") or [])
            ],
            "base_indicator": raw.get("base_indicator"),
            "sections": raw.get("sections"),
        }


class SpamhausDNSBLProvider(BaseThreatIntelProvider):
    name = "spamhaus"
    base_url = ""
    api_key_attr = ""
    requires_api_key = False

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if indicator_type != "ip" and indicator_type != "domain":
            return {"error": "Spamhaus only supports IP and domain lookups via DNSBL"}

        import socket as sock
        try:
            if indicator_type == "ip":
                reversed_ip = ".".join(reversed(indicator.split(".")))
                query = f"{reversed_ip}.zen.spamhaus.org"
            else:
                query = f"{indicator}.dbl.spamhaus.org"

            sock.getaddrinfo(query, 0)
            return self.normalize_result(True, 0.8, {"listed": True, "query": query})
        except sock.gaierror:
            return self.normalize_result(False, 0.0, {"listed": False})
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        return raw


class GoogleSafeBrowsingProvider(BaseThreatIntelProvider):
    name = "google_safebrowsing"
    base_url = "https://safebrowsing.googleapis.com/v4"
    api_key_attr = "GOOGLE_SAFEBROWSING_KEY"

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if not self.api_key:
            return {"error": "API key not configured"}

        if indicator_type not in ("url",):
            return {"error": "Google Safe Browsing only supports URL checks"}

        payload = {
            "client": {"clientId": "phishguard-analyzer", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": indicator}],
            },
        }
        try:
            async with session.post(
                f"{self.base_url}/threatMatches:find?key={self.api_key}",
                json=payload,
            ) as resp:
                if resp.status == 200:
                    json_resp = await resp.json()
                    matches = json_resp.get("matches", [])
                    is_malicious = len(matches) > 0
                    confidence = min(len(matches) * 0.3, 0.95)
                    return self.normalize_result(is_malicious, confidence, json_resp)
                return {"error": f"Google Safe Browsing returned {resp.status}"}
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        matches = raw.get("matches", [])
        return {
            "match_count": len(matches),
            "threat_types": list({m.get("threatType") for m in matches}),
        }


class PhishtankProvider(BaseThreatIntelProvider):
    name = "phishtank"
    base_url = "https://checkurl.phishtank.com/checkurl/"
    api_key_attr = ""
    requires_api_key = False

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if indicator_type != "url":
            return {"error": "Phishtank only supports URL checks"}

        try:
            async with session.post(
                self.base_url,
                data={"url": indicator, "format": "json"},
                headers={"User-Agent": "PhishGuardAnalyzer/1.0"},
            ) as resp:
                if resp.status == 200:
                    json_resp = await resp.json()
                    results = json_resp.get("results", {})
                    in_database = results.get("in_database", False)
                    is_malicious = in_database and results.get("verified", False)
                    confidence = 0.9 if is_malicious else 0.0
                    return self.normalize_result(is_malicious, confidence, json_resp)
                return {"error": f"Phishtank returned {resp.status}"}
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        results = raw.get("results", {})
        return {
            "in_database": results.get("in_database"),
            "verified": results.get("verified"),
            "phish_id": results.get("phish_id"),
            "phish_detail_url": results.get("phish_detail_url"),
            "valid": results.get("valid"),
        }


class URLScanProvider(BaseThreatIntelProvider):
    name = "urlscan"
    base_url = "https://urlscan.io/api/v1"
    api_key_attr = "URLSCAN_API_KEY"

    async def check(self, session: aiohttp.ClientSession, indicator: str, indicator_type: str) -> dict[str, Any]:
        if not self.api_key:
            return {"error": "API key not configured"}
        if indicator_type != "url":
            return {"error": "URLScan only supports URL checks"}

        try:
            scan_resp = await session.post(
                f"{self.base_url}/scan/",
                headers={"API-Key": self.api_key, "Content-Type": "application/json"},
                json={"url": indicator, "public": "on"},
            )
            if scan_resp.status != 200:
                return {"error": f"URLScan submit returned {scan_resp.status}"}
            scan_json = await scan_resp.json()
            scan_uuid = scan_json.get("uuid", "")
            if not scan_uuid:
                return self.normalize_result(False, 0.0, scan_json)

            for attempt in range(10):
                await asyncio.sleep(3 * (attempt + 1))
                async with session.get(
                    f"{self.base_url}/result/{scan_uuid}",
                    headers={"API-Key": self.api_key},
                ) as result_resp:
                    if result_resp.status == 200:
                        result_json = await result_resp.json()
                        verdicts = result_json.get("verdicts", {})
                        overall = verdicts.get("overall", {})
                        is_malicious = overall.get("malicious", False)
                        score = verdicts.get("score", 0)
                        confidence = min(score / 100, 0.95) if score else (0.9 if is_malicious else 0.0)
                        return self.normalize_result(is_malicious, confidence, result_json)
                    if result_resp.status != 404:
                        break

            return self.normalize_result(False, 0.0, {"error": "URLScan result did not complete in time"})
        except Exception as e:
            return {"error": str(e)}

    def _extract_data(self, raw: dict[str, Any]) -> dict[str, Any]:
        verdicts = raw.get("verdicts", {})
        page = raw.get("page", {})
        return {
            "url": page.get("url"),
            "domain": page.get("domain"),
            "ip": page.get("ip"),
            "country": page.get("country"),
            "asn": page.get("asn"),
            "overall_score": raw.get("score"),
            "malicious": verdicts.get("overall", {}).get("malicious"),
            "categories": [
                {"name": c.get("name"), "severity": c.get("severity")}
                for c in (verdicts.get("overall", {}).get("categories") or [])
            ],
            "brands": verdicts.get("overall", {}).get("brands"),
        }


class ThreatIntelService:
    def __init__(self) -> None:
        self.providers: dict[str, BaseThreatIntelProvider] = {}
        self._register_providers()

    def _register_providers(self) -> None:
        providers = [
            VirusTotalProvider,
            AbuseIPDBProvider,
            AlienVaultOTXProvider,
            SpamhausDNSBLProvider,
            PhishtankProvider,
            GoogleSafeBrowsingProvider,
            URLScanProvider,
        ]
        for provider_cls in providers:
            instance = provider_cls()
            self.providers[instance.name] = instance

    async def check_indicator(
        self, indicator: str, indicator_type: str
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        timeout = aiohttp.ClientTimeout(total=settings.THREAT_INTEL_TIMEOUT)

        async with aiohttp.ClientSession(timeout=timeout) as session:
            tasks = []
            for name, provider in self.providers.items():
                if provider.requires_api_key and not provider.api_key:
                    continue
                tasks.append(self._check_with_provider(provider, session, indicator, indicator_type))

            if tasks:
                completed = await asyncio.gather(*tasks, return_exceptions=True)
                for result in completed:
                    if isinstance(result, Exception):
                        logger.warning(f"Threat intel check failed: {result}")
                    else:
                        results.append(result)

        return results

    async def _check_with_provider(
        self, provider: BaseThreatIntelProvider, session: aiohttp.ClientSession,
        indicator: str, indicator_type: str
    ) -> dict[str, Any]:
        try:
            start = time.monotonic()
            result = await provider.check(session, indicator, indicator_type)
            elapsed = int((time.monotonic() - start) * 1000)
            result["source"] = provider.name
            result["response_time_ms"] = elapsed
            return result
        except Exception as e:
            logger.error(f"Provider {provider.name} failed: {e}")
            return {
                "source": provider.name,
                "error": str(e),
                "is_malicious": False,
                "confidence": 0.0,
            }

    def is_provider_configured(self, provider_name: str) -> bool:
        provider = self.providers.get(provider_name)
        if provider is None:
            return False
        return not provider.requires_api_key or provider.api_key is not None

    def get_configured_providers(self) -> list[str]:
        return [name for name, p in self.providers.items() if not p.requires_api_key or p.api_key]
