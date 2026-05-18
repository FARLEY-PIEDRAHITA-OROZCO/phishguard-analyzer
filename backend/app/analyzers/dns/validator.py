from __future__ import annotations

import asyncio
import time
from typing import Any

import dns.asyncresolver
import dns.resolver

from app.analyzers.dns.models import DNSValidationFinding, DNSValidationResult
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class DNSValidator:
    def __init__(self, domain: str, dkim_selector: str = "default") -> None:
        self.domain = domain
        self.dkim_selector = dkim_selector
        self.findings: list[DNSValidationFinding] = []
        self.resolver = dns.asyncresolver.Resolver()
        self.resolver.timeout = settings.DEFAULT_DNS_TIMEOUT
        self.resolver.lifetime = settings.DEFAULT_DNS_TIMEOUT

    async def validate_all(self) -> DNSValidationResult:
        results: dict[str, dict[str, Any]] = {}

        spf_result = await self._check_spf()
        dkim_result = await self._check_dkim()
        dmarc_result = await self._check_dmarc()
        mx_result = await self._check_mx()

        results["spf"] = spf_result
        results["dkim"] = dkim_result
        results["dmarc"] = dmarc_result
        results["mx"] = mx_result

        return DNSValidationResult(
            domain=self.domain,
            results=results,
            findings=self.findings,
        )

    async def _check_spf(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "record_type": "SPF",
            "domain": self.domain,
            "status": "error",
            "raw_records": [],
            "parsed_result": {},
            "is_valid": False,
            "warnings": [],
            "errors": [],
            "response_time_ms": None,
        }

        try:
            start = time.monotonic()
            answers = await self.resolver.resolve(self.domain, "TXT")
            elapsed = int((time.monotonic() - start) * 1000)
            result["response_time_ms"] = elapsed

            for rdata in answers:
                txt = rdata.to_text().strip('"')
                if txt.startswith("v=spf1"):
                    result["raw_records"].append(txt)
                    result["parsed_result"] = self._parse_spf(txt)
                    result["is_valid"] = True
                    result["status"] = "pass"

                    if "~all" in txt:
                        result["warnings"].append("SPF uses softfail (~all) policy")
                    elif "?all" in txt:
                        result["warnings"].append("SPF uses neutral (?all) policy")
                    elif "-all" not in txt:
                        result["warnings"].append("SPF does not use hard fail (-all) policy")

                    spf_parsed = self._parse_spf(txt)
                    result["parsed_result"] = spf_parsed

                    if spf_parsed.get("redirect"):
                        result["warnings"].append(
                            f"SPF redirects to: {spf_parsed['redirect']}"
                        )

            if not result["raw_records"]:
                result["status"] = "not_found"
                result["warnings"].append("No SPF record found for this domain")
                self._add_finding(
                    finding_type="spf_record_missing",
                    severity="medium",
                    title="No SPF Record Found",
                    description=f"Domain {self.domain} has no SPF record",
                    detail=self._finding_detail(result),
                    recommendation="Publish an SPF record to prevent email spoofing.",
                )

        except dns.resolver.NoAnswer:
            result["status"] = "not_found"
            result["errors"].append("No DNS answer for SPF query")
        except dns.resolver.NXDOMAIN:
            result["status"] = "not_found"
            result["errors"].append("Domain does not exist")
        except dns.exception.Timeout:
            result["status"] = "error"
            result["errors"].append("DNS query timed out")
        except Exception as e:
            result["status"] = "error"
            result["errors"].append(f"DNS query error: {str(e)}")

        return result

    async def _check_dkim(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "record_type": "DKIM",
            "domain": self.domain,
            "selector": self.dkim_selector,
            "status": "error",
            "raw_records": [],
            "parsed_result": {},
            "is_valid": False,
            "warnings": [],
            "errors": [],
            "response_time_ms": None,
        }

        dkim_domain = f"{self.dkim_selector}._domainkey.{self.domain}"

        try:
            start = time.monotonic()
            answers = await self.resolver.resolve(dkim_domain, "TXT")
            elapsed = int((time.monotonic() - start) * 1000)
            result["response_time_ms"] = elapsed

            for rdata in answers:
                txt = rdata.to_text().strip('"')
                if "v=DKIM1" in txt:
                    result["raw_records"].append(txt)
                    result["parsed_result"] = self._parse_dkim(txt)
                    result["is_valid"] = True
                    result["status"] = "pass"

                    if "p=" not in txt:
                        result["warnings"].append("DKIM record has no public key (p=)")
                        self._add_finding(
                            finding_type="dkim_no_public_key",
                            severity="high",
                            title="DKIM Record Missing Public Key",
                            description=f"DKIM record for {dkim_domain} has no public key",
                            detail=self._finding_detail(result),
                        )

            if not result["raw_records"]:
                result["status"] = "not_found"
                result["warnings"].append(f"No DKIM record found for selector '{self.dkim_selector}'")
                self._add_finding(
                    finding_type="dkim_record_missing",
                    severity="medium",
                    title="DKIM Record Not Found",
                    description=f"No DKIM record for selector '{self.dkim_selector}' on {self.domain}",
                    detail=self._finding_detail(result),
                    recommendation="Add a DKIM record to improve email authentication.",
                )

        except dns.resolver.NoAnswer:
            result["status"] = "not_found"
            result["errors"].append("No DNS answer for DKIM query")
        except dns.resolver.NXDOMAIN:
            result["status"] = "not_found"
            result["errors"].append("DKIM selector domain does not exist")
        except dns.exception.Timeout:
            result["status"] = "error"
            result["errors"].append("DNS query timed out")
        except Exception as e:
            result["status"] = "error"
            result["errors"].append(f"DNS query error: {str(e)}")

        return result

    async def _check_dmarc(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "record_type": "DMARC",
            "domain": self.domain,
            "status": "error",
            "raw_records": [],
            "parsed_result": {},
            "is_valid": False,
            "warnings": [],
            "errors": [],
            "response_time_ms": None,
        }

        dmarc_domain = f"_dmarc.{self.domain}"

        try:
            start = time.monotonic()
            answers = await self.resolver.resolve(dmarc_domain, "TXT")
            elapsed = int((time.monotonic() - start) * 1000)
            result["response_time_ms"] = elapsed

            for rdata in answers:
                txt = rdata.to_text().strip('"')
                if txt.startswith("v=DMARC1"):
                    result["raw_records"].append(txt)
                    parsed = self._parse_dmarc(txt)
                    result["parsed_result"] = parsed
                    result["is_valid"] = True
                    result["status"] = "pass"

                    policy = parsed.get("policy", "none")
                    if policy == "none":
                        result["warnings"].append(
                            "DMARC policy is 'none' - no enforcement"
                        )
                        self._add_finding(
                            finding_type="dmarc_policy_none",
                            severity="medium",
                            title="DMARC Policy Set to None",
                            description=f"Domain {self.domain} DMARC policy is 'none' (no enforcement)",
                            detail=self._finding_detail(result),
                            recommendation="Set DMARC policy to 'quarantine' or 'reject' for protection.",
                        )
                    elif policy == "quarantine":
                        result["warnings"].append("DMARC policy is 'quarantine'")
                    elif policy == "reject":
                        pass

                    pct = parsed.get("pct", "100")
                    if pct != "100":
                        result["warnings"].append(
                            f"DMARC only applies to {pct}% of emails"
                        )

            if not result["raw_records"]:
                result["status"] = "not_found"
                result["warnings"].append(f"No DMARC record found for domain")
                self._add_finding(
                    finding_type="dmarc_record_missing",
                    severity="medium",
                    title="DMARC Record Not Found",
                    description=f"No DMARC record found for {self.domain}",
                    detail=self._finding_detail(result),
                    recommendation="Publish a DMARC record to protect against email spoofing.",
                )

        except dns.resolver.NoAnswer:
            result["status"] = "not_found"
            result["errors"].append("No DNS answer for DMARC query")
        except dns.resolver.NXDOMAIN:
            result["status"] = "not_found"
            result["errors"].append("DMARC domain does not exist")
        except dns.exception.Timeout:
            result["status"] = "error"
            result["errors"].append("DNS query timed out")
        except Exception as e:
            result["status"] = "error"
            result["errors"].append(f"DNS query error: {str(e)}")

        return result

    async def _check_mx(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "record_type": "MX",
            "domain": self.domain,
            "status": "error",
            "raw_records": [],
            "parsed_result": {},
            "is_valid": False,
            "warnings": [],
            "errors": [],
            "response_time_ms": None,
        }

        try:
            start = time.monotonic()
            answers = await self.resolver.resolve(self.domain, "MX")
            elapsed = int((time.monotonic() - start) * 1000)
            result["response_time_ms"] = elapsed

            for rdata in answers:
                mx = rdata.to_text()
                result["raw_records"].append(mx)
                result["is_valid"] = True
                result["status"] = "pass"

            if result["raw_records"]:
                result["parsed_result"] = {
                    "mx_count": len(result["raw_records"]),
                    "servers": result["raw_records"],
                }
            else:
                result["warnings"].append("No MX records found")
                self._add_finding(
                    finding_type="mx_record_missing",
                    severity="medium",
                    title="No MX Records Found",
                    description=f"Domain {self.domain} has no mail exchange records",
                    detail=self._finding_detail(result),
                )

        except dns.resolver.NoAnswer:
            result["status"] = "not_found"
            result["errors"].append("No MX records found")
        except dns.resolver.NXDOMAIN:
            result["status"] = "not_found"
            result["errors"].append("Domain does not exist")
        except dns.exception.Timeout:
            result["status"] = "error"
            result["errors"].append("DNS query timed out")
        except Exception as e:
            result["status"] = "error"
            result["errors"].append(f"DNS query error: {str(e)}")

        return result

    def _parse_spf(self, txt: str) -> dict[str, Any]:
        parsed: dict[str, Any] = {
            "version": "spf1",
            "mechanisms": [],
            "redirect": None,
            "all": None,
        }
        parts = txt.split()
        for part in parts[1:]:
            if part.startswith("redirect="):
                parsed["redirect"] = part.split("=", 1)[1]
            elif part in ("-all", "~all", "?all", "+all"):
                parsed["all"] = part
            else:
                parsed["mechanisms"].append(part)
        return parsed

    def _parse_dkim(self, txt: str) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        for tag in txt.split(";"):
            tag = tag.strip()
            if "=" in tag:
                key, value = tag.split("=", 1)
                parsed[key.strip()] = value.strip()
        return parsed

    def _parse_dmarc(self, txt: str) -> dict[str, Any]:
        parsed: dict[str, Any] = {}
        for tag in txt.split(";"):
            tag = tag.strip()
            if "=" in tag:
                key, value = tag.split("=", 1)
                key = key.strip().lower()
                parsed[key] = value.strip()

        parsed_names = {
            "p": "policy",
            "sp": "subdomain_policy",
            "rua": "report_uri_aggregate",
            "ruf": "report_uri_forensic",
            "pct": "percentage",
            "rf": "report_format",
            "ri": "report_interval",
            "adkim": "alignment_dkim",
            "aspf": "alignment_spf",
            "fo": "failure_options",
        }
        for short, long_name in parsed_names.items():
            if short in parsed:
                parsed[long_name] = parsed.pop(short)

        return parsed

    def _finding_detail(self, result: dict[str, Any]) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "record_type": result.get("record_type"),
            "records": result.get("raw_records"),
        }

    def _add_finding(
        self,
        finding_type: str,
        severity: str,
        title: str,
        description: str | None = None,
        detail: dict[str, Any] | None = None,
        recommendation: str | None = None,
    ) -> None:
        self.findings.append(DNSValidationFinding(
            category="dns",
            finding_type=finding_type,
            severity=severity,
            title=title,
            description=description,
            detail=detail,
            recommendation=recommendation,
        ))
