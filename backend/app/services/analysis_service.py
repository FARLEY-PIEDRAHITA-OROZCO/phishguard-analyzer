from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import aiohttp

from app.analyzers.attachment import AttachmentAnalyzer
from app.analyzers.dns import DNSValidator
from app.analyzers.header import HeaderAnalyzer
from app.analyzers.url import URLAnalyzer
from app.core.config import settings
from app.core.exceptions import AnalysisError
from app.core.logging import get_logger
from app.models.analysis import (
    Analysis,
    AnalyzedURL,
    DNSValidation as DNSValidationModel,
    EmailHeader,
    Finding,
    ThreatIntelResult,
)
from app.models.sender import KnownSender
from app.parsers.email_parser import EmailParser
from app.scoring import ScoringEngine
from app.security.validation import InputValidator
from app.services.sender_service import SenderService
from app.services.threat_intel_service import ThreatIntelService

logger = get_logger(__name__)

UPLOAD_DIR = Path(settings.UPLOAD_DIR)


def _ensure_upload_dir() -> Path:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    return UPLOAD_DIR


class AnalysisService:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.scoring_engine = ScoringEngine()

    async def create_analysis(
        self,
        source_type: str,
        content: str | bytes,
        filename: str | None = None,
    ) -> Analysis:
        analysis = Analysis(
            source_type=source_type,
            original_filename=filename,
            status="pending",
        )

        if isinstance(content, str):
            analysis.raw_content = content[:100000]
        elif isinstance(content, bytes):
            file_id = uuid.uuid4()
            ext = Path(filename or "upload.eml").suffix if filename else ".eml"
            file_name = f"{file_id}{ext}"
            upload_dir = _ensure_upload_dir()
            file_path = upload_dir / file_name
            file_path.write_bytes(content)
            analysis.file_path = str(file_path)
            analysis.raw_content = content.decode("utf-8", errors="replace")

        self.db.add(analysis)
        await self.db.commit()
        await self.db.refresh(analysis)

        return analysis

    async def run_analysis(self, analysis_id: uuid.UUID) -> Analysis:
        analysis = await self._get_analysis(analysis_id)
        if not analysis:
            raise AnalysisError(detail=f"Analysis {analysis_id} not found")

        start_time = time.monotonic()
        analysis.status = "processing"

        try:
            raw_content: str | bytes = analysis.raw_content or ""
            if analysis.file_path:
                file_path = Path(analysis.file_path)
                if file_path.exists():
                    raw_content = file_path.read_bytes()

            raw_content_str = raw_content if isinstance(raw_content, str) else raw_content.decode("utf-8", errors="replace")

            parsed_headers: dict[str, Any] = {}
            parsed_body: dict[str, Any] = {"plain": "", "html": "", "has_html": False}
            parsed: dict[str, Any] = {"headers": {}, "body": parsed_body, "attachments": [], "has_attachments": False}

            if analysis.source_type in ("eml", "txt"):
                parser = EmailParser(raw_content)
                parsed = parser.parse()
                parsed_headers = parsed.get("headers", {})
                parsed_body = parsed.get("body", {})

                urls_in_email = parser.extract_urls()
            else:
                parsed_headers = self._parse_raw_headers(raw_content_str)
                parsed = {
                    "headers": parsed_headers,
                    "body": parsed_body,
                    "attachments": [],
                    "has_attachments": False,
                }
                urls_in_email = []

                url_match_import = __import__("re", fromlist=["findall"])
                url_pattern = url_match_import.compile(
                    r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?:/[-\w$.+!*'(),;:@&=?/~#%]*)?",
                    url_match_import.IGNORECASE,
                )
                urls_in_email = url_pattern.findall(raw_content_str)

            header_analysis = self._analyze_headers(parsed_headers)
            await self._save_header_findings(analysis, parsed_headers, header_analysis)

            url_analysis = self._analyze_urls(urls_in_email)

            if url_analysis.analyzed_urls:
                await self._resolve_url_ips(url_analysis.analyzed_urls)

            await self._save_url_findings(analysis, url_analysis)

            if analysis.source_type in ("eml", "txt") and parsed.get("attachments"):
                attachment_analysis = self._analyze_attachments(parsed.get("attachments", []))
                await self._save_attachment_findings(analysis, attachment_analysis)
            else:
                attachment_analysis = None

            from_domain = self._extract_from_domain(parsed_headers)
            dns_analysis = await self._validate_dns(from_domain)
            await self._save_dns_findings(analysis, dns_analysis)

            sender_service = SenderService(self.db)
            sender_analyzer = await sender_service.analyze_sender(parsed, analysis.id)
            await self._save_sender_findings(analysis, sender_analyzer)

            threat_intel_findings = await self._run_threat_intel(
                analysis_id=analysis.id,
                from_domain=from_domain,
                sender_domain=sender_analyzer.result.sender_domain,
                urls=url_analysis.analyzed_urls,
            )
            await self._save_threat_intel_findings(analysis, threat_intel_findings)

            all_findings = []

            def _findings_with_category(findings, category: str):
                result = []
                for f in findings:
                    entry = f.to_dict() if hasattr(f, "to_dict") else dict(f)
                    entry["category"] = category
                    result.append(entry)
                return result

            all_findings.extend(_findings_with_category(header_analysis.findings, "header"))
            all_findings.extend(_findings_with_category(url_analysis.findings, "url"))
            all_findings.extend(_findings_with_category(dns_analysis.findings, "dns"))
            if attachment_analysis:
                all_findings.extend(attachment_analysis.get("findings", []))
            all_findings.extend(
                {"category": "sender", **(f.__dict__ if hasattr(f, "__dict__") else f)}
                for f in sender_analyzer.result.findings
                if hasattr(f, "__dict__") or isinstance(f, dict)
            )
            all_findings.extend(threat_intel_findings)

            score_result = self.scoring_engine.calculate_score(all_findings)

            await self._auto_learn_sender(sender_analyzer, score_result)

            analysis.risk_score = score_result["risk_score"]
            analysis.risk_level = score_result["risk_level"]
            analysis.confidence_score = score_result["confidence_score"]
            analysis.summary = score_result

            duration_ms = int((time.monotonic() - start_time) * 1000)
            analysis.analysis_duration_ms = duration_ms
            analysis.completed_at = __import__("datetime", fromlist=["datetime"]).datetime.now(
                __import__("datetime", fromlist=["timezone"]).timezone.utc
            )
            analysis.status = "completed"

            await self.db.commit()
            await self.db.refresh(analysis)

        except Exception as e:
            logger.error(f"Analysis failed: {e}", exc_info=True)
            analysis.status = "failed"
            analysis.error_message = str(e)
            await self.db.commit()
            raise AnalysisError(detail=f"Analysis failed: {str(e)}")

        return analysis

    async def _get_analysis(self, analysis_id: uuid.UUID) -> Analysis | None:
        result = await self.db.execute(
            select(Analysis).where(Analysis.id == analysis_id)
        )
        return result.scalar_one_or_none()

    def _parse_raw_headers(self, raw: str) -> dict[str, Any]:
        headers: dict[str, Any] = {}
        current_header = ""
        current_value = ""

        for line in raw.split("\n"):
            line = line.rstrip("\r")
            if not line:
                break
            if line[0] in (" ", "\t"):
                current_value += " " + line.strip()
            else:
                if current_header:
                    self._add_header(headers, current_header, current_value)
                if ":" in line:
                    current_header, current_value = line.split(":", 1)
                    current_header = current_header.strip().lower()
                    current_value = current_value.strip()
                else:
                    current_header = ""
                    current_value = ""

        if current_header:
            self._add_header(headers, current_header, current_value)

        return headers

    def _add_header(self, headers: dict[str, Any], name: str, value: str) -> None:
        if name == "received":
            if "_received_chain" not in headers:
                headers["_received_chain"] = []
            headers["_received_chain"].append({"raw": value, "from": "", "by": "", "date": ""})

            import re
            from_match = re.search(r"from\s+(\S+)", value, re.IGNORECASE)
            if from_match:
                headers["_received_chain"][-1]["from"] = from_match.group(1)
            by_match = re.search(r"by\s+(\S+)", value, re.IGNORECASE)
            if by_match:
                headers["_received_chain"][-1]["by"] = by_match.group(1)
            date_match = re.search(r"(?:;\s*)(.+?)$", value, re.IGNORECASE)
            if date_match:
                headers["_received_chain"][-1]["date"] = date_match.group(1).strip()

        elif name == "authentication-results":
            if "_auth_results" not in headers:
                headers["_auth_results"] = []

            auth_entry: dict[str, Any] = {"raw": value}
            auth_str = value

            import re
            spf_match = re.search(r"spf=(\S+)", auth_str, re.IGNORECASE)
            if spf_match:
                auth_entry["spf"] = {"result": spf_match.group(1)}

                mailfrom_match = re.search(r"smtp\.mailfrom=(\S+)", auth_str, re.IGNORECASE)
                if mailfrom_match:
                    auth_entry["spf"]["from"] = mailfrom_match.group(1)

            dkim_match = re.search(r"dkim=(\S+)", auth_str, re.IGNORECASE)
            if dkim_match:
                auth_entry["dkim"] = {"result": dkim_match.group(1)}
                dkim_domain_match = re.search(r"header\.d=(\S+)", auth_str, re.IGNORECASE)
                if dkim_domain_match:
                    auth_entry["dkim"]["domain"] = dkim_domain_match.group(1)

            dmarc_match = re.search(r"dmarc=(\S+)", auth_str, re.IGNORECASE)
            if dmarc_match:
                auth_entry["dmarc"] = {"result": dmarc_match.group(1)}
                dmarc_from_match = re.search(r"header\.from=(\S+)", auth_str, re.IGNORECASE)
                if dmarc_from_match:
                    auth_entry["dmarc"]["from"] = dmarc_from_match.group(1)

            headers["_auth_results"].append(auth_entry)

        if name in headers:
            if isinstance(headers[name], list):
                headers[name].append(value)
            else:
                headers[name] = [headers[name], value]
        else:
            headers[name] = value

    def _analyze_headers(self, headers: dict[str, Any]) -> Any:
        analyzer = HeaderAnalyzer(headers)
        return analyzer.analyze()

    def _analyze_urls(self, urls: list[str]) -> Any:
        if not urls:
            from app.analyzers.url import URLAnalysisResult
            return URLAnalysisResult()
        analyzer = URLAnalyzer(urls)
        return analyzer.analyze()

    async def _validate_dns(self, domain: str | None) -> Any:
        from app.analyzers.dns import DNSValidationResult

        if not domain:
            result = DNSValidationResult()
            return result

        validator = DNSValidator(domain)
        return await validator.validate_all()

    def _extract_from_domain(self, headers: dict[str, Any]) -> str | None:
        from_header = headers.get("from", "")
        if not from_header:
            return None

        if isinstance(from_header, list):
            from_header = from_header[0]

        import re
        email_match = re.search(r"<([^>]+)>", str(from_header))
        email = email_match.group(1) if email_match else str(from_header).strip()

        if "@" in email:
            return email.split("@")[1].lower()
        return None

    async def _save_header_findings(
        self, analysis: Analysis, headers: dict[str, Any], header_analysis: Any
    ) -> None:
        for header_name, header_value in headers.items():
            if header_name.startswith("_"):
                continue

            value_str = str(header_value) if not isinstance(header_value, list) else "; ".join(header_value)

            header_record = EmailHeader(
                analysis_id=analysis.id,
                header_name=header_name,
                header_value=value_str[:10000] if value_str else None,
            )

            matching_finding = next(
                (f for f in header_analysis.findings if hasattr(f, "finding_type")),
                None,
            )
            if matching_finding:
                header_record.is_suspicious = matching_finding.severity in (
                    "high", "critical"
                )
                header_record.anomalies = (
                    [matching_finding.finding_type]
                    if matching_finding.finding_type
                    else []
                )

            self.db.add(header_record)

        for finding in header_analysis.findings:
            finding_dict = finding.to_dict() if hasattr(finding, "to_dict") else {}
            db_finding = Finding(
                analysis_id=analysis.id,
                category="header",
                finding_type=finding_dict.get("finding_type", ""),
                severity=finding_dict.get("severity", "info"),
                title=finding_dict.get("title", ""),
                description=finding_dict.get("description"),
                detail=finding_dict.get("detail"),
                recommendation=finding_dict.get("recommendation"),
                score_impact=finding_dict.get("score_impact"),
                is_ioc=finding_dict.get("is_ioc", False),
            )
            self.db.add(db_finding)

        await self.db.flush()

    async def _save_url_findings(
        self, analysis: Analysis, url_analysis: Any
    ) -> None:
        for url_data in url_analysis.analyzed_urls:
            url_record = AnalyzedURL(
                analysis_id=analysis.id,
                original_url=url_data.get("original_url", ""),
                normalized_url=url_data.get("normalized_url"),
                domain=url_data.get("domain"),
                tld=url_data.get("tld"),
                registered_domain=url_data.get("registered_domain"),
                is_suspicious=url_data.get("is_suspicious", False),
                risk_score=url_data.get("risk_score"),
                risk_factors=url_data.get("risk_factors"),
                redirect_chain=url_data.get("redirect_chain"),
                resolved_ip=url_data.get("resolved_ip"),
                is_shortened=url_data.get("is_shortened", False),
                has_punycode=url_data.get("has_punycode", False),
                has_homoglyph=url_data.get("has_homoglyph", False),
                is_typosquatted=url_data.get("is_typosquatted", False),
                threat_type=url_data.get("threat_type"),
                isioc=url_data.get("is_suspicious", False),
            )
            self.db.add(url_record)

        for finding in url_analysis.findings:
            finding_dict = finding.to_dict() if hasattr(finding, "to_dict") else {}
            db_finding = Finding(
                analysis_id=analysis.id,
                category="url",
                finding_type=finding_dict.get("finding_type", ""),
                severity=finding_dict.get("severity", "info"),
                title=finding_dict.get("title", ""),
                description=finding_dict.get("description"),
                detail=finding_dict.get("detail"),
                recommendation=finding_dict.get("recommendation"),
                score_impact=finding_dict.get("score_impact"),
                is_ioc=finding_dict.get("is_ioc", False),
            )
            self.db.add(db_finding)

        await self.db.flush()

    async def _save_dns_findings(
        self, analysis: Analysis, dns_analysis: Any
    ) -> None:
        for record_type, result in dns_analysis.results.items():
            dns_record = DNSValidationModel(
                analysis_id=analysis.id,
                record_type=result.get("record_type", record_type.upper()),
                domain=dns_analysis.domain,
                status=result.get("status", "error"),
                raw_records=result.get("raw_records"),
                parsed_result=result.get("parsed_result"),
                is_valid=result.get("is_valid", False),
                warnings=result.get("warnings"),
                errors=result.get("errors"),
                response_time_ms=result.get("response_time_ms"),
            )
            self.db.add(dns_record)

        for finding in dns_analysis.findings:
            finding_dict = finding.to_dict() if hasattr(finding, "to_dict") else {}
            db_finding = Finding(
                analysis_id=analysis.id,
                category="dns",
                finding_type=finding_dict.get("finding_type", ""),
                severity=finding_dict.get("severity", "info"),
                title=finding_dict.get("title", ""),
                description=finding_dict.get("description"),
                detail=finding_dict.get("detail"),
                recommendation=finding_dict.get("recommendation"),
                score_impact=finding_dict.get("score_impact"),
                is_ioc=finding_dict.get("is_ioc", False),
            )
            self.db.add(db_finding)

        await self.db.flush()

    def _analyze_attachments(self, attachments: list[dict[str, Any]]) -> dict[str, Any]:
        analyzer = AttachmentAnalyzer(attachments)
        return analyzer.analyze()

    async def _save_attachment_findings(self, analysis: Analysis, attachment_analysis: dict[str, Any]) -> None:
        for finding in attachment_analysis.get("findings", []):
            db_finding = Finding(
                analysis_id=analysis.id,
                category="attachment",
                finding_type=finding.get("finding_type", ""),
                severity=finding.get("severity", "info"),
                title=finding.get("title", ""),
                description=finding.get("description"),
                detail=finding.get("detail"),
                recommendation=finding.get("recommendation"),
            )
            self.db.add(db_finding)
        await self.db.flush()

    async def _save_sender_findings(self, analysis: Analysis, sender_analyzer: Any) -> None:
        for finding in sender_analyzer.result.findings:
            if hasattr(finding, "finding_type"):
                db_finding = Finding(
                    analysis_id=analysis.id,
                    category="sender",
                    finding_type=finding.finding_type,
                    severity=finding.severity,
                    title=finding.title,
                    description=finding.description,
                    detail=finding.detail,
                    recommendation=finding.recommendation,
                    score_impact=finding.score_impact,
                )
                self.db.add(db_finding)
        await self.db.flush()

    async def _resolve_url_ips(self, analyzed_urls: list[dict[str, Any]]) -> None:
        import socket

        for url_data in analyzed_urls:
            domain = url_data.get("domain")
            if not domain:
                continue
            try:
                info = socket.getaddrinfo(domain, 80)
                if info:
                    ip = info[0][4][0]
                    url_data["resolved_ip"] = ip
            except Exception:
                pass

    async def _run_threat_intel(
        self,
        analysis_id: uuid.UUID | None = None,
        from_domain: str | None = None,
        sender_domain: str | None = None,
        urls: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        service = ThreatIntelService()
        configured = service.get_configured_providers()
        if not configured:
            return findings

        indicators: list[tuple[str, str]] = []

        domain_to_check = sender_domain or from_domain
        if domain_to_check:
            indicators.append((domain_to_check, "domain"))

        if urls:
            for url_data in urls:
                original_url = url_data.get("original_url", "")
                if original_url:
                    indicators.append((original_url, "url"))
                ip = url_data.get("resolved_ip")
                if ip:
                    indicators.append((ip, "ip"))

        for indicator, indicator_type in indicators:
            try:
                results = await service.check_indicator(indicator, indicator_type)
                for result in results:
                    if result.get("error") and not result.get("is_malicious"):
                        continue
                    ti_record = ThreatIntelResult(
                        analysis_id=analysis_id,
                        source=result.get("source", "unknown"),
                        indicator_type=indicator_type,
                        indicator=indicator,
                        is_malicious=result.get("is_malicious", False),
                        confidence=result.get("confidence"),
                        severity="high" if result.get("is_malicious") else "info",
                        raw_response=result.get("raw_response"),
                        normalized_data=result.get("normalized_data"),
                        error=result.get("error"),
                        response_time_ms=result.get("response_time_ms"),
                    )
                    self.db.add(ti_record)

                    if result.get("is_malicious"):
                        severity = "critical" if result.get("confidence", 0) > 0.7 else "high"
                        finding_type = {
                            "ip": "known_malicious_ip",
                            "domain": "known_malicious_domain",
                            "url": "known_malicious_url",
                        }.get(indicator_type, "known_malicious_indicator")
                        title = {
                            "ip": f"Known Malicious IP: {indicator}",
                            "domain": f"Known Malicious Domain: {indicator}",
                            "url": f"Known Malicious URL: {indicator}",
                        }.get(indicator_type, f"Known Malicious {indicator_type}: {indicator}")
                        findings.append({
                            "category": "threat_intel",
                            "finding_type": finding_type,
                            "severity": severity,
                            "title": title,
                            "description": f"Threat intelligence provider {result.get('source', 'unknown')} flagged {indicator}",
                            "detail": {
                                "indicator": indicator,
                                "indicator_type": indicator_type,
                                "source": result.get("source"),
                                "confidence": result.get("confidence"),
                            },
                            "score_impact": 40.0 if severity == "critical" else 30.0,
                        })
            except Exception as e:
                logger.warning(f"Threat intel check failed for {indicator}: {e}")

        await self.db.flush()
        return findings

    async def _save_threat_intel_findings(self, analysis: Analysis, findings: list[dict[str, Any]]) -> None:
        for finding in findings:
            db_finding = Finding(
                analysis_id=analysis.id,
                category="threat_intel",
                finding_type=finding.get("finding_type", ""),
                severity=finding.get("severity", "high"),
                title=finding.get("title", ""),
                description=finding.get("description"),
                detail=finding.get("detail"),
                score_impact=finding.get("score_impact"),
                is_ioc=True,
            )
            self.db.add(db_finding)
        await self.db.flush()

    async def _auto_learn_sender(self, sender_analyzer: Any, score_result: dict[str, Any]) -> None:
        if not sender_analyzer or not sender_analyzer.result.sender_email:
            return

        if sender_analyzer.result.is_known_sender or sender_analyzer.result.is_blocked:
            return

        risk_level = score_result.get("risk_level", "")
        if risk_level != "safe":
            return

        email = sender_analyzer.result.sender_email
        display_name = sender_analyzer.result.sender_name

        existing = await self.db.execute(
            select(KnownSender).where(KnownSender.email == email)
        )
        if existing.scalar_one_or_none():
            return

        history_count = sender_analyzer.sender_history_count
        if history_count >= 2:
            sender = KnownSender(
                email=email,
                display_name=display_name,
                domain=sender_analyzer.result.sender_domain or "",
                source="auto_learned",
                is_verified=False,
            )
            self.db.add(sender)
            logger.info(f"Auto-learned sender {email} as known contact (pending confirmation)")
