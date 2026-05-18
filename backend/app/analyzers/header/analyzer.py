from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from app.analyzers.header.models import HeaderAnalysisResult, HeaderFinding
from app.core.logging import get_logger

logger = get_logger(__name__)

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "work",
    "date", "men", "loan", "download", "review", "stream",
}

KNOWN_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "aol.com", "icloud.com", "protonmail.com", "mail.com",
    "zoho.com", "yandex.com", "gmx.com", "fastmail.com",
}


class HeaderAnalyzer:
    def __init__(self, headers: dict[str, Any]) -> None:
        self.headers = headers
        self.findings: list[HeaderFinding] = []
        self.result = HeaderAnalysisResult()

    def analyze(self) -> HeaderAnalysisResult:
        try:
            self._analyze_spf()
            self._analyze_dkim()
            self._analyze_dmarc()
            self._analyze_from_header()
            self._analyze_return_path()
            self._analyze_reply_to()
            self._analyze_received_chain()
            self._analyze_message_id()
            self._analyze_date_header()
            self._analyze_mime_headers()
            self._check_content_type_anomalies()
        except Exception as e:
            logger.error(f"Header analysis error: {e}", exc_info=True)
            self.findings.append(HeaderFinding(
                category="error",
                finding_type="analysis_error",
                severity="medium",
                title="Header analysis encountered an error",
                description=f"An error occurred during header analysis: {str(e)}",
            ))

        self.result.findings = self.findings
        self.result.issues_count = len(self.findings)
        self.result.critical_count = sum(
            1 for f in self.findings if f.severity == "critical"
        )
        self.result.high_count = sum(
            1 for f in self.findings if f.severity == "high"
        )
        self.result.medium_count = sum(
            1 for f in self.findings if f.severity == "medium"
        )
        self.result.low_count = sum(
            1 for f in self.findings if f.severity == "low"
        )
        self.result.info_count = sum(
            1 for f in self.findings if f.severity == "info"
        )
        return self.result

    def _add_finding(
        self,
        category: str,
        finding_type: str,
        severity: str,
        title: str,
        description: str | None = None,
        detail: dict[str, Any] | None = None,
        recommendation: str | None = None,
    ) -> None:
        finding = HeaderFinding(
            category=category,
            finding_type=finding_type,
            severity=severity,
            title=title,
            description=description,
            detail=detail,
            recommendation=recommendation,
        )
        self.findings.append(finding)

    def _analyze_spf(self) -> None:
        auth_results = self.headers.get("_auth_results", [])
        received_spf = self.headers.get("received-spf", "")

        spf_result = None
        spf_from = None

        for result in auth_results:
            spf = result.get("spf", {})
            if spf:
                spf_result = spf.get("result", "").lower()
                spf_from = spf.get("from", "")

        if not spf_result and received_spf:
            match = re.search(r"(\w+)\s+\(.*\)", str(received_spf))
            if match:
                spf_result = match.group(1).lower()

        if spf_result:
            if spf_result in ("fail", "softfail"):
                self._add_finding(
                    category="header",
                    finding_type="spf_fail",
                    severity="high",
                    title="SPF Authentication Failed",
                    description=f"SPF check failed for sender domain {spf_from or 'unknown'}",
                    detail={"spf_result": spf_result, "mailfrom": spf_from},
                    recommendation="Verify the sending domain's SPF record. This may indicate spoofing.",
                )
            elif spf_result == "neutral":
                self._add_finding(
                    category="header",
                    finding_type="spf_neutral",
                    severity="low",
                    title="SPF Authentication Neutral",
                    description=f"SPF result is neutral for {spf_from or 'unknown'}",
                    detail={"spf_result": spf_result, "mailfrom": spf_from},
                )
            elif spf_result == "pass":
                self._add_finding(
                    category="header",
                    finding_type="spf_pass",
                    severity="info",
                    title="SPF Authentication Passed",
                    description=f"SPF check passed for {spf_from or 'unknown'}",
                    detail={"spf_result": spf_result},
                )
            elif spf_result == "none":
                self._add_finding(
                    category="header",
                    finding_type="spf_none",
                    severity="medium",
                    title="No SPF Record Found",
                    description=f"No SPF record found for domain {spf_from or 'unknown'}",
                    detail={"spf_result": spf_result},
                    recommendation="The sending domain should publish an SPF record to prevent spoofing.",
                )
        else:
            self._add_finding(
                category="header",
                finding_type="spf_missing",
                severity="medium",
                title="SPF Check Not Available",
                description="No SPF authentication results found in email headers",
                recommendation="Ensure Authentication-Results header is present for SPF validation.",
            )

    def _analyze_dkim(self) -> None:
        auth_results = self.headers.get("_auth_results", [])
        dkim_signature = self.headers.get("dkim-signature")

        dkim_result = None
        dkim_domain = None

        for result in auth_results:
            dkim = result.get("dkim", {})
            if dkim:
                dkim_result = dkim.get("result", "").lower()
                dkim_domain = dkim.get("domain", "")

        if not dkim_result and dkim_signature:
            if isinstance(dkim_signature, list):
                dkim_signature = dkim_signature[0]
            match = re.search(r"d=([^;\s]+)", str(dkim_signature))
            if match:
                dkim_domain = match.group(1)

        if dkim_result:
            if dkim_result == "fail":
                self._add_finding(
                    category="header",
                    finding_type="dkim_fail",
                    severity="high",
                    title="DKIM Signature Verification Failed",
                    description=f"DKIM signature failed for domain {dkim_domain or 'unknown'}",
                    detail={"dkim_result": dkim_result, "domain": dkim_domain},
                    recommendation="The email content may have been tampered with. Do not trust this email.",
                )
            elif dkim_result == "pass":
                self._add_finding(
                    category="header",
                    finding_type="dkim_pass",
                    severity="info",
                    title="DKIM Signature Verified",
                    description=f"DKIM signature passed for {dkim_domain or 'unknown'}",
                    detail={"dkim_result": dkim_result},
                )
            else:
                self._add_finding(
                    category="header",
                    finding_type=f"dkim_{dkim_result}",
                    severity="low",
                    title=f"DKIM: {dkim_result.upper()}",
                    description=f"DKIM result is {dkim_result} for {dkim_domain or 'unknown'}",
                    detail={"dkim_result": dkim_result},
                )
        elif dkim_signature:
            self._add_finding(
                category="header",
                finding_type="dkim_no_result",
                severity="low",
                title="DKIM Signature Present but No Auth Result",
                description="DKIM signature header exists but no authentication result found",
                detail={"domain": dkim_domain},
            )
        else:
            self._add_finding(
                category="header",
                finding_type="dkim_missing",
                severity="info",
                title="No DKIM Signature",
                description="Email does not have a DKIM signature",
            )

    def _analyze_dmarc(self) -> None:
        auth_results = self.headers.get("_auth_results", [])

        dmarc_result = None
        dmarc_from = None

        for result in auth_results:
            dmarc = result.get("dmarc", {})
            if dmarc:
                dmarc_result = dmarc.get("result", "").lower()
                dmarc_from = dmarc.get("from", "")

        if dmarc_result:
            if dmarc_result == "fail":
                self._add_finding(
                    category="header",
                    finding_type="dmarc_fail",
                    severity="critical",
                    title="DMARC Policy Failed",
                    description=f"DMARC check failed for {dmarc_from or 'unknown'}",
                    detail={"dmarc_result": dmarc_result, "from": dmarc_from},
                    recommendation="DMARC failure indicates possible email spoofing or phishing.",
                )
            elif dmarc_result == "pass":
                self._add_finding(
                    category="header",
                    finding_type="dmarc_pass",
                    severity="info",
                    title="DMARC Policy Passed",
                    description=f"DMARC check passed for {dmarc_from or 'unknown'}",
                    detail={"dmarc_result": dmarc_result},
                )
            else:
                self._add_finding(
                    category="header",
                    finding_type=f"dmarc_{dmarc_result}",
                    severity="medium" if dmarc_result == "reject" else "low",
                    title=f"DMARC: {dmarc_result.upper()}",
                    description=f"DMARC result is {dmarc_result} for {dmarc_from or 'unknown'}",
                    detail={"dmarc_result": dmarc_result},
                )
        else:
            self._add_finding(
                category="header",
                finding_type="dmarc_missing",
                severity="medium",
                title="No DMARC Result",
                description="No DMARC authentication result found in email headers",
                recommendation="The sending domain may not have DMARC policy published, making it easier to spoof.",
            )

    def _analyze_from_header(self) -> None:
        from_header = self.headers.get("from", "")
        if not from_header:
            self._add_finding(
                category="header",
                finding_type="missing_from",
                severity="critical",
                title="Missing From Header",
                description="Email is missing the required From header",
                recommendation="This is a strong indicator of a malicious or malformed email.",
            )
            return

        if isinstance(from_header, list):
            from_header = from_header[0]

        from_str = str(from_header)

        email_match = re.search(r"<([^>]+)>", from_str)
        if email_match:
            from_email = email_match.group(1)
            from_display = from_str.split("<")[0].strip().strip('"')
        else:
            from_email = from_str.strip()
            from_display = ""

        if not re.match(r"[^@]+@[^@]+\.[^@]+", from_email):
            self._add_finding(
                category="header",
                finding_type="invalid_from_email",
                severity="high",
                title="Invalid From Email Address",
                description=f"The From address '{from_email}' appears invalid",
                detail={"from_header": from_str},
            )
            return

        from_domain = from_email.split("@")[1].lower() if "@" in from_email else ""

        if from_domain in SUSPICIOUS_TLDS or from_domain.split(".")[-1] in SUSPICIOUS_TLDS:
            self._add_finding(
                category="header",
                finding_type="suspicious_from_tld",
                severity="high",
                title="Suspicious TLD in From Address",
                description=f"From address uses suspicious TLD: {from_domain}",
                detail={"from_email": from_email, "domain": from_domain},
                recommendation="Suspicious TLDs are commonly used in phishing campaigns.",
            )

        spoof_match = re.search(
            r"<([^>]*)@(" + "|".join(re.escape(p) for p in KNOWN_EMAIL_PROVIDERS) + r")>",
            from_str, re.IGNORECASE,
        )
        if spoof_match:
            self._add_finding(
                category="header",
                finding_type="known_provider_spoof",
                severity="medium",
                title="Potential Spoofing of Known Provider",
                description=f"From address uses a known email provider domain: {spoof_match.group(2)}",
                detail={"from_header": from_str},
                recommendation="Verify this email actually came from the claimed provider.",
            )

        if from_display and from_display.lower() != from_email.split("@")[0].lower():
            name_domain_match = re.search(
                r"(\w+)@", from_email
            )
            if name_domain_match:
                local_part = name_domain_match.group(1).lower()
                if local_part not in from_display.lower():
                    self._add_finding(
                        category="header",
                        finding_type="display_name_mismatch",
                        severity="low",
                        title="Display Name Does Not Match Email",
                        description=f"Display name '{from_display}' does not clearly match the email address",
                        detail={"display_name": from_display, "email": from_email},
                    )

    def _analyze_return_path(self) -> None:
        return_path = self.headers.get("return-path", "")
        from_header = self.headers.get("from", "")

        if not return_path or return_path == "<>":
            self._add_finding(
                category="header",
                finding_type="empty_return_path",
                severity="medium",
                title="Empty Return-Path",
                description="Return-Path is empty or missing, which can indicate bounces or spam",
                recommendation="Legitimate emails typically have a valid Return-Path.",
            )
            return

        return_path_str = str(return_path).strip("<>")
        from_str = str(from_header) if from_header else ""

        from_email_match = re.search(r"<([^>]+)>", from_str)
        from_email = from_email_match.group(1) if from_email_match else from_str.strip()
        from_domain = from_email.split("@")[1] if "@" in from_email else ""
        return_domain = return_path_str.split("@")[1] if "@" in return_path_str else ""

        if from_domain and return_domain and from_domain != return_domain:
            self._add_finding(
                category="header",
                finding_type="return_path_mismatch",
                severity="high",
                title="Return-Path Domain Mismatch",
                description=f"Return-Path domain '{return_domain}' does not match From domain '{from_domain}'",
                detail={
                    "return_path": return_path_str,
                    "from_domain": from_domain,
                    "return_domain": return_domain,
                },
                recommendation="Domain mismatch between Return-Path and From may indicate spoofing or forwarding.",
            )

    def _analyze_reply_to(self) -> None:
        reply_to = self.headers.get("reply-to", "")
        from_header = self.headers.get("from", "")

        if not reply_to:
            return

        reply_to_str = str(reply_to)
        from_str = str(from_header) if from_header else ""

        reply_email_match = re.search(r"<([^>]+)>", reply_to_str)
        reply_email = reply_email_match.group(1) if reply_email_match else reply_to_str.strip()

        from_email_match = re.search(r"<([^>]+)>", from_str)
        from_email = from_email_match.group(1) if from_email_match else from_str.strip()

        if reply_email and from_email:
            reply_domain = reply_email.split("@")[1] if "@" in reply_email else ""
            from_domain = from_email.split("@")[1] if "@" in from_email else ""

            if reply_domain != from_domain:
                self._add_finding(
                    category="header",
                    finding_type="reply_to_domain_mismatch",
                    severity="high",
                    title="Reply-To Domain Mismatch",
                    description=f"Reply-To domain '{reply_domain}' differs from From domain '{from_domain}'",
                    detail={
                        "reply_to": reply_email,
                        "from_domain": from_domain,
                        "reply_domain": reply_domain,
                    },
                    recommendation="Different Reply-To domain is a common phishing technique to intercept replies.",
                )

    def _analyze_received_chain(self) -> None:
        received_chain = self.headers.get("_received_chain", [])

        if not received_chain:
            self._add_finding(
                category="header",
                finding_type="no_received_headers",
                severity="high",
                title="No Received Headers Found",
                description="Email has no Received headers, which is highly unusual",
                recommendation="Missing Received headers may indicate a crafted or malicious email.",
            )
            return

        seen_servers = []
        for i, hop in enumerate(received_chain):
            hop_from = hop.get("from", "")
            hop_by = hop.get("by", "")
            hop_ip = hop.get("ip", "")

            if hop_from:
                seen_servers.append(hop_from)

            if hop_ip:
                if re.match(r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)", hop_ip):
                    self._add_finding(
                        category="header",
                        finding_type="private_ip_relay",
                        severity="low" if i > 0 else "info",
                        title="Private IP in Received Chain",
                        description=f"Hop {i + 1} originates from private IP: {hop_ip}",
                        detail={"hop": i + 1, "ip": hop_ip, "server": hop_from},
                    )

        internal_consistency = len(set(seen_servers)) < len(seen_servers)
        if internal_consistency and len(seen_servers) > 2:
            self._add_finding(
                category="header",
                finding_type="received_chain_loop",
                severity="medium",
                title="Possible Loop in Received Chain",
                description="Same servers appear multiple times in the received chain",
                detail={"servers": seen_servers},
            )

        if len(received_chain) > 10:
            self._add_finding(
                category="header",
                finding_type="long_received_chain",
                severity="info",
                title="Long Received Chain",
                description=f"Email passed through {len(received_chain)} hops",
                detail={"hop_count": len(received_chain)},
            )

    def _analyze_message_id(self) -> None:
        msg_id = self.headers.get("message-id", "")
        from_header = self.headers.get("from", "")

        if not msg_id:
            self._add_finding(
                category="header",
                finding_type="missing_message_id",
                severity="medium",
                title="Missing Message-ID",
                description="Email is missing a Message-ID header",
                recommendation="Missing Message-ID is common in spam and phishing emails.",
            )
            return

        msg_id_str = str(msg_id).strip("<>")
        if "@" in msg_id_str:
            msg_domain = msg_id_str.split("@")[1]
            from_str = str(from_header) if from_header else ""
            from_match = re.search(r"<([^>]+)>", from_str)
            from_email = from_match.group(1) if from_match else from_str.strip()
            from_domain = from_email.split("@")[1] if "@" in from_email else ""

            if from_domain and msg_domain != from_domain:
                self._add_finding(
                    category="header",
                    finding_type="message_id_domain_mismatch",
                    severity="medium",
                    title="Message-ID Domain Mismatch",
                    description=f"Message-ID domain '{msg_domain}' does not match From domain '{from_domain}'",
                    detail={"message_id": msg_id_str, "msg_domain": msg_domain, "from_domain": from_domain},
                    recommendation="Domain mismatch in Message-ID can indicate forged headers.",
                )

    def _analyze_date_header(self) -> None:
        date_header = self.headers.get("date", "")
        if not date_header:
            self._add_finding(
                category="header",
                finding_type="missing_date",
                severity="medium",
                title="Missing Date Header",
                description="Email does not have a Date header",
            )
            return

        try:
            date_str = str(date_header) if isinstance(date_header, str) else str(date_header[0])
            parsed_date = parsedate_to_datetime(date_str)

            if parsed_date.tzinfo is None:
                parsed_date = parsed_date.replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)
            diff = abs((now - parsed_date).total_seconds())

            if diff > 86400 * 7:
                self._add_finding(
                    category="header",
                    finding_type="date_too_old",
                    severity="low",
                    title="Email Date is Very Old",
                    description=f"Email date is {diff / 86400:.1f} days in the past",
                    detail={"date": date_str, "days_ago": round(diff / 86400, 1)},
                )

            if parsed_date > now:
                self._add_finding(
                    category="header",
                    finding_type="date_in_future",
                    severity="medium",
                    title="Email Date is in the Future",
                    description=f"Email date is {diff / 86400:.1f} days in the future",
                    detail={"date": date_str, "days_ahead": round(diff / 86400, 1)},
                    recommendation="A future date may indicate a manipulated email header.",
                )

            received_chain = self.headers.get("_received_chain", [])
            if received_chain:
                last_received = received_chain[-1].get("date", "")
                if last_received:
                    try:
                        rec_date = parsedate_to_datetime(last_received)
                        if rec_date.tzinfo is None:
                            rec_date = rec_date.replace(tzinfo=timezone.utc)
                        date_diff = abs((parsed_date - rec_date).total_seconds())
                        if date_diff > 3600:
                            self._add_finding(
                                category="header",
                                finding_type="date_inconsistency",
                                severity="low",
                                title="Date Header Inconsistency with Received Chain",
                                description=f"Date header differs from last Received hop by {date_diff / 60:.0f} minutes",
                                detail={"date": date_str, "received_date": last_received, "diff_minutes": round(date_diff / 60)},
                            )
                    except Exception:
                        pass
        except Exception:
            self._add_finding(
                category="header",
                finding_type="unparseable_date",
                severity="low",
                title="Unparseable Date Header",
                description=f"Could not parse Date header: {date_header}",
            )

    def _analyze_mime_headers(self) -> None:
        content_type = self.headers.get("content-type", "")
        content_transfer_encoding = self.headers.get("content-transfer-encoding", "")

        if content_type and "multipart/mixed" in str(content_type).lower():
            self._add_finding(
                category="header",
                finding_type="multipart_mixed",
                severity="info",
                title="Email Contains Attachments (multipart/mixed)",
                description="Email uses multipart/mixed content type, may contain attachments",
                detail={"content_type": str(content_type)},
            )

    def _check_content_type_anomalies(self) -> None:
        content_type = str(self.headers.get("content-type", ""))
        if "text/html" in content_type.lower():
            self._add_finding(
                category="header",
                finding_type="html_content",
                severity="info",
                title="Email Contains HTML Content",
                description="Email body includes HTML formatting, common in phishing emails",
            )
