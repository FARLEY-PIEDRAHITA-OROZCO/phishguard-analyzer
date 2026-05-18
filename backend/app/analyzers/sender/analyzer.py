from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.analyzers.sender.models import SenderAnalysisResult, SenderFinding
from app.core.logging import get_logger
from app.models.sender import BlockedSender, DomainReputation, KnownSender, SenderHistory

logger = get_logger(__name__)

KNOWN_GOOD_DOMAINS_CACHE: dict[str, set[str]] = {}


class SenderAnalyzer:
    def __init__(
        self,
        parsed_data: dict[str, Any],
        known_senders: list[KnownSender],
        blocked_senders: list[BlockedSender],
        domain_rep: DomainReputation | None,
        sender_history_count: int,
    ) -> None:
        self.parsed_data = parsed_data
        self.known_senders = known_senders
        self.blocked_senders = blocked_senders
        self.domain_rep = domain_rep
        self.sender_history_count = sender_history_count
        self.findings: list[SenderFinding] = []
        self.result = SenderAnalysisResult()

    def analyze(self) -> SenderAnalysisResult:
        try:
            self._extract_sender_info()
            self._check_known_senders()
            self._check_blocked_senders()
            self._check_first_contact()
            self._check_domain_reputation()
            self._check_impersonation()
            self._check_domain_typosquat()
        except Exception as e:
            logger.error(f"Sender analysis error: {e}", exc_info=True)

        self._calculate_risk()
        self.result.findings = self.findings
        return self.result

    def _extract_sender_info(self) -> None:
        headers = self.parsed_data.get("headers", {})
        from_header = headers.get("from", "")

        if isinstance(from_header, list):
            from_header = from_header[0]

        from_str = str(from_header) if from_header else ""
        email_match = re.search(r"<([^>]+)>", from_str)
        if email_match:
            self.result.sender_email = email_match.group(1).lower()
            self.result.sender_name = (
                from_str.split("<")[0].strip().strip('"') or None
            )
        else:
            self.result.sender_email = from_str.strip().lower() or None
            self.result.sender_name = None

        if self.result.sender_email and "@" in self.result.sender_email:
            self.result.sender_domain = self.result.sender_email.split("@")[1]

        reply_to = headers.get("reply-to", "")
        if reply_to:
            reply_str = str(reply_to)
            reply_match = re.search(r"<([^>]+)>", reply_str)
            self.result.reply_to = (
                reply_match.group(1) if reply_match else reply_str.strip()
            )

        return_path = headers.get("return-path", "")
        if return_path and return_path != "<>":
            rp_str = str(return_path).strip("<>")
            self.result.return_path = rp_str

    def _check_known_senders(self) -> None:
        if not self.result.sender_email:
            return

        for ks in self.known_senders:
            if ks.email.lower() == self.result.sender_email:
                self.result.is_known_sender = True
                impact = -5.0 if ks.is_verified else -2.0
                self.findings.append(SenderFinding(
                    finding_type="sender_in_contacts",
                    severity="info",
                    title="Sender is a Known Contact",
                    description=f"Sender {self.result.sender_email} is in your known contacts list",
                    detail={
                        "email": self.result.sender_email,
                        "verified": ks.is_verified,
                        "source": ks.source,
                    },
                    score_impact=impact,
                ))
                return

    def _check_blocked_senders(self) -> None:
        if not self.result.sender_email and not self.result.sender_domain:
            return

        for bs in self.blocked_senders:
            if not bs.is_active:
                continue
            if bs.expires_at and bs.expires_at < datetime.now(timezone.utc):
                continue

            matched = False
            match_detail: dict[str, Any] = {"pattern_type": bs.pattern_type}

            if bs.pattern_type == "exact" and self.result.sender_email:
                if bs.email and bs.email.lower() == self.result.sender_email:
                    matched = True
                    match_detail["matched"] = self.result.sender_email
            elif bs.pattern_type == "domain" and self.result.sender_domain:
                if bs.domain and bs.domain.lower() == self.result.sender_domain:
                    matched = True
                    match_detail["matched"] = self.result.sender_domain
            elif bs.pattern_type == "wildcard" and self.result.sender_email:
                if bs.email and bs.email.startswith("*@"):
                    block_domain = bs.email.split("@")[1]
                    sender_domain = self.result.sender_email.split("@")[1]
                    if sender_domain == block_domain:
                        matched = True
                        match_detail["matched"] = self.result.sender_email

            if matched:
                self.result.is_blocked = True
                self.findings.append(SenderFinding(
                    finding_type="sender_in_blocklist",
                    severity="critical",
                    title="Sender is in Blocklist",
                    description=f"Sender {self.result.sender_email} is blocked: {bs.reason or 'No reason provided'}",
                    detail=match_detail | {"reason": bs.reason, "source": bs.source},
                    recommendation="This sender has been flagged as malicious. Exercise extreme caution.",
                    score_impact=40.0,
                ))
                return

    def _check_first_contact(self) -> None:
        if self.result.is_known_sender:
            return

        if self.sender_history_count == 0 and self.result.sender_email:
            self.result.is_first_contact = True
            self.findings.append(SenderFinding(
                finding_type="sender_first_contact",
                severity="low",
                title="First Contact from This Sender",
                description=f"This is the first time receiving an email from {self.result.sender_email}",
                detail={"email": self.result.sender_email, "domain": self.result.sender_domain},
                recommendation="Verify the sender's identity through a separate communication channel.",
                score_impact=5.0,
            ))

    def _check_domain_reputation(self) -> None:
        if not self.result.sender_domain:
            return

        if self.domain_rep:
            self.result.domain_category = self.domain_rep.category
            self.result.domain_reputation_score = self.domain_rep.reputation_score

            if self.domain_rep.category == "malicious":
                self.findings.append(SenderFinding(
                    finding_type="sender_domain_malicious",
                    severity="critical",
                    title="Sender Domain Has Malicious Reputation",
                    description=f"Domain {self.result.sender_domain} has a malicious reputation score of {self.domain_rep.reputation_score}",
                    detail={
                        "domain": self.result.sender_domain,
                        "reputation_score": self.domain_rep.reputation_score,
                        "suspicious_emails": self.domain_rep.suspicious_count,
                        "malicious_emails": self.domain_rep.malicious_count,
                    },
                    recommendation="This domain has been consistently associated with malicious activity.",
                    score_impact=35.0,
                ))
            elif self.domain_rep.category == "suspicious":
                self.findings.append(SenderFinding(
                    finding_type="sender_domain_suspicious",
                    severity="high",
                    title="Sender Domain Has Suspicious Reputation",
                    description=f"Domain {self.result.sender_domain} has a suspicious reputation",
                    detail={
                        "domain": self.result.sender_domain,
                        "reputation_score": self.domain_rep.reputation_score,
                    },
                    score_impact=15.0,
                ))
        else:
            self.result.domain_category = "unknown"

    def _check_impersonation(self) -> None:
        if not self.result.sender_name or not self.result.sender_email:
            return

        for ks in self.known_senders:
            if not ks.display_name:
                continue
            known_name_lower = ks.display_name.lower()
            sender_name_lower = self.result.sender_name.lower()

            if sender_name_lower == known_name_lower and ks.email.lower() != self.result.sender_email:
                self.result.impersonation_risk = True
                self.findings.append(SenderFinding(
                    finding_type="sender_impersonation",
                    severity="critical",
                    title="Possible Sender Impersonation",
                    description=f"Display name '{self.result.sender_name}' matches known contact but email differs",
                    detail={
                        "display_name": self.result.sender_name,
                        "claimed_email": self.result.sender_email,
                        "known_email": ks.email,
                        "known_name": ks.display_name,
                    },
                    recommendation="This appears to be an impersonation attempt. Do not reply or click any links.",
                    score_impact=30.0,
                ))
                return

            similarity = self._name_similarity(sender_name_lower, known_name_lower)
            if similarity > 0.8 and ks.email.lower() != self.result.sender_email:
                self.result.impersonation_risk = True
                self.findings.append(SenderFinding(
                    finding_type="sender_impersonation",
                    severity="critical",
                    title="Possible Sender Impersonation",
                    description=f"Display name '{self.result.sender_name}' is very similar to known contact '{ks.display_name}'",
                    detail={
                        "display_name": self.result.sender_name,
                        "claimed_email": self.result.sender_email,
                        "known_email": ks.email,
                        "known_name": ks.display_name,
                        "similarity": round(similarity, 2),
                    },
                    recommendation="This appears to be an impersonation attempt.",
                    score_impact=30.0,
                ))
                return

    def _check_domain_typosquat(self) -> None:
        if not self.result.sender_domain:
            return

        known_domains = {ks.domain for ks in self.known_senders if ks.domain}

        if not known_domains:
            return

        sender_domain = self.result.sender_domain
        for known_domain in known_domains:
            if known_domain == sender_domain:
                continue

            distance = self._levenshtein_distance(sender_domain, known_domain)
            if distance <= 2 and len(known_domain) > 5:
                self.result.typosquat_risk = True
                self.findings.append(SenderFinding(
                    finding_type="sender_domain_typosquat",
                    severity="high",
                    title="Sender Domain May Be Typosquatting",
                    description=f"Domain '{sender_domain}' is very similar to known domain '{known_domain}'",
                    detail={
                        "sender_domain": sender_domain,
                        "similar_to": known_domain,
                        "edit_distance": distance,
                    },
                    recommendation="The sender's domain is attempting to impersonate a known legitimate domain.",
                    score_impact=25.0,
                ))
                return

            if self._is_domain_squatting(sender_domain, known_domain):
                self.result.typosquat_risk = True
                self.findings.append(SenderFinding(
                    finding_type="sender_domain_typosquat",
                    severity="high",
                    title="Sender Domain May Be Typosquatting",
                    description=f"Domain '{sender_domain}' appears to be squatting on '{known_domain}'",
                    detail={
                        "sender_domain": sender_domain,
                        "similar_to": known_domain,
                    },
                    recommendation="The sender's domain is attempting to impersonate a known legitimate domain.",
                    score_impact=25.0,
                ))
                return

    def _calculate_risk(self) -> None:
        if not self.findings:
            self.result.risk_score = 0.0
            self.result.risk_level = "safe"
            return

        total = 0.0
        max_confidence = 0.0
        confidence_sum = 0.0

        severity_scores = {
            "info": 0,
            "low": 3,
            "medium": 10,
            "high": 20,
            "critical": 40,
        }

        for finding in self.findings:
            impact = finding.score_impact or severity_scores.get(finding.severity, 0)
            conf = 0.5
            total += impact
            max_confidence = max(max_confidence, conf)
            confidence_sum += conf

        total = max(-20, min(100, total))
        self.result.risk_score = total

        if total <= 0:
            self.result.risk_level = "safe"
        elif total < 10:
            self.result.risk_level = "low"
        elif total < 25:
            self.result.risk_level = "medium"
        elif total < 50:
            self.result.risk_level = "high"
        else:
            self.result.risk_level = "critical"

    def _name_similarity(self, a: str, b: str) -> float:
        if not a or not b:
            return 0.0
        a_clean = re.sub(r"[^a-z0-9]", "", a.lower())
        b_clean = re.sub(r"[^a-z0-9]", "", b.lower())
        if not a_clean or not b_clean:
            return 0.0
        distance = self._levenshtein_distance(a_clean, b_clean)
        max_len = max(len(a_clean), len(b_clean))
        return 1.0 - (distance / max_len)

    def _levenshtein_distance(self, a: str, b: str) -> int:
        if len(a) < len(b):
            a, b = b, a
        if not b:
            return len(a)
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a):
            curr = [i + 1]
            for j, cb in enumerate(b):
                cost = 0 if ca == cb else 1
                curr.append(min(
                    curr[j] + 1,
                    prev[j + 1] + 1,
                    prev[j] + cost,
                ))
            prev = curr
        return prev[-1]

    def _is_domain_squatting(self, domain: str, known: str) -> bool:
        domain_lower = domain.lower()
        known_lower = known.lower()

        known_parts = known_lower.split(".")
        domain_parts = domain_lower.split(".")

        if len(domain_parts) >= 2 and len(known_parts) >= 2:
            known_main = known_parts[-2] if len(known_parts) >= 2 else known_parts[0]
            domain_main = domain_parts[-2] if len(domain_parts) >= 2 else domain_parts[0]

            if domain_main != known_main:
                return False

            known_tld = known_parts[-1] if len(known_parts) >= 2 else ""
            domain_tld = domain_parts[-1] if len(domain_parts) >= 2 else ""
            if domain_tld != known_tld:
                return True

        subdomain_diff = False
        if len(domain_parts) > len(known_parts):
            extra = domain_parts[:len(domain_parts) - len(known_parts)]
            if any("." not in p for p in extra):
                subdomain_diff = True

        if subdomain_diff and known_main in domain_lower:
            return True

        domain_no_tld = ".".join(domain_parts[:-1]) if len(domain_parts) > 1 else domain_lower
        known_no_tld = ".".join(known_parts[:-1]) if len(known_parts) > 1 else known_lower

        if known_no_tld in domain_no_tld and domain_no_tld != known_no_tld:
            return True

        return False
