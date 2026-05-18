from __future__ import annotations

import email
import re
from email.header import decode_header
from email.policy import default
from typing import Any

from app.core.exceptions import ParsingError 


class EmailParser:
    def __init__(self, raw_content: str | bytes) -> None:
        if isinstance(raw_content, str):
            raw_content = raw_content.encode("utf-8", errors="replace")
        self.raw_content = raw_content
        self.parsed: Any = None

    def parse(self) -> dict[str, Any]:
        try:
            self.parsed = email.message_from_bytes(self.raw_content, policy=default)
        except Exception as e:
            raise ParsingError(detail=f"Failed to parse email: {str(e)}")

        if not self.parsed:
            raise ParsingError(detail="Failed to parse email content")

        return {
            "headers": self._extract_headers(),
            "body": self._extract_body(),
            "attachments": self._extract_attachments(),
            "has_attachments": self.parsed.is_multipart() if hasattr(self.parsed, "is_multipart") else False,
        }

    def _decode_header_value(self, value: str | Any | None) -> str | None:
        if value is None:
            return None
        try:
            decoded_parts = decode_header(value)
            decoded_str = ""
            for part, charset in decoded_parts:
                if isinstance(part, bytes):
                    try:
                        decoded_str += part.decode(charset or "utf-8", errors="replace")
                    except (LookupError, UnicodeDecodeError):
                        decoded_str += part.decode("utf-8", errors="replace")
                else:
                    decoded_str += str(part)
            return decoded_str
        except Exception:
            return str(value)

    def _extract_headers(self) -> dict[str, Any]:
        headers: dict[str, Any] = {}
        raw_headers: dict[str, list[str]] = {}

        for key, value in self.parsed.items():
            header_name = key.lower()
            decoded_value = self._decode_header_value(value)

            if header_name in headers:
                if isinstance(headers[header_name], list):
                    headers[header_name].append(decoded_value)
                else:
                    headers[header_name] = [headers[header_name], decoded_value]
            else:
                headers[header_name] = decoded_value

            if header_name in raw_headers:
                raw_headers[header_name].append(str(value))
            else:
                raw_headers[header_name] = [str(value)]

        headers["_raw"] = raw_headers

        received_chain = self._parse_received_chain(raw_headers.get("received", []))
        headers["_received_chain"] = received_chain

        authentication_results = raw_headers.get("authentication-results", [])
        headers["_auth_results"] = self._parse_auth_results(authentication_results)

        return headers

    def _parse_received_chain(self, received_headers: list[str]) -> list[dict[str, Any]]:
        chain: list[dict[str, Any]] = []
        for header in received_headers:
            entry: dict[str, Any] = {"raw": header}
            from_match = re.search(r"from\s+(\S+)", header, re.IGNORECASE)
            if from_match:
                entry["from"] = from_match.group(1)

            by_match = re.search(r"by\s+(\S+)", header, re.IGNORECASE)
            if by_match:
                entry["by"] = by_match.group(1)

            with_match = re.search(r"with\s+(\S+)", header, re.IGNORECASE)
            if with_match:
                entry["with"] = with_match.group(1)

            id_match = re.search(r"id\s+(\S+)", header, re.IGNORECASE)
            if id_match:
                entry["id"] = id_match.group(1)

            for_match = re.search(r"for\s+<([^>]+)>", header, re.IGNORECASE)
            if for_match:
                entry["for"] = for_match.group(1)

            date_match = re.search(
                r"(?:;\s*)(.+?)$", header, re.IGNORECASE
            )
            if date_match:
                entry["date"] = date_match.group(1).strip()

            ip_match = re.search(r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]", header)
            if ip_match:
                entry["ip"] = ip_match.group(1)

            chain.append(entry)
        return chain

    def _parse_auth_results(self, auth_headers: list[str]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for header in auth_headers:
            result: dict[str, Any] = {"raw": header}

            spf_match = re.search(
                r"spf=(\S+)\s+(?:.*?)smtp\.mailfrom=(\S+)", header, re.IGNORECASE
            )
            if spf_match:
                result["spf"] = {"result": spf_match.group(1), "from": spf_match.group(2)}

            dkim_match = re.search(
                r"dkim=(\S+)\s+(?:.*?)header\.(?:i|d)=(\S+)", header, re.IGNORECASE
            )
            if dkim_match:
                result["dkim"] = {"result": dkim_match.group(1), "domain": dkim_match.group(2)}

            dmarc_match = re.search(
                r"dmarc=(\S+)\s+(?:.*?)header\.from=(\S+)", header, re.IGNORECASE
            )
            if dmarc_match:
                result["dmarc"] = {"result": dmarc_match.group(1), "from": dmarc_match.group(2)}

            results.append(result)
        return results

    def _extract_body(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "plain": "",
            "html": "",
            "has_html": False,
            "has_plain": False,
        }

        if self.parsed.is_multipart():
            for part in self.parsed.walk():
                content_type = part.get_content_type()
                if content_type == "text/plain":
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body["plain"] = payload.decode("utf-8", errors="replace")
                            body["has_plain"] = True
                    except Exception:
                        pass
                elif content_type == "text/html":
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body["html"] = payload.decode("utf-8", errors="replace")
                            body["has_html"] = True
                    except Exception:
                        pass
        else:
            content_type = self.parsed.get_content_type()
            try:
                payload = self.parsed.get_payload(decode=True)
                if payload:
                    decoded = payload.decode("utf-8", errors="replace")
                    if content_type == "text/html":
                        body["html"] = decoded
                        body["has_html"] = True
                    else:
                        body["plain"] = decoded
                        body["has_plain"] = True
            except Exception:
                pass

        return body

    def _extract_attachments(self) -> list[dict[str, Any]]:
        attachments: list[dict[str, Any]] = []
        if not self.parsed.is_multipart():
            return attachments

        for part in self.parsed.walk():
            if part.get_content_maintype() == "multipart":
                continue
            if part.get("Content-Disposition") is None:
                continue

            filename = part.get_filename()
            if filename:
                decoded_filename = self._decode_header_value(filename)
                attachments.append({
                    "filename": decoded_filename or filename,
                    "content_type": part.get_content_type(),
                    "size": len(part.get_payload(decode=True) or b""),
                    "content_id": part.get("Content-ID"),
                })

        return attachments

    def extract_urls(self) -> list[str]:
        urls: list[str] = []
        parsed = self.parse()
        body = parsed["body"]

        url_pattern = re.compile(
            r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+"
            r"(?:/[-\w$.+!*'(),;:@&=?/~#%]*)?",
            re.IGNORECASE,
        )

        if body["plain"]:
            urls.extend(url_pattern.findall(body["plain"]))

        if body["html"]:
            urls.extend(url_pattern.findall(body["html"]))

        headers = parsed["headers"]
        for header_name in ["received", "received-spf", "dkim-signature"]:
            if header_name in headers:
                urls.extend(url_pattern.findall(str(headers[header_name])))

        return list(set(urls))
