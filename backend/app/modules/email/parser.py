"""Safe MIME/.eml and pasted-email parser with URL and attachment extraction."""

from __future__ import annotations

import email
import email.policy
import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

MAX_EML_BYTES = 12 * 1024 * 1024  # 12 MB total .eml cap
MAX_ATTACHMENTS = 10
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
MAX_URLS = 40

_URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.I)
_TRAILING_PUNCT = ".,;:!?)]}\"'"


class InvalidEmailError(ValueError):
    """Raised when an uploaded .eml file is empty, malformed, or oversized."""


@dataclass
class ExtractedAttachment:
    filename: str
    content_type: str
    data: bytes


@dataclass
class ExtractedURL:
    url: str
    host: str
    source: str  # text | html_href | html_text
    anchor_text: str | None = None
    anchor_mismatch: bool = False


@dataclass
class ParsedEmail:
    from_raw: str
    from_name: str
    from_email: str
    from_domain: str
    to_raw: str
    reply_to_raw: str
    reply_to_email: str
    reply_to_domain: str
    return_path_raw: str
    return_path_email: str
    return_path_domain: str
    subject: str
    date: str
    message_id: str
    headers: dict[str, list[str]]
    text_body: str
    html_body: str
    urls: list[ExtractedURL] = field(default_factory=list)
    attachments: list[ExtractedAttachment] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().strip(">")


def _clean_url(raw: str) -> str:
    return raw.strip().rstrip(_TRAILING_PUNCT)


def _extract_urls(text_body: str, html_body: str) -> list[ExtractedURL]:
    seen: dict[str, ExtractedURL] = {}

    if html_body:
        soup = BeautifulSoup(html_body, "lxml")
        for a in soup.find_all("a"):
            href = _clean_url(str(a.get("href") or ""))
            if not href.lower().startswith(("http://", "https://")):
                continue
            host = (urlsplit(href).hostname or "").lower()
            anchor = a.get_text(" ", strip=True)[:160]
            mismatch = False
            if anchor:
                m = _URL_RE.search(anchor)
                if m:
                    anchor_host = (urlsplit(_clean_url(m.group(0))).hostname or "").lower()
                    if anchor_host and host and anchor_host != host and not host.endswith("." + anchor_host):
                        mismatch = True
            if href not in seen and len(seen) < MAX_URLS:
                seen[href] = ExtractedURL(
                    url=href,
                    host=host,
                    source="html_href",
                    anchor_text=anchor or None,
                    anchor_mismatch=mismatch,
                )

    for src_name, blob in (("text", text_body), ("html_text", html_body)):
        if not blob:
            continue
        for match in _URL_RE.findall(blob):
            u = _clean_url(match)
            if u not in seen and len(seen) < MAX_URLS:
                host = (urlsplit(u).hostname or "").lower()
                seen[u] = ExtractedURL(url=u, host=host, source=src_name)

    return list(seen.values())


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    if not raw_bytes or not raw_bytes.strip():
        raise InvalidEmailError("Uploaded .eml file is empty.")
    if len(raw_bytes) > MAX_EML_BYTES:
        raise InvalidEmailError(f".eml file exceeds the {MAX_EML_BYTES // (1024 * 1024)} MB limit.")

    try:
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    except Exception as exc:  # noqa: BLE001
        raise InvalidEmailError(f"Could not parse MIME email: {type(exc).__name__}") from exc

    warnings: list[str] = []
    if not msg.keys() and b"\n" not in raw_bytes[:2048] and b":" not in raw_bytes[:512]:
        raise InvalidEmailError("File does not appear to be a valid RFC 5322 / MIME .eml message.")

    if msg.defects:
        warnings.append(f"Email MIME structure had {len(msg.defects)} parsing defect(s).")

    from_raw = str(msg.get("From") or "")
    from_name, from_email = parseaddr(from_raw)
    reply_raw = str(msg.get("Reply-To") or "")
    _, reply_email = parseaddr(reply_raw)
    rp_raw = str(msg.get("Return-Path") or "")
    _, rp_email = parseaddr(rp_raw)

    headers: dict[str, list[str]] = {}
    for k in ("Authentication-Results", "Received-SPF", "DKIM-Signature", "Received", "X-Mailer"):
        vals = [str(v) for v in msg.get_all(k, []) if v]
        if vals:
            headers[k] = vals[:10]

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[ExtractedAttachment] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            ctype = str(part.get_content_type() or "application/octet-stream").lower()

            if disp == "attachment" or fname:
                if len(attachments) >= MAX_ATTACHMENTS:
                    warnings.append(f"Attachment count capped at {MAX_ATTACHMENTS}; extra attachments skipped.")
                    continue
                payload = part.get_payload(decode=True) or b""
                if len(payload) > MAX_ATTACHMENT_BYTES:
                    warnings.append(f"Attachment '{Path(fname or 'attachment').name}' exceeded 10 MB limit and was truncated for safety.")
                    payload = payload[:MAX_ATTACHMENT_BYTES]
                safe_name = Path(fname or "unnamed.bin").name or "unnamed.bin"
                attachments.append(ExtractedAttachment(filename=safe_name, content_type=ctype, data=payload))
                continue

            if ctype == "text/plain":
                try:
                    text_parts.append(part.get_content())
                except Exception:  # noqa: BLE001
                    raw = part.get_payload(decode=True) or b""
                    text_parts.append(raw.decode("utf-8", errors="replace"))
            elif ctype == "text/html":
                try:
                    html_parts.append(part.get_content())
                except Exception:  # noqa: BLE001
                    raw = part.get_payload(decode=True) or b""
                    html_parts.append(raw.decode("utf-8", errors="replace"))
    else:
        ctype = str(msg.get_content_type() or "text/plain").lower()
        try:
            content = msg.get_content()
            if not isinstance(content, str):
                content = bytes(content).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            raw = msg.get_payload(decode=True) or b""
            content = raw.decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_parts.append(content)
        else:
            text_parts.append(content)

    text_body = "\n".join(p for p in text_parts if p).strip()
    html_body = "\n".join(p for p in html_parts if p).strip()
    urls = _extract_urls(text_body, html_body)

    return ParsedEmail(
        from_raw=from_raw,
        from_name=from_name.strip(),
        from_email=from_email.strip().lower(),
        from_domain=_extract_domain(from_email),
        to_raw=str(msg.get("To") or ""),
        reply_to_raw=reply_raw,
        reply_to_email=reply_email.strip().lower(),
        reply_to_domain=_extract_domain(reply_email),
        return_path_raw=rp_raw,
        return_path_email=rp_email.strip().lower(),
        return_path_domain=_extract_domain(rp_email),
        subject=str(msg.get("Subject") or "").strip(),
        date=str(msg.get("Date") or "").strip(),
        message_id=str(msg.get("Message-ID") or "").strip(),
        headers=headers,
        text_body=text_body,
        html_body=html_body,
        urls=urls,
        attachments=attachments,
        parse_warnings=warnings,
    )


def parse_manual_email(
    *,
    sender: str = "",
    recipient: str = "",
    reply_to: str = "",
    subject: str = "",
    body_text: str = "",
    body_html: str = "",
    raw_headers: str = "",
) -> ParsedEmail:
    from_name, from_email = parseaddr(sender)
    _, reply_email = parseaddr(reply_to)
    headers: dict[str, list[str]] = {}
    if raw_headers.strip():
        try:
            hdr_msg = email.parser.Parser(policy=email.policy.default).parsestr(raw_headers + "\n\n")
            for k in ("Authentication-Results", "Received-SPF", "DKIM-Signature", "Return-Path"):
                vals = [str(v) for v in hdr_msg.get_all(k, []) if v]
                if vals:
                    headers[k] = vals[:10]
        except Exception:  # noqa: BLE001
            pass

    rp_raw = (headers.get("Return-Path") or [""])[0]
    _, rp_email = parseaddr(rp_raw)
    urls = _extract_urls(body_text, body_html)

    return ParsedEmail(
        from_raw=sender,
        from_name=from_name.strip(),
        from_email=from_email.strip().lower(),
        from_domain=_extract_domain(from_email),
        to_raw=recipient,
        reply_to_raw=reply_to,
        reply_to_email=reply_email.strip().lower(),
        reply_to_domain=_extract_domain(reply_email),
        return_path_raw=rp_raw,
        return_path_email=rp_email.strip().lower(),
        return_path_domain=_extract_domain(rp_email),
        subject=subject.strip(),
        date="",
        message_id="",
        headers=headers,
        text_body=body_text.strip(),
        html_body=body_html.strip(),
        urls=urls,
    )
