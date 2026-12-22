"""Safe classification of decoded QR payloads (never executes or fetches payloads)."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from ...features.lists import URL_SHORTENERS
from ...features.url_features import parse

_HTTP_URL_RE = re.compile(r"^https?://\S+$", re.I)
_BARE_WWW_RE = re.compile(r"^www\.[a-z0-9.-]+\.[a-z]{2,}(?:[/?#]\S*)?$", re.I)


def _parse_wifi(raw: str) -> dict:
    body = raw[5:]
    fields: dict[str, str] = {}
    for part in re.split(r"(?<!\\);", body):
        if ":" in part:
            k, v = part.split(":", 1)
            fields[k.upper()] = v.replace(r"\;", ";").replace(r"\:", ":")
    return {
        "ssid": fields.get("S", ""),
        "security": fields.get("T", "nopass"),
        "hidden": fields.get("H", "").lower() == "true",
        "has_password": bool(fields.get("P")),
    }


def _parse_vcard(raw: str) -> dict:
    info: dict[str, str] = {}
    for line in raw.splitlines():
        upper = line.upper()
        if upper.startswith("FN:"):
            info["name"] = line[3:].strip()
        elif upper.startswith("ORG:"):
            info["organization"] = line[4:].strip()
        elif upper.startswith("TEL") and ":" in line:
            info["phone"] = line.split(":", 1)[1].strip()
        elif upper.startswith("EMAIL") and ":" in line:
            info["email"] = line.split(":", 1)[1].strip()
    return info


def classify_payload(raw_text: str) -> dict:
    """Classify a QR payload into url | wifi | vcard | mailto | tel | sms | upi | text."""
    text = (raw_text or "").strip()
    lower = text.lower()

    if _HTTP_URL_RE.match(text) or _BARE_WWW_RE.match(text):
        normalized = text if _HTTP_URL_RE.match(text) else f"https://{text}"
        parsed = parse(normalized)
        reg = parsed.registered_domain
        return {
            "kind": "url",
            "raw_text": text,
            "normalized_url": normalized,
            "host": parsed.host,
            "domain": reg,
            "is_shortener": bool(parsed.host in URL_SHORTENERS or reg in URL_SHORTENERS),
            "has_punycode": "xn--" in parsed.host,
        }

    if lower.startswith("wifi:"):
        return {"kind": "wifi", "raw_text": text, "metadata": _parse_wifi(text)}

    if lower.startswith("begin:vcard"):
        return {"kind": "vcard", "raw_text": text, "metadata": _parse_vcard(text)}

    if lower.startswith("mailto:"):
        addr = unquote(urlsplit(text).path)
        return {"kind": "mailto", "raw_text": text, "metadata": {"address": addr}}

    if lower.startswith("tel:"):
        return {"kind": "tel", "raw_text": text, "metadata": {"number": text[4:].strip()}}

    if lower.startswith(("smsto:", "sms:")):
        target = text.split(":", 1)[1]
        return {"kind": "sms", "raw_text": text, "metadata": {"target": target}}

    if lower.startswith("upi://"):
        return {"kind": "upi", "raw_text": text, "metadata": {"uri": text}}

    return {"kind": "text", "raw_text": text, "metadata": {"length": len(text)}}
