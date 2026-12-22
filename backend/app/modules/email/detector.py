"""Multi-signal explainable email phishing & attachment risk intelligence."""

from __future__ import annotations

import re

from .parser import ParsedEmail

_URGENT_PATTERNS = (
    "urgent", "immediately", "suspended", "suspend", "locked", "unauthorized",
    "within 24 hours", "action required", "final warning", "account disabled",
    "unusual sign-in", "verify your account", "security alert",
)
_CREDENTIAL_PATTERNS = (
    "password", "passcode", "one-time password", "otp", "verification code",
    "pin code", "login", "sign in", "seed phrase", "recovery phrase",
)
_PAYMENT_DELIVERY_PATTERNS = (
    "wire transfer", "invoice attached", "overdue payment", "billing failure",
    "credit card", "bank account", "parcel", "redelivery fee", "customs fee",
    "gift card", "crypto wallet",
)


def inspect_email_content(parsed: ParsedEmail) -> list[dict]:
    findings: list[dict] = []
    combined = f"{parsed.subject}\n{parsed.text_body}".lower()

    urgent_hits = [p for p in _URGENT_PATTERNS if p in combined]
    if urgent_hits:
        findings.append({
            "id": "content_urgency",
            "severity": "warn" if len(urgent_hits) < 3 else "bad",
            "label": "Urgent or threatening language detected",
            "detail": f"Matched cues: {', '.join(urgent_hits[:5])}.",
            "score": min(25, 8 * len(urgent_hits)),
        })

    cred_hits = [p for p in _CREDENTIAL_PATTERNS if p in combined]
    if cred_hits:
        findings.append({
            "id": "content_credentials",
            "severity": "warn" if len(cred_hits) < 2 else "bad",
            "label": "Credential or OTP verification request",
            "detail": f"Matched cues: {', '.join(cred_hits[:5])}.",
            "score": min(28, 12 * len(cred_hits)),
        })

    pay_hits = [p for p in _PAYMENT_DELIVERY_PATTERNS if p in combined]
    if pay_hits:
        findings.append({
            "id": "content_payment_delivery",
            "severity": "warn",
            "label": "Payment, invoice, or delivery lure keywords",
            "detail": f"Matched cues: {', '.join(pay_hits[:5])}.",
            "score": min(24, 10 * len(pay_hits)),
        })

    mismatch_urls = [u for u in parsed.urls if u.anchor_mismatch]
    if mismatch_urls:
        findings.append({
            "id": "html_anchor_mismatch",
            "severity": "bad",
            "label": "Deceptive link text mismatch in HTML body",
            "detail": f"{len(mismatch_urls)} link(s) display one domain in text while linking to another.",
            "score": 28,
        })

    if parsed.html_body and re.search(r"<form\b", parsed.html_body, re.I):
        findings.append({
            "id": "html_embedded_form",
            "severity": "warn",
            "label": "HTML email contains an embedded form",
            "detail": "Forms inside emails are frequently used for direct credential harvesting.",
            "score": 16,
        })

    return findings


def fuse_email_assessment(
    *,
    sender_report: dict,
    content_findings: list[dict],
    url_results: list[dict],
    attachment_results: list[dict],
    has_meaningful_input: bool,
    external_intel_requested: bool,
    external_intel_failed: bool,
) -> dict:
    sender_score = sum(f["score"] for f in sender_report["findings"])
    content_score = sum(f["score"] for f in content_findings)

    max_url_risk = max((int(u.get("risk_score", 0)) for u in url_results if u.get("status") == "ok"), default=0)
    phish_urls = sum(1 for u in url_results if u.get("verdict") == "phishing")
    susp_urls = sum(1 for u in url_results if u.get("verdict") == "suspicious")

    url_score = 0
    if phish_urls > 0:
        url_score = max(45, int(max_url_risk * 0.6))
    elif susp_urls > 0:
        url_score = max(20, int(max_url_risk * 0.4))

    att_score = max((int(a.get("risk_score", 0)) for a in attachment_results), default=0)
    total_score = min(100, sender_score + content_score + url_score + att_score)

    reasons: list[dict] = []
    for f in sender_report["findings"] + content_findings:
        reasons.append({"category": "sender" if f in sender_report["findings"] else "content", **f})
    for u in url_results:
        if u.get("verdict") in ("phishing", "suspicious"):
            reasons.append({
                "category": "url",
                "id": f"url_{u.get('verdict')}",
                "severity": "bad" if u.get("verdict") == "phishing" else "warn",
                "label": f"Embedded URL flagged {u.get('verdict')} ({u.get('risk_score')}/100)",
                "detail": u.get("url", ""),
                "score": u.get("risk_score", 0),
            })
        elif u.get("status") == "blocked":
            reasons.append({
                "category": "url",
                "id": "url_blocked",
                "severity": "bad",
                "label": "Embedded URL points to blocked/private target",
                "detail": u.get("error", u.get("url", "")),
                "score": 40,
            })
    for a in attachment_results:
        for f in a.get("findings", []):
            reasons.append({"category": "attachment", "filename": a["filename"], **f})

    if not has_meaningful_input or (total_score == 0 and not url_results and not attachment_results and not sender_report.get("from_email")):
        verdict = "Unknown / Inconclusive"
    elif total_score >= 65 or phish_urls > 0 or att_score >= 60:
        verdict = "Malicious"
    elif total_score >= 25 or susp_urls > 0 or att_score >= 20:
        verdict = "Suspicious"
    elif external_intel_requested and external_intel_failed and total_score < 25:
        verdict = "Unknown / Inconclusive"
    else:
        verdict = "Safe"

    return {
        "verdict": verdict,
        "risk_score": total_score,
        "reasons": sorted(reasons, key=lambda r: -int(r.get("score", 0))),
    }
