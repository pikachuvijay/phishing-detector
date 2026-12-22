"""Email authentication header & sender spoofing inspection.

IMPORTANT: Authentication-Results and Received-SPF headers inside user-uploaded
.eml files can be forged or come from unverified hops. We therefore NEVER report
SPF/DKIM/DMARC as cryptographically verified 'pass' from headers alone; instead
headers asserting pass are marked 'unverified_header_only'.
"""

from __future__ import annotations

import re
from email.utils import parseaddr

from ...features.lists import BRANDS, FREE_HOSTING, SUSPICIOUS_TLDS
from .parser import ParsedEmail

_AUTH_MECH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", re.I)


def inspect_sender_and_auth(parsed: ParsedEmail) -> dict:
    findings: list[dict] = []
    auth_results = parsed.headers.get("Authentication-Results", [])
    spf_headers = parsed.headers.get("Received-SPF", [])
    dkim_sigs = parsed.headers.get("DKIM-Signature", [])

    mechanisms: dict[str, dict] = {
        "spf": {"status": "missing", "provenance": "none", "raw": None},
        "dkim": {"status": "missing", "provenance": "none", "raw": None},
        "dmarc": {"status": "missing", "provenance": "none", "raw": None},
    }

    for hdr in auth_results:
        for mech, result in _AUTH_MECH_RE.findall(hdr):
            m = mech.lower()
            r = result.lower()
            if r == "pass":
                # Never trust self-reported pass in uploaded .eml without MTA provenance
                mechanisms[m] = {"status": "unverified_header_only", "provenance": "untrusted_header", "raw": r}
            elif r in ("fail", "softfail", "permerror"):
                mechanisms[m] = {"status": "failed", "provenance": "header_reported", "raw": r}
            elif mechanisms[m]["status"] == "missing":
                mechanisms[m] = {"status": "inconclusive", "provenance": "untrusted_header", "raw": r}

    if mechanisms["spf"]["status"] == "missing" and spf_headers:
        txt = spf_headers[0].lower()
        if txt.startswith("pass") or " pass " in txt:
            mechanisms["spf"] = {"status": "unverified_header_only", "provenance": "untrusted_header", "raw": "pass"}
        elif any(w in txt for w in ("fail", "softfail", "permerror")):
            mechanisms["spf"] = {"status": "failed", "provenance": "header_reported", "raw": "fail"}

    if mechanisms["dkim"]["status"] == "missing" and dkim_sigs:
        mechanisms["dkim"] = {"status": "present_unverified", "provenance": "header_present_no_dns_verify", "raw": "signature_present"}

    for m, info in mechanisms.items():
        if info["status"] == "failed":
            findings.append({
                "id": f"auth_{m}_fail",
                "severity": "bad",
                "label": f"{m.upper()} reported failure ({info['raw']})",
                "detail": f"The {m.upper()} header explicitly indicates '{info['raw']}'.",
                "score": 20,
            })
        elif info["status"] == "unverified_header_only":
            findings.append({
                "id": f"auth_{m}_unverified",
                "severity": "info",
                "label": f"{m.upper()} header claims pass (unverified)",
                "detail": "Uploaded email headers are untrusted; independent mail-server verification is unavailable.",
                "score": 0,
            })

    if all(v["status"] == "missing" for v in mechanisms.values()):
        findings.append({
            "id": "auth_missing",
            "severity": "info",
            "label": "Authentication headers missing",
            "detail": "No SPF, DKIM, or DMARC headers were present to inspect.",
            "score": 4,
        })

    # --- Sender & spoofing checks ----------------------------------------
    from_dom = parsed.from_domain
    if not parsed.from_email:
        findings.append({
            "id": "sender_missing",
            "severity": "warn",
            "label": "Sender email address missing or malformed",
            "detail": "No valid From address was extracted.",
            "score": 12,
        })
    else:
        tld = from_dom.rsplit(".", 1)[-1] if "." in from_dom else ""
        if tld in SUSPICIOUS_TLDS:
            findings.append({
                "id": "sender_suspicious_tld",
                "severity": "warn",
                "label": f"Sender domain uses high-abuse TLD (.{tld})",
                "detail": f"Sender address '{parsed.from_email}' uses .{tld}.",
                "score": 15,
            })
        if from_dom in FREE_HOSTING:
            findings.append({
                "id": "sender_free_host",
                "severity": "warn",
                "label": "Sender domain is a free hosting/site-builder domain",
                "detail": f"Sender domain '{from_dom}' is not an official corporate mail domain.",
                "score": 12,
            })

    # Display-name spoofing: e.g. "PayPal Support <scam@evil.top>" or "ceo@company.com <other@gmail.com>"
    if parsed.from_name and from_dom:
        name_lower = parsed.from_name.lower()
        if "@" in parsed.from_name:
            _, embedded_email = parseaddr(parsed.from_name)
            emb_dom = embedded_email.rsplit("@", 1)[1].lower() if "@" in embedded_email else ""
            if emb_dom and emb_dom != from_dom:
                findings.append({
                    "id": "display_name_email_spoof",
                    "severity": "bad",
                    "label": "Display name contains a different email domain",
                    "detail": f"Display name references '{emb_dom}', but the actual sender domain is '{from_dom}'.",
                    "score": 28,
                })
        for brand in BRANDS:
            if len(brand) >= 4 and brand in name_lower and brand not in from_dom:
                findings.append({
                    "id": "display_name_brand_spoof",
                    "severity": "bad",
                    "label": f"Display name impersonates '{brand}'",
                    "detail": f"Display name '{parsed.from_name}' mentions '{brand}', which does not match sender domain '{from_dom}'.",
                    "score": 25,
                })
                break

    if parsed.reply_to_domain and from_dom and parsed.reply_to_domain != from_dom:
        findings.append({
            "id": "reply_to_mismatch",
            "severity": "bad",
            "label": "Reply-To domain mismatches sender domain",
            "detail": f"Replies go to '{parsed.reply_to_email}' instead of '{from_dom}'.",
            "score": 22,
        })

    if parsed.return_path_domain and from_dom and parsed.return_path_domain != from_dom:
        if not (parsed.return_path_domain.endswith("." + from_dom) or from_dom.endswith("." + parsed.return_path_domain)):
            findings.append({
                "id": "return_path_mismatch",
                "severity": "warn",
                "label": "Return-Path domain differs from From domain",
                "detail": f"Return-Path is '{parsed.return_path_email}', From is '{parsed.from_email}'.",
                "score": 10,
            })

    return {
        "from_name": parsed.from_name,
        "from_email": parsed.from_email,
        "from_domain": parsed.from_domain,
        "reply_to": parsed.reply_to_email,
        "return_path": parsed.return_path_email,
        "authentication": mechanisms,
        "findings": findings,
    }
