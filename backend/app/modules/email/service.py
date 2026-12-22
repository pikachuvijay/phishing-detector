"""Email & attachment analysis orchestration reusing PhishGuard URL & Intel services."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone

from ...security.ssrf import UnsafeURLError
from ...services.scanner import ModelNotReady, Scanner
from ..extension.service import check_extension_url
from ..storage import ModuleStore
from .attachments import inspect_attachment
from .auth import inspect_sender_and_auth
from .detector import fuse_email_assessment, inspect_email_content
from .parser import ParsedEmail, parse_eml_bytes, parse_manual_email

_MAX_EXTERNAL_URL_LOOKUPS = 5


class EmailService:
    def __init__(self, scanner: Scanner, store: ModuleStore):
        self.scanner = scanner
        self.store = store

    async def _evaluate_urls(
        self,
        urls: list[str],
        *,
        anchor_map: dict[str, dict] | None = None,
        check_external_intel: bool = False,
    ) -> tuple[list[dict], bool]:
        anchor_map = anchor_map or {}
        deduped = list(dict.fromkeys(urls))[:20]
        results: list[dict] = []
        external_failed = False

        gsb_batch: dict | None = None
        if check_external_intel and deduped:
            gsb_batch = await self.scanner.intel.safe_browsing(deduped[:_MAX_EXTERNAL_URL_LOOKUPS])
            if gsb_batch.get("status") in ("error", "rate_limited"):
                external_failed = True

        for idx, raw_url in enumerate(deduped):
            meta = anchor_map.get(raw_url, {})
            try:
                res = await check_extension_url(self.scanner, raw_url, use_cache=True)
                entry = {
                    "url": res["url"],
                    "domain": res["domain"],
                    "status": "ok",
                    "verdict": res["verdict"],
                    "risk_score": res["risk_score"],
                    "confidence": res["confidence"],
                    "reputable_domain": res["reputable_domain"],
                    "signals": res["signals"],
                    "explanations": res["explanations"],
                    "anchor_mismatch": bool(meta.get("anchor_mismatch")),
                    "source": meta.get("source", "body"),
                }
                if check_external_intel and idx < _MAX_EXTERNAL_URL_LOOKUPS:
                    vt = await self.scanner.intel.virustotal(res["url"], submit_if_unknown=False)
                    if vt.get("status") in ("error", "rate_limited"):
                        external_failed = True
                    entry["intel"] = {
                        "google_safe_browsing": gsb_batch or {"status": "not_configured"},
                        "virustotal": vt,
                    }
                    if gsb_batch and gsb_batch.get("status") == "ok" and gsb_batch.get("flagged"):
                        entry["verdict"] = "phishing"
                        entry["risk_score"] = max(entry["risk_score"], 92)
                    if vt.get("status") == "ok" and (vt.get("malicious", 0) + vt.get("suspicious", 0)) >= 2:
                        entry["verdict"] = "phishing"
                        entry["risk_score"] = max(entry["risk_score"], 88)
                results.append(entry)
            except UnsafeURLError as exc:
                results.append({
                    "url": raw_url,
                    "status": "blocked",
                    "error": str(exc),
                    "code": "invalid_url",
                    "anchor_mismatch": bool(meta.get("anchor_mismatch")),
                })
            except ModelNotReady as exc:
                results.append({"url": raw_url, "status": "error", "error": str(exc), "code": "model_not_ready"})

        return results, external_failed

    async def _evaluate_parsed(
        self,
        parsed: ParsedEmail,
        *,
        source: str,
        check_external_intel: bool = False,
    ) -> dict:
        scan_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc).isoformat()

        sender_report = inspect_sender_and_auth(parsed)
        content_findings = inspect_email_content(parsed)

        attachment_results: list[dict] = []
        all_urls = [u.url for u in parsed.urls]
        anchor_map = {
            u.url: {"anchor_mismatch": u.anchor_mismatch, "source": u.source}
            for u in parsed.urls
        }

        external_failed = False
        for att in parsed.attachments:
            att_res = await asyncio.to_thread(inspect_attachment, att.filename, att.data, att.content_type)
            if check_external_intel:
                vt_file = await self.scanner.intel.virustotal_file_hash(att_res["sha256"])
                att_res["virustotal"] = vt_file
                if vt_file.get("status") in ("error", "rate_limited"):
                    external_failed = True
                elif vt_file.get("status") == "ok" and (vt_file.get("malicious", 0) + vt_file.get("suspicious", 0)) >= 2:
                    att_res["findings"].append({
                        "id": "vt_hash_flagged",
                        "severity": "bad",
                        "label": f"VirusTotal flags file hash ({vt_file['malicious']} engines)",
                        "detail": "SHA-256 hash matches known malicious sample on VirusTotal.",
                        "score": 60,
                    })
                    att_res["risk_score"] = min(100, att_res["risk_score"] + 60)
                    att_res["verdict"] = "Malicious"
            attachment_results.append(att_res)
            for eu in att_res.get("embedded_urls", []):
                if eu not in anchor_map:
                    all_urls.append(eu)
                    anchor_map[eu] = {"anchor_mismatch": False, "source": f"attachment:{att.filename}"}

        url_results, url_ext_failed = await self._evaluate_urls(
            all_urls,
            anchor_map=anchor_map,
            check_external_intel=check_external_intel,
        )
        external_failed = external_failed or url_ext_failed

        has_meaningful = bool(parsed.subject or parsed.text_body or parsed.html_body or parsed.from_email or parsed.attachments)
        assessment = fuse_email_assessment(
            sender_report=sender_report,
            content_findings=content_findings,
            url_results=url_results,
            attachment_results=attachment_results,
            has_meaningful_input=has_meaningful,
            external_intel_requested=check_external_intel,
            external_intel_failed=external_failed,
        )

        summary = parsed.subject[:120] if parsed.subject else (parsed.from_email or "Email scan")
        result = {
            "id": scan_id,
            "created_utc": now,
            "module": "email",
            "source": source,
            "target_summary": summary,
            "verdict": assessment["verdict"],
            "risk_score": assessment["risk_score"],
            "confidence": round(max(assessment["risk_score"], 100 - assessment["risk_score"]) / 100, 4),
            "reasons": assessment["reasons"],
            "metadata": {
                "from": parsed.from_raw,
                "to": parsed.to_raw,
                "reply_to": parsed.reply_to_raw,
                "subject": parsed.subject,
                "date": parsed.date,
                "message_id": parsed.message_id,
                "parse_warnings": parsed.parse_warnings,
            },
            "sender_report": sender_report,
            "content_findings": content_findings,
            "urls": url_results,
            "attachments": attachment_results,
            "external_intel_checked": check_external_intel,
        }
        await asyncio.to_thread(self.store.add, result)
        return result

    async def analyze_manual(
        self,
        *,
        sender: str = "",
        recipient: str = "",
        reply_to: str = "",
        subject: str = "",
        body_text: str = "",
        body_html: str = "",
        raw_headers: str = "",
        check_external_intel: bool = False,
    ) -> dict:
        parsed = parse_manual_email(
            sender=sender,
            recipient=recipient,
            reply_to=reply_to,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            raw_headers=raw_headers,
        )
        return await self._evaluate_parsed(parsed, source="manual_paste", check_external_intel=check_external_intel)

    async def analyze_eml(self, raw_bytes: bytes, *, filename: str = "message.eml", check_external_intel: bool = False) -> dict:
        parsed = await asyncio.to_thread(parse_eml_bytes, raw_bytes)
        res = await self._evaluate_parsed(parsed, source="eml_upload", check_external_intel=check_external_intel)
        res["metadata"]["filename"] = filename
        return res

    async def analyze_attachment(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        content_type: str | None = None,
        check_external_intel: bool = False,
    ) -> dict:
        scan_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc).isoformat()
        att_res = await asyncio.to_thread(inspect_attachment, filename, raw_bytes, content_type)
        external_failed = False

        if check_external_intel:
            vt_file = await self.scanner.intel.virustotal_file_hash(att_res["sha256"])
            att_res["virustotal"] = vt_file
            if vt_file.get("status") in ("error", "rate_limited"):
                external_failed = True
            elif vt_file.get("status") == "ok" and (vt_file.get("malicious", 0) + vt_file.get("suspicious", 0)) >= 2:
                att_res["findings"].append({
                    "id": "vt_hash_flagged",
                    "severity": "bad",
                    "label": f"VirusTotal flags file hash ({vt_file['malicious']} engines)",
                    "detail": "SHA-256 hash matches known malicious sample on VirusTotal.",
                    "score": 60,
                })
                att_res["risk_score"] = min(100, att_res["risk_score"] + 60)
                att_res["verdict"] = "Malicious"

        url_results, url_ext_failed = await self._evaluate_urls(
            att_res.get("embedded_urls", []),
            check_external_intel=check_external_intel,
        )
        external_failed = external_failed or url_ext_failed
        phish_urls = sum(1 for u in url_results if u.get("verdict") == "phishing")
        total_score = min(100, att_res["risk_score"] + (40 if phish_urls > 0 else 0))

        if total_score >= 60 or phish_urls > 0:
            verdict = "Malicious"
        elif total_score >= 20:
            verdict = "Suspicious"
        elif check_external_intel and external_failed and total_score == 0:
            verdict = "Unknown / Inconclusive"
        else:
            verdict = "Safe"

        result = {
            "id": scan_id,
            "created_utc": now,
            "module": "email",
            "source": "attachment_upload",
            "target_summary": att_res["filename"],
            "verdict": verdict,
            "risk_score": total_score,
            "confidence": round(max(total_score, 100 - total_score) / 100, 4),
            "reasons": [{"category": "attachment", **f} for f in att_res["findings"]],
            "metadata": {"filename": att_res["filename"]},
            "sender_report": None,
            "content_findings": [],
            "urls": url_results,
            "attachments": [att_res],
            "external_intel_checked": check_external_intel,
        }
        await asyncio.to_thread(self.store.add, result)
        return result
