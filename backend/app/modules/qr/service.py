"""QR code scanning orchestration reusing the existing PhishGuard URL Scanner."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone

from ...security.ssrf import UnsafeURLError
from ...services.scanner import ModelNotReady, Scanner
from ..storage import ModuleStore
from .decoder import decode_qr_image
from .parser import classify_payload

_VERDICT_RANK = {"phishing": 3, "suspicious": 2, "legitimate": 1}


class QrService:
    def __init__(self, scanner: Scanner, store: ModuleStore):
        self.scanner = scanner
        self.store = store

    async def _analyze_payloads(self, payloads: list[str], *, source: str, summary_label: str, use_cache: bool) -> dict:
        scan_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc).isoformat()
        items: list[dict] = []
        linked_url_scan_id: str | None = None
        best_url_verdict: str | None = None
        max_risk = 0
        best_conf: float | None = None

        for idx, raw_text in enumerate(payloads):
            parsed = classify_payload(raw_text)
            entry: dict = {
                "index": idx,
                "kind": parsed["kind"],
                "raw_text": parsed["raw_text"],
                "metadata": parsed.get("metadata", {}),
            }
            if parsed["kind"] == "url":
                entry["url"] = parsed["normalized_url"]
                entry["is_shortener"] = parsed["is_shortener"]
                entry["has_punycode"] = parsed["has_punycode"]
                try:
                    url_result = await self.scanner.scan(parsed["normalized_url"], use_cache=use_cache)
                    entry["status"] = "scanned"
                    entry["url_scan"] = url_result
                    if linked_url_scan_id is None:
                        linked_url_scan_id = url_result["id"]
                    v = url_result["verdict"]
                    if best_url_verdict is None or _VERDICT_RANK.get(v, 0) > _VERDICT_RANK.get(best_url_verdict, 0):
                        best_url_verdict = v
                    if int(url_result["risk_score"]) >= max_risk:
                        max_risk = int(url_result["risk_score"])
                        best_conf = float(url_result["confidence"])
                except UnsafeURLError as exc:
                    entry["status"] = "blocked"
                    entry["error"] = str(exc)
                    entry["code"] = "invalid_url"
                    if best_url_verdict is None:
                        best_url_verdict = "suspicious"
                    max_risk = max(max_risk, 65)
                except ModelNotReady as exc:
                    entry["status"] = "error"
                    entry["error"] = f"Model not ready: {exc}"
                    entry["code"] = "model_not_ready"
            else:
                entry["status"] = "non_url"

            items.append(entry)

        if not payloads:
            overall_verdict = "no_qr"
            status = "no_qr_found"
        elif best_url_verdict is not None:
            overall_verdict = best_url_verdict
            status = "ok"
        else:
            overall_verdict = "non_url"
            status = "ok"

        result = {
            "id": scan_id,
            "created_utc": now,
            "module": "qr",
            "source": source,
            "status": status,
            "qr_count": len(payloads),
            "target_summary": payloads[0][:200] if payloads else summary_label,
            "verdict": overall_verdict,
            "risk_score": max_risk,
            "confidence": best_conf,
            "linked_url_scan_id": linked_url_scan_id,
            "items": items,
        }
        await asyncio.to_thread(self.store.add, result)
        return result

    async def scan_image(
        self,
        raw_bytes: bytes,
        *,
        filename: str = "upload",
        content_type: str | None = None,
        use_cache: bool = True,
    ) -> dict:
        payloads = await asyncio.to_thread(decode_qr_image, raw_bytes, content_type)
        return await self._analyze_payloads(
            payloads,
            source="image_upload",
            summary_label=f"No QR in {filename[:80]}",
            use_cache=use_cache,
        )

    async def scan_payload(self, payload: str, *, source: str = "live_camera", use_cache: bool = True) -> dict:
        text = (payload or "").strip()
        return await self._analyze_payloads(
            [text] if text else [],
            source=source,
            summary_label="Empty payload",
            use_cache=use_cache,
        )
