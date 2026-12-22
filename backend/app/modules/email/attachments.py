"""Static, non-executing security inspection for email & standalone attachments."""

from __future__ import annotations

import hashlib
import io
import re
import tempfile
import zipfile
from pathlib import Path

from PIL import Image, UnidentifiedImageError

MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 25 * 1024 * 1024  # 25 MB decompression-bomb cap
MAX_ARCHIVE_ENTRIES = 100
MAX_ARCHIVE_DEPTH = 2
MAX_IMAGE_PIXELS = 16_000_000

_HIGH_RISK_EXTS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".msi", ".msp", ".com", ".pif", ".lnk", ".iso", ".img",
    ".jar", ".reg", ".chm",
})
_MACRO_OFFICE_EXTS = frozenset({".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt", ".dotm", ".xltm"})
_URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.I)


def _detect_signature(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip_or_ooxml"
    if data.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
        return "ole2"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xFF\xD8\xFF"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"MZ"):
        return "pe_executable"
    if data.startswith(b"#!"):
        return "script"
    return "unknown"


def _signature_matches_ext(ext: str, sig: str) -> bool:
    if sig == "unknown":
        return True
    if ext == ".pdf":
        return sig == "pdf"
    if ext in (".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
        return sig == "zip_or_ooxml"
    if ext in (".doc", ".xls", ".ppt"):
        return sig == "ole2"
    if ext == ".png":
        return sig == "png"
    if ext in (".jpg", ".jpeg"):
        return sig == "jpeg"
    if ext == ".gif":
        return sig == "gif"
    return True


def _inspect_pdf(data: bytes) -> tuple[list[dict], list[str], dict]:
    findings: list[dict] = []
    urls: list[str] = []
    meta: dict = {}

    raw_lower = data.lower()
    has_js = b"/javascript" in raw_lower or b"/js " in raw_lower or b"/js(" in raw_lower
    has_open_action = b"/openaction" in raw_lower or b"/aa " in raw_lower
    has_launch = b"/launch" in raw_lower
    if has_js or has_launch:
        findings.append({
            "id": "pdf_active_content",
            "severity": "bad",
            "label": "PDF contains JavaScript or Launch action indicators",
            "detail": "Embedded /JS or /Launch actions in PDFs are commonly used in phishing/malware lures.",
            "score": 30,
        })
    elif has_open_action:
        findings.append({
            "id": "pdf_open_action",
            "severity": "warn",
            "label": "PDF contains automatic /OpenAction trigger",
            "detail": "Document defines an automatic action on open.",
            "score": 15,
        })

    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data), strict=False)
        meta["pages"] = len(reader.pages)
        meta["encrypted"] = bool(reader.is_encrypted)
        if reader.is_encrypted:
            findings.append({
                "id": "pdf_encrypted",
                "severity": "warn",
                "label": "Password-protected / encrypted PDF",
                "detail": "Encrypted PDF content cannot be fully inspected.",
                "score": 15,
            })
            return findings, urls, meta

        for page in reader.pages[:10]:
            try:
                txt = page.extract_text() or ""
                urls.extend(_URL_RE.findall(txt)[:10])
                annots = page.get("/Annots") or []
                for annot in annots[:25]:
                    obj = annot.get_object()
                    action = obj.get("/A") if isinstance(obj, dict) else None
                    if isinstance(action, dict) and "/URI" in action:
                        urls.append(str(action["/URI"]))
            except Exception:  # noqa: BLE001
                continue
    except Exception as exc:  # noqa: BLE001
        findings.append({
            "id": "pdf_parse_error",
            "severity": "warn",
            "label": "Could not parse PDF structure cleanly",
            "detail": f"Parser reported {type(exc).__name__}.",
            "score": 10,
        })
    return findings, list(dict.fromkeys(urls))[:20], meta


def _inspect_ole2(data: bytes, filename: str) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    meta: dict = {}
    with tempfile.TemporaryDirectory(prefix="pg_ole_") as tmpdir:
        tmp_path = Path(tmpdir) / Path(filename).name
        tmp_path.write_bytes(data)
        try:
            from oletools.olevba import VBA_Parser

            vbaparser = VBA_Parser(str(tmp_path))
            try:
                has_macros = vbaparser.detect_vba_macros()
                meta["has_macros"] = bool(has_macros)
                if has_macros:
                    indicators = []
                    for _, _, _, code in vbaparser.extract_macros():
                        low = (code or "").lower()
                        for kw in ("autoopen", "workbook_open", "document_open", "shell", "powershell", "wscript", "urldownloadtofile"):
                            if kw in low:
                                indicators.append(kw)
                    meta["macro_indicators"] = sorted(set(indicators))
                    findings.append({
                        "id": "ole_macros_detected",
                        "severity": "bad",
                        "label": "Legacy Office document contains VBA macros",
                        "detail": (
                            f"Macro auto-execution/shell indicators detected: {', '.join(meta['macro_indicators'])}."
                            if meta["macro_indicators"]
                            else "VBA macro streams are embedded in this document."
                        ),
                        "score": 35 if meta["macro_indicators"] else 25,
                    })
            finally:
                vbaparser.close()
        except Exception as exc:  # noqa: BLE001
            findings.append({
                "id": "ole_parse_warn",
                "severity": "info",
                "label": "OLE2 binary inspection inconclusive",
                "detail": f"Could not inspect legacy Office container ({type(exc).__name__}).",
                "score": 5,
            })
    return findings, meta


def _inspect_ooxml_or_zip(data: bytes, ext: str, depth: int = 0) -> tuple[list[dict], list[str], dict]:
    findings: list[dict] = []
    urls: list[str] = []
    meta: dict = {"entries": 0, "encrypted_entries": 0}
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            meta["entries"] = len(infos)
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                findings.append({
                    "id": "archive_too_many_entries",
                    "severity": "warn",
                    "label": f"Archive exceeds {MAX_ARCHIVE_ENTRIES} entry inspection cap",
                    "detail": f"Archive lists {len(infos)} entries; truncated inspection.",
                    "score": 15,
                })
                infos = infos[:MAX_ARCHIVE_ENTRIES]

            total_uncomp = sum(max(0, i.file_size) for i in infos)
            meta["uncompressed_bytes"] = total_uncomp
            if total_uncomp > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                findings.append({
                    "id": "archive_decompression_limit",
                    "severity": "bad",
                    "label": "Archive exceeds 25 MB uncompressed size limit",
                    "detail": "Blocked extraction to protect against decompression-bomb archives.",
                    "score": 30,
                })
                return findings, urls, meta

            is_ooxml = ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm")
            sample_names: list[str] = []
            for info in infos:
                name = info.filename
                sample_names.append(Path(name).name)
                if info.flag_bits & 0x1:
                    meta["encrypted_entries"] += 1
                    continue
                low = name.lower()
                if is_ooxml and low.endswith("vbaproject.bin"):
                    findings.append({
                        "id": "ooxml_vba_macro",
                        "severity": "bad",
                        "label": "Office document contains embedded VBA macro project",
                        "detail": f"Detected '{name}' inside OpenXML package.",
                        "score": 35,
                    })
                if not is_ooxml:
                    inner_ext = Path(low).suffix
                    if inner_ext in _HIGH_RISK_EXTS:
                        findings.append({
                            "id": "archive_dangerous_member",
                            "severity": "bad",
                            "label": f"Archive contains executable/script '{Path(name).name}'",
                            "detail": f"Nested risky extension '{inner_ext}' detected inside archive.",
                            "score": 40,
                        })
                    elif inner_ext == ".zip" and depth < MAX_ARCHIVE_DEPTH and info.file_size <= 5 * 1024 * 1024:
                        nested_bytes = zf.read(info)
                        nf, nu, _ = _inspect_ooxml_or_zip(nested_bytes, ".zip", depth + 1)
                        findings.extend(nf)
                        urls.extend(nu)

                if is_ooxml and low.endswith((".xml", ".rels")) and info.file_size <= 1_000_000:
                    raw_xml = zf.read(info).decode("utf-8", errors="replace")
                    urls.extend(_URL_RE.findall(raw_xml)[:10])

            meta["sample_entries"] = sample_names[:15]
            if meta["encrypted_entries"] > 0:
                findings.append({
                    "id": "archive_encrypted",
                    "severity": "warn",
                    "label": "Archive contains password-protected entries",
                    "detail": f"{meta['encrypted_entries']} encrypted entry(s) cannot be inspected.",
                    "score": 20,
                })
    except zipfile.BadZipFile:
        findings.append({
            "id": "archive_corrupted",
            "severity": "warn",
            "label": "Corrupted or invalid ZIP/OpenXML container",
            "detail": "File header could not be parsed as a valid ZIP archive.",
            "score": 15,
        })
    return findings, list(dict.fromkeys(urls))[:20], meta


def _inspect_image(data: bytes) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    meta: dict = {}
    prev = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(data)) as img:
            meta["format"] = img.format
            meta["size"] = list(img.size)
            img.verify()
    except Image.DecompressionBombError:
        findings.append({
            "id": "image_bomb",
            "severity": "bad",
            "label": "Image exceeds safe pixel decompression limit",
            "detail": "Rejected potential image decompression bomb.",
            "score": 30,
        })
    except (UnidentifiedImageError, OSError):
        findings.append({
            "id": "image_corrupt",
            "severity": "warn",
            "label": "Image attachment is corrupted or malformed",
            "detail": "Image could not be verified cleanly.",
            "score": 12,
        })
    finally:
        Image.MAX_IMAGE_PIXELS = prev
    return findings, meta


def inspect_attachment(filename: str, data: bytes, content_type: str | None = None) -> dict:
    """Safely inspect an attachment in memory/isolated temp dir without executing it."""
    safe_name = Path(filename or "attachment.bin").name or "attachment.bin"
    ext = Path(safe_name).suffix.lower()
    suffixes = [s.lower() for s in Path(safe_name).suffixes]
    sha256 = hashlib.sha256(data).hexdigest()
    sig = _detect_signature(data)

    findings: list[dict] = []
    embedded_urls: list[str] = []
    meta: dict = {"signature": sig}

    if len(suffixes) >= 2 and suffixes[-1] in _HIGH_RISK_EXTS:
        findings.append({
            "id": "double_extension",
            "severity": "bad",
            "label": f"Suspicious double extension ({''.join(suffixes[-2:])})",
            "detail": f"Filename '{safe_name}' disguises an executable or script extension.",
            "score": 45,
        })
    elif ext in _HIGH_RISK_EXTS:
        findings.append({
            "id": "risky_extension",
            "severity": "bad",
            "label": f"High-risk executable or script attachment ({ext})",
            "detail": f"File extension '{ext}' can execute code on recipient devices.",
            "score": 40,
        })
    elif ext in _MACRO_OFFICE_EXTS:
        findings.append({
            "id": "macro_capable_ext",
            "severity": "warn",
            "label": f"Macro-capable Office format ({ext})",
            "detail": "Document format supports embedded macros.",
            "score": 10,
        })

    if not _signature_matches_ext(ext, sig):
        findings.append({
            "id": "signature_mismatch",
            "severity": "bad",
            "label": f"File signature mismatch (extension '{ext}', signature '{sig}')",
            "detail": "Actual file magic bytes do not match the declared file extension.",
            "score": 35,
        })

    if sig == "pe_executable" and ext not in _HIGH_RISK_EXTS:
        findings.append({
            "id": "disguised_executable",
            "severity": "bad",
            "label": "Disguised Windows PE executable (MZ header)",
            "detail": "File starts with an MZ executable header despite its filename.",
            "score": 50,
        })
    elif sig == "pe_executable" and len(suffixes) >= 2 and suffixes[-1] in _HIGH_RISK_EXTS:
        findings.append({
            "id": "masquerading_pe_executable",
            "severity": "bad",
            "label": "Confirmed Windows PE executable behind double extension",
            "detail": "File carries an MZ executable header disguised with a deceptive double extension.",
            "score": 25,
        })

    if sig == "pdf" or ext == ".pdf":
        pf, pu, pm = _inspect_pdf(data)
        findings.extend(pf)
        embedded_urls.extend(pu)
        meta.update(pm)
    elif sig == "zip_or_ooxml" or ext in (".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
        zf, zu, zm = _inspect_ooxml_or_zip(data, ext)
        findings.extend(zf)
        embedded_urls.extend(zu)
        meta.update(zm)
    elif sig == "ole2" or ext in (".doc", ".xls", ".ppt"):
        of, om = _inspect_ole2(data, safe_name)
        findings.extend(of)
        meta.update(om)
    elif sig in ("png", "jpeg", "gif") or ext in (".png", ".jpg", ".jpeg", ".gif"):
        imf, imm = _inspect_image(data)
        findings.extend(imf)
        meta.update(imm)

    # Filter non-document XML schema noise from OpenXML URIs
    filtered_urls = [
        u for u in dict.fromkeys(embedded_urls)
        if not any(d in u.lower() for d in ("schemas.openxmlformats.org", "schemas.microsoft.com", "w3.org"))
    ]

    risk_score = min(100, sum(f["score"] for f in findings))
    verdict = "Malicious" if risk_score >= 60 else "Suspicious" if risk_score >= 20 else "Safe"

    return {
        "filename": safe_name,
        "extension": ext,
        "content_type": content_type or "application/octet-stream",
        "size_bytes": len(data),
        "sha256": sha256,
        "signature": sig,
        "verdict": verdict,
        "risk_score": risk_score,
        "metadata": meta,
        "embedded_urls": filtered_urls[:20],
        "findings": findings,
        "virustotal": {"status": "not_requested"},
    }
