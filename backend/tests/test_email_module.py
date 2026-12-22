from __future__ import annotations

import io
import json
import zipfile
from email.message import EmailMessage

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import History
from app.main import create_app
from app.services.fetcher import SafeFetcher
from app.services.intel import Intel
from app.services.model import ModelRegistry
from app.services.scanner import Scanner


class _StubBrowser:
    available = False
    error = "stub"

    async def capture(self, url, out_path):
        return {"ok": False, "error": "stub", "blocked_requests": 0}

    async def close(self):
        pass


@pytest.fixture
def email_client(tmp_path, model_dir, site_transport, resolver):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        rate_limit_per_minute=20,
        google_safe_browsing_api_key="",
        virustotal_api_key="",
        urlscan_api_key="",
    )
    (s.data_dir / "screenshots").mkdir(parents=True)
    reg = ModelRegistry(model_dir)
    reg.load()
    reg.reputable = frozenset({"example.com"})
    scanner = Scanner(
        s,
        reg,
        History(s.data_dir / "history.sqlite3"),
        _StubBrowser(),
        fetcher=SafeFetcher(s, transport=site_transport, resolver=resolver),
        intel=Intel(s, transport=httpx.MockTransport(lambda _: httpx.Response(200, json={}))),
        resolver=resolver,
    )
    with TestClient(create_app(s, scanner)) as c:
        yield c


def _build_eml(
    *,
    sender: str = "Alice <alice@example.com>",
    to: str = "bob@example.com",
    reply_to: str = "",
    subject: str = "Weekly update",
    text: str = "Here is the update: https://example.com/",
    html: str = "",
    auth_header: str = "",
    attachments: list[tuple[str, bytes, str]] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    if auth_header:
        msg["Authentication-Results"] = auth_header
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for fname, data, mime in attachments or []:
        maintype, subtype = mime.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    return msg.as_bytes()


def test_legitimate_email_and_untrusted_auth_header(email_client):
    # Even if Authentication-Results claims pass, uploaded .eml must NOT report verified pass
    eml = _build_eml(auth_header="mx.example; spf=pass; dkim=pass; dmarc=pass")
    r = email_client.post(
        "/api/modules/email/analyze-eml",
        files={"file": ("legit.eml", eml, "message/rfc822")},
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["verdict"] == "Safe"
    auth = d["sender_report"]["authentication"]
    assert auth["spf"]["status"] == "unverified_header_only"
    assert auth["spf"]["provenance"] == "untrusted_header"
    assert d["urls"][0]["verdict"] == "legitimate"


def test_phishing_spoofed_email_with_multiple_urls(email_client):
    r = email_client.post(
        "/api/modules/email/analyze",
        json={
            "sender": "PayPal Security <alert@evil-check.top>",
            "reply_to": "collector@another.tk",
            "subject": "URGENT: Your account suspended - verify OTP immediately",
            "body_text": "Verify at https://login-paypal-secure.example.com/login or https://example.com/",
            "body_html": '<p>Click <a href="https://login-paypal-secure.example.com/login">https://paypal.com/verify</a></p>',
            "raw_headers": "Authentication-Results: mx.local; spf=fail; dkim=fail",
        },
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["verdict"] == "Malicious"
    assert d["risk_score"] >= 65
    ids = {x["id"] for x in d["reasons"]}
    assert "display_name_brand_spoof" in ids
    assert "reply_to_mismatch" in ids
    assert "html_anchor_mismatch" in ids
    assert "auth_spf_fail" in ids

    # Report & history isolation
    hist = email_client.get("/api/modules/email/history").json()["items"]
    assert len(hist) == 1 and hist[0]["id"] == d["id"]
    rep = email_client.get(f"/api/modules/email/report/{d['id']}").json()
    assert rep["id"] == d["id"]
    # Core URL history remains untouched
    assert email_client.get("/api/history").json()["items"] == []


def test_malformed_and_oversized_eml(email_client):
    r_empty = email_client.post("/api/modules/email/analyze-eml", files={"file": ("e.eml", b"", "message/rfc822")})
    assert r_empty.status_code == 400 and r_empty.json()["code"] == "invalid_email"

    r_garbage = email_client.post("/api/modules/email/analyze-eml", files={"file": ("bad.eml", b"not-an-email", "message/rfc822")})
    assert r_garbage.status_code == 400 and r_garbage.json()["code"] == "invalid_email"

    r_big = email_client.post(
        "/api/modules/email/analyze-eml",
        files={"file": ("huge.eml", b"Subject: x\n\n" + b"A" * (12 * 1024 * 1024 + 50), "message/rfc822")},
    )
    assert r_big.status_code == 413 and r_big.json()["code"] == "file_too_large"


def test_attachment_security_double_ext_pdf_js_and_archives(email_client):
    # 1. Double-extension disguised executable (MZ header inside .pdf.exe)
    r_exe = email_client.post(
        "/api/modules/email/analyze-attachment",
        files={"file": ("../../invoice.pdf.exe", b"MZ" + b"\x00" * 40, "application/octet-stream")},
    )
    assert r_exe.status_code == 200
    d_exe = r_exe.json()
    assert d_exe["verdict"] == "Malicious"
    assert d_exe["attachments"][0]["filename"] == "invoice.pdf.exe"
    assert any(f["id"] == "double_extension" for f in d_exe["attachments"][0]["findings"])

    # 2. PDF with JavaScript indicator
    fake_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF"
    r_pdf = email_client.post(
        "/api/modules/email/analyze-attachment",
        files={"file": ("statement.pdf", fake_pdf, "application/pdf")},
    )
    assert r_pdf.status_code == 200
    assert any(f["id"] == "pdf_active_content" for f in r_pdf.json()["attachments"][0]["findings"])

    # 3. ZIP containing dangerous script
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("payload.ps1", "Write-Host 'harmless test'")
    r_zip = email_client.post(
        "/api/modules/email/analyze-attachment",
        files={"file": ("docs.zip", zbuf.getvalue(), "application/zip")},
    )
    assert r_zip.status_code == 200
    assert any(f["id"] == "archive_dangerous_member" for f in r_zip.json()["attachments"][0]["findings"])


def test_inconclusive_when_external_intel_requested_and_missing(email_client):
    r = email_client.post(
        "/api/modules/email/analyze",
        json={"sender": "friend@example.com", "subject": "Hi", "body_text": "See you soon.", "check_external_intel": True},
    )
    assert r.status_code == 200
    assert r.json()["verdict"] in ("Safe", "Unknown / Inconclusive")


def test_eml_multiple_attachments_and_encrypted_zip_flag(email_client):
    # Craft a ZIP byte buffer with bit 0 (encrypted flag) set in local & central header
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("secret.txt", "locked")
    raw_zip = bytearray(zbuf.getvalue())
    # Set general purpose bit flag 0 (encrypted) in local file header (offset 6) and central directory
    raw_zip[6] |= 0x01
    cd_idx = raw_zip.find(b"PK\x01\x02")
    if cd_idx != -1:
        raw_zip[cd_idx + 8] |= 0x01

    eml = _build_eml(
        subject="Multi attachment test",
        text="See attached files.",
        attachments=[
            ("archive.zip", bytes(raw_zip), "application/zip"),
            ("photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, "image/png"),
        ],
    )
    r = email_client.post("/api/modules/email/analyze-eml", files={"file": ("multi.eml", eml, "message/rfc822")})
    assert r.status_code == 200
    d = r.json()
    assert len(d["attachments"]) == 2
    assert any(f["id"] == "archive_encrypted" for f in d["attachments"][0]["findings"])


async def test_virustotal_file_hash_lookup_never_uploads_bytes(tmp_path):
    calls = []

    def vt_handler(req):
        calls.append((req.method, str(req.url)))
        return httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50, "undetected": 5}}}},
        )

    s = Settings(_env_file=None, virustotal_api_key="vt-test")
    intel = Intel(s, transport=httpx.MockTransport(vt_handler))
    res = await intel.virustotal_file_hash("a" * 64)
    assert res["status"] == "ok" and res["malicious"] == 12
    assert calls == [("GET", "https://www.virustotal.com/api/v3/files/" + "a" * 64)]
