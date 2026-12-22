"""FastAPI routes for Email Phishing Detection & Attachment Security."""

from __future__ import annotations

import re

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ...services.limits import RateLimiter
from .attachments import MAX_ATTACHMENT_BYTES
from .parser import MAX_EML_BYTES, InvalidEmailError
from .service import EmailService

router = APIRouter(prefix="/api/modules/email", tags=["email"])

_email_limiter = RateLimiter(per_minute=20)
_ID_RE = re.compile(r"^[0-9a-f]{32}$")


class ManualEmailRequest(BaseModel):
    sender: str = Field(default="", max_length=512)
    recipient: str = Field(default="", max_length=512)
    reply_to: str = Field(default="", max_length=512)
    subject: str = Field(default="", max_length=1000)
    body_text: str = Field(default="", max_length=200_000)
    body_html: str = Field(default="", max_length=300_000)
    raw_headers: str = Field(default="", max_length=100_000)
    check_external_intel: bool = False


def _service(request: Request) -> EmailService:
    return EmailService(request.app.state.scanner, request.app.state.module_store)


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "unknown"


async def _read_bounded(file: UploadFile, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise OverflowError(f"File exceeds {max_bytes // (1024 * 1024)} MB upload limit.")
    return bytes(buf)


@router.post("/analyze")
async def analyze_email_manual(body: ManualEmailRequest, request: Request):
    allowed, retry = _email_limiter.check(_client_ip(request))
    if not allowed:
        return JSONResponse(
            {"detail": f"Rate limit exceeded. Try again in {retry}s.", "code": "rate_limited"},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )
    return await _service(request).analyze_manual(
        sender=body.sender,
        recipient=body.recipient,
        reply_to=body.reply_to,
        subject=body.subject,
        body_text=body.body_text,
        body_html=body.body_html,
        raw_headers=body.raw_headers,
        check_external_intel=body.check_external_intel,
    )


@router.post("/analyze-eml")
async def analyze_eml_upload(
    request: Request,
    file: UploadFile = File(...),
    check_external_intel: bool = Form(False),
):
    allowed, retry = _email_limiter.check(_client_ip(request))
    if not allowed:
        return JSONResponse(
            {"detail": f"Rate limit exceeded. Try again in {retry}s.", "code": "rate_limited"},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )
    try:
        raw = await _read_bounded(file, MAX_EML_BYTES)
        return await _service(request).analyze_eml(
            raw,
            filename=file.filename or "message.eml",
            check_external_intel=check_external_intel,
        )
    except OverflowError as exc:
        return JSONResponse({"detail": str(exc), "code": "file_too_large"}, status_code=413)
    except InvalidEmailError as exc:
        return JSONResponse({"detail": str(exc), "code": "invalid_email"}, status_code=400)


@router.post("/analyze-attachment")
async def analyze_attachment_upload(
    request: Request,
    file: UploadFile = File(...),
    check_external_intel: bool = Form(False),
):
    allowed, retry = _email_limiter.check(_client_ip(request))
    if not allowed:
        return JSONResponse(
            {"detail": f"Rate limit exceeded. Try again in {retry}s.", "code": "rate_limited"},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )
    try:
        raw = await _read_bounded(file, MAX_ATTACHMENT_BYTES)
        if not raw:
            return JSONResponse({"detail": "Uploaded attachment is empty.", "code": "empty_file"}, status_code=400)
        return await _service(request).analyze_attachment(
            raw,
            filename=file.filename or "attachment.bin",
            content_type=file.content_type,
            check_external_intel=check_external_intel,
        )
    except OverflowError as exc:
        return JSONResponse({"detail": str(exc), "code": "file_too_large"}, status_code=413)


@router.get("/history")
async def email_history(request: Request, limit: int = Query(default=20, ge=1, le=200)):
    return {"items": request.app.state.module_store.recent(module="email", limit=limit)}


@router.get("/report/{scan_id}")
async def email_report(scan_id: str, request: Request):
    if not _ID_RE.match(scan_id):
        raise HTTPException(400, "Invalid email scan id.")
    item = request.app.state.module_store.get(scan_id)
    if not item or item.get("module") != "email":
        raise HTTPException(404, "Email scan report not found.")
    return item
