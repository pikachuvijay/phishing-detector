"""FastAPI routes for the QR Code Phishing Detection module."""

from __future__ import annotations

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ...services.limits import RateLimiter
from .decoder import MAX_UPLOAD_BYTES, ImageTooLargeError, InvalidImageError
from .service import QrService

router = APIRouter(prefix="/api/modules/qr", tags=["qr"])

_qr_limiter = RateLimiter(per_minute=20)


class QrPayloadRequest(BaseModel):
    payload: str = Field(..., min_length=1, max_length=4096)
    source: str = Field(default="live_camera", pattern="^(live_camera|manual)$")
    use_cache: bool = True


def _service(request: Request) -> QrService:
    return QrService(request.app.state.scanner, request.app.state.module_store)


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "unknown"


@router.post("/scan-image")
async def scan_qr_image(
    request: Request,
    file: UploadFile = File(...),
    use_cache: bool = Form(True),
):
    allowed, retry = _qr_limiter.check(_client_ip(request))
    if not allowed:
        return JSONResponse(
            {"detail": f"Rate limit exceeded. Try again in {retry}s.", "code": "rate_limited"},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )

    chunks = bytearray()
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        chunks.extend(chunk)
        if len(chunks) > MAX_UPLOAD_BYTES:
            return JSONResponse(
                {"detail": f"Image exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.", "code": "image_too_large"},
                status_code=413,
            )

    try:
        return await _service(request).scan_image(
            bytes(chunks),
            filename=file.filename or "upload",
            content_type=file.content_type,
            use_cache=use_cache,
        )
    except ImageTooLargeError as exc:
        return JSONResponse({"detail": str(exc), "code": "image_too_large"}, status_code=413)
    except InvalidImageError as exc:
        return JSONResponse({"detail": str(exc), "code": "invalid_image"}, status_code=400)


@router.post("/scan-payload")
async def scan_qr_payload(body: QrPayloadRequest, request: Request):
    allowed, retry = _qr_limiter.check(_client_ip(request))
    if not allowed:
        return JSONResponse(
            {"detail": f"Rate limit exceeded. Try again in {retry}s.", "code": "rate_limited"},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )
    return await _service(request).scan_payload(body.payload, source=body.source, use_cache=body.use_cache)


@router.get("/history")
async def qr_history(request: Request, limit: int = Query(default=20, ge=1, le=200)):
    return {"items": request.app.state.module_store.recent(module="qr", limit=limit)}
