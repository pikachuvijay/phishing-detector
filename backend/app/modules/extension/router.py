"""FastAPI routes for the Chrome Browser Protection Extension."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ...security.ssrf import UnsafeURLError
from ...services.limits import RateLimiter
from ...services.scanner import ModelNotReady
from .service import check_extension_url

router = APIRouter(prefix="/api/extension", tags=["extension"])


class ExtensionCheckRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    use_cache: bool = True


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "unknown"


@router.post("/check-url")
async def extension_check_url(body: ExtensionCheckRequest, request: Request):
    limiter: RateLimiter = request.app.state.extension_limiter
    allowed, retry = limiter.check(_client_ip(request))
    if not allowed:
        return JSONResponse(
            {"detail": f"Extension rate limit exceeded. Try again in {retry}s.", "code": "rate_limited"},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )
    try:
        return await check_extension_url(request.app.state.scanner, body.url, use_cache=body.use_cache)
    except UnsafeURLError as exc:
        return JSONResponse({"detail": str(exc), "code": "invalid_url"}, status_code=400)
    except ModelNotReady as exc:
        return JSONResponse({"detail": f"Model not ready: {exc}", "code": "model_not_ready"}, status_code=503)
