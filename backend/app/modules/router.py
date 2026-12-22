"""Central router registration for modular PhishGuard capabilities."""

from __future__ import annotations

import re

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request

from ..config import Settings
from ..services.limits import RateLimiter
from .base import PLANNED_MODULES
from .email.router import router as email_router
from .extension.router import router as extension_router
from .ml_registry import ModuleModelRegistry
from .qr.router import router as qr_router
from .storage import ModuleStore

_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_MODULE_RE = re.compile(r"^[a-z0-9_]{1,32}$")

router = APIRouter(prefix="/api/modules", tags=["modules"])


def _store(request: Request) -> ModuleStore:
    return request.app.state.module_store


def _models(request: Request) -> ModuleModelRegistry:
    return request.app.state.module_models


@router.get("/health")
async def modules_health(request: Request):
    models = _models(request)
    store = _store(request)
    loaded_versions = models.versions
    modules = []
    for mod in PLANNED_MODULES:
        d = mod.as_dict()
        if mod.id in loaded_versions:
            d["model_version"] = loaded_versions[mod.id]
        modules.append(d)
    return {
        "status": "ok",
        "modules": modules,
        "models": models.info(),
        "history": store.stats(),
    }


@router.get("/history")
async def modules_history(
    request: Request,
    module: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
):
    if module is not None and not _MODULE_RE.match(module):
        raise HTTPException(400, "Invalid module name.")
    return {"items": _store(request).recent(module=module, limit=limit)}


@router.get("/history/{scan_id}")
async def modules_history_item(scan_id: str, request: Request):
    if not _ID_RE.match(scan_id):
        raise HTTPException(400, "Invalid module scan id.")
    item = _store(request).get(scan_id)
    if not item:
        raise HTTPException(404, "Module scan not found.")
    return item


def register_modules(app: FastAPI, settings: Settings) -> None:
    """Attach isolated module state and routers without altering core scanner routes."""
    app.state.module_store = ModuleStore(settings.data_dir / "modules.sqlite3")
    module_models = ModuleModelRegistry(settings.models_dir)
    module_models.load()
    app.state.module_models = module_models
    app.state.extension_limiter = RateLimiter(settings.extension_rate_limit_per_minute)
    app.include_router(router)
    app.include_router(qr_router)
    app.include_router(email_router)
    app.include_router(extension_router)
