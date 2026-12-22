import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import History
from app.main import create_app
from app.modules.storage import ModuleStore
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
def client(tmp_path, model_dir, site_transport, resolver):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        rate_limit_per_minute=5,
        google_safe_browsing_api_key="",
        virustotal_api_key="",
        urlscan_api_key="",
    )
    (s.data_dir / "screenshots").mkdir(parents=True)
    reg = ModelRegistry(model_dir)
    reg.load()
    scanner = Scanner(
        s,
        reg,
        History(s.data_dir / "history.sqlite3"),
        _StubBrowser(),
        fetcher=SafeFetcher(s, transport=site_transport, resolver=resolver),
        intel=Intel(s, transport=httpx.MockTransport(lambda _: httpx.Response(500))),
        resolver=resolver,
    )
    with TestClient(create_app(s, scanner)) as c:
        yield c


def test_modules_health_and_isolation(client):
    r = client.get("/api/modules/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    ids = {m["id"] for m in body["modules"]}
    assert ids == {"qr", "email", "domain_intel", "visual_brand", "zero_day", "malicious_ads", "extension"}
    assert body["history"] == {}
    # Core health endpoint remains unchanged
    core = client.get("/api/health").json()
    assert core["status"] == "ok"
    assert set(core["model"]["loaded"]) == {"url", "content"}


def test_modules_history_empty_and_validation(client):
    assert client.get("/api/modules/history").json() == {"items": []}
    assert client.get("/api/modules/history?module=qr").json() == {"items": []}
    assert client.get("/api/modules/history?module=bad-name!").status_code == 400
    assert client.get("/api/modules/history/not-hex").status_code == 400
    assert client.get("/api/modules/history/" + "a" * 32).status_code == 404


def test_module_store_crud_and_isolation(tmp_path):
    store = ModuleStore(tmp_path / "modules.sqlite3")
    try:
        rec1 = {
            "id": "1" * 32,
            "created_utc": "2026-12-22T10:00:00+00:00",
            "module": "qr",
            "target_summary": "qr-sample.png",
            "verdict": "legitimate",
            "risk_score": 12,
            "confidence": 0.88,
            "source": "web",
        }
        rec2 = {
            "id": "2" * 32,
            "created_utc": "2026-12-22T10:01:00+00:00",
            "module": "email",
            "target_summary": "Subject: Verify account",
            "verdict": "phishing",
            "risk_score": 91,
            "confidence": 0.91,
            "source": "web",
        }
        store.add(rec1)
        store.add(rec2)
        assert store.stats() == {"email": 1, "qr": 1}
        assert len(store.recent()) == 2
        assert [x["id"] for x in store.recent(module="qr")] == ["1" * 32]
        assert store.get("2" * 32)["verdict"] == "phishing"
        store.prune(keep=1)
        assert [x["id"] for x in store.recent()] == ["2" * 32]
    finally:
        store.close()
