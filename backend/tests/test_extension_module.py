import json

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
def ext_client(tmp_path, model_dir, site_transport, resolver):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        cors_origins="http://localhost:8080",
        extension_origin="chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        rate_limit_per_minute=2,
        extension_rate_limit_per_minute=4,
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


def test_extension_cors_exact_origin_only():
    s = Settings(
        _env_file=None,
        cors_origins="http://localhost:8080,*",
        extension_origin="chrome-extension://abcdefghijklmnopabcdefghijklmnop",
    )
    assert s.cors_list == ["http://localhost:8080", "chrome-extension://abcdefghijklmnopabcdefghijklmnop"]
    bad = Settings(_env_file=None, cors_origins="http://localhost:8080", extension_origin="https://evil.example")
    assert bad.cors_list == ["http://localhost:8080"]
    wild = Settings(_env_file=None, cors_origins="http://localhost:8080", extension_origin="chrome-extension://*")
    assert wild.cors_list == ["http://localhost:8080"]


def test_extension_cors_headers(ext_client):
    allowed = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    r_ok = ext_client.options(
        "/api/extension/check-url",
        headers={"Origin": allowed, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "Content-Type"},
    )
    assert r_ok.status_code == 200
    assert r_ok.headers.get("access-control-allow-origin") == allowed

    r_other = ext_client.options(
        "/api/extension/check-url",
        headers={"Origin": "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "Access-Control-Request-Method": "POST"},
    )
    assert r_other.headers.get("access-control-allow-origin") is None


def test_extension_check_url_and_isolated_rate_limit(ext_client):
    r = ext_client.post("/api/extension/check-url", json={"url": "https://example.com/"})
    assert r.status_code == 200
    d = r.json()
    assert d["verdict"] == "legitimate"
    assert d["fast_path"] is True
    assert d["reputable_domain"] is True
    assert isinstance(d["explanations"], list)

    # Blocks private/unsafe URLs
    bad = ext_client.post("/api/extension/check-url", json={"url": "http://127.0.0.1/"})
    assert bad.status_code == 400 and bad.json()["code"] == "invalid_url"

    # Exhausts dedicated extension rate limiter (limit=4) without exhausting /api/scan (limit=2)
    codes = [ext_client.post("/api/extension/check-url", json={"url": "https://example.com/"}).status_code for _ in range(4)]
    assert 429 in codes
    scan_res = ext_client.post("/api/scan", json={"url": "https://example.com/"})
    assert scan_res.status_code == 200
