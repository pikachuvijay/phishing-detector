from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.db import History
from app.services.browser import Browser
from app.services.fetcher import SafeFetcher
from app.services.intel import Intel
from app.services.model import ModelRegistry
from app.services.scanner import Scanner


class _FakeResponse:
    def __init__(self, status: int = 200):
        self.status = status


class _FakePage:
    def __init__(self, scenario: str):
        self.scenario = scenario
        self.url = "about:blank"
        self.closed = False

    def on(self, event, cb):
        pass

    async def goto(self, url, wait_until="domcontentloaded", timeout=15000):
        if self.scenario == "chrome_error":
            self.url = "chrome-error://chromewebdata/"
            raise RuntimeError("ERR_BLOCKED")
        if self.scenario == "blank_fail":
            self.url = "about:blank"
            raise TimeoutError("Timed out")
        self.url = url
        return _FakeResponse(200)

    async def wait_for_load_state(self, state, timeout=2000):
        if self.scenario == "no_networkidle" and state == "networkidle":
            raise TimeoutError("networkidle never reached")

    async def screenshot(self, path, **kwargs):
        if self.scenario == "empty_file":
            Path(path).write_bytes(b"")
            return
        if self.scenario == "transient_shot_fail":
            raise RuntimeError("TargetClosedError")
        Path(path).write_bytes(b"\xff\xd8\xff\xe0" + b"0" * 64 + b"\xff\xd9")

    async def content(self):
        return "<html><head><title>Rendered</title></head><body><h1>Hello</h1></body></html>"

    async def title(self):
        return "Rendered"

    async def close(self):
        self.closed = True


class _FakeContext:
    def __init__(self, scenario: str):
        self.scenario = scenario
        self.page = _FakePage(scenario)
        self.closed = False

    async def route(self, pattern, handler):
        pass

    async def new_page(self):
        return self.page

    async def close(self):
        self.closed = True


class _FakeBrowserHandle:
    def __init__(self, scenarios: list[str]):
        self.scenarios = scenarios
        self.calls = 0
        self.contexts: list[_FakeContext] = []

    def is_connected(self):
        return True

    async def new_context(self, **kwargs):
        sc = self.scenarios[min(self.calls, len(self.scenarios) - 1)]
        self.calls += 1
        ctx = _FakeContext(sc)
        self.contexts.append(ctx)
        return ctx

    async def close(self):
        pass


async def test_browser_captures_even_when_networkidle_times_out(tmp_path):
    b = Browser(Settings(_env_file=None, data_dir=tmp_path))
    fake = _FakeBrowserHandle(["no_networkidle"])
    b._ensure = lambda: _async_val(fake)  # type: ignore[method-assign]
    out = tmp_path / "shot.jpg"
    res = await b.capture("https://example.com/", out)
    assert res["ok"] is True
    assert out.exists() and out.stat().st_size > 0
    assert fake.contexts[0].page.closed and fake.contexts[0].closed


async def test_browser_retries_once_on_transient_failure(tmp_path):
    b = Browser(Settings(_env_file=None, data_dir=tmp_path))
    fake = _FakeBrowserHandle(["transient_shot_fail", "ok"])
    b._ensure = lambda: _async_val(fake)  # type: ignore[method-assign]
    out = tmp_path / "retry.jpg"
    res = await b.capture("https://example.com/", out)
    assert res["ok"] is True
    assert fake.calls == 2
    assert out.exists() and out.stat().st_size > 0


async def test_browser_rejects_chrome_error_and_empty_file(tmp_path):
    b = Browser(Settings(_env_file=None, data_dir=tmp_path))
    fake_err = _FakeBrowserHandle(["chrome_error"])
    b._ensure = lambda: _async_val(fake_err)  # type: ignore[method-assign]
    res1 = await b.capture("https://blocked.example/", tmp_path / "err.jpg")
    assert res1["ok"] is False and "Navigation failed" in res1["error"]

    fake_empty = _FakeBrowserHandle(["empty_file"])
    b._ensure = lambda: _async_val(fake_empty)  # type: ignore[method-assign]
    res2 = await b.capture("https://empty.example/", tmp_path / "empty.jpg")
    assert res2["ok"] is False
    assert not (tmp_path / "empty.jpg").exists()


async def test_scanner_verdict_independent_of_screenshot_failure(tmp_path, model_dir, site_transport, resolver):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(_env_file=None, models_dir=model_dir, reports_dir=reports, data_dir=tmp_path / "data")
    (s.data_dir / "screenshots").mkdir(parents=True)
    reg = ModelRegistry(model_dir)
    reg.load()
    reg.reputable = frozenset({"example.com"})

    class _FailBrowser:
        available = True
        error = None

        async def capture(self, url, out_path):
            # Claim ok=True without creating file to also test Scanner's file-existence guard
            return {"ok": True, "final_url": url, "title": "x", "html": "", "blocked_requests": 0}

        async def close(self):
            pass

    sc = Scanner(
        s,
        reg,
        History(s.data_dir / "h.sqlite3"),
        _FailBrowser(),
        fetcher=SafeFetcher(s, transport=site_transport, resolver=resolver),
        intel=Intel(s, transport=httpx.MockTransport(lambda _: httpx.Response(200, json={}))),
        whois_fn=lambda d: _async_val({"available": True, "domain": d, "age_days": 5000}),
        tls_fn=lambda t: _async_val({"available": True, "verified": True, "issuer": "CA", "expired": False, "self_signed": False}),
        resolver=resolver,
    )
    res = await sc.scan("https://example.com/")
    assert res["verdict"] == "legitimate"
    assert res["screenshot_url"] is None
    assert res["screenshot_error"] is not None


async def _async_val(v):
    return v


def test_screenshot_endpoint_serves_jpeg_with_cors_for_url_and_qr(tmp_path, model_dir, site_transport, resolver):
    from fastapi.testclient import TestClient

    from app.main import create_app

    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        screenshot_enabled=True,
        cors_origin_regex=r"^https://phishguard-web(-[a-z0-9]+)?\.onrender\.com$",
    )
    (s.data_dir / "screenshots").mkdir(parents=True)
    reg = ModelRegistry(model_dir)
    reg.load()
    reg.reputable = frozenset({"example.com"})

    class _OkBrowser:
        available = True
        error = None

        async def capture(self, url, out_path):
            Path(out_path).write_bytes(b"\xff\xd8\xff\xe0" + b"0" * 64 + b"\xff\xd9")
            return {"ok": True, "final_url": url, "title": "Example", "html": "", "blocked_requests": 0}

        async def close(self):
            pass

    sc = Scanner(
        s,
        reg,
        History(s.data_dir / "h.sqlite3"),
        _OkBrowser(),
        fetcher=SafeFetcher(s, transport=site_transport, resolver=resolver),
        intel=Intel(s, transport=httpx.MockTransport(lambda _: httpx.Response(200, json={}))),
        whois_fn=lambda d: _async_val({"available": True, "domain": d, "age_days": 5000}),
        tls_fn=lambda t: _async_val({"available": True, "verified": True, "issuer": "CA", "expired": False, "self_signed": False}),
        resolver=resolver,
    )
    origin = "https://phishguard-web-oua2.onrender.com"
    with TestClient(create_app(s, sc)) as client:
        r_url = client.post("/api/scan", json={"url": "https://example.com/", "use_cache": False}, headers={"Origin": origin})
        assert r_url.status_code == 200
        shot_url = r_url.json()["screenshot_url"]
        assert shot_url and shot_url.startswith("/api/screenshots/") and shot_url.endswith(".jpg")

        r_img = client.get(shot_url, headers={"Origin": origin})
        assert r_img.status_code == 200
        assert r_img.headers["content-type"] == "image/jpeg"
        assert r_img.headers.get("access-control-allow-origin") == origin

        r_qr = client.post(
            "/api/modules/qr/scan-payload",
            json={"payload": "https://example.com/", "source": "live_camera", "use_cache": False},
            headers={"Origin": origin},
        )
        assert r_qr.status_code == 200
        qr_shot = r_qr.json()["items"][0]["url_scan"]["screenshot_url"]
        assert qr_shot and qr_shot.startswith("/api/screenshots/") and qr_shot.endswith(".jpg")


async def test_browser_slow_unreachable_and_timeout_cleanup(tmp_path):
    import asyncio
    import time

    # 1. Slow website where load event stalls: domcontentloaded succeeds and screenshot completes fast
    b_slow = Browser(Settings(_env_file=None, data_dir=tmp_path, screenshot_timeout_s=8.0))
    fake_slow = _FakeBrowserHandle(["no_networkidle"])
    b_slow._ensure = lambda: _async_val(fake_slow)  # type: ignore[method-assign]
    t0 = time.perf_counter()
    res_slow = await b_slow.capture("https://slow.example/", tmp_path / "slow.jpg")
    elapsed = time.perf_counter() - t0
    assert res_slow["ok"] is True
    assert elapsed < 3.0
    assert fake_slow.contexts[0].page.closed and fake_slow.contexts[0].closed

    # 2. Unreachable website (about:blank + TimeoutError)
    b_unreach = Browser(Settings(_env_file=None, data_dir=tmp_path, screenshot_timeout_s=6.0))
    fake_unreach = _FakeBrowserHandle(["blank_fail"])
    b_unreach._ensure = lambda: _async_val(fake_unreach)  # type: ignore[method-assign]
    res_unreach = await b_unreach.capture("https://unreachable.invalid/", tmp_path / "unreach.jpg")
    assert res_unreach["ok"] is False
    assert "Navigation failed" in res_unreach["error"]
    assert fake_unreach.contexts[0].page.closed and fake_unreach.contexts[0].closed

    # 3. Overall capture timeout when _capture_once hangs
    b_timeout = Browser(Settings(_env_file=None, data_dir=tmp_path, screenshot_timeout_s=6.0))
    fake_ok = _FakeBrowserHandle(["ok"])
    b_timeout._ensure = lambda: _async_val(fake_ok)  # type: ignore[method-assign]

    async def _hang(*args, **kwargs):
        await asyncio.sleep(10)
        return {"ok": True}

    b_timeout._capture_once = _hang  # type: ignore[method-assign]
    orig_wait_for = asyncio.wait_for

    async def _fast_wait(coro, timeout=None):
        return await orig_wait_for(coro, timeout=min(timeout or 0.1, 0.1))

    asyncio.wait_for = _fast_wait  # type: ignore[assignment]
    try:
        res_to = await b_timeout.capture("https://hang.example/", tmp_path / "hang.jpg")
    finally:
        asyncio.wait_for = orig_wait_for  # type: ignore[assignment]
    assert res_to["ok"] is False
    assert "timed out" in res_to["error"].lower()
    assert not (tmp_path / "hang.jpg").exists()
