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


async def test_browser_launch_timeout_cleans_up_and_respects_concurrency(tmp_path):
    import asyncio

    s = Settings(_env_file=None, data_dir=tmp_path, browser_launch_timeout_s=0.05, browser_concurrency=1)
    b = Browser(s)
    assert b._sem._value == 1

    reset_called = False

    async def _slow_ensure():
        await asyncio.sleep(1.0)
        return _FakeBrowserHandle(["ok"])

    async def _track_reset():
        nonlocal reset_called
        reset_called = True

    b._ensure = _slow_ensure  # type: ignore[method-assign]
    b._reset_browser = _track_reset  # type: ignore[method-assign]

    orig_wait_for = asyncio.wait_for

    async def _short_wait(coro, timeout=None):
        return await orig_wait_for(coro, timeout=min(timeout or 0.05, 0.05))

    asyncio.wait_for = _short_wait  # type: ignore[assignment]
    try:
        res = await b.capture("https://example.com/", tmp_path / "launch_to.jpg")
    finally:
        asyncio.wait_for = orig_wait_for  # type: ignore[assignment]

    assert res["ok"] is False
    assert "launch timed out" in res["error"].lower()
    assert reset_called is True
    assert not (tmp_path / "launch_to.jpg").exists()


async def test_cold_launch_uses_22s_budget_warm_uses_15s_and_retry_is_bounded(tmp_path):
    import asyncio

    s = Settings(_env_file=None, data_dir=tmp_path)  # defaults: launch=22.0, screenshot=15.0, total_scan=40.0
    b = Browser(s)
    recorded_ensure_timeouts: list[float] = []
    recorded_capture_timeouts: list[float] = []

    fake_ok = _FakeBrowserHandle(["ok"])

    async def _fake_ensure_cold():
        return fake_ok

    b._ensure = _fake_ensure_cold  # type: ignore[method-assign]
    orig_wait_for = asyncio.wait_for

    async def _spy_wait_for(coro, timeout=None):
        name = getattr(getattr(coro, "cr_code", None), "co_name", "")
        if name == "_fake_ensure_cold":
            recorded_ensure_timeouts.append(timeout)
        elif name == "_capture_once":
            recorded_capture_timeouts.append(timeout)
        return await orig_wait_for(coro, timeout=timeout)

    asyncio.wait_for = _spy_wait_for  # type: ignore[assignment]
    try:
        # Cold launch (self._browser is None)
        res_cold = await b.capture("https://example.com/", tmp_path / "cold.jpg")
        assert res_cold["ok"] is True
        assert recorded_ensure_timeouts[-1] == pytest.approx(22.0, abs=0.2)
        assert recorded_capture_timeouts[-1] > 15.0  # cold budget is 32s, not capped at 15s

        # Warm capture (self._browser is connected)
        b._browser = fake_ok
        res_warm = await b.capture("https://example.com/", tmp_path / "warm.jpg")
        assert res_warm["ok"] is True
        assert recorded_capture_timeouts[-1] <= 15.0
    finally:
        asyncio.wait_for = orig_wait_for  # type: ignore[assignment]


async def test_cleanup_locked_does_not_deadlock_under_lock_or_cancellation(tmp_path):
    import asyncio

    s = Settings(_env_file=None, data_dir=tmp_path, browser_launch_timeout_s=5.0)
    b = Browser(s)

    class _Closable:
        def __init__(self):
            self.closed = False
            self.stopped = False

        async def close(self):
            self.closed = True

        async def stop(self):
            self.stopped = True

    c = _Closable()
    b._browser = c
    b._pw = c

    # Calling _cleanup_locked while self._lock is already held must not deadlock
    async with b._lock:
        await asyncio.wait_for(b._cleanup_locked(), timeout=1.0)
    assert c.closed is True
    assert c.stopped is True
    assert b._browser is None and b._pw is None

    # Even if browser.close() hangs, _cleanup_locked bounds cleanup and clears handles
    class _HangingBrowser:
        async def close(self):
            await asyncio.sleep(10.0)

    b._browser = _HangingBrowser()
    b._pw = _Closable()
    async with b._lock:
        await asyncio.wait_for(b._cleanup_locked(), timeout=3.0)
    assert b._browser is None and b._pw is None


async def test_url_scan_with_screenshots_disabled_never_launches_chromium(
    tmp_path, model_dir, site_transport, resolver, monkeypatch
):
    from fastapi.testclient import TestClient
    import playwright.async_api as pw_async

    from app.main import create_app

    def _boom_playwright():
        raise AssertionError("Playwright must not be launched when screenshot_enabled=False")

    monkeypatch.setattr(pw_async, "async_playwright", _boom_playwright)

    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        screenshot_enabled=False,
        google_safe_browsing_api_key="k",
    )
    (s.data_dir / "screenshots").mkdir(parents=True)
    reg = ModelRegistry(model_dir)
    reg.load()
    reg.reputable = frozenset({"example.com"})

    browser = Browser(s)
    # Direct _ensure() and capture() must also refuse to launch Chromium
    assert await browser._ensure() is None
    direct_res = await browser.capture("https://example.com/", tmp_path / "unused.jpg")
    assert direct_res == {"ok": False, "error": "Screenshots disabled."}
    assert not (tmp_path / "unused.jpg").exists()

    def _gsb(req):
        if "safebrowsing" in str(req.url):
            body = json.loads(req.content)
            flagged = any("paypal" in e["url"] for e in body["threatInfo"]["threatEntries"])
            return httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]} if flagged else {})
        return httpx.Response(200, json={})

    sc = Scanner(
        s,
        reg,
        History(s.data_dir / "h.sqlite3"),
        browser,
        fetcher=SafeFetcher(s, transport=site_transport, resolver=resolver),
        intel=Intel(s, transport=httpx.MockTransport(_gsb)),
        whois_fn=lambda d: _async_val({"available": True, "domain": d, "age_days": 5000}),
        tls_fn=lambda t: _async_val({"available": True, "verified": True, "issuer": "CA", "expired": False, "self_signed": False}),
        resolver=resolver,
    )

    with TestClient(create_app(s, sc)) as client:
        h = client.get("/api/health").json()
        assert h["status"] == "ok"
        assert h["browser"]["enabled"] is False
        assert h["browser"]["available"] is None

        r_legit = client.post("/api/scan", json={"url": "https://example.com/", "use_cache": False})
        assert r_legit.status_code == 200
        d_legit = r_legit.json()
        assert d_legit["verdict"] == "legitimate"
        assert d_legit["screenshot_url"] is None
        assert "disabled" in (d_legit["screenshot_error"] or "").lower()

        r_phish = client.post("/api/scan", json={"url": "https://login-paypal-secure.example.com/login", "use_cache": False})
        assert r_phish.status_code == 200
        d_phish = r_phish.json()
        assert d_phish["verdict"] == "phishing"
        assert d_phish["screenshot_url"] is None
        assert "disabled" in (d_phish["screenshot_error"] or "").lower()
    assert browser._browser is None and browser._pw is None
