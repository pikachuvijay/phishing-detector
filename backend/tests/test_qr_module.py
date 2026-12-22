from __future__ import annotations

import io
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.config import Settings
from app.db import History
from app.main import create_app
from app.services.fetcher import SafeFetcher
from app.services.intel import Intel
from app.services.model import ModelRegistry
from app.services.scanner import Scanner


def _gf_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return res


def _rs_encode(data: list[int], nsym: int) -> list[int]:
    gen = [1]
    for i in range(nsym):
        nxt = [0] * (len(gen) + 1)
        root = 1
        for _ in range(i):
            root = _gf_mul(root, 2)
        for j, g in enumerate(gen):
            nxt[j] ^= g
            nxt[j + 1] ^= _gf_mul(g, root)
        gen = nxt
    rem = list(data) + [0] * nsym
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j, g in enumerate(gen):
                rem[i + j] ^= _gf_mul(g, coef)
    return rem[len(data):]


def make_qr_image(text: str, fmt: str = "PNG", scale: int = 8, border: int = 4) -> Image.Image:
    """Minimal deterministic Version 2-L (25x25) byte-mode QR code generator for tests (up to 32 bytes)."""
    raw = text.encode("utf-8")
    assert len(raw) <= 32, "Test helper supports up to 32 bytes (Version 2-L)"
    bits = "0100" + f"{len(raw):08b}" + "".join(f"{b:08b}" for b in raw)
    cap_bits = 34 * 8  # Version 2-L data codewords = 34
    bits += "0" * min(4, cap_bits - len(bits))
    while len(bits) % 8:
        bits += "0"
    codewords = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    pad = [0xEC, 0x11]
    while len(codewords) < 34:
        codewords.append(pad[len(codewords) % 2])
    ecc = _rs_encode(codewords, 10)  # Version 2-L ECC codewords = 10
    stream = "".join(f"{b:08b}" for b in codewords + ecc) + "0" * 7

    size = 25
    mat = [[None] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_mod(r: int, c: int, val: bool, res: bool = True) -> None:
        mat[r][c] = val
        if res:
            reserved[r][c] = True

    def place_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6 and (dr in (0, 6) or dc in (0, 6))
                    in_inner = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_mod(r, c, in_outer or in_inner)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Alignment pattern at (18, 18) for Version 2
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            set_mod(18 + dr, 18 + dc, abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0))

    for i in range(8, size - 8):
        set_mod(6, i, i % 2 == 0)
        set_mod(i, 6, i % 2 == 0)

    set_mod(4 * 2 + 9, 8, True)
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(size - 8, size):
        reserved[8][i] = True
        reserved[i][8] = True

    # Place data bits with mask 0 ((r + c) % 2 == 0)
    idx = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not reserved[r][c]:
                    bit = stream[idx] == "1" if idx < len(stream) else False
                    idx += 1
                    mat[r][c] = bit ^ ((r + c) % 2 == 0)
        up = not up
        col -= 2

    # Format info for EC=L (01), mask=0 (000) -> 0b01000 -> BCH+mask = 0x77C4 -> "111011111000100"
    fmt_bits = "111011111000100"
    coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    coords2 = [(24, 8), (23, 8), (22, 8), (21, 8), (20, 8), (19, 8), (18, 8), (8, 17), (8, 18), (8, 19), (8, 20), (8, 21), (8, 22), (8, 23), (8, 24)]
    for b, (r, c) in zip(fmt_bits, coords1):
        mat[r][c] = b == "1"
    for b, (r, c) in zip(fmt_bits, coords2):
        mat[r][c] = b == "1"

    total = (size + 2 * border) * scale
    img = Image.new("RGB", (total, total), "white")
    px = img.load()
    for r in range(size):
        for c in range(size):
            if mat[r][c]:
                x0, y0 = (c + border) * scale, (r + border) * scale
                for y in range(y0, y0 + scale):
                    for x in range(x0, x0 + scale):
                        px[x, y] = (0, 0, 0)
    return img


def _img_bytes(img: Image.Image, fmt: str = "PNG") -> bytes:
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


class _StubBrowser:
    available = False
    error = "stub"

    async def capture(self, url, out_path):
        out_path.write_bytes(b"\xff\xd8\xff\xd9")
        return {"ok": True, "final_url": url, "title": "Stub", "html": "", "blocked_requests": 0}

    async def close(self):
        pass


async def _fake_whois(domain):
    return {"available": True, "domain": domain, "age_days": 4 if "paypal" in domain else 5000, "created": None, "source": "test"}


async def _fake_tls(target):
    return {"available": True, "verified": True, "issuer": "Test CA", "expired": False, "self_signed": False}


@pytest.fixture(autouse=True)
def _reset_qr_rate_limiter():
    from app.modules.qr import router as qr_router

    qr_router._qr_limiter._hits.clear()


@pytest.fixture
def qr_client(tmp_path, model_dir, site_transport, resolver):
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
        whois_fn=_fake_whois,
        tls_fn=_fake_tls,
        resolver=resolver,
    )
    with TestClient(create_app(s, scanner)) as c:
        yield c


def test_qr_upload_url_png_and_jpeg(qr_client):
    img = make_qr_image("https://example.com/")
    for fmt, mime in (("PNG", "image/png"), ("JPEG", "image/jpeg")):
        r = qr_client.post(
            "/api/modules/qr/scan-image",
            files={"file": (f"qr.{fmt.lower()}", _img_bytes(img, fmt=fmt), mime)},
        )
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["status"] == "ok"
        assert d["qr_count"] == 1
        assert d["verdict"] == "legitimate"
        assert d["items"][0]["kind"] == "url"
        assert d["items"][0]["url_scan"]["verdict"] == "legitimate"
        assert d["linked_url_scan_id"] == d["items"][0]["url_scan"]["id"]

    # QR history recorded separately and linked URL scan preserved in core history
    qr_hist = qr_client.get("/api/modules/qr/history").json()["items"]
    assert len(qr_hist) == 2
    assert qr_hist[0]["module"] == "qr"
    core_hist = qr_client.get("/api/history").json()["items"]
    assert len(core_hist) >= 1


def test_qr_upload_non_url_wifi(qr_client):
    img = make_qr_image("WIFI:T:WPA;S:GuestNet;P:pass;;")
    r = qr_client.post(
        "/api/modules/qr/scan-image",
        files={"file": ("wifi.png", _img_bytes(img), "image/png")},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["verdict"] == "non_url"
    assert d["items"][0]["kind"] == "wifi"
    assert d["items"][0]["metadata"]["ssid"] == "GuestNet"
    assert d["linked_url_scan_id"] is None


def test_qr_upload_multiple_qr_codes(qr_client):
    q1 = make_qr_image("https://example.com/")
    q2 = make_qr_image("WIFI:T:WPA;S:Office;P:123;;")
    canvas = Image.new("RGB", (q1.width + q2.width + 40, max(q1.height, q2.height) + 20), "white")
    canvas.paste(q1, (10, 10))
    canvas.paste(q2, (q1.width + 30, 10))
    r = qr_client.post(
        "/api/modules/qr/scan-image",
        files={"file": ("multi.png", _img_bytes(canvas), "image/png")},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["qr_count"] == 2
    kinds = {it["kind"] for it in d["items"]}
    assert kinds == {"url", "wifi"}


def test_qr_upload_no_qr_code(qr_client):
    blank = Image.new("RGB", (240, 240), "white")
    r = qr_client.post(
        "/api/modules/qr/scan-image",
        files={"file": ("blank.png", _img_bytes(blank), "image/png")},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "no_qr_found"
    assert d["qr_count"] == 0
    assert d["verdict"] == "no_qr"


def test_qr_upload_invalid_and_corrupted_images(qr_client):
    r1 = qr_client.post("/api/modules/qr/scan-image", files={"file": ("bad.png", b"not-an-image", "image/png")})
    assert r1.status_code == 400 and r1.json()["code"] == "invalid_image"

    r2 = qr_client.post("/api/modules/qr/scan-image", files={"file": ("empty.png", b"", "image/png")})
    assert r2.status_code == 400 and r2.json()["code"] == "invalid_image"

    r3 = qr_client.post("/api/modules/qr/scan-image", files={"file": ("doc.txt", b"hello", "text/plain")})
    assert r3.status_code == 400 and r3.json()["code"] == "invalid_image"


def test_qr_upload_oversized_bytes_and_dimensions(qr_client):
    big_bytes = b"\x89PNG\r\n\x1a\n" + b"0" * (5 * 1024 * 1024 + 10)
    r1 = qr_client.post("/api/modules/qr/scan-image", files={"file": ("huge.png", big_bytes, "image/png")})
    assert r1.status_code == 413 and r1.json()["code"] == "image_too_large"

    huge_dim = Image.new("RGB", (4500, 4500), "white")
    r2 = qr_client.post("/api/modules/qr/scan-image", files={"file": ("huge_dim.png", _img_bytes(huge_dim), "image/png")})
    assert r2.status_code == 413 and r2.json()["code"] == "image_too_large"


def test_qr_live_payload_url_ssrf_and_non_url(qr_client):
    r_safe = qr_client.post("/api/modules/qr/scan-payload", json={"payload": "https://example.com/", "source": "live_camera"})
    assert r_safe.status_code == 200
    assert r_safe.json()["verdict"] == "legitimate"

    r_ssrf = qr_client.post("/api/modules/qr/scan-payload", json={"payload": "http://127.0.0.1/admin", "source": "live_camera"})
    assert r_ssrf.status_code == 200
    assert r_ssrf.json()["items"][0]["status"] == "blocked"
    assert r_ssrf.json()["items"][0]["code"] == "invalid_url"

    r_text = qr_client.post("/api/modules/qr/scan-payload", json={"payload": "Hello PhishGuard", "source": "live_camera"})
    assert r_text.status_code == 200
    assert r_text.json()["verdict"] == "non_url"
    assert r_text.json()["items"][0]["kind"] == "text"


def test_qr_cors_origin_regex(tmp_path, model_dir, site_transport, resolver):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        cors_origins="https://phishguard-web.onrender.com",
        cors_origin_regex=r"^https://phishguard-web(-[a-z0-9]+)?\.onrender\.com$",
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
        intel=Intel(s, transport=httpx.MockTransport(lambda _: httpx.Response(200, json={}))),
        whois_fn=_fake_whois,
        tls_fn=_fake_tls,
        resolver=resolver,
    )
    with TestClient(create_app(s, scanner)) as client:
        ok_pre = client.options(
            "/api/modules/qr/scan-payload",
            headers={
                "Origin": "https://phishguard-web-ab12.onrender.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert ok_pre.status_code == 200
        assert ok_pre.headers.get("access-control-allow-origin") == "https://phishguard-web-ab12.onrender.com"

        bad_pre = client.options(
            "/api/modules/qr/scan-payload",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert bad_pre.headers.get("access-control-allow-origin") is None


def _make_browser_client(
    tmp_path,
    model_dir,
    site_transport,
    resolver,
    *,
    gsb_flag_paypal: bool = False,
    launch_timeout_s: float = 22.0,
    screenshot_enabled: bool = True,
):
    from app.services.browser import Browser

    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    (reports / "results.json").write_text(json.dumps({"model_version": "vtest", "feature_sets": {}}))
    s = Settings(
        _env_file=None,
        models_dir=model_dir,
        reports_dir=reports,
        data_dir=tmp_path / "data",
        rate_limit_per_minute=50,
        screenshot_enabled=screenshot_enabled,
        browser_launch_timeout_s=launch_timeout_s,
        browser_concurrency=1,
        google_safe_browsing_api_key="k" if gsb_flag_paypal else "",
        virustotal_api_key="",
        urlscan_api_key="",
    )
    (s.data_dir / "screenshots").mkdir(parents=True, exist_ok=True)
    reg = ModelRegistry(model_dir)
    reg.load()
    reg.reputable = frozenset({"example.com"})

    def _gsb(req):
        if gsb_flag_paypal and "safebrowsing" in str(req.url):
            body = json.loads(req.content)
            flagged = any("paypal" in e["url"] for e in body["threatInfo"]["threatEntries"])
            return httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]} if flagged else {})
        return httpx.Response(200, json={})

    browser = Browser(s)
    scanner = Scanner(
        s,
        reg,
        History(s.data_dir / "history.sqlite3"),
        browser,
        fetcher=SafeFetcher(s, transport=site_transport, resolver=resolver),
        intel=Intel(s, transport=httpx.MockTransport(_gsb)),
        whois_fn=_fake_whois,
        tls_fn=_fake_tls,
        resolver=resolver,
    )
    return s, browser, scanner


class _FakeQRPage:
    def __init__(self):
        self.url = "about:blank"

    def on(self, event, cb):
        pass

    async def goto(self, url, wait_until="domcontentloaded", timeout=15000):
        self.url = url
        return type("Resp", (), {"status": 200})()

    async def wait_for_load_state(self, state, timeout=2000):
        pass

    async def screenshot(self, path, **kwargs):
        from pathlib import Path
        Path(path).write_bytes(b"\xff\xd8\xff\xe0" + b"0" * 64 + b"\xff\xd9")

    async def content(self):
        return "<html><head><title>QR Target</title></head><body>OK</body></html>"

    async def title(self):
        return "QR Target"

    async def close(self):
        pass


class _FakeQRContext:
    async def route(self, pattern, handler):
        pass

    async def new_page(self):
        return _FakeQRPage()

    async def close(self):
        pass


class _FakeQRBrowserHandle:
    def __init__(self):
        self.closed = False

    def is_connected(self):
        return not self.closed

    async def new_context(self, **kwargs):
        return _FakeQRContext()

    async def close(self):
        self.closed = True


def test_qr_upload_phishing_verdict_and_screenshot_png_jpeg(tmp_path, model_dir, site_transport, resolver):
    s, browser, scanner = _make_browser_client(tmp_path, model_dir, site_transport, resolver, gsb_flag_paypal=True)
    handle = _FakeQRBrowserHandle()

    async def _ok_ensure():
        browser._browser = handle
        return handle

    browser._ensure = _ok_ensure  # type: ignore[method-assign]
    img = make_qr_image("http://paypal.example.com/login")

    with TestClient(create_app(s, scanner)) as client:
        for fmt, mime in (("PNG", "image/png"), ("JPEG", "image/jpeg")):
            r = client.post(
                "/api/modules/qr/scan-image",
                files={"file": (f"phish.{fmt.lower()}", _img_bytes(img, fmt=fmt), mime)},
                data={"use_cache": "false"},
            )
            assert r.status_code == 200, r.text
            d = r.json()
            assert d["status"] == "ok"
            assert d["source"] == "image_upload"
            assert d["qr_count"] == 1
            item = d["items"][0]
            assert item["kind"] == "url"
            assert item["url"] == "http://paypal.example.com/login"
            assert d["verdict"] == "phishing"
            assert item["url_scan"]["verdict"] == "phishing"
            shot_url = item["url_scan"]["screenshot_url"]
            assert shot_url and shot_url.startswith("/api/screenshots/") and shot_url.endswith(".jpg")
            shot_resp = client.get(shot_url)
            assert shot_resp.status_code == 200
            assert shot_resp.headers["content-type"] == "image/jpeg"
            assert shot_resp.content.startswith(b"\xff\xd8") and shot_resp.content.endswith(b"\xff\xd9")


def test_qr_upload_invalid_formats_and_corrupted_images(qr_client):
    # Unsupported image formats (GIF, WEBP, SVG)
    gif_buf = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(gif_buf, format="GIF")
    r_gif = qr_client.post("/api/modules/qr/scan-image", files={"file": ("a.gif", gif_buf.getvalue(), "image/gif")})
    assert r_gif.status_code == 400 and r_gif.json()["code"] == "invalid_image"

    webp_buf = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(webp_buf, format="WEBP")
    r_webp = qr_client.post("/api/modules/qr/scan-image", files={"file": ("a.webp", webp_buf.getvalue(), "image/webp")})
    assert r_webp.status_code == 400 and r_webp.json()["code"] == "invalid_image"

    # GIF bytes masquerading as image/png
    r_spoof = qr_client.post("/api/modules/qr/scan-image", files={"file": ("fake.png", gif_buf.getvalue(), "image/png")})
    assert r_spoof.status_code == 400 and r_spoof.json()["code"] == "invalid_image"

    r_svg = qr_client.post("/api/modules/qr/scan-image", files={"file": ("a.svg", b"<svg></svg>", "image/svg+xml")})
    assert r_svg.status_code == 400 and r_svg.json()["code"] == "invalid_image"

    # Corrupted truncated PNG and JPEG payloads
    r_bad_png = qr_client.post(
        "/api/modules/qr/scan-image",
        files={"file": ("corrupt.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00", "image/png")},
    )
    assert r_bad_png.status_code == 400 and r_bad_png.json()["code"] == "invalid_image"

    r_bad_jpg = qr_client.post(
        "/api/modules/qr/scan-image",
        files={"file": ("corrupt.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01", "image/jpeg")},
    )
    assert r_bad_jpg.status_code == 400 and r_bad_jpg.json()["code"] == "invalid_image"


def test_qr_live_camera_phishing_and_screenshot_preview(tmp_path, model_dir, site_transport, resolver):
    s, browser, scanner = _make_browser_client(tmp_path, model_dir, site_transport, resolver, gsb_flag_paypal=True)
    handle = _FakeQRBrowserHandle()

    async def _ok_ensure():
        browser._browser = handle
        return handle

    browser._ensure = _ok_ensure  # type: ignore[method-assign]

    with TestClient(create_app(s, scanner)) as client:
        r_phish = client.post(
            "/api/modules/qr/scan-payload",
            json={"payload": "http://paypal.example.com/login", "source": "live_camera", "use_cache": False},
        )
        assert r_phish.status_code == 200, r_phish.text
        d = r_phish.json()
        assert d["source"] == "live_camera"
        assert d["verdict"] == "phishing"
        shot_url = d["items"][0]["url_scan"]["screenshot_url"]
        assert shot_url and shot_url.startswith("/api/screenshots/") and shot_url.endswith(".jpg")
        shot_resp = client.get(shot_url)
        assert shot_resp.status_code == 200 and shot_resp.headers["content-type"] == "image/jpeg"


def test_qr_upload_and_camera_with_browser_timeout_cleanup_and_recovery(tmp_path, model_dir, site_transport, resolver):
    import asyncio

    s, browser, scanner = _make_browser_client(tmp_path, model_dir, site_transport, resolver, launch_timeout_s=0.05)
    handle = _FakeQRBrowserHandle()
    state = {"mode": "hang"}
    orig_wait_for = asyncio.wait_for

    async def _controlled_ensure():
        async with browser._lock:
            if state["mode"] == "hang":
                browser._browser = handle
                try:
                    await asyncio.sleep(5.0)
                except asyncio.CancelledError:
                    await browser._cleanup_locked()
                    raise
            browser._browser = handle
            return handle

    browser._ensure = _controlled_ensure  # type: ignore[method-assign]

    async def _short_wait(coro, timeout=None):
        cap = 0.05 if state["mode"] == "hang" else timeout
        return await orig_wait_for(coro, timeout=cap)

    asyncio.wait_for = _short_wait  # type: ignore[assignment]
    try:
        img = make_qr_image("https://example.com/")
        with TestClient(create_app(s, scanner)) as client:
            # 1. Image upload during launch timeout -> _cleanup_locked() runs without deadlock, verdict still succeeds
            r_to_img = client.post(
                "/api/modules/qr/scan-image",
                files={"file": ("qr.png", _img_bytes(img, fmt="PNG"), "image/png")},
                data={"use_cache": "false"},
            )
            assert r_to_img.status_code == 200
            d_to_img = r_to_img.json()
            assert d_to_img["verdict"] == "legitimate"
            assert d_to_img["items"][0]["url_scan"]["screenshot_url"] is None
            assert "timed out" in (d_to_img["items"][0]["url_scan"]["screenshot_error"] or "").lower()
            assert browser._browser is None and handle.closed is True

            # 2. Live camera during launch timeout -> cleans up cleanly without deadlock
            handle.closed = False
            r_to_cam = client.post(
                "/api/modules/qr/scan-payload",
                json={"payload": "https://example.com/", "source": "live_camera", "use_cache": False},
            )
            assert r_to_cam.status_code == 200
            d_to_cam = r_to_cam.json()
            assert d_to_cam["items"][0]["url_scan"]["screenshot_url"] is None
            assert browser._browser is None and handle.closed is True

            # 3. Recovery: subsequent JPEG upload and live camera scan succeed with screenshot previews
            state["mode"] = "ok"
            handle.closed = False
            r_ok_img = client.post(
                "/api/modules/qr/scan-image",
                files={"file": ("qr.jpg", _img_bytes(img, fmt="JPEG"), "image/jpeg")},
                data={"use_cache": "false"},
            )
            assert r_ok_img.status_code == 200
            shot1 = r_ok_img.json()["items"][0]["url_scan"]["screenshot_url"]
            assert shot1 and client.get(shot1).status_code == 200

            r_ok_cam = client.post(
                "/api/modules/qr/scan-payload",
                json={"payload": "https://example.com/", "source": "live_camera", "use_cache": False},
            )
            assert r_ok_cam.status_code == 200
            shot2 = r_ok_cam.json()["items"][0]["url_scan"]["screenshot_url"]
            assert shot2 and client.get(shot2).status_code == 200
    finally:
        asyncio.wait_for = orig_wait_for  # type: ignore[assignment]


def test_qr_upload_and_live_camera_with_screenshots_disabled_never_launches_chromium(
    tmp_path, model_dir, site_transport, resolver, monkeypatch
):
    import playwright.async_api as pw_async

    def _boom_playwright():
        raise AssertionError("Playwright must not be launched when screenshot_enabled=False")

    monkeypatch.setattr(pw_async, "async_playwright", _boom_playwright)

    s, browser, scanner = _make_browser_client(
        tmp_path,
        model_dir,
        site_transport,
        resolver,
        gsb_flag_paypal=True,
        screenshot_enabled=False,
    )
    phish_img = make_qr_image("http://paypal.example.com/login")
    legit_img = make_qr_image("https://example.com/")

    with TestClient(create_app(s, scanner)) as client:
        # 1. PNG and JPEG QR image uploads decode URL, return phishing verdict, and report screenshot disabled
        for fmt, mime in (("PNG", "image/png"), ("JPEG", "image/jpeg")):
            r_img = client.post(
                "/api/modules/qr/scan-image",
                files={"file": (f"phish.{fmt.lower()}", _img_bytes(phish_img, fmt=fmt), mime)},
                data={"use_cache": "false"},
            )
            assert r_img.status_code == 200, r_img.text
            d_img = r_img.json()
            assert d_img["status"] == "ok"
            assert d_img["source"] == "image_upload"
            assert d_img["verdict"] == "phishing"
            assert d_img["items"][0]["url"] == "http://paypal.example.com/login"
            assert d_img["items"][0]["url_scan"]["verdict"] == "phishing"
            assert d_img["items"][0]["url_scan"]["screenshot_url"] is None
            assert "disabled" in (d_img["items"][0]["url_scan"]["screenshot_error"] or "").lower()

        # Legitimate QR image upload also succeeds cleanly
        r_legit_img = client.post(
            "/api/modules/qr/scan-image",
            files={"file": ("legit.png", _img_bytes(legit_img, fmt="PNG"), "image/png")},
            data={"use_cache": "false"},
        )
        assert r_legit_img.status_code == 200
        assert r_legit_img.json()["verdict"] == "legitimate"
        assert r_legit_img.json()["items"][0]["url_scan"]["screenshot_url"] is None

        # 2. Live camera QR payload scans (phishing + legitimate) work without Chromium
        r_cam_phish = client.post(
            "/api/modules/qr/scan-payload",
            json={"payload": "http://paypal.example.com/login", "source": "live_camera", "use_cache": False},
        )
        assert r_cam_phish.status_code == 200, r_cam_phish.text
        d_cam = r_cam_phish.json()
        assert d_cam["status"] == "ok"
        assert d_cam["source"] == "live_camera"
        assert d_cam["verdict"] == "phishing"
        assert d_cam["items"][0]["url_scan"]["screenshot_url"] is None
        assert "disabled" in (d_cam["items"][0]["url_scan"]["screenshot_error"] or "").lower()

        r_cam_legit = client.post(
            "/api/modules/qr/scan-payload",
            json={"payload": "https://example.com/", "source": "live_camera", "use_cache": False},
        )
        assert r_cam_legit.status_code == 200
        assert r_cam_legit.json()["verdict"] == "legitimate"
        assert r_cam_legit.json()["items"][0]["url_scan"]["screenshot_url"] is None

    assert browser._browser is None and browser._pw is None
