"""Headless Chromium (Playwright) for screenshots and JS-rendered HTML.

Hardening:
* every request the page makes (documents, scripts, images, XHR, redirects)
  passes through a route handler that applies the SSRF guard;
* downloads are refused, service workers blocked, permissions denied,
  ``file://`` and other non-web schemes aborted;
* a fresh incognito context per scan, closed afterwards;
* hard navigation timeout and concurrency limit;
* in Docker the browser runs as a non-root user in a container with no host
  mounts (models are mounted read-only).
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from urllib.parse import urlparse

from ..config import Settings
from ..security.ssrf import UnsafeURLError, check_url

log = logging.getLogger("phishguard.browser")
_SKIP_RESOURCE_TYPES = frozenset({"media", "websocket", "eventsource"})


class Browser:
    def __init__(self, settings: Settings):
        self.s = settings
        self._pw = None
        self._browser = None
        self._lock = asyncio.Lock()
        self._sem = asyncio.Semaphore(max(1, settings.browser_concurrency))
        self.available: bool | None = None
        self.error: str | None = None

    async def _cleanup_locked(self):
        browser, self._browser = self._browser, None
        pw, self._pw = self._pw, None
        if browser is not None:
            try:
                await asyncio.wait_for(browser.close(), timeout=2.0)
            except (Exception, asyncio.TimeoutError):  # noqa: BLE001
                pass
        if pw is not None:
            try:
                await asyncio.wait_for(pw.stop(), timeout=2.0)
            except (Exception, asyncio.TimeoutError):  # noqa: BLE001
                pass

    async def _ensure(self):
        if not self.s.screenshot_enabled:
            return None
        async with self._lock:
            if self._browser is not None and self._browser.is_connected():
                return self._browser
            launch_ms = max(5000, int(self.s.browser_launch_timeout_s * 1000))
            try:
                from playwright.async_api import async_playwright

                if self._pw is None:
                    self._pw = await async_playwright().start()
                self._browser = await self._pw.chromium.launch(
                    headless=True,
                    chromium_sandbox=self.s.browser_sandbox,
                    timeout=launch_ms,
                    args=[
                        "--disable-dev-shm-usage", "--disable-gpu", "--disable-software-rasterizer",
                        "--renderer-process-limit=1", "--no-zygote", "--disable-extensions",
                        "--disable-background-networking", "--disable-sync", "--disable-default-apps",
                        "--no-first-run", "--mute-audio", "--disable-features=DownloadBubble,DownloadBubbleV2",
                    ],
                )
                self.available = True
                self.error = None
            except asyncio.CancelledError:
                await self._cleanup_locked()
                self.available = False
                self.error = "Headless browser launch cancelled/timed out."
                raise
            except Exception as exc:  # noqa: BLE001
                await self._cleanup_locked()
                self.available = False
                self.error = f"{type(exc).__name__}: {exc}"[:300]
                log.warning("Playwright unavailable: %s", self.error)
                return None
            return self._browser

    async def _reset_browser(self):
        async with self._lock:
            await self._cleanup_locked()

    async def close(self):
        async with self._lock:
            await self._cleanup_locked()

    async def _capture_once(self, browser, url: str, out_path: Path, budget_s: float) -> dict:
        blocked = 0
        host_cache: dict[tuple[str, str, int | None], bool] = {}

        async def guard(route):
            nonlocal blocked
            req = route.request
            req_url = req.url
            if req_url.startswith(("data:", "blob:", "about:")):
                return await route.continue_()
            if req.resource_type in _SKIP_RESOURCE_TYPES:
                return await route.abort("blockedbyclient")
            parsed = urlparse(req_url)
            cache_key = (parsed.scheme, (parsed.hostname or "").lower(), parsed.port)
            cached = host_cache.get(cache_key)
            if cached is True:
                return await route.continue_()
            if cached is False:
                blocked += 1
                return await route.abort("blockedbyclient")
            try:
                await asyncio.to_thread(check_url, req_url, allow_private=self.s.allow_private_targets)
                host_cache[cache_key] = True
            except UnsafeURLError:
                host_cache[cache_key] = False
                blocked += 1
                return await route.abort("blockedbyclient")
            except Exception:  # noqa: BLE001
                return await route.abort("failed")
            return await route.continue_()

        ctx = await browser.new_context(
            viewport={"width": 1024, "height": 640},
            user_agent=self.s.user_agent,
            accept_downloads=False,
            service_workers="block",
            java_script_enabled=True,
            ignore_https_errors=True,
            bypass_csp=False,
            permissions=[],
        )
        page = None
        try:
            await ctx.route("**/*", guard)
            page = await ctx.new_page()
            page.on("download", lambda d: asyncio.ensure_future(d.cancel()))
            page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))

            nav_timeout_ms = max(2500, min(int(budget_s * 1000), 9000))
            shot_timeout_ms = max(2500, min(nav_timeout_ms, 6000))
            resp = None
            nav_err = None
            try:
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
            except Exception as exc:  # noqa: BLE001
                nav_err = type(exc).__name__

            current_url = page.url or ""
            if current_url in ("about:blank", "") or current_url.startswith("chrome-error://"):
                reason = nav_err or "Empty or browser error page"
                return {"ok": False, "error": f"Navigation failed: {reason}", "blocked_requests": blocked, "retryable": True}

            # Short bounded wait for initial paint/styles without blocking on networkidle or slow 3P trackers.
            try:
                await page.wait_for_load_state("load", timeout=1500)
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(0.2)

            log.info("Screenshot navigation completed url=%s status=%s", current_url, resp.status if resp else None)

            out_path.parent.mkdir(parents=True, exist_ok=True)
            await page.screenshot(
                path=str(out_path),
                type="jpeg",
                quality=70,
                full_page=False,
                animations="disabled",
                timeout=shot_timeout_ms,
            )
            if not out_path.exists() or out_path.stat().st_size == 0:
                out_path.unlink(missing_ok=True)
                return {"ok": False, "error": "Screenshot file was empty.", "blocked_requests": blocked, "retryable": True}

            html = await page.content()
            return {
                "ok": True,
                "final_url": current_url,
                "title": (await page.title())[:200],
                "status": resp.status if resp else None,
                "html": html,
                "blocked_requests": blocked,
            }
        except Exception as exc:  # noqa: BLE001
            out_path.unlink(missing_ok=True)
            return {
                "ok": False,
                "error": f"Screenshot failed: {type(exc).__name__}",
                "blocked_requests": blocked,
                "retryable": True,
            }
        finally:
            if page is not None:
                try:
                    await page.close()
                except Exception:  # noqa: BLE001
                    pass
            try:
                await ctx.close()
            except Exception:  # noqa: BLE001
                pass

    async def capture(self, url: str, out_path: Path) -> dict:
        if not self.s.screenshot_enabled:
            return {"ok": False, "error": "Screenshots disabled."}

        t0 = time.perf_counter()
        launch_budget_s = max(5.0, self.s.browser_launch_timeout_s)
        warm_budget_s = min(max(self.s.screenshot_timeout_s, 6.0), 15.0)
        cold_budget_s = min(launch_budget_s + 10.0, max(15.0, self.s.total_scan_budget_s - 5.0))
        log.info("Screenshot capture started url=%s path=%s", url, out_path)

        async with self._sem:
            needs_launch = self._browser is None or not self._browser.is_connected()
            max_budget_s = cold_budget_s if needs_launch else warm_budget_s
            last_res: dict = {"ok": False, "error": "Screenshot unavailable."}
            for attempt in range(2):
                remaining = max_budget_s - (time.perf_counter() - t0)
                if remaining <= 1.0:
                    last_res = {"ok": False, "error": "Screenshot timed out."}
                    break
                try:
                    browser = await asyncio.wait_for(self._ensure(), timeout=min(remaining, launch_budget_s))
                except asyncio.TimeoutError:
                    await self._reset_browser()
                    last_res = {"ok": False, "error": "Headless browser launch timed out."}
                    break
                if browser is None:
                    last_res = {
                        "ok": False,
                        "error": "Headless browser not available on this machine (it is included in the Docker image).",
                    }
                    break
                attempt_budget = max_budget_s - (time.perf_counter() - t0)
                if attempt_budget <= 1.0:
                    last_res = {"ok": False, "error": "Screenshot timed out."}
                    break
                try:
                    res = await asyncio.wait_for(
                        self._capture_once(browser, url, out_path, attempt_budget),
                        timeout=attempt_budget,
                    )
                except asyncio.TimeoutError:
                    out_path.unlink(missing_ok=True)
                    res = {"ok": False, "error": "Screenshot timed out.", "retryable": False}
                last_res = res
                elapsed = time.perf_counter() - t0
                if res.get("ok") or not res.get("retryable") or attempt == 1 or (max_budget_s - elapsed) < 4.0:
                    break
                log.warning("Retrying screenshot capture url=%s reason=%s", url, res.get("error"))
                if not browser.is_connected():
                    await self._reset_browser()

            duration_ms = int((time.perf_counter() - t0) * 1000)
            last_res.pop("retryable", None)
            if last_res.get("ok"):
                size = out_path.stat().st_size if out_path.exists() else 0
                log.info("Screenshot capture succeeded path=%s bytes=%d duration_ms=%d", out_path, size, duration_ms)
            else:
                log.warning("Screenshot capture failed path=%s reason=%s duration_ms=%d", out_path, last_res.get("error"), duration_ms)
            return last_res
