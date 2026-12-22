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

from ..config import Settings
from ..security.ssrf import UnsafeURLError, check_url

log = logging.getLogger("phishguard.browser")


class Browser:
    def __init__(self, settings: Settings):
        self.s = settings
        self._pw = None
        self._browser = None
        self._lock = asyncio.Lock()
        self._sem = asyncio.Semaphore(2)
        self.available: bool | None = None
        self.error: str | None = None

    async def _ensure(self):
        async with self._lock:
            if self._browser is not None and self._browser.is_connected():
                return self._browser
            try:
                from playwright.async_api import async_playwright

                if self._pw is None:
                    self._pw = await async_playwright().start()
                self._browser = await self._pw.chromium.launch(
                    headless=True,
                    chromium_sandbox=self.s.browser_sandbox,
                    args=[
                        "--disable-dev-shm-usage", "--disable-gpu", "--disable-extensions", "--disable-background-networking",
                        "--disable-sync", "--disable-default-apps", "--no-first-run", "--mute-audio",
                        "--disable-features=DownloadBubble,DownloadBubbleV2",
                    ],
                )
                self.available = True
                self.error = None
            except Exception as exc:  # noqa: BLE001
                self.available = False
                self.error = f"{type(exc).__name__}: {exc}"[:300]
                log.warning("Playwright unavailable: %s", self.error)
                return None
            return self._browser

    async def _reset_browser(self):
        async with self._lock:
            try:
                if self._browser:
                    await self._browser.close()
            except Exception:  # noqa: BLE001
                pass
            self._browser = None

    async def close(self):
        try:
            if self._browser:
                await self._browser.close()
            if self._pw:
                await self._pw.stop()
        except Exception:  # noqa: BLE001
            pass

    async def _capture_once(self, browser, url: str, out_path: Path) -> dict:
        blocked = 0

        async def guard(route):
            nonlocal blocked
            req_url = route.request.url
            if req_url.startswith(("data:", "blob:", "about:")):
                return await route.continue_()
            try:
                await asyncio.to_thread(check_url, req_url, allow_private=self.s.allow_private_targets)
            except UnsafeURLError:
                blocked += 1
                return await route.abort("blockedbyclient")
            except Exception:  # noqa: BLE001
                return await route.abort("failed")
            return await route.continue_()

        ctx = await browser.new_context(
            viewport={"width": 1280, "height": 800},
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

            nav_timeout_ms = int(self.s.screenshot_timeout_s * 1000)
            shot_timeout_ms = max(5000, min(nav_timeout_ms, 10000))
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

            for state, ms in (("load", 2500), ("networkidle", 2000)):
                try:
                    await page.wait_for_load_state(state, timeout=ms)
                except Exception:  # noqa: BLE001
                    pass
            await asyncio.sleep(0.25)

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
        log.info("Screenshot capture started url=%s path=%s", url, out_path)

        async with self._sem:
            last_res: dict = {"ok": False, "error": "Screenshot unavailable."}
            for attempt in range(2):
                browser = await self._ensure()
                if browser is None:
                    last_res = {
                        "ok": False,
                        "error": "Headless browser not available on this machine (it is included in the Docker image).",
                    }
                    break
                res = await self._capture_once(browser, url, out_path)
                last_res = res
                if res.get("ok") or not res.get("retryable") or attempt == 1:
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
