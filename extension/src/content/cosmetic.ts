import type { ExtensionSettings } from "../shared/types";

const DASHBOARD_HOSTS = new Set([
  "localhost:8080",
  "127.0.0.1:8080",
  "localhost:5173",
  "127.0.0.1:5173",
  "localhost:8000",
]);

const AD_SELECTORS = [
  "ins.adsbygoogle",
  ".adsbygoogle",
  '[id^="div-gpt-ad"]',
  '[id^="google_ads_iframe"]',
  "[data-ad-slot]",
  "[data-google-query-id]",
  'iframe[src*="doubleclick.net"]',
  'iframe[src*="googlesyndication.com"]',
  'iframe[src*="taboola.com"]',
  'iframe[src*="outbrain.com"]',
  ".taboola-widget",
  ".outbrain-widget",
].join(", ");

const SETTINGS_KEY = "pg_settings";
const WARNING_HOST_ID = "phishguard-warning-banner-host";

let observer: MutationObserver | null = null;
let pendingScan = false;

function normalizeDomain(host: string): string {
  return host.trim().toLowerCase().replace(/^www\./, "");
}

function isAllowlisted(allowlisted: string[]): boolean {
  const host = normalizeDomain(window.location.hostname);
  return allowlisted.some((d) => host === d || host.endsWith(`.${d}`));
}

function restoreHiddenAds(): void {
  const hidden = document.querySelectorAll<HTMLElement>('[data-pg-ad-hidden="1"]');
  hidden.forEach((el) => el.removeAttribute("data-pg-ad-hidden"));
}

async function hideAdsBatch(): Promise<void> {
  pendingScan = false;
  if (DASHBOARD_HOSTS.has(window.location.host.toLowerCase())) return;

  const data = await chrome.storage.local.get(SETTINGS_KEY);
  const settings = (data[SETTINGS_KEY] ?? {}) as Partial<ExtensionSettings>;
  const masterOn = settings.masterEnabled ?? true;
  const adBlockOn = settings.adBlockerEnabled ?? true;
  const phishingOn = settings.phishingEnabled ?? true;
  const allowlisted = settings.allowlistedDomains ?? [];

  if (!masterOn || !phishingOn || isAllowlisted(allowlisted)) {
    document.getElementById(WARNING_HOST_ID)?.remove();
  }

  if (!masterOn || !adBlockOn || isAllowlisted(allowlisted)) {
    restoreHiddenAds();
    return;
  }

  const candidates = Array.from(document.querySelectorAll<HTMLElement>(AD_SELECTORS)).filter(
    (el) => el.getAttribute("data-pg-ad-hidden") !== "1",
  );
  if (candidates.length === 0) return;

  let newlyHidden = 0;
  const BATCH = 20;
  for (let i = 0; i < candidates.length; i += BATCH) {
    const slice = candidates.slice(i, i + BATCH);
    await new Promise<void>((resolve) =>
      requestAnimationFrame(() => {
        for (const el of slice) {
          if (el.getAttribute("data-pg-ad-hidden") !== "1") {
            el.setAttribute("data-pg-ad-hidden", "1");
            newlyHidden++;
          }
        }
        resolve();
      }),
    );
  }

  if (newlyHidden > 0) {
    try {
      chrome.runtime.sendMessage({ type: "COSMETIC_HIDDEN", count: newlyHidden });
    } catch {
      /* ignore if service worker asleep */
    }
  }
}

function scheduleHide(): void {
  if (pendingScan) return;
  pendingScan = true;
  requestAnimationFrame(() => {
    void hideAdsBatch();
  });
}

function showWarningBanner(title: string, detail: string, domain: string): void {
  if (document.getElementById(WARNING_HOST_ID)) return;
  const host = document.createElement("div");
  host.id = WARNING_HOST_ID;
  host.style.cssText = "all: initial; position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;";

  const shadow = host.attachShadow({ mode: "closed" });
  const bar = document.createElement("div");
  bar.style.cssText = [
    "display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;",
    "background:#04121f;color:#e8f4f2;border-bottom:2px solid #ff6a3d;",
    "padding:12px 18px;font-family:system-ui,-apple-system,sans-serif;font-size:13px;box-shadow:0 8px 24px rgba(0,0,0,0.45);",
  ].join("");

  const textWrap = document.createElement("div");
  const strong = document.createElement("strong");
  strong.style.color = "#ff6a3d";
  strong.textContent = `PhishGuard Warning: ${title}`;
  const msg = document.createElement("span");
  msg.style.marginLeft = "8px";
  msg.textContent = detail;
  textWrap.append(strong, msg);

  const actions = document.createElement("div");
  actions.style.cssText = "display:flex;gap:8px;align-items:center;";

  const backBtn = document.createElement("button");
  backBtn.textContent = "Go Back";
  backBtn.style.cssText =
    "background:#ff6a3d;color:#04121f;border:none;border-radius:999px;padding:6px 14px;font-weight:700;cursor:pointer;font-size:12px;";
  backBtn.addEventListener("click", () => {
    if (window.history.length > 1) window.history.back();
    else window.location.href = "about:blank";
  });

  const allowBtn = document.createElement("button");
  allowBtn.textContent = "Trust & Dismiss";
  allowBtn.style.cssText =
    "background:transparent;color:#e8f4f2;border:1px solid #8faab6;border-radius:999px;padding:6px 12px;cursor:pointer;font-size:12px;";
  allowBtn.addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "ALLOWLIST_DOMAIN", domain }, () => {
      host.remove();
      restoreHiddenAds();
    });
  });

  actions.append(backBtn, allowBtn);
  bar.append(textWrap, actions);
  shadow.appendChild(bar);
  (document.documentElement || document.body).prepend(host);
}

function startCosmeticObserver(): void {
  if (DASHBOARD_HOSTS.has(window.location.host.toLowerCase())) return;
  void hideAdsBatch();
  try {
    chrome.runtime.sendMessage({ type: "CHECK_TAB_WARNING" }, (resp?: { title?: string; detail?: string; domain?: string }) => {
      if (chrome.runtime.lastError || !resp?.title) return;
      showWarningBanner(resp.title, resp.detail ?? "", resp.domain ?? window.location.hostname);
    });
  } catch {
    /* ignore */
  }
  if (observer) return;
  observer = new MutationObserver(() => scheduleHide());
  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[SETTINGS_KEY]) {
    void hideAdsBatch();
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;
  if (message.type === "SHOW_WARNING" && typeof message.title === "string") {
    showWarningBanner(message.title, String(message.detail ?? ""), String(message.domain ?? window.location.hostname));
    sendResponse({ ok: true });
    return false;
  }
  if (message.type === "REFRESH_COSMETIC") {
    void hideAdsBatch();
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

startCosmeticObserver();
