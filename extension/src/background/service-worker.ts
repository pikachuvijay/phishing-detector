import { addDynamicMaliciousDomainRule, syncDnrRules } from "../shared/dnr";
import {
  clearTabState,
  getCachedResult,
  getSettings,
  getTabState,
  incrementStat,
  isDomainAllowlisted,
  normalizeDomain,
  saveSettings,
  setCachedResult,
  setDebugCounterSupported,
  setTabState,
} from "../shared/storage";
import type { ExtensionCheckResult, TabScanState } from "../shared/types";

const DASHBOARD_HOSTS = new Set(["localhost:8080", "127.0.0.1:8080", "localhost:5173", "127.0.0.1:5173", "localhost:8000"]);
const SUSPICIOUS_TLD_RE = /\.(tk|ml|ga|cf|gq|xyz|top|work|click|link|zip|mov|icu|cyou|buzz|sbs|cfd|quest|rest|pw|cc|ws)$/i;
const SENSITIVE_HINT_RE = /(login|signin|verify|secure|account|update|wallet|billing|confirm|auth|password|banking)/i;

function prepareUrl(rawUrl: string, stripQuery: boolean): string | null {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (DASHBOARD_HOSTS.has(u.host.toLowerCase())) return null;
    u.hash = "";
    if (stripQuery) {
      u.search = "";
    }
    return u.toString();
  } catch {
    return null;
  }
}

/**
 * Privacy filter: only send URLs to the backend on auto-scan when heuristic risk indicators
 * or suspicious redirects are present (manual scans always check the active URL).
 */
function shouldAutoCheckUrl(rawUrl: string, hasRedirect: boolean): boolean {
  if (hasRedirect) return true;
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return true;
    if (host.includes("xn--")) return true;
    if (u.username || u.password) return true;
    if (SUSPICIOUS_TLD_RE.test(host)) return true;
    if (host.split(".").length >= 4) return true;
    if (SENSITIVE_HINT_RE.test(u.hostname + u.pathname)) return true;
    return false;
  } catch {
    return false;
  }
}

async function updateBadge(tabId: number, state: TabScanState): Promise<void> {
  if (state.status === "scanning") {
    await chrome.action.setBadgeText({ tabId, text: "..." });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#0A2238" });
    return;
  }
  if (state.status === "error") {
    await chrome.action.setBadgeText({ tabId, text: "ERR" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748B" });
    return;
  }
  if (state.status === "ok" && state.result) {
    const v = state.result.verdict;
    const text = v === "phishing" ? "PHISH" : v === "suspicious" ? "WARN" : "SAFE";
    const color = v === "phishing" ? "#D6481C" : v === "suspicious" ? "#C98A00" : "#088A78";
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    return;
  }
  await chrome.action.setBadgeText({ tabId, text: "" });
}

async function notifyTabWarning(tabId: number, url: string, verdict: string, riskScore: number, reason: string): Promise<void> {
  try {
    const host = new URL(url).hostname;
    await chrome.tabs.sendMessage(tabId, {
      type: "SHOW_WARNING",
      title: verdict === "phishing" ? `Phishing Risk (${riskScore}/100)` : `Suspicious Redirect (${riskScore}/100)`,
      detail: reason,
      domain: normalizeDomain(host),
    });
  } catch {
    /* tab may not have content script ready */
  }
}

async function runCheck(
  tabId: number,
  rawUrl: string,
  mode: "auto" | "manual",
  redirectWarning?: string,
): Promise<TabScanState> {
  const settings = await getSettings();
  const targetUrl = prepareUrl(rawUrl, mode === "auto" ? settings.stripQueryOnAutoScan : false);

  if (!targetUrl) {
    const unsupported: TabScanState = {
      status: "unsupported",
      url: rawUrl,
      checkedAt: Date.now(),
      mode,
    };
    await setTabState(tabId, unsupported);
    await updateBadge(tabId, unsupported);
    return unsupported;
  }

  if (mode === "auto") {
    const existing = await getTabState(tabId);
    if (
      existing &&
      existing.url === targetUrl &&
      (existing.status === "scanning" || (existing.status === "ok" && Date.now() - existing.checkedAt < 60_000))
    ) {
      return existing;
    }
    const cached = await getCachedResult(targetUrl);
    if (cached) {
      const hitState: TabScanState = {
        status: "ok",
        url: targetUrl,
        checkedAt: Date.now(),
        mode,
        result: { ...cached, cached: true },
        redirectWarning,
      };
      await setTabState(tabId, hitState);
      await updateBadge(tabId, hitState);
      if (cached.verdict === "phishing" && !isDomainAllowlisted(targetUrl, settings.allowlistedDomains)) {
        await notifyTabWarning(tabId, targetUrl, cached.verdict, cached.risk_score, "Flagged by PhishGuard.");
      }
      return hitState;
    }
  }

  const scanning: TabScanState = {
    status: "scanning",
    url: targetUrl,
    checkedAt: Date.now(),
    mode,
    redirectWarning,
  };
  await setTabState(tabId, scanning);
  await updateBadge(tabId, scanning);

  const endpoint = mode === "manual" ? "/api/scan" : "/api/extension/check-url";
  try {
    const base = settings.backendBaseUrl.replace(/\/+$/, "");
    const res = await fetch(`${base}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl, use_cache: true }),
    });
    if (!res.ok) {
      let detail = `Scan failed (HTTP ${res.status}).`;
      try {
        const body = await res.json();
        if (typeof body.detail === "string") detail = body.detail;
      } catch {
        /* ignore non-JSON body */
      }
      const errState: TabScanState = {
        status: "error",
        url: targetUrl,
        checkedAt: Date.now(),
        mode,
        error: detail,
        redirectWarning,
      };
      await setTabState(tabId, errState);
      await updateBadge(tabId, errState);
      return errState;
    }

    const raw = (await res.json()) as Record<string, unknown>;
    const normalized: ExtensionCheckResult =
      mode === "manual"
        ? {
            id: String(raw.id ?? ""),
            url: String(raw.url ?? targetUrl),
            domain: (raw.domain as string | null) ?? null,
            verdict: raw.verdict as ExtensionCheckResult["verdict"],
            probability_phishing: Number(raw.probability_phishing ?? 0),
            risk_score: Number(raw.risk_score ?? 0),
            confidence: Number(raw.confidence ?? 0),
            reputable_domain: Boolean(raw.reputable_domain),
            signals: (raw.signals as ExtensionCheckResult["signals"]) ?? [],
            explanations: ((raw.explanations as { url?: ExtensionCheckResult["explanations"] })?.url) ?? [],
            cached: Boolean(raw.cached),
            fast_path: false,
          }
        : (raw as unknown as ExtensionCheckResult);

    await setCachedResult(targetUrl, normalized);
    const okState: TabScanState = {
      status: "ok",
      url: targetUrl,
      checkedAt: Date.now(),
      mode,
      result: normalized,
      redirectWarning,
    };
    await setTabState(tabId, okState);
    await updateBadge(tabId, okState);

    if (normalized.verdict === "phishing") {
      await incrementStat("phishingPrevented", 1);
      if (settings.maliciousAdEnabled && normalized.domain && !isDomainAllowlisted(targetUrl, settings.allowlistedDomains)) {
        await addDynamicMaliciousDomainRule(normalized.domain);
      }
      if (!isDomainAllowlisted(targetUrl, settings.allowlistedDomains)) {
        await notifyTabWarning(
          tabId,
          targetUrl,
          normalized.verdict,
          normalized.risk_score,
          redirectWarning ?? "PhishGuard detected high-risk phishing indicators.",
        );
      }
    }
    return okState;
  } catch {
    const errState: TabScanState = {
      status: "error",
      url: targetUrl,
      checkedAt: Date.now(),
      mode,
      error: "Cannot reach PhishGuard backend. Local DNR rules remain active.",
      redirectWarning,
    };
    await setTabState(tabId, errState);
    await updateBadge(tabId, errState);
    return errState;
  }
}

// 1. Lifecycle & settings sync
chrome.runtime.onInstalled.addListener(async () => {
  const settings = await getSettings();
  await syncDnrRules(settings);
});

chrome.runtime.onStartup.addListener(async () => {
  const settings = await getSettings();
  await syncDnrRules(settings);
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.pg_settings?.newValue) {
    void syncDnrRules(changes.pg_settings.newValue);
  }
});

// 2. Unpacked-development-only DNR match counter (gracefully absent in CWS production)
const isUnpackedDev = !chrome.runtime.getManifest().update_url;
if (isUnpackedDev && chrome.declarativeNetRequest?.onRuleMatchedDebug?.addListener) {
  void setDebugCounterSupported(true);
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const ruleId = info.rule.ruleId;
    if ((ruleId >= 3000 && ruleId < 10000) || ruleId >= 20000) {
      void incrementStat("maliciousDomainsBlocked", 1);
    } else if (ruleId >= 1000 && ruleId < 3000) {
      void incrementStat("networkBlockedDev", 1);
    }
  });
} else {
  void setDebugCounterSupported(false);
}

// 3. Redirect detection + privacy-preserving auto-scan
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0 || !details.url) return;
  const settings = await getSettings();
  if (!settings.masterEnabled || !settings.phishingEnabled || !settings.autoScanEnabled) return;
  if (isDomainAllowlisted(details.url, settings.allowlistedDomains)) return;

  const isRedirect =
    details.transitionQualifiers.includes("server_redirect") ||
    details.transitionQualifiers.includes("client_redirect");

  if (!shouldAutoCheckUrl(details.url, isRedirect)) return;
  const note = isRedirect ? "Navigated via redirect chain." : undefined;
  await runCheck(details.tabId, details.url, "auto", note);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void clearTabState(tabId);
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url) return;
  const settings = await getSettings();
  if (!settings.masterEnabled || !settings.phishingEnabled || !settings.autoScanEnabled) {
    if (!settings.masterEnabled || !settings.phishingEnabled) {
      await chrome.action.setBadgeText({ tabId, text: "" });
    }
    return;
  }
  if (isDomainAllowlisted(tab.url, settings.allowlistedDomains)) return;
  if (!shouldAutoCheckUrl(tab.url, false)) {
    const existing = await getTabState(tabId);
    if (existing?.status === "ok" && existing.result?.verdict === "phishing") {
      await notifyTabWarning(tabId, tab.url, existing.result.verdict, existing.result.risk_score, existing.redirectWarning ?? "Flagged by PhishGuard.");
    }
    return;
  }
  const state = await runCheck(tabId, tab.url, "auto");
  if (state.status === "ok" && state.result?.verdict === "phishing") {
    await notifyTabWarning(tabId, tab.url, state.result.verdict, state.result.risk_score, state.redirectWarning ?? "Flagged by PhishGuard.");
  }
});

// 4. Messaging from Popup & Content Script
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "MANUAL_SCAN" && typeof message.tabId === "number" && typeof message.url === "string") {
    (async () => {
      const state = await runCheck(message.tabId, message.url, "manual");
      sendResponse(state);
    })();
    return true;
  }

  if (message.type === "GET_TAB_STATE" && typeof message.tabId === "number") {
    (async () => {
      const state = await getTabState(message.tabId);
      sendResponse(state);
    })();
    return true;
  }

  if (message.type === "COSMETIC_HIDDEN" && typeof message.count === "number" && message.count > 0) {
    void incrementStat("cosmeticAdsHidden", message.count);
    return false;
  }

  if (message.type === "ALLOWLIST_DOMAIN" && typeof message.domain === "string") {
    (async () => {
      const dom = normalizeDomain(message.domain);
      const settings = await getSettings();
      if (dom && !settings.allowlistedDomains.includes(dom)) {
        const next = await saveSettings({ allowlistedDomains: [...settings.allowlistedDomains, dom] });
        await syncDnrRules(next);
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "TOGGLE_ALLOWLIST" && typeof message.domain === "string") {
    (async () => {
      const dom = normalizeDomain(message.domain);
      const settings = await getSettings();
      const matched = settings.allowlistedDomains.some((d) => dom === d || dom.endsWith(`.${d}`));
      const nextList = matched
        ? settings.allowlistedDomains.filter((d) => dom !== d && !dom.endsWith(`.${d}`))
        : [...settings.allowlistedDomains, dom];
      const next = await saveSettings({ allowlistedDomains: nextList });
      await syncDnrRules(next);
      sendResponse({ settings: next, allowlisted: !matched });
    })();
    return true;
  }

  if (message.type === "CHECK_TAB_WARNING") {
    (async () => {
      const tabId = _sender.tab?.id;
      if (typeof tabId !== "number") {
        sendResponse(null);
        return;
      }
      const settings = await getSettings();
      const state = await getTabState(tabId);
      if (
        settings.masterEnabled &&
        settings.phishingEnabled &&
        state?.status === "ok" &&
        state.result?.verdict === "phishing" &&
        !isDomainAllowlisted(state.url, settings.allowlistedDomains)
      ) {
        sendResponse({
          title: `Phishing Risk (${state.result.risk_score}/100)`,
          detail: state.redirectWarning ?? "PhishGuard detected high-risk phishing indicators.",
          domain: normalizeDomain(new URL(state.url).hostname),
        });
      } else {
        sendResponse(null);
      }
    })();
    return true;
  }

  return false;
});
