import { useCallback, useEffect, useState } from "react";
import { getSettings, getStats, isDomainAllowlisted, normalizeDomain, saveSettings } from "../shared/storage";
import {
  DEFAULT_SETTINGS,
  DEFAULT_STATS,
  type ExtensionSettings,
  type ProtectionStats,
  type TabScanState,
} from "../shared/types";

const VERDICT_TITLE = {
  legitimate: "Looks legitimate",
  suspicious: "Suspicious",
  phishing: "Phishing",
};

const BACKEND_PRESETS = [
  { label: "Local Docker (localhost:8080)", backend: "http://localhost:8080", dashboard: "http://localhost:8080" },
  { label: "Local Dev API (localhost:8000 / 5173)", backend: "http://localhost:8000", dashboard: "http://localhost:5173" },
  { label: "Render Production", backend: "https://phishguard-api.onrender.com", dashboard: "https://phishguard-web.onrender.com" },
];

type ToggleKey =
  | "masterEnabled"
  | "adBlockerEnabled"
  | "maliciousAdEnabled"
  | "phishingEnabled"
  | "trackingEnabled"
  | "autoScanEnabled"
  | "stripQueryOnAutoScan";

export default function Popup() {
  const [tabId, setTabId] = useState<number | null>(null);
  const [tabUrl, setTabUrl] = useState<string>("");
  const [state, setState] = useState<TabScanState | null>(null);
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [stats, setStats] = useState<ProtectionStats>(DEFAULT_STATS);
  const [showPrivacy, setShowPrivacy] = useState(false);

  const loadCurrent = useCallback(async () => {
    const [s, st] = await Promise.all([getSettings(), getStats()]);
    setSettings(s);
    setStats(st);
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) return;
    setTabId(tab.id);
    setTabUrl(tab.url ?? "");
    chrome.runtime.sendMessage({ type: "GET_TAB_STATE", tabId: tab.id }, (resp: TabScanState | null) => {
      if (chrome.runtime.lastError) return;
      if (resp) setState(resp);
    });
  }, []);

  useEffect(() => {
    void loadCurrent();
  }, [loadCurrent]);

  const toggleSetting = async (key: ToggleKey) => {
    const next = await saveSettings({ [key]: !settings[key] });
    setSettings(next);
  };

  const handleManualScan = () => {
    if (!tabId || !tabUrl) return;
    setState({ status: "scanning", url: tabUrl, checkedAt: Date.now(), mode: "manual" });
    chrome.runtime.sendMessage({ type: "MANUAL_SCAN", tabId, url: tabUrl }, async (resp: TabScanState) => {
      if (chrome.runtime.lastError) {
        setState({
          status: "error",
          url: tabUrl,
          checkedAt: Date.now(),
          mode: "manual",
          error: "Background worker unavailable. Try reloading the extension.",
        });
        return;
      }
      setState(resp);
      setStats(await getStats());
    });
  };

  const handleToggleAllowlist = () => {
    if (!isHttp) return;
    let host = "";
    try {
      host = normalizeDomain(new URL(tabUrl).hostname);
    } catch {
      return;
    }
    chrome.runtime.sendMessage({ type: "TOGGLE_ALLOWLIST", domain: host }, (resp?: { settings: ExtensionSettings }) => {
      if (chrome.runtime.lastError || !resp?.settings) return;
      setSettings(resp.settings);
    });
  };

  const openDashboard = () => {
    const base = settings.dashboardBaseUrl.replace(/\/+$/, "");
    const scanId = state?.result?.id;
    const url = scanId ? `${base}/scan/${scanId}` : `${base}/`;
    void chrome.tabs.create({ url });
  };

  const openQrScanner = () => {
    const base = settings.dashboardBaseUrl.replace(/\/+$/, "");
    void chrome.tabs.create({ url: `${base}/modules/qr` });
  };

  const handlePresetChange = async (backendUrl: string) => {
    const preset = BACKEND_PRESETS.find((p) => p.backend === backendUrl);
    if (!preset) return;
    const next = await saveSettings({ backendBaseUrl: preset.backend, dashboardBaseUrl: preset.dashboard });
    setSettings(next);
  };

  const isHttp = tabUrl.startsWith("http://") || tabUrl.startsWith("https://");
  const allowlisted = isHttp && isDomainAllowlisted(tabUrl, settings.allowlistedDomains);
  const busy = state?.status === "scanning";
  const result = state?.result;

  const statusPill = !settings.masterEnabled
    ? { text: "Paused", cls: "off" }
    : allowlisted
      ? { text: "Allowlisted", cls: "warn" }
      : { text: "Protected", cls: "on" };

  return (
    <div className="pg-shell">
      <header className="pg-header">
        <div className="pg-brand">
          <img src="/icons/icon-48.png" alt="" width={22} height={22} />
          <span>PhishGuard</span>
        </div>
        <span className={`pg-pill ${statusPill.cls}`}>{statusPill.text}</span>
      </header>

      <div className="pg-card">
        <div className="pg-header">
          <p className="pg-label">Current Website</p>
          {isHttp && (
            <button type="button" className="pg-link-btn" onClick={handleToggleAllowlist}>
              {allowlisted ? "Remove from allowlist" : "Allowlist this site"}
            </button>
          )}
        </div>
        <p className="pg-url" title={tabUrl}>
          {tabUrl || "No active tab URL"}
        </p>
      </div>

      {/* Protection Counters (verified counts only, never estimated) */}
      <div className="pg-stats-grid" aria-label="Protection statistics">
        <div className="pg-stat-box">
          <p className="pg-stat-lbl">Cosmetic ads hidden</p>
          <p className="pg-stat-val">{stats.cosmeticAdsHidden.toLocaleString()}</p>
        </div>
        <div className="pg-stat-box">
          <p className="pg-stat-lbl">{stats.debugCounterSupported ? "Network blocked (dev)" : "Malicious blocked"}</p>
          <p className="pg-stat-val">
            {stats.debugCounterSupported
              ? stats.networkBlockedDev.toLocaleString()
              : stats.maliciousDomainsBlocked.toLocaleString()}
          </p>
        </div>
        <div className="pg-stat-box">
          <p className="pg-stat-lbl">Malicious domains blocked</p>
          <p className="pg-stat-val">{stats.maliciousDomainsBlocked.toLocaleString()}</p>
        </div>
        <div className="pg-stat-box">
          <p className="pg-stat-lbl">Phishing prevented</p>
          <p className="pg-stat-val">{stats.phishingPrevented.toLocaleString()}</p>
        </div>
      </div>

      {/* Protection Toggles */}
      <div className="pg-card">
        <p className="pg-label" style={{ marginBottom: 6 }}>
          Protection Controls
        </p>
        <label className="pg-toggle-row">
          <span>Master protection</span>
          <input type="checkbox" checked={settings.masterEnabled} onChange={() => void toggleSetting("masterEnabled")} />
        </label>
        <label className={`pg-toggle-row ${!settings.masterEnabled ? "muted" : ""}`}>
          <span>Ad blocker</span>
          <input
            type="checkbox"
            disabled={!settings.masterEnabled}
            checked={settings.adBlockerEnabled}
            onChange={() => void toggleSetting("adBlockerEnabled")}
          />
        </label>
        <label className={`pg-toggle-row ${!settings.masterEnabled ? "muted" : ""}`}>
          <span>Malicious ad protection</span>
          <input
            type="checkbox"
            disabled={!settings.masterEnabled}
            checked={settings.maliciousAdEnabled}
            onChange={() => void toggleSetting("maliciousAdEnabled")}
          />
        </label>
        <label className={`pg-toggle-row ${!settings.masterEnabled ? "muted" : ""}`}>
          <span>Phishing protection</span>
          <input
            type="checkbox"
            disabled={!settings.masterEnabled}
            checked={settings.phishingEnabled}
            onChange={() => void toggleSetting("phishingEnabled")}
          />
        </label>
        <label className={`pg-toggle-row ${!settings.masterEnabled ? "muted" : ""}`}>
          <span>Tracking protection</span>
          <input
            type="checkbox"
            disabled={!settings.masterEnabled}
            checked={settings.trackingEnabled}
            onChange={() => void toggleSetting("trackingEnabled")}
          />
        </label>
      </div>

      {state?.status === "scanning" && (
        <div className="pg-card">
          <p className="pg-label">Scan Status</p>
          <p className="pg-verdict">Scanning website...</p>
        </div>
      )}

      {state?.status === "error" && (
        <div className="pg-card" role="alert">
          <p className="pg-label">Scan Failed (Not Marked Safe)</p>
          <p className="pg-verdict error">Verification Error</p>
          <p style={{ margin: "4px 0 0", fontSize: 11.5, color: "var(--mist)" }}>{state.error}</p>
        </div>
      )}

      {state?.status === "ok" && result && (
        <div className="pg-card">
          <div className="pg-verdict-row">
            <div>
              <p className="pg-label">{result.fast_path ? "URL Check" : "Full Scan Result"}</p>
              <p className={`pg-verdict ${result.verdict}`}>{VERDICT_TITLE[result.verdict]}</p>
            </div>
            <span className="pg-score">{result.risk_score}/100</span>
          </div>
          {result.signals.length > 0 && (
            <ul className="pg-signals">
              {result.signals.slice(0, 2).map((s) => (
                <li key={s.id + s.label} className="pg-signal">
                  <span className={`pg-dot ${s.severity}`} />
                  <span>{s.label}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div className="pg-actions">
        <button type="button" className="pg-btn pg-btn-primary" disabled={!isHttp || busy} onClick={handleManualScan}>
          {busy ? "Scanning..." : "Scan Current Website"}
        </button>
        <div className="pg-actions-row">
          <button type="button" className="pg-btn" onClick={openDashboard}>
            Open Full Dashboard
          </button>
          <button type="button" className="pg-btn" onClick={openQrScanner}>
            QR Scanner
          </button>
        </div>
      </div>

      <div className="pg-header">
        <button type="button" className="pg-link-btn" onClick={() => setShowPrivacy((v) => !v)}>
          {showPrivacy ? "Hide privacy & backend" : "Privacy & backend settings"}
        </button>
      </div>

      {showPrivacy && (
        <div className="pg-card">
          <label className="pg-toggle-row">
            <span>Auto-check suspicious URLs</span>
            <input
              type="checkbox"
              checked={settings.autoScanEnabled}
              onChange={() => void toggleSetting("autoScanEnabled")}
            />
          </label>
          <label className="pg-toggle-row">
            <span>Strip query strings on auto-scan</span>
            <input
              type="checkbox"
              checked={settings.stripQueryOnAutoScan}
              onChange={() => void toggleSetting("stripQueryOnAutoScan")}
            />
          </label>
          <label style={{ display: "block", marginTop: 6, fontSize: 11.5, color: "var(--mist)" }}>
            Backend target
            <select
              className="pg-select"
              value={settings.backendBaseUrl}
              onChange={(e) => void handlePresetChange(e.target.value)}
            >
              {BACKEND_PRESETS.map((p) => (
                <option key={p.backend} value={p.backend}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
    </div>
  );
}
