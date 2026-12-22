export type Verdict = "legitimate" | "suspicious" | "phishing";

export interface Signal {
  id: string;
  label: string;
  detail: string;
  impact: number;
  severity: "good" | "info" | "warn" | "bad";
  source: string;
}

export interface ExplanationItem {
  feature: string;
  label: string;
  value: number;
  shap: number;
  unit: string;
  direction: "phishing" | "legitimate";
}

export interface ExtensionCheckResult {
  url: string;
  domain: string | null;
  verdict: Verdict;
  probability_phishing: number;
  risk_score: number;
  confidence: number;
  reputable_domain: boolean;
  signals: Signal[];
  explanations: ExplanationItem[];
  cached: boolean;
  fast_path: boolean;
  id?: string;
}

export interface TabScanState {
  status: "idle" | "scanning" | "ok" | "error" | "unsupported";
  url: string;
  checkedAt: number;
  mode: "auto" | "manual";
  result?: ExtensionCheckResult;
  error?: string;
  redirectWarning?: string;
}

export interface ExtensionSettings {
  backendBaseUrl: string;
  dashboardBaseUrl: string;
  masterEnabled: boolean;
  adBlockerEnabled: boolean;
  maliciousAdEnabled: boolean;
  phishingEnabled: boolean;
  trackingEnabled: boolean;
  autoScanEnabled: boolean;
  stripQueryOnAutoScan: boolean;
  allowlistedDomains: string[];
}

export interface ProtectionStats {
  networkBlockedDev: number;
  cosmeticAdsHidden: number;
  maliciousDomainsBlocked: number;
  phishingPrevented: number;
  debugCounterSupported: boolean;
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  backendBaseUrl: "http://localhost:8080",
  dashboardBaseUrl: "http://localhost:8080",
  masterEnabled: true,
  adBlockerEnabled: true,
  maliciousAdEnabled: true,
  phishingEnabled: true,
  trackingEnabled: true,
  autoScanEnabled: true,
  stripQueryOnAutoScan: true,
  allowlistedDomains: [],
};

export const DEFAULT_STATS: ProtectionStats = {
  networkBlockedDev: 0,
  cosmeticAdsHidden: 0,
  maliciousDomainsBlocked: 0,
  phishingPrevented: 0,
  debugCounterSupported: false,
};
