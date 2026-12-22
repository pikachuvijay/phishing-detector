import {
  DEFAULT_SETTINGS,
  DEFAULT_STATS,
  type ExtensionCheckResult,
  type ExtensionSettings,
  type ProtectionStats,
  type TabScanState,
} from "./types";

const SETTINGS_KEY = "pg_settings";
const STATS_KEY = "pg_stats";
const CACHE_KEY = "pg_url_cache";
const TAB_STATE_PREFIX = "pg_tab_";
const CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_CACHE_ITEMS = 100;

interface CacheEntry {
  ts: number;
  result: ExtensionCheckResult;
}

export function normalizeDomain(host: string): string {
  return host.trim().toLowerCase().replace(/^www\./, "");
}

export function isDomainAllowlisted(url: string, allowlisted: string[]): boolean {
  try {
    const host = normalizeDomain(new URL(url).hostname);
    return allowlisted.some((d) => host === d || host.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

export async function getSettings(): Promise<ExtensionSettings> {
  const stored = await chrome.storage.local.get(SETTINGS_KEY);
  return { ...DEFAULT_SETTINGS, ...(stored[SETTINGS_KEY] ?? {}) };
}

export async function saveSettings(patch: Partial<ExtensionSettings>): Promise<ExtensionSettings> {
  const next = { ...(await getSettings()), ...patch };
  await chrome.storage.local.set({ [SETTINGS_KEY]: next });
  return next;
}

let _statsQueue: Promise<unknown> = Promise.resolve();

export async function getStats(): Promise<ProtectionStats> {
  const stored = await chrome.storage.local.get(STATS_KEY);
  return { ...DEFAULT_STATS, ...(stored[STATS_KEY] ?? {}) };
}

export function incrementStat(
  field: "networkBlockedDev" | "cosmeticAdsHidden" | "maliciousDomainsBlocked" | "phishingPrevented",
  delta = 1,
): Promise<ProtectionStats> {
  const next = _statsQueue.then(async () => {
    const current = await getStats();
    const updated: ProtectionStats = { ...current, [field]: Math.max(0, current[field] + delta) };
    await chrome.storage.local.set({ [STATS_KEY]: updated });
    return updated;
  });
  _statsQueue = next.catch(() => undefined);
  return next;
}

export function setDebugCounterSupported(supported: boolean): Promise<void> {
  const next = _statsQueue.then(async () => {
    const current = await getStats();
    if (current.debugCounterSupported !== supported) {
      await chrome.storage.local.set({ [STATS_KEY]: { ...current, debugCounterSupported: supported } });
    }
  });
  _statsQueue = next.catch(() => undefined);
  return next;
}

export async function getCachedResult(url: string): Promise<ExtensionCheckResult | null> {
  const data = await chrome.storage.local.get(CACHE_KEY);
  const map = (data[CACHE_KEY] ?? {}) as Record<string, CacheEntry>;
  const entry = map[url];
  if (!entry) return null;
  if (Date.now() - entry.ts > CACHE_TTL_MS) {
    delete map[url];
    await chrome.storage.local.set({ [CACHE_KEY]: map });
    return null;
  }
  return entry.result;
}

export async function setCachedResult(url: string, result: ExtensionCheckResult): Promise<void> {
  const data = await chrome.storage.local.get(CACHE_KEY);
  const map = (data[CACHE_KEY] ?? {}) as Record<string, CacheEntry>;
  map[url] = { ts: Date.now(), result };
  const keys = Object.keys(map);
  if (keys.length > MAX_CACHE_ITEMS) {
    keys.sort((a, b) => map[a].ts - map[b].ts);
    for (const k of keys.slice(0, keys.length - MAX_CACHE_ITEMS)) {
      delete map[k];
    }
  }
  await chrome.storage.local.set({ [CACHE_KEY]: map });
}

export async function getTabState(tabId: number): Promise<TabScanState | null> {
  const key = `${TAB_STATE_PREFIX}${tabId}`;
  const data = await chrome.storage.session.get(key);
  return (data[key] as TabScanState | undefined) ?? null;
}

export async function setTabState(tabId: number, state: TabScanState): Promise<void> {
  await chrome.storage.session.set({ [`${TAB_STATE_PREFIX}${tabId}`]: state });
}

export async function clearTabState(tabId: number): Promise<void> {
  await chrome.storage.session.remove(`${TAB_STATE_PREFIX}${tabId}`);
}
