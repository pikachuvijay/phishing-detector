import type { ExtensionSettings } from "./types";

const ALLOWLIST_RULE_BASE = 10000;
const DYNAMIC_MALICIOUS_BASE = 20000;
const MAX_DYNAMIC_MALICIOUS = 50;

/**
 * Syncs static DNR rulesets (ads, trackers, malicious_ads) and per-domain allowlist rules.
 * Allowlist rules use priority 100 (> static priority 1/2) so trusted sites load without ad/tracker blocks
 * while keeping global phishing protection active.
 */
export async function syncDnrRules(settings: ExtensionSettings): Promise<void> {
  const enableRulesetIds: string[] = [];
  const disableRulesetIds: string[] = [];

  const wantAds = settings.masterEnabled && settings.adBlockerEnabled;
  const wantTrackers = settings.masterEnabled && settings.trackingEnabled;
  const wantMaliciousAds = settings.masterEnabled && settings.maliciousAdEnabled;

  (wantAds ? enableRulesetIds : disableRulesetIds).push("ads");
  (wantTrackers ? enableRulesetIds : disableRulesetIds).push("trackers");
  (wantMaliciousAds ? enableRulesetIds : disableRulesetIds).push("malicious_ads");

  await chrome.declarativeNetRequest.updateEnabledRulesets({
    enableRulesetIds,
    disableRulesetIds,
  });

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeAllowIds = existing
    .filter((r) => r.id >= ALLOWLIST_RULE_BASE && r.id < DYNAMIC_MALICIOUS_BASE)
    .map((r) => r.id);

  const addRules: chrome.declarativeNetRequest.Rule[] = [];
  if (settings.masterEnabled && settings.allowlistedDomains.length > 0) {
    settings.allowlistedDomains.slice(0, 100).forEach((domain, idx) => {
      const idBase = ALLOWLIST_RULE_BASE + idx * 2;
      addRules.push({
        id: idBase,
        priority: 100,
        action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW_ALL_REQUESTS },
        condition: {
          requestDomains: [domain],
          resourceTypes: [
            chrome.declarativeNetRequest.ResourceType.MAIN_FRAME,
            chrome.declarativeNetRequest.ResourceType.SUB_FRAME,
          ],
        },
      });
      addRules.push({
        id: idBase + 1,
        priority: 100,
        action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
        condition: {
          initiatorDomains: [domain],
          resourceTypes: [
            chrome.declarativeNetRequest.ResourceType.SCRIPT,
            chrome.declarativeNetRequest.ResourceType.IMAGE,
            chrome.declarativeNetRequest.ResourceType.XMLHTTPREQUEST,
            chrome.declarativeNetRequest.ResourceType.SUB_FRAME,
            chrome.declarativeNetRequest.ResourceType.STYLESHEET,
            chrome.declarativeNetRequest.ResourceType.FONT,
            chrome.declarativeNetRequest.ResourceType.MEDIA,
            chrome.declarativeNetRequest.ResourceType.PING,
            chrome.declarativeNetRequest.ResourceType.OTHER,
          ],
        },
      });
    });
  }

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: removeAllowIds,
    addRules,
  });
}

/** Add a confirmed malicious domain to dynamic DNR rules (respecting allowlist priority 100). */
export async function addDynamicMaliciousDomainRule(domain: string): Promise<void> {
  const clean = domain.trim().toLowerCase();
  if (!clean) return;
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const dynamicMal = existing.filter((r) => r.id >= DYNAMIC_MALICIOUS_BASE && r.id < DYNAMIC_MALICIOUS_BASE + MAX_DYNAMIC_MALICIOUS);
  if (dynamicMal.some((r) => r.condition.requestDomains?.includes(clean))) return;

  let nextId = DYNAMIC_MALICIOUS_BASE;
  const used = new Set(dynamicMal.map((r) => r.id));
  while (used.has(nextId)) nextId++;
  const removeRuleIds = nextId >= DYNAMIC_MALICIOUS_BASE + MAX_DYNAMIC_MALICIOUS ? [DYNAMIC_MALICIOUS_BASE] : [];
  if (removeRuleIds.length > 0) nextId = DYNAMIC_MALICIOUS_BASE;

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules: [
      {
        id: nextId,
        priority: 5,
        action: { type: chrome.declarativeNetRequest.RuleActionType.BLOCK },
        condition: {
          requestDomains: [clean],
          resourceTypes: [
            chrome.declarativeNetRequest.ResourceType.SUB_FRAME,
            chrome.declarativeNetRequest.ResourceType.SCRIPT,
            chrome.declarativeNetRequest.ResourceType.XMLHTTPREQUEST,
          ],
        },
      },
    ],
  });
}
