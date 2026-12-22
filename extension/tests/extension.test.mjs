import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.resolve(__dirname, "../dist");

test("dist/manifest.json and all referenced MV3 assets exist and are valid", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(DIST, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("declarativeNetRequest"));
  assert.ok(manifest.permissions.includes("webNavigation"));
  assert.ok(manifest.permissions.includes("tabs"));
  assert.ok(manifest.permissions.includes("storage"));

  assert.ok(fs.existsSync(path.join(DIST, manifest.action.default_popup)));
  assert.ok(fs.existsSync(path.join(DIST, manifest.background.service_worker)));

  for (const iconPath of Object.values(manifest.icons)) {
    assert.ok(fs.existsSync(path.join(DIST, iconPath)), `Missing icon: ${iconPath}`);
  }
  for (const cs of manifest.content_scripts) {
    for (const js of cs.js) {
      const full = path.join(DIST, js);
      assert.ok(fs.existsSync(full), `Missing content script: ${js}`);
      const code = fs.readFileSync(full, "utf8");
      assert.equal(/^\s*import\b/m.test(code), false, `Content script ${js} must not contain ES imports`);
    }
    for (const css of cs.css) {
      assert.ok(fs.existsSync(path.join(DIST, css)), `Missing content CSS: ${css}`);
    }
  }
});

test("DNR rulesets have unique IDs, valid actions, and separated priorities", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(DIST, "manifest.json"), "utf8"));
  const resources = manifest.declarative_net_request.rule_resources;
  assert.deepEqual(
    resources.map((r) => r.id),
    ["ads", "trackers", "malicious_ads"],
  );

  const seenIds = new Set();
  for (const res of resources) {
    const rules = JSON.parse(fs.readFileSync(path.join(DIST, res.path), "utf8"));
    assert.ok(Array.isArray(rules) && rules.length >= 10, `${res.id} should have rules`);
    for (const rule of rules) {
      assert.equal(typeof rule.id, "number");
      assert.equal(seenIds.has(rule.id), false, `Duplicate rule ID ${rule.id}`);
      seenIds.add(rule.id);
      assert.equal(rule.action.type, "block");
      assert.ok(rule.condition.urlFilter);
      assert.ok(Array.isArray(rule.condition.resourceTypes) && rule.condition.resourceTypes.length > 0);
      assert.equal(rule.priority, res.id === "malicious_ads" ? 2 : 1);
    }
  }
});

test("Compiled service worker handles DNR toggles, subdomain allowlist, redirects, warnings, and stats", async () => {
  const localStore = new Map();
  const sessionStore = new Map();
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onStorageChanged: [],
    onRuleMatchedDebug: [],
    onCommitted: [],
    onTabUpdated: [],
    onTabRemoved: [],
    onMessage: [],
  };
  let enabledRulesets = new Set(["ads", "trackers", "malicious_ads"]);
  let dynamicRules = [];
  const badges = new Map();
  const sentTabMessages = [];

  globalThis.chrome = {
    runtime: {
      getManifest: () => ({ manifest_version: 3 }), // unpacked dev (no update_url)
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    },
    storage: {
      local: {
        async get(key) {
          return localStore.has(key) ? { [key]: localStore.get(key) } : {};
        },
        async set(obj) {
          const changes = {};
          for (const [k, v] of Object.entries(obj)) {
            changes[k] = { oldValue: localStore.get(k), newValue: v };
            localStore.set(k, v);
          }
          for (const fn of listeners.onStorageChanged) fn(changes, "local");
        },
      },
      session: {
        async get(key) {
          return sessionStore.has(key) ? { [key]: sessionStore.get(key) } : {};
        },
        async set(obj) {
          for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
        },
        async remove(key) {
          sessionStore.delete(key);
        },
      },
      onChanged: { addListener: (fn) => listeners.onStorageChanged.push(fn) },
    },
    declarativeNetRequest: {
      RuleActionType: { ALLOW_ALL_REQUESTS: "allowAllRequests", ALLOW: "allow", BLOCK: "block" },
      ResourceType: {
        MAIN_FRAME: "main_frame",
        SUB_FRAME: "sub_frame",
        SCRIPT: "script",
        IMAGE: "image",
        XMLHTTPREQUEST: "xmlhttprequest",
        STYLESHEET: "stylesheet",
        FONT: "font",
        MEDIA: "media",
        PING: "ping",
        OTHER: "other",
      },
      onRuleMatchedDebug: { addListener: (fn) => listeners.onRuleMatchedDebug.push(fn) },
      async updateEnabledRulesets({ enableRulesetIds = [], disableRulesetIds = [] }) {
        for (const id of enableRulesetIds) enabledRulesets.add(id);
        for (const id of disableRulesetIds) enabledRulesetIds.delete(id);
      },
      async getDynamicRules() {
        return dynamicRules;
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        const rm = new Set(removeRuleIds);
        dynamicRules = dynamicRules.filter((r) => !rm.has(r.id)).concat(addRules);
      },
    },
    webNavigation: {
      onCommitted: { addListener: (fn) => listeners.onCommitted.push(fn) },
    },
    tabs: {
      onRemoved: { addListener: (fn) => listeners.onTabRemoved.push(fn) },
      onUpdated: { addListener: (fn) => listeners.onTabUpdated.push(fn) },
      async sendMessage(tabId, msg) {
        sentTabMessages.push({ tabId, msg });
      },
    },
    action: {
      async setBadgeText({ tabId, text }) {
        badges.set(tabId, { ...(badges.get(tabId) ?? {}), text });
      },
      async setBadgeBackgroundColor({ tabId, color }) {
        badges.set(tabId, { ...(badges.get(tabId) ?? {}), color });
      },
    },
  };

  // Mock backend response for redirect check
  globalThis.fetch = async () => ({
    ok: true,
    async json() {
      return {
        url: "http://evil-redirect.test/login",
        domain: "evil-redirect.test",
        verdict: "phishing",
        probability_phishing: 0.94,
        risk_score: 94,
        confidence: 0.94,
        reputable_domain: false,
        signals: [{ id: "domain_age", label: "Brand-new website", detail: "1 day old", impact: 1.5, severity: "bad", source: "whois" }],
        explanations: [],
        cached: false,
        fast_path: true,
      };
    },
  });

  const swUrl = pathToFileURL(path.join(DIST, "background/service-worker.js")).href;
  await import(swUrl);

  // 1. Installed -> syncs all 3 rulesets
  await Promise.all(listeners.onInstalled.map((fn) => fn({ reason: "install" })));
  assert.deepEqual([...enabledRulesets].sort(), ["ads", "malicious_ads", "trackers"]);

  // 2. Unpacked dev rule match listener increments network vs malicious stats cleanly
  assert.equal(listeners.onRuleMatchedDebug.length, 1);
  listeners.onRuleMatchedDebug[0]({ rule: { ruleId: 1001 } }); // ads
  listeners.onRuleMatchedDebug[0]({ rule: { ruleId: 3001 } }); // malicious_ads
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(localStore.get("pg_stats").networkBlockedDev, 1);
  assert.equal(localStore.get("pg_stats").maliciousDomainsBlocked, 1);
  assert.equal(localStore.get("pg_stats").debugCounterSupported, true);

  // 3. Redirect via webNavigation.onCommitted triggers backend check, badge PHISH, warning message, and phishingPrevented stat
  await listeners.onCommitted[0]({
    frameId: 0,
    tabId: 7,
    url: "http://evil-redirect.test/login?token=secret",
    transitionQualifiers: ["server_redirect"],
  });
  assert.equal(badges.get(7).text, "PHISH");
  assert.equal(localStore.get("pg_stats").phishingPrevented, 1);
  assert.equal(sentTabMessages[0].msg.type, "SHOW_WARNING");

  // 4. Allowlist domain + subdomain toggle works via onMessage
  const sendMsg = (msg, sender = {}) =>
    new Promise((resolve) => {
      listeners.onMessage[0](msg, sender, resolve);
    });
  const addRes = await sendMsg({ type: "TOGGLE_ALLOWLIST", domain: "trusted.example" });
  assert.equal(addRes.allowlisted, true);
  assert.ok(dynamicRules.some((r) => r.priority === 100 && r.condition.requestDomains?.includes("trusted.example")));
  // Removing via subdomain removes parent allowlist entry cleanly
  const rmSubRes = await sendMsg({ type: "TOGGLE_ALLOWLIST", domain: "sub.trusted.example" });
  assert.equal(rmSubRes.allowlisted, false);
  assert.deepEqual(rmSubRes.settings.allowlistedDomains, []);
});
