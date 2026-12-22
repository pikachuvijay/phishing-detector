import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import { modulesApi } from "../lib/modulesApi";
import type { ModuleDescriptor, ModulesHealth } from "../lib/moduleTypes";

const FALLBACK_MODULES: ModuleDescriptor[] = [
  { id: "qr", name: "QR Code Phishing Detection", description: "Decode QR payloads from images, expand shorteners safely, and inspect destination URLs.", status: "planned", route_prefix: "/api/modules/qr", requires_approval: [] },
  { id: "email", name: "Email Phishing Detection", description: "Inspect MIME headers, SPF/DKIM/DMARC alignment, link mismatches, and urgency cues.", status: "planned", route_prefix: "/api/modules/email", requires_approval: [] },
  { id: "domain_intel", name: "Domain Intelligence & Typosquatting", description: "Detect lookalike domains, homoglyphs, DNS/MX/SPF/DMARC health, and registration velocity.", status: "planned", route_prefix: "/api/modules/domain", requires_approval: [] },
  { id: "visual_brand", name: "Visual Brand Impersonation", description: "Compare page screenshots and favicons against known brand visual fingerprints.", status: "planned", route_prefix: "/api/modules/visual", requires_approval: [] },
  { id: "zero_day", name: "Zero-Day Phishing Detection", description: "Detect unseen attacks via out-of-distribution anomaly scoring and DOM evasion telemetry.", status: "planned", route_prefix: "/api/modules/zero-day", requires_approval: [] },
  { id: "malicious_ads", name: "Malicious Advertisement Detection", description: "Classify malvertising creatives, redirect chains, and deceptive ad landing pages.", status: "planned", route_prefix: "/api/modules/malicious-ads", requires_approval: [] },
  { id: "extension", name: "Chrome Browser Protection Extension", description: "Real-time MV3 browser protection backed by lightweight URL and DOM inspection endpoints.", status: "planned", route_prefix: "/api/extension", requires_approval: [] },
];

const STATUS_STYLE: Record<ModuleDescriptor["status"], string> = {
  ready: "border-biolume/60 text-biolume",
  planned: "border-reef text-mist",
  degraded: "border-kelp/60 text-kelp",
  disabled: "border-lure/60 text-lure",
};

export default function Modules() {
  const [health, setHealth] = useState<ModulesHealth | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    modulesApi
      .health()
      .then(setHealth)
      .catch(() => setOffline(true));
  }, []);

  const modules = health?.modules ?? FALLBACK_MODULES;

  return (
    <main className="shell min-h-[100svh] pb-32 pt-16">
      <Link to="/" className="text-sm text-mist hover:text-biolume">
        Back to the URL scanner
      </Link>
      <div className="mt-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-display-lg font-extrabold">Security Modules</h1>
          <p className="lede mt-4">
            Modular detection capabilities built alongside the core PhishGuard URL scanner. Existing URL scanning, SHAP explanations, and history remain preserved.
          </p>
        </div>
        <span className={`chip ${offline ? "border-kelp/60 text-kelp" : health ? "border-biolume/60 text-biolume" : ""}`}>
          {offline ? "API offline (preview catalog)" : health ? "Platform scaffold active" : "Checking module registry"}
        </span>
      </div>

      <section className="mt-12 grid gap-5 md:grid-cols-2 xl:grid-cols-3" aria-label="Platform modules">
        {modules.map((m, i) => (
          <motion.article
            key={m.id}
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.04, duration: 0.4 }}
            className="panel flex flex-col justify-between p-6"
          >
            <div>
              <div className="flex items-start justify-between gap-3">
                <h2 className="font-display text-xl font-bold tracking-tight">{m.name}</h2>
                <span className={`chip shrink-0 capitalize ${STATUS_STYLE[m.status]}`}>{m.status}</span>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-mist">{m.description}</p>
            </div>
            <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-reef/50 pt-4 text-xs text-mist">
              <span className="data">{m.route_prefix ?? "pending route"}</span>
              <div className="flex items-center gap-2">
                {m.model_version && <span className="chip border-biolume/40 text-biolume">{m.model_version}</span>}
                {m.id === "qr" && m.status === "ready" && (
                  <Link to="/modules/qr" className="font-semibold text-biolume hover:underline">
                    Open scanner
                  </Link>
                )}
                {m.id === "email" && m.status === "ready" && (
                  <Link to="/modules/email" className="font-semibold text-biolume hover:underline">
                    Open scanner
                  </Link>
                )}
              </div>
            </div>
          </motion.article>
        ))}
      </section>
    </main>
  );
}
