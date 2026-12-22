import type { EmailScanResponse, EmailVerdict } from "../../lib/moduleTypes";

const VERDICT_STYLE: Record<EmailVerdict, string> = {
  Safe: "text-biolume",
  Suspicious: "text-kelp",
  Malicious: "text-lure",
  "Unknown / Inconclusive": "text-mist",
};

const SEV_COLOR = {
  good: "bg-biolume",
  info: "bg-mist",
  warn: "bg-kelp",
  bad: "bg-lure",
};

export default function EmailResultView({ r }: { r: EmailScanResponse }) {
  const downloadReport = () => {
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishguard-email-${r.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="panel flex flex-wrap items-center justify-between gap-6 p-6 md:p-8">
        <div>
          <p className="data text-xs uppercase tracking-wider text-mist">{r.source.replace(/_/g, " ")}</p>
          <h2 className={`mt-2 font-display text-display-md font-extrabold ${VERDICT_STYLE[r.verdict]}`}>{r.verdict}</h2>
          <p className="mt-2 text-sm text-mist">{r.target_summary}</p>
        </div>
        <div className="flex flex-col items-end gap-3">
          <span className="chip text-base font-bold text-foam">Risk {r.risk_score}/100</span>
          <button type="button" onClick={downloadReport} className="btn-ghost text-xs">
            Download JSON Report
          </button>
        </div>
      </div>

      {r.reasons.length > 0 && (
        <section className="panel p-6">
          <h3 className="font-display text-xl font-bold">Key Risk Signals</h3>
          <ul className="mt-4 space-y-3">
            {r.reasons.map((sig, i) => (
              <li key={`${sig.id}-${i}`} className="flex items-start gap-3 text-sm">
                <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${SEV_COLOR[sig.severity]}`} />
                <div>
                  <p className="font-medium text-foam">{sig.label}</p>
                  <p className="text-mist">{sig.detail}</p>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {r.sender_report && (
        <section className="panel p-6">
          <h3 className="font-display text-xl font-bold">Sender &amp; Authentication</h3>
          <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
            <div className="rounded-xl border border-reef/60 p-3">
              <dt className="text-xs text-mist">From</dt>
              <dd className="data mt-0.5 break-all">{r.sender_report.from_email || "Missing"}</dd>
            </div>
            <div className="rounded-xl border border-reef/60 p-3">
              <dt className="text-xs text-mist">Reply-To</dt>
              <dd className="data mt-0.5 break-all">{r.sender_report.reply_to || "Same / None"}</dd>
            </div>
          </dl>
          <div className="mt-4 flex flex-wrap gap-2">
            {Object.entries(r.sender_report.authentication).map(([mech, info]) => (
              <span key={mech} className="chip uppercase">
                {mech}: {info.status.replace(/_/g, " ")}
              </span>
            ))}
          </div>
        </section>
      )}

      {r.urls.length > 0 && (
        <section className="panel p-6">
          <h3 className="font-display text-xl font-bold">Extracted URLs ({r.urls.length})</h3>
          <ul className="mt-4 divide-y divide-reef/50">
            {r.urls.map((u, idx) => (
              <li key={idx} className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm">
                <div className="min-w-0 flex-1">
                  <p className="data truncate">{u.url}</p>
                  {u.anchor_mismatch && <p className="text-xs text-lure">Anchor text domain mismatches target link</p>}
                </div>
                <span
                  className={`chip capitalize ${
                    u.verdict === "phishing" || u.status === "blocked"
                      ? "border-lure/60 text-lure"
                      : u.verdict === "suspicious"
                        ? "border-kelp/60 text-kelp"
                        : "border-biolume/60 text-biolume"
                  }`}
                >
                  {u.status === "ok" ? `${u.verdict} (${u.risk_score}/100)` : u.status}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {r.attachments.length > 0 && (
        <section className="panel p-6">
          <h3 className="font-display text-xl font-bold">Attachments ({r.attachments.length})</h3>
          <div className="mt-4 space-y-4">
            {r.attachments.map((att, idx) => (
              <div key={idx} className="rounded-2xl border border-reef/70 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-semibold">{att.filename}</p>
                  <span
                    className={`chip ${
                      att.verdict === "Malicious"
                        ? "border-lure/60 text-lure"
                        : att.verdict === "Suspicious"
                          ? "border-kelp/60 text-kelp"
                          : "border-biolume/60 text-biolume"
                    }`}
                  >
                    {att.verdict} ({att.risk_score}/100)
                  </span>
                </div>
                <p className="data mt-2 break-all text-xs text-mist">
                  SHA-256: {att.sha256} · Signature: {att.signature} · {(att.size_bytes / 1024).toFixed(1)} KB
                </p>
                {att.virustotal.status !== "not_requested" && (
                  <p className="mt-2 text-xs text-mist">
                    VirusTotal hash check: {att.virustotal.status}
                    {att.virustotal.malicious != null ? ` (${att.virustotal.malicious}/${att.virustotal.engines} detections)` : ""}
                  </p>
                )}
                {att.findings.length > 0 && (
                  <ul className="mt-3 space-y-1 text-xs text-mist">
                    {att.findings.map((f, j) => (
                      <li key={j}>• {f.label}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
