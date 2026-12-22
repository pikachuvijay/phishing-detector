import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { Link } from "react-router-dom";
import EmailResultView from "../../components/modules/EmailResultView";
import { ApiError } from "../../lib/api";
import { modulesApi } from "../../lib/modulesApi";
import type { EmailScanResponse, ModuleScanItem } from "../../lib/moduleTypes";

type Tab = "paste" | "eml" | "attachment";

export default function EmailScannerPage() {
  const [tab, setTab] = useState<Tab>("paste");
  const [sender, setSender] = useState("");
  const [recipient, setRecipient] = useState("");
  const [replyTo, setReplyTo] = useState("");
  const [subject, setSubject] = useState("");
  const [bodyText, setBodyText] = useState("");
  const [bodyHtml, setBodyHtml] = useState("");
  const [rawHeaders, setRawHeaders] = useState("");
  const [checkIntel, setCheckIntel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EmailScanResponse | null>(null);
  const [history, setHistory] = useState<ModuleScanItem[]>([]);

  const loadHistory = useCallback(() => {
    modulesApi
      .emailHistory(10)
      .then((r) => setHistory(r.items))
      .catch(() => {
        /* offline */
      });
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleManualSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await modulesApi.analyzeEmailManual({
        sender,
        recipient,
        reply_to: replyTo,
        subject,
        body_text: bodyText,
        body_html: bodyHtml,
        raw_headers: rawHeaders,
        check_external_intel: checkIntel,
      });
      setResult(res);
      loadHistory();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Email analysis failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleFile = async (e: ChangeEvent<HTMLInputElement>, mode: "eml" | "attachment") => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    setBusy(true);
    try {
      const res =
        mode === "eml"
          ? await modulesApi.analyzeEmlFile(file, checkIntel)
          : await modulesApi.analyzeAttachmentFile(file, checkIntel);
      setResult(res);
      loadHistory();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "File inspection failed.");
    } finally {
      setBusy(false);
    }
  };

  const openReport = async (id: string) => {
    setError(null);
    try {
      setResult(await modulesApi.emailReport(id));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load report.");
    }
  };

  return (
    <main className="shell min-h-[100svh] pb-32 pt-16">
      <div className="flex flex-wrap items-center gap-4 text-sm text-mist">
        <Link to="/modules" className="hover:text-biolume">
          Back to Security Modules
        </Link>
        <span aria-hidden="true">/</span>
        <Link to="/" className="hover:text-biolume">
          URL Scanner
        </Link>
      </div>

      <h1 className="mt-6 font-display text-display-lg font-extrabold">Email &amp; Attachment Security</h1>
      <p className="lede mt-4">
        Analyze suspicious emails, `.eml` files, and attachments statically without executing macros or scripts.
      </p>

      <div className="mt-8 flex flex-wrap items-center justify-between gap-4">
        <div role="tablist" aria-label="Email Scan Mode" className="inline-flex gap-1 rounded-full border border-reef p-1">
          {(
            [
              ["paste", "Paste Email"],
              ["eml", "Upload .eml"],
              ["attachment", "Scan Attachment"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              role="tab"
              aria-selected={tab === key}
              onClick={() => {
                setTab(key);
                setError(null);
              }}
              className={`rounded-full px-4 py-2 text-sm font-medium transition-colors ${
                tab === key ? "bg-biolume text-abyss" : "text-mist hover:text-foam"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <label className="flex items-center gap-2 text-sm text-mist">
          <input type="checkbox" checked={checkIntel} onChange={(e) => setCheckIntel(e.target.checked)} />
          <span>Opt-in: Check extracted URLs &amp; SHA-256 file hashes against configured Threat Intel</span>
        </label>
      </div>

      <section className="mt-6 panel p-6 md:p-8">
        {tab === "paste" && (
          <form onSubmit={handleManualSubmit} className="space-y-4">
            <div className="grid gap-4 md:grid-cols-3">
              <input
                type="text"
                placeholder="From (e.g. Support <alert@domain.com>)"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                className="rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-sm text-foam focus:border-biolume focus:outline-none"
              />
              <input
                type="text"
                placeholder="Reply-To (optional)"
                value={replyTo}
                onChange={(e) => setReplyTo(e.target.value)}
                className="rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-sm text-foam focus:border-biolume focus:outline-none"
              />
              <input
                type="text"
                placeholder="To (optional)"
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                className="rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-sm text-foam focus:border-biolume focus:outline-none"
              />
            </div>
            <input
              type="text"
              placeholder="Subject"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              className="w-full rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-sm text-foam focus:border-biolume focus:outline-none"
            />
            <textarea
              rows={5}
              placeholder="Paste email body text..."
              value={bodyText}
              onChange={(e) => setBodyText(e.target.value)}
              className="w-full rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-sm text-foam focus:border-biolume focus:outline-none"
            />
            <details className="text-sm text-mist">
              <summary className="cursor-pointer hover:text-foam">Optional: Raw HTML body &amp; Authentication headers</summary>
              <div className="mt-3 grid gap-3 md:grid-cols-2">
                <textarea
                  rows={4}
                  placeholder="Optional HTML body..."
                  value={bodyHtml}
                  onChange={(e) => setBodyHtml(e.target.value)}
                  className="data rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-xs text-foam focus:border-biolume focus:outline-none"
                />
                <textarea
                  rows={4}
                  placeholder="Optional raw headers (Authentication-Results, Received-SPF)..."
                  value={rawHeaders}
                  onChange={(e) => setRawHeaders(e.target.value)}
                  className="data rounded-xl border border-reef bg-abyss/70 px-4 py-2.5 text-xs text-foam focus:border-biolume focus:outline-none"
                />
              </div>
            </details>
            <button type="submit" disabled={busy} className="btn-primary disabled:opacity-50">
              {busy ? "Analyzing email..." : "Analyze Email"}
            </button>
          </form>
        )}

        {tab === "eml" && (
          <label className="flex min-h-[180px] cursor-pointer flex-col items-center justify-center rounded-2xl border border-dashed border-reef p-8 text-center hover:border-biolume">
            <input type="file" accept=".eml,message/rfc822" onChange={(e) => void handleFile(e, "eml")} disabled={busy} className="sr-only" />
            <p className="font-display text-xl font-bold">Upload a complete .eml file</p>
            <p className="mt-2 text-sm text-mist">Extracts headers, bodies, URLs, and attachments safely (max 12 MB)</p>
            <span className="btn-ghost mt-5">{busy ? "Inspecting .eml..." : "Choose .eml file"}</span>
          </label>
        )}

        {tab === "attachment" && (
          <label className="flex min-h-[180px] cursor-pointer flex-col items-center justify-center rounded-2xl border border-dashed border-reef p-8 text-center hover:border-biolume">
            <input
              type="file"
              accept=".pdf,.doc,.docx,.xls,.xlsx,.xlsm,.docm,.zip,.png,.jpg,.jpeg,.gif"
              onChange={(e) => void handleFile(e, "attachment")}
              disabled={busy}
              className="sr-only"
            />
            <p className="font-display text-xl font-bold">Upload an individual email attachment</p>
            <p className="mt-2 text-sm text-mist">Supports PDF, DOCX, DOC, XLSX, XLS, ZIP, Images (max 10 MB, never executed)</p>
            <span className="btn-ghost mt-5">{busy ? "Inspecting file..." : "Choose attachment"}</span>
          </label>
        )}
      </section>

      {error && (
        <div className="mt-6 rounded-2xl border border-lure/60 p-5 text-sm text-lure" role="alert">
          {error}
        </div>
      )}

      {result && (
        <section className="mt-8">
          <EmailResultView r={result} />
        </section>
      )}

      {history.length > 0 && (
        <section className="mt-14">
          <h2 className="font-display text-2xl font-bold">Recent Email &amp; Attachment Scans</h2>
          <ul className="mt-4 divide-y divide-reef/60 border-y border-reef/60">
            {history.map((it) => (
              <li key={it.id} className="grid grid-cols-[auto_1fr_auto] items-center gap-4 py-3 text-sm md:grid-cols-[10rem_1fr_6rem_10rem]">
                <span className="font-semibold">{it.verdict}</span>
                <button type="button" onClick={() => void openReport(it.id)} className="data min-w-0 truncate text-left hover:text-biolume">
                  {it.target_summary}
                </button>
                <span className="data text-right">{it.risk_score}/100</span>
                <span className="hidden text-right text-mist md:block">{new Date(it.created_utc).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </main>
  );
}
