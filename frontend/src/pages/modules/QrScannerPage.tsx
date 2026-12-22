import { useCallback, useEffect, useState, type ChangeEvent, type DragEvent } from "react";
import { Link } from "react-router-dom";
import ResultView from "../../components/scanner/ResultView";
import QrLiveCamera from "../../components/modules/QrLiveCamera";
import { ApiError } from "../../lib/api";
import { modulesApi } from "../../lib/modulesApi";
import type { ModuleScanItem, QrDecodedItem, QrScanResponse } from "../../lib/moduleTypes";

type Tab = "upload" | "camera";
const MAX_CLIENT_BYTES = 5 * 1024 * 1024;
const ACCEPTED_TYPES = new Set(["image/png", "image/jpeg", "image/jpg"]);

function NonUrlPayloadCard({ item }: { item: QrDecodedItem }) {
  const entries = Object.entries(item.metadata ?? {});
  return (
    <div className="panel space-y-4 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-wider text-mist">Non-URL QR Payload</p>
          <h3 className="mt-1 font-display text-2xl font-bold capitalize">{item.kind} data detected</h3>
        </div>
        <span className="chip border-biolume/60 text-biolume">Safe display only</span>
      </div>
      <p className="text-sm text-mist">
        This QR code does not contain a web URL, so it was not forced through the URL phishing classifier or executed.
      </p>
      <pre className="data overflow-x-auto whitespace-pre-wrap break-all rounded-2xl border border-reef bg-abyss/70 p-4 text-sm text-foam">
        {item.raw_text}
      </pre>
      {entries.length > 0 && (
        <dl className="grid gap-2 sm:grid-cols-2">
          {entries.map(([k, v]) => (
            <div key={k} className="rounded-xl border border-reef/60 px-4 py-2.5 text-sm">
              <dt className="text-xs capitalize text-mist">{k.replace(/_/g, " ")}</dt>
              <dd className="data mt-0.5 break-all">{String(v)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

export default function QrScannerPage() {
  const [tab, setTab] = useState<Tab>("upload");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [result, setResult] = useState<QrScanResponse | null>(null);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [history, setHistory] = useState<ModuleScanItem[]>([]);
  const [apiStatus, setApiStatus] = useState<"checking" | "ready" | "offline">("checking");

  const loadHistory = useCallback(() => {
    modulesApi
      .qrHistory(10)
      .then((r) => setHistory(r.items))
      .catch(() => {
        /* ignore offline history */
      });
  }, []);

  useEffect(() => {
    modulesApi
      .health()
      .then(() => setApiStatus("ready"))
      .catch(() => setApiStatus("offline"));
    loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const resetScan = useCallback(() => {
    setResult(null);
    setError(null);
    setSelectedIdx(0);
    setPreviewUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return null;
    });
  }, []);

  const handleImageFile = useCallback(
    async (file: File) => {
      setError(null);
      setResult(null);
      setSelectedIdx(0);

      if (file.type && !ACCEPTED_TYPES.has(file.type.toLowerCase())) {
        setError("Only PNG, JPG, and JPEG images are supported.");
        return;
      }
      if (file.size === 0) {
        setError("The selected image file is empty.");
        return;
      }
      if (file.size > MAX_CLIENT_BYTES) {
        setError("Image exceeds the 5 MB upload limit.");
        return;
      }

      const objUrl = URL.createObjectURL(file);
      setPreviewUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return objUrl;
      });

      setBusy(true);
      try {
        const res = await modulesApi.scanQrImage(file);
        setResult(res);
        loadHistory();
      } catch (e) {
        setError(e instanceof ApiError ? e.message : "Failed to scan QR image.");
      } finally {
        setBusy(false);
      }
    },
    [loadHistory],
  );

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void handleImageFile(file);
    e.target.value = "";
  };

  const handleDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) void handleImageFile(file);
  };

  const handleCameraDetected = useCallback(
    async (payload: string) => {
      setError(null);
      setResult(null);
      setSelectedIdx(0);
      setBusy(true);
      try {
        const res = await modulesApi.scanQrPayload(payload, "live_camera");
        setResult(res);
        loadHistory();
      } catch (e) {
        setError(e instanceof ApiError ? e.message : "Failed to analyze decoded QR payload.");
      } finally {
        setBusy(false);
      }
    },
    [loadHistory],
  );

  const activeItem = result?.items[selectedIdx] ?? null;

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
        <span
          className={`chip ml-auto text-xs ${
            apiStatus === "ready"
              ? "border-biolume/60 text-biolume"
              : apiStatus === "offline"
                ? "border-lure/60 text-lure"
                : "text-mist"
          }`}
        >
          {apiStatus === "ready"
            ? "Scanner API ready"
            : apiStatus === "offline"
              ? "Scanner API waking / unreachable"
              : "Connecting to API..."}
        </span>
      </div>

      <h1 className="mt-6 font-display text-display-lg font-extrabold">QR Code Phishing Scanner</h1>
      <p className="lede mt-4">
        Decode QR codes from screenshots, photos, or your live camera. Any URL inside is inspected safely by the PhishGuard engine—never opened automatically.
      </p>

      <div role="tablist" aria-label="QR Scan Mode" className="mt-8 inline-flex gap-1 rounded-full border border-reef p-1">
        <button
          role="tab"
          aria-selected={tab === "upload"}
          onClick={() => {
            setTab("upload");
            setError(null);
          }}
          className={`rounded-full px-5 py-2.5 text-sm font-medium transition-colors ${
            tab === "upload" ? "bg-biolume text-abyss" : "text-mist hover:text-foam"
          }`}
        >
          Upload QR Image
        </button>
        <button
          role="tab"
          aria-selected={tab === "camera"}
          onClick={() => {
            setTab("camera");
            setError(null);
          }}
          className={`rounded-full px-5 py-2.5 text-sm font-medium transition-colors ${
            tab === "camera" ? "bg-biolume text-abyss" : "text-mist hover:text-foam"
          }`}
        >
          Live Camera Scan
        </button>
      </div>

      <section className="mt-8 panel p-6 md:p-8">
        {tab === "upload" ? (
          <div className="grid gap-6 lg:grid-cols-[1fr_auto] lg:items-center">
            <label
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              className="flex min-h-[200px] cursor-pointer flex-col items-center justify-center rounded-[22px] border border-dashed border-reef p-8 text-center transition-colors hover:border-biolume"
            >
              <input
                type="file"
                accept="image/png,image/jpeg,.png,.jpg,.jpeg"
                onChange={handleFileChange}
                disabled={busy}
                className="sr-only"
              />
              <p className="font-display text-xl font-bold">Drop a PNG or JPEG image here</p>
              <p className="mt-2 text-sm text-mist">or click to choose a screenshot or photo (max 5 MB)</p>
              <span className="btn-ghost mt-5">{busy ? "Decoding & scanning..." : "Choose image"}</span>
            </label>
            {previewUrl && (
              <div className="flex flex-col items-center gap-3">
                <img
                  src={previewUrl}
                  alt="Uploaded QR preview"
                  className="max-h-48 max-w-[240px] rounded-2xl border border-reef object-contain"
                />
                <button type="button" onClick={resetScan} className="text-xs text-mist hover:text-biolume">
                  Clear image
                </button>
              </div>
            )}
          </div>
        ) : (
          <QrLiveCamera disabled={busy} onDetected={handleCameraDetected} />
        )}
      </section>

      {busy && (
        <div className="mt-8 panel p-8 text-center">
          <p className="font-display text-2xl font-bold">Analyzing QR payload...</p>
          <p className="mt-2 text-sm text-mist">Running PhishGuard URL checks, domain age, TLS inspection, and ML scoring.</p>
        </div>
      )}

      {error && (
        <div className="mt-8 rounded-[28px] border border-lure/60 p-6" role="alert">
          <p className="font-display text-xl font-bold text-lure">QR Scan Error</p>
          <p className="mt-2 text-sm">{error}</p>
        </div>
      )}

      {result && !busy && (
        <section className="mt-8 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="chip">
                {result.qr_count === 0
                  ? "No QR codes detected"
                  : `${result.qr_count} QR code${result.qr_count > 1 ? "s" : ""} decoded`}
              </span>
              <span className="chip capitalize">{result.source.replace(/_/g, " ")}</span>
            </div>
            <button type="button" onClick={resetScan} className="btn-ghost">
              Scan Again
            </button>
          </div>

          {result.status === "no_qr_found" && (
            <div className="panel p-8 text-center">
              <p className="font-display text-xl font-bold">No QR code found in this image</p>
              <p className="mt-2 text-sm text-mist">
                Try cropping closer to the QR code, increasing brightness, or switching to the Live Camera tab.
              </p>
            </div>
          )}

          {result.items.length > 1 && (
            <div className="flex flex-wrap gap-2" role="tablist" aria-label="Decoded QR payloads">
              {result.items.map((item, idx) => (
                <button
                  key={item.index}
                  role="tab"
                  aria-selected={selectedIdx === idx}
                  onClick={() => setSelectedIdx(idx)}
                  className={`chip transition-colors ${
                    selectedIdx === idx ? "border-biolume bg-biolume text-abyss font-semibold" : "hover:border-biolume"
                  }`}
                >
                  QR #{idx + 1}: {item.kind.toUpperCase()}
                </button>
              ))}
            </div>
          )}

          {activeItem && (
            <div className="space-y-5">
              <div className="panel p-6">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs uppercase tracking-wider text-mist">Decoded QR Content</p>
                  <div className="flex flex-wrap gap-2">
                    <span className="chip uppercase">{activeItem.kind}</span>
                    {activeItem.is_shortener && <span className="chip border-kelp/60 text-kelp">URL shortener</span>}
                    {activeItem.has_punycode && <span className="chip border-lure/60 text-lure">Punycode</span>}
                  </div>
                </div>
                <p className="data mt-3 break-all rounded-2xl border border-reef/70 bg-abyss/70 p-4 text-sm text-foam">
                  {activeItem.raw_text}
                </p>
              </div>

              {activeItem.kind === "url" && activeItem.url_scan && <ResultView r={activeItem.url_scan} />}

              {activeItem.kind === "url" && !activeItem.url_scan && activeItem.error && (
                <div className="rounded-[28px] border border-lure/60 p-6" role="alert">
                  <p className="font-display text-xl font-bold text-lure">
                    {activeItem.status === "blocked" ? "Destination URL Blocked" : "URL Analysis Unavailable"}
                  </p>
                  <p className="mt-2 text-sm">{activeItem.error}</p>
                </div>
              )}

              {activeItem.kind !== "url" && <NonUrlPayloadCard item={activeItem} />}
            </div>
          )}
        </section>
      )}

      {history.length > 0 && (
        <section className="mt-14">
          <h2 className="font-display text-2xl font-bold">Recent QR Scans</h2>
          <ul className="mt-4 divide-y divide-reef/60 border-y border-reef/60">
            {history.map((it) => (
              <li key={it.id} className="grid grid-cols-[auto_1fr_auto] items-center gap-4 py-3 text-sm md:grid-cols-[8rem_1fr_7rem_10rem]">
                <span
                  className={`font-semibold capitalize ${
                    it.verdict === "phishing"
                      ? "text-lure"
                      : it.verdict === "suspicious"
                        ? "text-kelp"
                        : it.verdict === "legitimate"
                          ? "text-biolume"
                          : "text-mist"
                  }`}
                >
                  {it.verdict.replace(/_/g, " ")}
                </span>
                <span className="data min-w-0 truncate">{it.target_summary}</span>
                <span className="data text-right">{it.verdict === "non_url" || it.verdict === "no_qr" ? "-" : `${it.risk_score}/100`}</span>
                <span className="hidden text-right text-mist md:block">{new Date(it.created_utc).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </main>
  );
}
