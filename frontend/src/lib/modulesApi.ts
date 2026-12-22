import { ApiError } from "./api";
import type { EmailScanResponse, ModuleScanItem, ModulesHealth, QrScanResponse } from "./moduleTypes";

const BASE = ((import.meta.env.VITE_API_BASE as string | undefined) ?? "").trim().replace(/\/+$/, "");

const TRANSIENT_STATUSES = new Set([502, 503, 504]);

async function fetchWithRetry(url: string, init?: RequestInit, retries = 1): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, init);
      if (attempt < retries && TRANSIENT_STATUSES.has(res.status)) {
        await new Promise((r) => setTimeout(r, 2000));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 2000));
        continue;
      }
    }
  }
  throw lastErr;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetchWithRetry(`${BASE}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    throw new ApiError("Can't reach the PhishGuard modules API.", 0, "offline");
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status}).`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* ignore non-JSON body */
    }
    throw new ApiError(detail, res.status);
  }
  return res.json() as Promise<T>;
}

export const modulesApi = {
  health: () => request<ModulesHealth>("/api/modules/health"),
  history: (module?: string, limit = 20) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (module) params.set("module", module);
    return request<{ items: ModuleScanItem[] }>(`/api/modules/history?${params.toString()}`);
  },
  scanById: (id: string) => request<Record<string, unknown>>(`/api/modules/history/${id}`),
  scanQrImage: async (file: File, useCache = true): Promise<QrScanResponse> => {
    const form = new FormData();
    form.append("file", file);
    form.append("use_cache", String(useCache));
    let res: Response;
    try {
      res = await fetchWithRetry(`${BASE}/api/modules/qr/scan-image`, { method: "POST", body: form });
    } catch {
      throw new ApiError("Can't reach the PhishGuard QR scanner API.", 0, "offline");
    }
    if (!res.ok) {
      let detail = `QR image scan failed (${res.status}).`;
      let code: string | undefined;
      try {
        const body = await res.json();
        if (typeof body.detail === "string") detail = body.detail;
        code = body.code;
      } catch {
        /* ignore non-JSON body */
      }
      throw new ApiError(detail, res.status, code);
    }
    return res.json() as Promise<QrScanResponse>;
  },
  scanQrPayload: (payload: string, source: "live_camera" | "manual" = "live_camera", useCache = true) =>
    request<QrScanResponse>("/api/modules/qr/scan-payload", {
      method: "POST",
      body: JSON.stringify({ payload, source, use_cache: useCache }),
    }),
  qrHistory: (limit = 15) => request<{ items: ModuleScanItem[] }>(`/api/modules/qr/history?limit=${limit}`),
  analyzeEmailManual: (payload: {
    sender: string;
    recipient: string;
    reply_to: string;
    subject: string;
    body_text: string;
    body_html: string;
    raw_headers: string;
    check_external_intel: boolean;
  }) =>
    request<EmailScanResponse>("/api/modules/email/analyze", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  analyzeEmlFile: async (file: File, checkExternalIntel = false): Promise<EmailScanResponse> => {
    const form = new FormData();
    form.append("file", file);
    form.append("check_external_intel", String(checkExternalIntel));
    const res = await fetch(`${BASE}/api/modules/email/analyze-eml`, { method: "POST", body: form });
    if (!res.ok) {
      let detail = `EML upload failed (${res.status}).`;
      try {
        const body = await res.json();
        if (typeof body.detail === "string") detail = body.detail;
      } catch {
        /* ignore */
      }
      throw new ApiError(detail, res.status);
    }
    return res.json() as Promise<EmailScanResponse>;
  },
  analyzeAttachmentFile: async (file: File, checkExternalIntel = false): Promise<EmailScanResponse> => {
    const form = new FormData();
    form.append("file", file);
    form.append("check_external_intel", String(checkExternalIntel));
    const res = await fetch(`${BASE}/api/modules/email/analyze-attachment`, { method: "POST", body: form });
    if (!res.ok) {
      let detail = `Attachment scan failed (${res.status}).`;
      try {
        const body = await res.json();
        if (typeof body.detail === "string") detail = body.detail;
      } catch {
        /* ignore */
      }
      throw new ApiError(detail, res.status);
    }
    return res.json() as Promise<EmailScanResponse>;
  },
  emailHistory: (limit = 15) => request<{ items: ModuleScanItem[] }>(`/api/modules/email/history?limit=${limit}`),
  emailReport: (id: string) => request<EmailScanResponse>(`/api/modules/email/report/${id}`),
};
