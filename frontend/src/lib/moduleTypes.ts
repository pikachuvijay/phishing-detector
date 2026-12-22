import type { ScanResult, Verdict } from "./types";

export type ModuleStatus = "ready" | "planned" | "degraded" | "disabled";

export interface ModuleDescriptor {
  id: string;
  name: string;
  description: string;
  status: ModuleStatus;
  route_prefix: string | null;
  requires_approval: string[];
  model_version?: string;
}

export interface ModulesHealth {
  status: "ok" | "degraded";
  modules: ModuleDescriptor[];
  models: {
    loaded: Record<string, string>;
    warnings: string[];
  };
  history: Record<string, number>;
}

export interface ModuleScanItem {
  id: string;
  created_utc: string;
  module: string;
  target_summary: string;
  verdict: Verdict | "non_url" | "no_qr";
  risk_score: number;
  confidence: number | null;
  source: string;
  linked_url_scan_id: string | null;
}

export type QrPayloadKind = "url" | "wifi" | "vcard" | "mailto" | "tel" | "sms" | "upi" | "text";

export interface QrDecodedItem {
  index: number;
  kind: QrPayloadKind;
  raw_text: string;
  metadata: Record<string, unknown>;
  status: "scanned" | "blocked" | "error" | "non_url";
  url?: string;
  is_shortener?: boolean;
  has_punycode?: boolean;
  url_scan?: ScanResult;
  error?: string;
  code?: string;
}

export interface QrScanResponse {
  id: string;
  created_utc: string;
  module: "qr";
  source: string;
  status: "ok" | "no_qr_found";
  qr_count: number;
  target_summary: string;
  verdict: Verdict | "non_url" | "no_qr";
  risk_score: number;
  confidence: number | null;
  linked_url_scan_id: string | null;
  items: QrDecodedItem[];
}

export type EmailVerdict = "Safe" | "Suspicious" | "Malicious" | "Unknown / Inconclusive";

export interface EmailFinding {
  id: string;
  severity: "good" | "info" | "warn" | "bad";
  label: string;
  detail: string;
  score: number;
  category?: string;
  filename?: string;
}

export interface EmailUrlResult {
  url: string;
  domain?: string;
  status: "ok" | "blocked" | "error";
  verdict?: Verdict;
  risk_score?: number;
  anchor_mismatch?: boolean;
  source?: string;
  error?: string;
}

export interface EmailAttachmentResult {
  filename: string;
  extension: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  signature: string;
  verdict: "Safe" | "Suspicious" | "Malicious";
  risk_score: number;
  metadata: Record<string, unknown>;
  embedded_urls: string[];
  findings: EmailFinding[];
  virustotal: { status: string; malicious?: number; engines?: number; permalink?: string; error?: string };
}

export interface EmailScanResponse {
  id: string;
  created_utc: string;
  module: "email";
  source: string;
  target_summary: string;
  verdict: EmailVerdict;
  risk_score: number;
  confidence: number;
  reasons: EmailFinding[];
  metadata: Record<string, unknown>;
  sender_report: {
    from_name: string;
    from_email: string;
    from_domain: string;
    reply_to: string;
    return_path: string;
    authentication: Record<string, { status: string; provenance: string; raw: string | null }>;
    findings: EmailFinding[];
  } | null;
  content_findings: EmailFinding[];
  urls: EmailUrlResult[];
  attachments: EmailAttachmentResult[];
  external_intel_checked: boolean;
}
