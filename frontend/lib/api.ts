export const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export type Severity = "critical" | "high" | "medium" | "low";
export type Confidence = "high" | "medium" | "low";
export type FixStatus = "none" | "proposed" | "verified" | "failed" | "approved";

export interface Finding {
  id: string;
  category: "security" | "code_health";
  type: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  evidence: string;
  explanation: string;
  impact: string;
  fix_diff: string;
  source: "detector" | "gemini" | "both";
  agent: string;
  fix_status: FixStatus;
  fix_note: string;
  followups: string[];
  fixable: boolean;
  rotatable: boolean;
  auto_fix_eligible: boolean;
}

export interface Scores {
  security: number;
  code_health: number;
  counts: Record<string, Record<Severity, number>>;
}

export interface Scan {
  id: string;
  repo: string;
  ref: string | null;
  source: "github" | "local";
  status: "queued" | "fetching" | "scanning" | "reasoning" | "done" | "error";
  mode: "gemini" | "offline";
  error: string | null;
  language: string;
  events: { t: number; agent: string; msg: string }[];
  agents: Record<string, string>;
  findings: Finding[];
  dismissed: { title: string; file: string; line: number; reason: string }[];
  scores: Scores;
  before: (Scores & { scan_id: string }) | null;
  files_scanned: number;
  files_skipped: number;
  can_write: boolean;
  pr: { url: string | null; branch: string; applied: string[]; skipped: string[]; message?: string } | null;
  issues: { finding_id: string; url: string }[];
  fixing: {
    total: number; done: number; verified: number; failed: number; elapsed: number;
    current: string | null; title: string; agent: string; step: string;
  } | null;
}

export interface Health {
  ok: boolean;
  gemini: boolean;
  model: string | null;
  local_scan: boolean;
  server_token: boolean;
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API}${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
  });
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      msg = body.detail || msg;
    } catch {}
    throw new Error(msg);
  }
  return res.json();
}

export const api = {
  health: () => call<Health>("/api/health"),
  startScan: (body: {
    repo: string; ref?: string | null; token?: string; language: string; source: string; previous_scan_id?: string;
  }) => call<{ id: string }>("/api/scans", { method: "POST", body: JSON.stringify(body) }),
  scan: (id: string) => call<Scan>(`/api/scans/${id}`),
  fix: (id: string, fid: string) => call<Scan>(`/api/scans/${id}/findings/${fid}/fix`, { method: "POST" }),
  autofix: (id: string) => call<Scan>(`/api/scans/${id}/autofix`, { method: "POST" }),
  fixSelected: (id: string, finding_ids: string[]) =>
    call<Scan>(`/api/scans/${id}/fix-selected`, { method: "POST", body: JSON.stringify({ finding_ids }) }),
  approve: (id: string, fid: string, approved: boolean) =>
    call<Scan>(`/api/scans/${id}/findings/${fid}/approve`, { method: "POST", body: JSON.stringify({ approved }) }),
  rotated: (id: string, fid: string) => call<Scan>(`/api/scans/${id}/findings/${fid}/rotated`, { method: "POST" }),
  approveAll: (id: string) => call<Scan>(`/api/scans/${id}/approve-all`, { method: "POST" }),
  pr: (id: string, token?: string) =>
    call<Scan>(`/api/scans/${id}/pr`, { method: "POST", body: JSON.stringify({ token: token || null }) }),
  issues: (id: string, finding_ids: string[]) =>
    call<Scan>(`/api/scans/${id}/issues`, { method: "POST", body: JSON.stringify({ finding_ids }) }),
};
