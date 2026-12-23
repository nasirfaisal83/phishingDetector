// Mirrors backend/app/schemas.py and backend/app/scanner/models.py. Keep them aligned.

export type Verdict = "verified_safe" | "low_risk" | "suspicious" | "likely_phishing";
export type ReputationStatus = "disabled" | "skipped" | "unknown" | "unavailable" | "checked";
export type AuthStatus = "verified" | "failed" | "unaligned" | "none" | "unavailable" | "disabled";

// Sender authentication (DKIM checked by the scanner itself). Domains are defanged text, never links.
export interface Authentication {
  status: AuthStatus;
  summary: string;
  signing_domain: string | null;
  aligned: boolean;
  test_key: boolean;
  provider_report: string | null;
}

export interface Finding {
  id: string;
  category: "links" | "sender" | "wording" | "attachments" | "reputation";
  points: number;
  reason: string;
  evidence: string[];
  count: number;
}

export interface CategoryScore {
  category: string;
  raw_points: number;
  cap: number;
  points: number;
}

export interface ScoreBreakdown {
  categories: CategoryScore[];
  sum_after_caps: number;
  total: number;
  adjustments: string[];
}

export interface WarningItem {
  code: string;
  message: string;
}

export interface ScanResult {
  scan_id: string;
  request_id: string;
  created_at: string;
  score: number;
  verdict: Verdict;
  verdict_label: string;
  guidance: string;
  rules_version: string;
  findings: Finding[];
  breakdown: ScoreBreakdown;
  coverage: Record<string, string>;
  reputation_status: ReputationStatus;
  partial_coverage: boolean;
  history_saved: boolean;
  warnings: WarningItem[];
  node_id: string;
  duration_ms: number;
  authentication: Authentication | null;
  /** Why the email is verified safe (score 0 only). */
  trust_evidence: string[];
  /** Why a score-0 email is not verified safe. */
  verification_gaps: string[];
}

export interface ScanSummary {
  scan_id: string;
  created_at: string;
  score: number;
  verdict: Verdict;
  rules_version: string;
  reputation_status: string;
  node_id: string;
}

export interface ScanList {
  items: ScanSummary[];
  limit: number;
}

export interface ScanDetail extends ScanSummary {
  request_id: string;
  input_format: string;
  findings: Finding[];
  breakdown: ScoreBreakdown;
  warning_codes: string[];
  partial_coverage: boolean;
  duration_ms: number;
  auth_status: AuthStatus;
}

export interface ApiErrorBody {
  error: { code: string; message: string; request_id: string | null };
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  verified_safe: "Verified safe",
  low_risk: "Low risk",
  suspicious: "Suspicious",
  likely_phishing: "Likely phishing",
};
