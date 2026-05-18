export interface UserResponse {
  id: string;
  email: string;
  display_name: string;
  is_active: boolean;
  created_at: string | null;
}

export type SourceType = "eml" | "raw_headers" | "text";
export type AnalysisStatus = "pending" | "processing" | "completed" | "failed";
export type RiskLevel = "safe" | "low" | "medium" | "high" | "critical";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingCategory =
  | "header"
  | "url"
  | "dns"
  | "attachment"
  | "threat_intel"
  | "sender";

export interface FindingFeedback {
  id: string;
  is_positive: boolean;
  created_at: string | null;
}

export interface Finding {
  id: string;
  category: FindingCategory;
  finding_type: string;
  severity: Severity;
  title: string;
  description: string | null;
  detail: Record<string, unknown> | null;
  recommendation: string | null;
  score_impact: number | null;
  is_ioc: boolean;
  created_at: string | null;
  feedback: FindingFeedback | null;
}

export interface AnalyzedURL {
  id: string;
  original_url: string;
  normalized_url: string | null;
  domain: string | null;
  tld: string | null;
  registered_domain: string | null;
  is_suspicious: boolean;
  risk_score: number | null;
  risk_factors: string[] | null;
  redirect_chain: string[] | null;
  resolved_ip: string | null;
  is_shortened: boolean;
  has_punycode: boolean;
  has_homoglyph: boolean;
  is_typosquatted: boolean;
  threat_type: string | null;
  isioc: boolean;
}

export interface DNSValidation {
  id: string;
  record_type: string;
  domain: string;
  selector: string | null;
  status: string;
  raw_records: string[] | null;
  parsed_result: Record<string, unknown> | null;
  is_valid: boolean;
  warnings: string[] | null;
  errors: string[] | null;
  response_time_ms: number | null;
  detail: Record<string, unknown> | null;
}

export interface ThreatIntelResult {
  id: string;
  source: string;
  indicator_type: string;
  indicator: string;
  is_malicious: boolean;
  confidence: number | null;
  severity: string | null;
  raw_response: Record<string, unknown> | null;
  normalized_data: Record<string, unknown> | null;
  error: string | null;
  response_time_ms: number | null;
}

export interface EmailHeader {
  id: string;
  header_name: string;
  header_value: string | null;
  decoded_value: string | null;
  is_suspicious: boolean;
  anomalies: string[] | null;
  analysis_result: Record<string, unknown> | null;
}

export interface Analysis {
  id: string;
  status: AnalysisStatus;
  source_type: SourceType;
  original_filename: string | null;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  confidence_score: number | null;
  summary: Record<string, unknown> | null;
  error_message: string | null;
  created_at: string | null;
  completed_at: string | null;
  analysis_duration_ms: number | null;
  findings: Finding[];
  urls: AnalyzedURL[];
  dns_validations: DNSValidation[];
  threat_intel: ThreatIntelResult[];
  email_headers: EmailHeader[];
}

export interface AnalysisListItem {
  id: string;
  status: AnalysisStatus;
  source_type: SourceType;
  original_filename: string | null;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  created_at: string | null;
  summary: Record<string, unknown> | null;
}

export interface AnalysisCreateResponse {
  id: string;
  status: string;
  message: string;
}

export interface StandardResponse<T> {
  success: boolean;
  data: T | null;
  message: string | null;
  error: string | null;
  error_code: string | null;
}

export interface PaginatedResponse<T> {
  success: boolean;
  data: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface RiskScoreInfo {
  score: number;
  level: RiskLevel;
  label: string;
  color: string;
}

export const RISK_CONFIG: Record<RiskLevel, RiskScoreInfo> = {
  safe: { score: 0, level: "safe", label: "Safe", color: "#22c55e" },
  low: { score: 10, level: "low", label: "Low Risk", color: "#eab308" },
  medium: {
    score: 25,
    level: "medium",
    label: "Medium Risk",
    color: "#f97316",
  },
  high: { score: 50, level: "high", label: "High Risk", color: "#ef4444" },
  critical: {
    score: 80,
    level: "critical",
    label: "Critical Risk",
    color: "#dc2626",
  },
};
