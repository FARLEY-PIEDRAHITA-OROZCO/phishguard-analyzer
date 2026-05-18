import type { RiskLevel } from "./analysis";

export type BlockPatternType = "exact" | "domain" | "wildcard";
export type BlockSource = "manual" | "threat_intel" | "community" | "imported";
export type KnownSenderSource = "manual" | "auto_learned";

export interface KnownSender {
  id: string;
  email: string;
  display_name: string | null;
  domain: string;
  source: KnownSenderSource;
  is_verified: boolean;
  notes: string | null;
  confirmed_at: string | null;
  created_at: string | null;
}

export interface KnownSenderCreate {
  email: string;
  display_name?: string;
  notes?: string;
}

export interface BlockedSender {
  id: string;
  email: string | null;
  domain: string | null;
  pattern_type: BlockPatternType;
  reason: string | null;
  reported_by: string | null;
  source: BlockSource;
  is_active: boolean;
  expires_at: string | null;
  created_at: string | null;
}

export interface BlockedSenderCreate {
  email?: string;
  domain?: string;
  pattern_type?: BlockPatternType;
  reason?: string;
  source?: BlockSource;
  expires_at?: string;
}

export interface SenderReputation {
  email: string;
  domain: string;
  is_known_sender: boolean;
  known_sender_verified: boolean;
  is_blocked: boolean;
  block_reason: string | null;
  block_source: string | null;
  domain_reputation: string;
  domain_reputation_score: number | null;
  first_contact: boolean;
  risk_score: number;
  risk_level: RiskLevel;
  matched_rules: string[];
}

export interface DomainReputation {
  id: string;
  domain: string;
  first_seen: string | null;
  last_seen: string | null;
  total_emails: number;
  suspicious_count: number;
  malicious_count: number;
  reputation_score: number | null;
  category: string;
}

export interface SenderHistory {
  id: string;
  analysis_id: string;
  sender_email: string;
  sender_domain: string;
  sender_name: string | null;
  is_first_contact: boolean;
  verdict: string;
  matched_rules: string[] | null;
  created_at: string | null;
}
