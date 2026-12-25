import type { EvidenceProtocol } from "./evidence";

export type FingerprintConfidence = "low" | "medium" | "high";
export type FingerprintFeedback =
  | "confirmed_similar_activity"
  | "false_positive"
  | "dismissed"
  | "unreviewed";

export interface FingerprintFeatureSummary {
  dimensions_present: string[];
  token_counts: Record<string, number>;
  total_tokens: number;
  honeytoken_triggered: boolean;
  highlighted_patterns: Record<string, string[]>;
  truncated: boolean;
}

export interface BehavioralFingerprintResponse {
  fingerprint_id: string;
  source_ip: string;
  simulation_id: string | null;
  signature_hash: string;
  protocols: string[];
  event_count: number;
  first_seen: string;
  last_seen: string;
  created_at: string;
  expires_at: string | null;
  feature_summary: FingerprintFeatureSummary;
}

export interface FingerprintLinkResponse {
  link_id: string;
  fingerprint_id_a: string;
  fingerprint_id_b: string;
  similarity_score: number;
  confidence: FingerprintConfidence;
  matching_dimensions: string[];
  match_reasons: string[];
  differences: string[];
  feedback: FingerprintFeedback | null;
  disclaimer: string;
  created_at: string;
  updated_at: string;
}

export interface FingerprintMatchResponse extends FingerprintLinkResponse {
  compared_fingerprint_id: string;
  compared_fingerprint_source_ip: string | null;
}

export interface FingerprintFeedbackUpdate {
  feedback: FingerprintFeedback;
}

export interface FingerprintListParams {
  source_ip?: string;
  simulation_id?: string;
  protocol?: EvidenceProtocol;
  signature_hash?: string;
  include_expired?: boolean;
  skip?: number;
  limit?: number;
}

export interface FingerprintMatchListParams {
  confidence?: FingerprintConfidence;
  feedback?: FingerprintFeedback;
  min_score?: number;
  skip?: number;
  limit?: number;
}
