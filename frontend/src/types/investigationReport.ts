export type InvestigationReportStatus = "completed" | "failed";
export type InvestigationRiskLevel = "low" | "medium" | "high" | "critical";
export type InvestigationConfidence = "low" | "medium" | "high";

export interface AIUsageMetadata {
  prompt_tokens: number | null;
  completion_tokens: number | null;
  total_tokens: number | null;
  finish_reason: string | null;
}

export interface AIEvidenceReference {
  event_ids: string[];
  alert_ids: string[];
}

export interface AIObservedFactItem {
  event_id: string;
  timestamp_utc: string;
  honeypot_id: string;
  protocol: string;
  event_type: string;
  summary: string;
}

export interface AIAnalyticalInferenceItem {
  statement: string;
  confidence: InvestigationConfidence;
  supporting_alert_ids: string[];
  supporting_event_ids: string[];
}

export interface AIMitreContextItem {
  technique_id: string;
  technique_name: string;
  tactic_id: string;
  tactic: string;
  mapping_status: "suspected";
  rationale: string;
  supporting_alert_ids: string[];
}

export interface AIRiskAssessment {
  level: InvestigationRiskLevel;
  confidence: InvestigationConfidence;
  rationale: string;
}

export interface AIDefensiveRecommendation {
  priority: InvestigationRiskLevel;
  action: string;
  rationale: string;
}

export interface AIInvestigationReportContent {
  incident_summary: string;
  threat_assessment: string;
  attack_progression_narrative: string;
  observed_facts: AIObservedFactItem[];
  analytical_inferences: AIAnalyticalInferenceItem[];
  behavioral_correlation_explanation: string;
  mitre_attack_context: AIMitreContextItem[];
  risk_assessment: AIRiskAssessment;
  defensive_recommendations: AIDefensiveRecommendation[];
  investigation_conclusion: string;
  evidence_references: AIEvidenceReference;
}

export interface InvestigationReportResponse {
  report_id: string;
  incident_id: string;
  provider: string;
  model: string;
  status: InvestigationReportStatus;
  risk_level: InvestigationRiskLevel | null;
  confidence: InvestigationConfidence | null;
  report_content: AIInvestigationReportContent | null;
  evidence_references: AIEvidenceReference;
  token_usage: AIUsageMetadata | null;
  error_message: string | null;
  untrusted_data_notice: string;
  created_at: string;
}
