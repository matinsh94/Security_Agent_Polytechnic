export type Severity = "low" | "medium" | "high" | "critical";

export interface FeedEntry {
  title: string;
  url: string;
  summary: string;
  source: string;
  published_at: string;
}

export interface IOC {
  ioc_type: string;
  value: string;
  confidence: number;
}

export interface MITREMapping {
  tactic: string;
  technique_id: string;
  technique_name: string;
}

export interface CVEInfo {
  cve_id: string;
  cvss_score: number;
  cvss_vector: string;
  description: string;
  published_date: string;
  nist_severity: string;
  kev_status: boolean;
  exploitation_status: string;
}

export interface AnalysisItem {
  title: string;
  source: string;
  url: string;
  published_at: string;
  severity: Severity;
  vulnerability_type: string;
  cvss_score: number;
  confidence: number;
  attack_vector: string;
  affected_assets: string[];
  iocs: string[];
  summary_en: string;
  summary_fa: string;
  remediation_en: string;
  remediation_fa: string;
  exploitation_likelihood: string;
}

export interface AnalysisResult {
  generated_at: string;
  provider: string;
  used_mock_ai: boolean;
  total_items: number;
  summary_en: string;
  summary_fa: string;
  items: AnalysisItem[];
}

export interface ThreatFinding {
  title: string;
  source: string;
  severity: string;
  threat_score: number;
  cvss_score: number;
  cve_id: string | null;
  description: string;
  affected_systems: string[] | null;
  iocs: IOC[] | null;
  mitre_tactics: string[] | null;
  remediation_en: string;
  remediation_secondary: string;
}

export interface CorrelationCluster {
  campaign_id: string;
  title: string;
  finding_titles: string[];
  cves: string[];
  iocs: string[];
  finding_count: number;
  reason: string;
  risk_score: number;
  explanation: string;
}

export interface CorrelationResult {
  total_clusters: number;
  related_findings: number;
  clusters: CorrelationCluster[];
}

export interface ProcessedArticleRecord {
  id: number;
  url: string;
  title: string;
  source: string;
  processed_at: string;
}

export interface VulnerabilityRecord {
  id: number;
  cve_id: string;
  cvss_base_score: number;
  cvss_vector: string;
  description: string;
  published_date: string;
  nist_severity: string;
  source: string;
  discovered_at: string;
}

export interface IOCRecord {
  id: number;
  ioc_type: string;
  value: string;
  source_article_id: number | null;
  confidence_score: number;
  extracted_at: string;
}

export interface ThreatAnalysisRecord {
  id: number;
  article_id: number;
  cve_id: string | null;
  threat_score: number;
  severity: string;
  attack_vector: string;
  affected_assets: string[];
  remediation_en: string;
  remediation_fa: string;
  analyzed_at: string;
}

export interface CampaignCorrelationRecord {
  id: number;
  campaign_id: string;
  related_cves: string[];
  risk_score: number;
  explanation: string;
  finding_titles: string[];
  created_at: string;
}
