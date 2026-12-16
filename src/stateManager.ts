import {
  CampaignCorrelationRecord,
  IOCRecord,
  ProcessedArticleRecord,
  ThreatAnalysisRecord,
  VulnerabilityRecord,
} from "./types.js";

/**
 * In-memory state manager (replaces SQLite StateManager for ephemeral Node.js runtime).
 */
export class InMemoryStateManager {
  private nextId = 1;
  private processedArticles = new Map<string, ProcessedArticleRecord>();
  private processedSignatures = new Set<string>();
  private vulnerabilities = new Map<string, VulnerabilityRecord>();
  private iocs = new Map<string, IOCRecord>();
  private threatAnalyses: ThreatAnalysisRecord[] = [];
  private mitreMappings: Array<{
    id: number;
    cve_id: string;
    tactic: string;
    technique_id: string;
    technique_name: string;
    mapped_at: string;
  }> = [];
  private correlationClusters = new Map<string, CampaignCorrelationRecord>();

  private canonicalizeUrl(rawUrl: string): string {
    const trimmed = (rawUrl || "").trim();
    if (!trimmed) return "";
    try {
      const parsed = new URL(trimmed);
      const path = parsed.pathname.replace(/\/+$/, "") || "/";
      return `${parsed.protocol}//${parsed.host}${path}${parsed.search}`;
    } catch {
      return trimmed;
    }
  }

  private fingerprint(url: string, title: string, cveId = ""): string {
    const normalizedUrl = this.canonicalizeUrl(url);
    const normalizedTitle = (title || "").trim().toLowerCase();
    const normalizedCve = (cveId || "").trim().toUpperCase();
    return `${normalizedUrl}|${normalizedTitle}|${normalizedCve}`;
  }

  resetDatabase(): void {
    this.nextId = 1;
    this.processedArticles.clear();
    this.processedSignatures.clear();
    this.vulnerabilities.clear();
    this.iocs.clear();
    this.threatAnalyses = [];
    this.mitreMappings = [];
    this.correlationClusters.clear();
  }

  isProcessed(url: string, title = "", cveId = ""): boolean {
    const fp = this.fingerprint(url, title, cveId);
    if (this.processedSignatures.has(fp)) return true;
    return this.processedArticles.has(this.canonicalizeUrl(url));
  }

  getArticleIdByUrl(url: string): number | null {
    const rec = this.processedArticles.get(this.canonicalizeUrl(url));
    return rec ? rec.id : null;
  }

  markAsProcessed(url: string, title: string, source = "", cveId = ""): number {
    const normalizedUrl = this.canonicalizeUrl(url);
    if (this.processedArticles.has(normalizedUrl)) {
      throw new Error(`Item already exists for url=${url}`);
    }
    const id = this.nextId++;
    const processedAt = new Date().toISOString();
    this.processedArticles.set(normalizedUrl, {
      id,
      url: normalizedUrl,
      title,
      source,
      processed_at: processedAt,
    });
    this.processedSignatures.add(this.fingerprint(url, title, cveId));
    return id;
  }

  storeVulnerability(params: {
    cve_id: string;
    cvss_score?: number;
    severity?: string;
    description?: string;
    cvss_vector?: string;
    published_date?: string;
    source?: string;
  }): void {
    const cveId = params.cve_id.toUpperCase();
    const existing = this.vulnerabilities.get(cveId);
    this.vulnerabilities.set(cveId, {
      id: existing ? existing.id : this.nextId++,
      cve_id: cveId,
      cvss_base_score: params.cvss_score ?? 0,
      cvss_vector: params.cvss_vector ?? "",
      description: params.description ?? "",
      published_date: params.published_date ?? "",
      nist_severity: params.severity ?? "",
      source: params.source ?? "cti-agent",
      discovered_at: new Date().toISOString(),
    });
  }

  getVulnerabilities(limit = 100): VulnerabilityRecord[] {
    return Array.from(this.vulnerabilities.values())
      .sort((a, b) => b.discovered_at.localeCompare(a.discovered_at))
      .slice(0, Math.max(0, limit));
  }

  storeIOC(
    iocType: string,
    value: string,
    sourceArticleId: number | null = null,
    confidence = 0.8
  ): void {
    const key = `${iocType}:${value}`;
    if (this.iocs.has(key)) return;
    this.iocs.set(key, {
      id: this.nextId++,
      ioc_type: iocType,
      value,
      source_article_id: sourceArticleId,
      confidence_score: confidence,
      extracted_at: new Date().toISOString(),
    });
  }

  getIOCsByType(iocType: string): IOCRecord[] {
    return Array.from(this.iocs.values())
      .filter((item) => item.ioc_type === iocType)
      .sort((a, b) => b.extracted_at.localeCompare(a.extracted_at));
  }

  getAllIOCs(): IOCRecord[] {
    return Array.from(this.iocs.values()).sort((a, b) =>
      b.extracted_at.localeCompare(a.extracted_at)
    );
  }

  storeThreatAnalysis(params: {
    article_id: number;
    cve_id: string | null;
    threat_score: number;
    severity: string;
    attack_vector?: string;
    affected_assets?: string[];
    remediation_en?: string;
    remediation_fa?: string;
  }): void {
    this.threatAnalyses.push({
      id: this.nextId++,
      article_id: params.article_id,
      cve_id: params.cve_id ? params.cve_id.toUpperCase() : null,
      threat_score: params.threat_score,
      severity: params.severity,
      attack_vector: params.attack_vector ?? "",
      affected_assets: params.affected_assets ?? [],
      remediation_en: params.remediation_en ?? "",
      remediation_fa: params.remediation_fa ?? "",
      analyzed_at: new Date().toISOString(),
    });
  }

  getThreatAnalysisByCVE(cveId: string): ThreatAnalysisRecord | null {
    const normalized = cveId.trim().toUpperCase();
    const matches = this.threatAnalyses
      .filter((item) => (item.cve_id || "").toUpperCase() === normalized)
      .sort((a, b) => b.analyzed_at.localeCompare(a.analyzed_at));
    return matches[0] ?? null;
  }

  storeMITREMapping(
    cveId: string,
    tactic: string,
    techniqueId: string,
    techniqueName: string
  ): void {
    this.mitreMappings.push({
      id: this.nextId++,
      cve_id: cveId,
      tactic,
      technique_id: techniqueId,
      technique_name: techniqueName,
      mapped_at: new Date().toISOString(),
    });
  }

  storeCorrelationCluster(
    campaignId: string,
    relatedCves: string[],
    riskScore: number,
    explanation: string,
    findingTitles: string[]
  ): void {
    const existing = this.correlationClusters.get(campaignId);
    this.correlationClusters.set(campaignId, {
      id: existing ? existing.id : this.nextId++,
      campaign_id: campaignId,
      related_cves: relatedCves,
      risk_score: riskScore,
      explanation,
      finding_titles: findingTitles,
      created_at: new Date().toISOString(),
    });
  }

  getCorrelationClusters(): CampaignCorrelationRecord[] {
    return Array.from(this.correlationClusters.values()).sort((a, b) => {
      if (b.risk_score !== a.risk_score) return b.risk_score - a.risk_score;
      return b.created_at.localeCompare(a.created_at);
    });
  }

  getStats() {
    const articles = Array.from(this.processedArticles.values());
    const latest = articles.reduce(
      (max, item) => (item.processed_at > max ? item.processed_at : max),
      ""
    );
    return {
      storage_mode: "in-memory",
      total_processed: articles.length,
      total_vulnerabilities: this.vulnerabilities.size,
      total_iocs: this.iocs.size,
      total_campaigns: this.correlationClusters.size,
      latest_processed_at: latest,
    };
  }
}
