import crypto from "node:crypto";
import {
  AnalysisItem,
  AnalysisResult,
  CorrelationCluster,
  CorrelationResult,
  FeedEntry,
  IOC,
  MITREMapping,
  Severity,
  ThreatFinding,
} from "./types.js";
import { InMemoryStateManager } from "./stateManager.js";

const FILE_EXTENSIONS = new Set([
  "py", "exe", "dll", "sh", "bat", "cmd", "ps1", "vbs", "js", "json",
  "yml", "yaml", "xml", "txt", "log", "csv", "md", "tar", "gz", "zip",
  "7z", "iso", "bin", "elf", "so", "dylib", "cfg", "conf", "ini", "apk", "jar",
]);

const INTERNAL_DOMAINS = new Set([
  "localhost", "example.com", "example.org", "example.net", "test.com", "invalid", "local",
]);

export function getMockEntries(): FeedEntry[] {
  const now = new Date().toISOString();
  return [
    {
      title: "Critical Zero-Day in Windows Kernel (CVE-2026-1122)",
      url: "https://example.local/mock/windows-kernel-cve-2026-1122",
      summary:
        "An unauthenticated attacker can gain full SYSTEM privileges via vulnerable RPC message parsing in the Windows kernel. Observed C2 callback to 198.51.100.42 and payload drop at https://cdn-update-win.net/stage2.bin.",
      source: "Mock Threat Feed",
      published_at: now,
    },
    {
      title: "New Ransomware Targeting Linux Servers",
      url: "https://example.local/mock/linux-ransomware-campaign",
      summary:
        "A phishing campaign deploys a Linux ransomware loader that encrypts PostgreSQL and MongoDB volumes after stealing SSH keys. Indicators include 203.0.113.77 and hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.",
      source: "Mock Threat Feed",
      published_at: now,
    },
    {
      title: "Log4j Exploitation Wave Resurfaces with Obfuscated JNDI Payloads (CVE-2021-44228)",
      url: "https://example.local/mock/log4j-jndi-wave",
      summary:
        "Attackers use nested lookup obfuscation to evade WAF signatures and trigger remote code execution in unpatched Java services via ldap-relay.evil-ops.org.",
      source: "Mock Threat Feed",
      published_at: now,
    },
    {
      title: "Public GitHub Repository Leak Exposes Cloud Production Secrets",
      url: "https://example.local/mock/github-secrets-leak",
      summary:
        "Hardcoded AWS keys and CI deployment tokens were leaked in a public repository, enabling lateral movement across staging and production.",
      source: "Mock Threat Feed",
      published_at: now,
    },
    {
      title: "Malicious PyPI Package Targets CI Pipelines via setup.py Backdoor",
      url: "https://example.local/mock/pypi-supply-chain-backdoor",
      summary:
        "A typo-squatted package executes credential theft commands during installation and exfiltrates environment variables from runners to 192.0.2.99.",
      source: "Mock Threat Feed",
      published_at: now,
    },
  ];
}

export function extractCveId(text: string): string | null {
  const match = text.match(/\bCVE-\d{4}-\d{4,}\b/i);
  return match ? match[0].toUpperCase() : null;
}

function isPublicIPv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 169 && b === 254) return false;
  if (a >= 224) return false;
  return true;
}

function isValidDomain(domain: string): boolean {
  const labels = domain.split(".");
  if (labels.length < 2) return false;
  if (labels.some((l) => !l || l.length > 63 || l.startsWith("-") || l.endsWith("-"))) {
    return false;
  }
  if (labels.every((l) => /^\d+$/.test(l))) return false;
  if (labels[labels.length - 1].length < 2) return false;
  if (
    labels.length === 2 &&
    FILE_EXTENSIONS.has(labels[1].toLowerCase()) &&
    labels[0].toLowerCase() !== "www"
  ) {
    return false;
  }
  return true;
}

function isInternalDomain(domain: string): boolean {
  const d = domain.toLowerCase();
  return INTERNAL_DOMAINS.has(d) || d.endsWith(".local");
}

function isInternalEmail(email: string): boolean {
  const domain = email.includes("@") ? email.split("@", 2)[1].toLowerCase() : "";
  return INTERNAL_DOMAINS.has(domain) || domain.endsWith(".local");
}

export function extractIOCs(text: string): IOC[] {
  const extracted: IOC[] = [];
  const seen = new Set<string>();
  const urlHosts = new Set<string>();

  const add = (iocType: string, rawValue: string, confidence: number) => {
    let normalized = rawValue.trim();
    if (!normalized) return;
    if (iocType === "cve") normalized = normalized.toUpperCase();
    else if (["sha1", "sha256", "md5", "email"].includes(iocType)) normalized = normalized.toLowerCase();
    else if (iocType === "domain") normalized = normalized.replace(/\.+$/, "").toLowerCase();
    else if (iocType === "url") {
      try {
        const u = new URL(normalized);
        const path = u.pathname.replace(/\/+$/, "") || "/";
        normalized = `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${path}${u.search}`;
        urlHosts.add(u.host.toLowerCase());
      } catch {
        return;
      }
    }

    const fp = `${iocType}:${normalized}`;
    if (seen.has(fp)) return;
    seen.add(fp);
    extracted.push({ ioc_type: iocType, value: normalized, confidence });
  };

  for (const m of text.matchAll(/\bCVE-\d{4}-\d{4,}\b/gi)) add("cve", m[0], 0.99);
  for (const m of text.matchAll(/https?:\/\/[^\s<>"{}|\\^`[\]]+/gi)) add("url", m[0], 0.93);
  for (const m of text.matchAll(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g)) {
    if (isPublicIPv4(m[0])) add("ipv4", m[0], 0.95);
  }
  for (const m of text.matchAll(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g)) {
    if (!isInternalEmail(m[0])) add("email", m[0], 0.88);
  }
  for (const m of text.matchAll(/\b[a-fA-F0-9]{64}\b/g)) add("sha256", m[0], 0.99);
  for (const m of text.matchAll(/\b[a-fA-F0-9]{40}\b/g)) add("sha1", m[0], 0.92);
  for (const m of text.matchAll(/\b[a-fA-F0-9]{32}\b/g)) add("md5", m[0], 0.84);
  for (const m of text.matchAll(/(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}/gi)) {
    const domain = m[0].replace(/\.+$/, "").toLowerCase();
    if (!domain || isInternalDomain(domain) || urlHosts.has(domain)) continue;
    if ([...urlHosts].some((h) => domain === h || domain.endsWith(`.${h}`))) continue;
    if (isValidDomain(domain)) add("domain", domain, 0.76);
  }

  return extracted;
}

export function getMitreMappings(textInput: string): MITREMapping[] {
  const text = textInput.toLowerCase();
  const table: Array<[string, MITREMapping[]]> = [
    [
      "remote code execution",
      [
        { tactic: "Execution", technique_id: "T1203", technique_name: "Exploitation for Client Execution" },
        { tactic: "Initial Access", technique_id: "T1190", technique_name: "Exploit Public-Facing Application" },
      ],
    ],
    [
      "rce",
      [
        { tactic: "Execution", technique_id: "T1203", technique_name: "Exploitation for Client Execution" },
        { tactic: "Initial Access", technique_id: "T1190", technique_name: "Exploit Public-Facing Application" },
      ],
    ],
    ["privilege escalation", [{ tactic: "Privilege Escalation", technique_id: "T1548", technique_name: "Abuse Elevation Control Mechanism" }]],
    ["ransomware", [
      { tactic: "Impact", technique_id: "T1486", technique_name: "Data Encrypted for Impact" },
      { tactic: "Discovery", technique_id: "T1083", technique_name: "File and Directory Discovery" },
    ]],
    ["supply chain", [{ tactic: "Initial Access", technique_id: "T1195", technique_name: "Supply Chain Compromise" }]],
    ["phishing", [{ tactic: "Initial Access", technique_id: "T1566", technique_name: "Phishing" }]],
    ["credential", [{ tactic: "Credential Access", technique_id: "T1003", technique_name: "OS Credential Dumping" }]],
    ["exfiltrat", [{ tactic: "Exfiltration", technique_id: "T1041", technique_name: "Exfiltration Over C2 Channel" }]],
    ["lateral movement", [{ tactic: "Lateral Movement", technique_id: "T1021", technique_name: "Remote Services" }]],
    ["backdoor", [{ tactic: "Persistence", technique_id: "T1543", technique_name: "Create or Modify System Process" }]],
  ];

  const seen = new Set<string>();
  const results: MITREMapping[] = [];
  for (const [kw, mappings] of table) {
    if (text.includes(kw)) {
      for (const m of mappings) {
        if (!seen.has(m.technique_id)) {
          seen.add(m.technique_id);
          results.push(m);
        }
      }
    }
  }
  return results;
}

interface ThreatProfile {
  keywords: string[];
  severity: Severity;
  vulnerability_type: string;
  cvss_score: number;
  confidence: number;
  attack_vector: string;
  affected_assets: string[];
  iocs: string[];
  remediation_en: string;
}

function inferProfile(entry: FeedEntry): ThreatProfile {
  const text = `${entry.title} ${entry.summary}`.toLowerCase();
  const profiles: ThreatProfile[] = [
    {
      keywords: ["zero-day", "0-day", "n-day", "kernel"],
      severity: "critical",
      vulnerability_type: "Kernel zero-day exploitation",
      cvss_score: 9.8,
      confidence: 0.92,
      attack_vector: "Remote code execution via crafted kernel input",
      affected_assets: ["Windows servers", "Privileged endpoints", "Tier-0 systems"],
      iocs: ["Unexpected kernel faults", "RPC anomalies", "Suspicious child processes"],
      remediation_en:
        "Patch immediately, restrict exposed management interfaces, increase endpoint telemetry, and validate privileged account integrity.",
    },
    {
      keywords: ["ransomware", "encrypt", "locker"],
      severity: "high",
      vulnerability_type: "Ransomware intrusion",
      cvss_score: 8.9,
      confidence: 0.89,
      attack_vector: "Phishing foothold followed by lateral movement and mass encryption",
      affected_assets: ["Linux servers", "Database volumes", "Backup repositories"],
      iocs: ["Bulk file rewrites", "Encrypted extensions", "Suspicious scheduled tasks"],
      remediation_en:
        "Rotate exposed credentials, verify offline backups, isolate impacted hosts, and enforce least-privilege access on critical services.",
    },
    {
      keywords: ["log4j", "jndi", "rce"],
      severity: "high",
      vulnerability_type: "Application-layer remote code execution",
      cvss_score: 9.0,
      confidence: 0.88,
      attack_vector: "Obfuscated JNDI injection through user-controlled input",
      affected_assets: ["Java applications", "API gateways", "Logging infrastructure"],
      iocs: ["LDAP callbacks", "${jndi: patterns", "Unexpected JVM children"],
      remediation_en:
        "Upgrade vulnerable components, block outbound lookup protocols where possible, and hunt for obfuscated payloads in logs.",
    },
    {
      keywords: ["secret", "token", "leak", "github"],
      severity: "high",
      vulnerability_type: "Secret exposure",
      cvss_score: 8.2,
      confidence: 0.87,
      attack_vector: "Credential leakage in a public repository or artifact",
      affected_assets: ["Cloud IAM accounts", "CI/CD tokens", "Container registries"],
      iocs: ["Unexpected cloud API usage", "Token reuse", "Repository cloning bursts"],
      remediation_en:
        "Revoke exposed credentials, purge secrets from history, enforce secret scanning, and review cloud audit logs for abuse.",
    },
    {
      keywords: ["pypi", "supply chain", "package", "dependency"],
      severity: "high",
      vulnerability_type: "Software supply-chain compromise",
      cvss_score: 8.5,
      confidence: 0.86,
      attack_vector: "Malicious package execution during installation",
      affected_assets: ["Build runners", "Developer workstations", "Package mirrors"],
      iocs: ["Outbound beaconing", "Encoded shell payloads", "Secrets access attempts"],
      remediation_en:
        "Pin dependencies, use trusted package mirrors, isolate build environments from secrets, and require signed artifacts.",
    },
  ];

  for (const profile of profiles) {
    if (profile.keywords.some((kw) => text.includes(kw))) {
      return profile;
    }
  }

  return {
    keywords: [],
    severity: "medium",
    vulnerability_type: "Potentially exploitable security issue",
    cvss_score: 6.5,
    confidence: 0.78,
    attack_vector: "Potential misuse of exposed services or outdated components",
    affected_assets: ["Application servers", "User endpoints", "Shared infrastructure"],
    iocs: ["Unusual service requests", "Log anomalies", "Credential misuse"],
    remediation_en:
      "Review the affected asset, patch exposed components, harden access controls, and monitor logs for follow-up activity.",
  };
}

export function analyzeMock(entries: FeedEntry[]): AnalysisResult {
  const items: AnalysisItem[] = entries.map((entry) => {
    const profile = inferProfile(entry);
    const summaryEn = `${entry.title} suggests a ${profile.severity} ${profile.vulnerability_type.toLowerCase()} affecting ${profile.affected_assets.slice(0, 2).join(", ")}. The likely attack path is ${profile.attack_vector.toLowerCase()}. (${entry.summary})`;
    const lowerText = entry.summary.toLowerCase();
    const likelihood =
      profile.severity === "critical" ||
      profile.keywords.some((kw) => lowerText.includes(kw))
        ? "high"
        : profile.severity === "high"
          ? "medium"
          : "low";

    return {
      title: entry.title,
      source: entry.source,
      url: entry.url,
      published_at: entry.published_at,
      severity: profile.severity,
      vulnerability_type: profile.vulnerability_type,
      cvss_score: profile.cvss_score,
      confidence: profile.confidence,
      attack_vector: profile.attack_vector,
      affected_assets: [...profile.affected_assets],
      iocs: [...profile.iocs],
      summary_en: summaryEn,
      summary_fa: summaryEn,
      remediation_en: profile.remediation_en,
      remediation_fa: profile.remediation_en,
      exploitation_likelihood: likelihood,
    };
  });

  const urgent = items.filter((i) => i.severity === "critical" || i.severity === "high").length;
  const topTypes = Array.from(new Set(items.map((i) => i.vulnerability_type))).sort().slice(0, 3);
  const summaryEn =
    items.length === 0
      ? "No findings were generated."
      : `Analyzed ${items.length} items. ${urgent} findings require urgent attention, with primary focus on ${topTypes.join(", ")}.`;

  return {
    generated_at: new Date().toISOString(),
    provider: "mock-ai",
    used_mock_ai: true,
    total_items: items.length,
    summary_en: summaryEn,
    summary_fa: summaryEn,
    items,
  };
}

export function scoreThreat(params: {
  title: string;
  description: string;
  cvssScore?: number;
  hasPublicExploit?: boolean;
  isInKev?: boolean;
  isRansomware?: boolean;
  isMassExploitation?: boolean;
}): number {
  const cvssComponent = Math.min(100, Math.max(0, (params.cvssScore ?? 0) * 10));

  let exploitationComponent = 0;
  if (params.isInKev) exploitationComponent += 50;
  if (params.hasPublicExploit) exploitationComponent += 35;
  if (params.isMassExploitation) exploitationComponent += 15;
  exploitationComponent = Math.min(100, exploitationComponent);

  const text = `${params.title} ${params.description}`.toLowerCase();
  const malwareKws = [
    "trojan", "ransomware", "worm", "botnet", "backdoor", "spyware",
    "adware", "rootkit", "malware", "virus", "dropper", "loader", "stealer",
  ];
  const malwareHits = malwareKws.filter((kw) => text.includes(kw)).length;
  const malwareComponent = malwareHits === 0 ? 0 : malwareHits === 1 ? 20 : 100;

  const surfaceKws = [
    "internet-facing", "public", "web application", "api", "rce",
    "remote code execution", "network-accessible", "web server", "browser",
  ];
  const surfaceHits = surfaceKws.filter((kw) => text.includes(kw)).length;
  const surfaceComponent = surfaceHits >= 2 ? 100 : surfaceHits === 1 ? 60 : 20;

  const ransomwareKws = ["ransomware", "encryption", "locked", "payment", "decryption"];
  const rwHits = ransomwareKws.filter((kw) => text.includes(kw)).length;
  const ransomwareComponent = params.isRansomware
    ? 100
    : rwHits >= 2
      ? 80
      : rwHits === 1
        ? 40
        : 0;

  let score =
    0.3 * cvssComponent +
    0.25 * exploitationComponent +
    0.2 * malwareComponent +
    0.15 * surfaceComponent +
    0.1 * ransomwareComponent;

  if (params.isInKev && score < 70) score = 70;
  if (params.isRansomware && score < 90) score = 90;
  if (params.hasPublicExploit && score < 100) score += 15;

  return Math.round(Math.min(100, Math.max(0, score)));
}

export function correlateFindings(findings: ThreatFinding[]): CorrelationResult {
  const clusters: CorrelationCluster[] = [];
  const usedTitles = new Set<string>();

  const normalized = findings.map((f) => ({
    finding: f,
    iocs: new Set((f.iocs ?? []).map((i) => i.value.trim().toLowerCase()).filter(Boolean)),
  }));

  const campaignId = (cves: string[], titles: string[], iocs: string[]) => {
    const basis = [...cves, ...titles, ...iocs].sort().join("|");
    const digest = crypto.createHash("sha1").update(basis).digest("hex").slice(0, 12);
    return `campaign-${digest}`;
  };

  for (let i = 0; i < normalized.length; i++) {
    for (let j = i + 1; j < normalized.length; j++) {
      const left = normalized[i];
      const right = normalized[j];
      if (usedTitles.has(left.finding.title) && usedTitles.has(right.finding.title)) continue;

      const sharedIocs = [...left.iocs].filter((v) => right.iocs.has(v)).sort();
      const sameCve = Boolean(
        left.finding.cve_id &&
          right.finding.cve_id &&
          left.finding.cve_id === right.finding.cve_id
      );

      const leftSys = new Set((left.finding.affected_systems ?? []).map((s) => s.toLowerCase()));
      const rightSys = new Set((right.finding.affected_systems ?? []).map((s) => s.toLowerCase()));
      const sharedSoftware = [...leftSys].filter((s) => rightSys.has(s)).sort();

      const kws = ["ransomware", "exploit", "privilege", "injection", "credential", "exposure", "supply chain"];
      const leftText = `${left.finding.title} ${left.finding.description}`.toLowerCase();
      const rightText = `${right.finding.title} ${right.finding.description}`.toLowerCase();
      const sharedKeywords = kws.filter((k) => leftText.includes(k) && rightText.includes(k)).sort();

      if (!sharedIocs.length && !sameCve && !sharedSoftware.length && !sharedKeywords.length) {
        continue;
      }

      const clusterTitles = Array.from(new Set([left.finding.title, right.finding.title])).sort();
      const clusterCves = Array.from(
        new Set([left.finding.cve_id, right.finding.cve_id].filter((v): v is string => Boolean(v)))
      ).sort();

      const reasons: string[] = [];
      if (sameCve) reasons.push("Shared CVE identifier");
      if (sharedIocs.length) reasons.push(`Shared IOC values: ${sharedIocs.join(", ")}`);
      if (sharedSoftware.length) reasons.push(`Shared software: ${sharedSoftware.join(", ")}`);
      if (sharedKeywords.length) reasons.push(`Shared keywords: ${sharedKeywords.join(", ")}`);
      const reason = reasons.join("; ");

      let risk = Math.max(left.finding.threat_score, right.finding.threat_score);
      risk += Math.min(10, sharedIocs.length * 5);
      if (sameCve) risk += 10;
      risk = Math.min(100, risk);

      clusters.push({
        campaign_id: campaignId(clusterCves, clusterTitles, sharedIocs),
        title: `Related cluster: ${clusterTitles[0]}`,
        finding_titles: clusterTitles,
        cves: clusterCves,
        iocs: sharedIocs,
        finding_count: clusterTitles.length,
        reason,
        risk_score: risk,
        explanation: reason || "Related threat activity detected",
      });
      clusterTitles.forEach((t) => usedTitles.add(t));
    }
  }

  if (clusters.length === 0 && findings.length > 0) {
    const first = findings[0];
    const cves = first.cve_id ? [first.cve_id] : [];
    const sevMap: Record<string, number> = { critical: 90, high: 75, medium: 55, low: 30 };
    clusters.push({
      campaign_id: campaignId(cves, [first.title], []),
      title: `Independent finding: ${first.title}`,
      finding_titles: [first.title],
      cves,
      iocs: Array.from(new Set((first.iocs ?? []).map((i) => i.value.trim().toLowerCase()))).sort(),
      finding_count: 1,
      reason: "No direct cross-finding correlations detected",
      risk_score: sevMap[first.severity.toLowerCase()] ?? 40,
      explanation: "No direct cross-finding correlations detected",
    });
  }

  return {
    total_clusters: clusters.length,
    related_findings: clusters.reduce((sum, c) => sum + c.finding_count, 0),
    clusters,
  };
}

export function generateReport(
  findings: ThreatFinding[],
  correlationData: CorrelationResult,
  format: "json" | "markdown" | "csv" | "stix" = "json"
): string {
  const generatedAt = new Date().toISOString();

  if (format === "csv") {
    const header = "title,severity,threat_score,cvss_score,cve_id,source,affected_systems,mitre_tactics";
    const rows = findings.map((f) =>
      [
        f.title,
        f.severity,
        String(f.threat_score),
        String(f.cvss_score),
        f.cve_id ?? "",
        f.source,
        (f.affected_systems ?? []).join("; "),
        (f.mitre_tactics ?? []).join("; "),
      ]
        .map((cell) => `"${String(cell).replace(/"/g, '""')}"`)
        .join(",")
    );
    return [header, ...rows].join("\n");
  }

  if (format === "stix") {
    return JSON.stringify(
      {
        type: "threat-report",
        generated: generatedAt,
        findings: findings.map((f) => ({
          id: `threat--${f.title.replace(/\s+/g, "-").toLowerCase()}`,
          type: "threat",
          created: generatedAt,
          modified: generatedAt,
          name: f.title,
          description: f.description,
          severity: f.severity,
          score: f.threat_score,
          object_refs: {
            cve: f.cve_id,
            affected_systems: f.affected_systems ?? [],
            mitre_tactics: f.mitre_tactics ?? [],
          },
        })),
      },
      null,
      2
    );
  }

  if (format === "markdown") {
    const lines = [
      "# Threat Intelligence Report",
      `_Generated: ${generatedAt}_`,
      "",
      "## Executive Summary",
      `Analyzed ${findings.length} threats.`,
      "",
      "## Threat Findings",
    ];
    findings.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. ${f.title}`);
      lines.push(`- **Severity**: ${f.severity.toUpperCase()}`);
      lines.push(`- **Threat Score**: ${f.threat_score}/100`);
      if (f.cve_id) lines.push(`- **CVE ID**: ${f.cve_id}`);
      lines.push(`- **CVSS Score**: ${f.cvss_score.toFixed(1)}`);
      lines.push(`- **Source**: ${f.source}`);
      lines.push("");
      lines.push(f.description);
      lines.push("");
    });
    return lines.join("\n");
  }

  const critical = findings.filter((f) => f.severity === "critical").length;
  const high = findings.filter((f) => f.severity === "high").length;
  const avgScore =
    findings.length > 0
      ? findings.reduce((s, f) => s + f.threat_score, 0) / findings.length
      : 0;

  return JSON.stringify(
    {
      generated_at: generatedAt,
      format: "json",
      summary: {
        overview: `Analyzed ${findings.length} threats. Found ${critical} critical and ${high} high-severity findings. Average threat score: ${Math.round(avgScore)}/100.`,
        threat_count: findings.length,
        critical_count: critical,
        high_count: high,
      },
      correlations: correlationData,
      findings,
    },
    null,
    2
  );
}

export function runPipelineInMemory(stateManager: InMemoryStateManager): {
  findings: ThreatFinding[];
  correlations: CorrelationResult;
} {
  const entries = getMockEntries();
  const analysisResult = analyzeMock(entries);

  for (const entry of entries) {
    const cveId = extractCveId(`${entry.title} ${entry.summary}`) ?? "";
    if (!stateManager.isProcessed(entry.url, entry.title, cveId)) {
      try {
        stateManager.markAsProcessed(entry.url, entry.title, entry.source, cveId);
      } catch {
        // Ignore duplicate
      }
    }
  }

  const findings: ThreatFinding[] = analysisResult.items.map((item) => {
    const iocs = extractIOCs(`${item.title} ${item.summary_en}`);
    const cveId = extractCveId(`${item.title} ${item.summary_en}`);
    const kevStatus = cveId === "CVE-2021-44228";
    const threatScore = scoreThreat({
      title: item.title,
      description: item.summary_en,
      cvssScore: item.cvss_score,
      hasPublicExploit: kevStatus,
      isInKev: kevStatus,
      isRansomware: item.summary_en.toLowerCase().includes("ransomware"),
      isMassExploitation: false,
    });
    const mitreMappings = getMitreMappings(
      `${item.vulnerability_type} ${item.title} ${item.summary_en}`
    );
    const mitreTactics = Array.from(new Set(mitreMappings.map((m) => m.tactic)));

    return {
      title: item.title,
      source: item.source,
      severity: item.severity,
      threat_score: threatScore,
      cvss_score: item.cvss_score,
      cve_id: cveId,
      description: item.summary_en,
      affected_systems: item.affected_assets,
      iocs: iocs.slice(0, 5),
      mitre_tactics: mitreTactics,
      remediation_en: item.remediation_en,
      remediation_secondary: item.remediation_fa,
    };
  });

  for (const finding of findings) {
    const matchingEntry = entries.find((e) => e.title === finding.title);
    const articleId = matchingEntry ? stateManager.getArticleIdByUrl(matchingEntry.url) : null;

    if (finding.cve_id) {
      stateManager.storeVulnerability({
        cve_id: finding.cve_id,
        cvss_score: finding.cvss_score,
        severity: finding.severity,
        description: finding.description,
        source: finding.source,
      });
    }

    for (const ioc of finding.iocs ?? []) {
      stateManager.storeIOC(ioc.ioc_type, ioc.value, articleId, ioc.confidence);
    }

    if (articleId !== null) {
      stateManager.storeThreatAnalysis({
        article_id: articleId,
        cve_id: finding.cve_id,
        threat_score: finding.threat_score,
        severity: finding.severity,
        attack_vector: "",
        affected_assets: finding.affected_systems ?? [],
        remediation_en: finding.remediation_en,
        remediation_fa: finding.remediation_secondary,
      });
    }

    if (finding.cve_id) {
      for (const tactic of finding.mitre_tactics ?? []) {
        stateManager.storeMITREMapping(finding.cve_id, tactic, "", "");
      }
    }
  }

  const correlations = correlateFindings(findings);
  for (const cluster of correlations.clusters) {
    stateManager.storeCorrelationCluster(
      cluster.campaign_id,
      cluster.cves,
      cluster.risk_score,
      cluster.explanation,
      cluster.finding_titles
    );
  }

  return { findings, correlations };
}
