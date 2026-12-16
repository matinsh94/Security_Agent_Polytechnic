import "dotenv/config";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import express, { NextFunction, Request, Response } from "express";
import { InMemoryStateManager } from "./src/stateManager.js";
import { generateReport, runPipelineInMemory } from "./src/ctiPipeline.js";
import { CorrelationResult, ThreatFinding } from "./src/types.js";
import { GitHubRateLimitError, GitHubToolStoreService } from "./src/githubStore.js";

interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  resource: string;
  details: string;
  created_at: string;
}

interface AgentHistoryItem {
  id: string;
  prompt: string;
  recommended_tools: string[];
  requires_authorization: boolean;
  authorized: boolean;
  status: string;
  response_summary: string;
  created_at: string;
}

function commandExists(cmd: string): boolean {
  try {
    const checker = process.platform === "win32" ? "where" : "which";
    execFileSync(checker, [cmd], { stdio: "ignore", timeout: 1500 });
    return true;
  } catch {
    return false;
  }
}

function detectHostAdapters() {
  const hostOs = process.platform === "win32" ? "windows" : process.platform === "linux" ? "linux" : process.platform;
  const hasDocker = commandExists("docker");
  const defs = [
    { id: "nmap", name: "Nmap", domain: "network_security", bin: "nmap", mode: "native_cli", auth: true, perms: "standard_user (-sT) / admin or CAP_NET_RAW (-sS)", deps: ["npcap / libpcap"], hint: hostOs === "windows" ? "winget install Insecure.Nmap" : "sudo apt install -y nmap" },
    { id: "yara", name: "YARA", domain: "malware_analysis", bin: "yara", mode: "native_cli", auth: false, perms: "standard_user", deps: ["libyara"], hint: hostOs === "windows" ? "winget install VirusTotal.YARA" : "sudo apt install -y yara" },
    { id: "owasp-zap", name: "OWASP ZAP", domain: "web_security", bin: "zap.sh", mode: "docker", auth: true, perms: "Docker or Java 17+", deps: ["Java 17+ / Docker"], hint: "docker pull ghcr.io/zaproxy/zaproxy:stable" },
    { id: "metasploit", name: "Metasploit Framework", domain: "penetration_testing", bin: "msfconsole", mode: "rpc", auth: true, perms: "standard_user / msfrpcd", deps: ["Ruby", "PostgreSQL"], hint: "docker pull metasploitframework/metasploit-framework" },
    { id: "openvas", name: "Greenbone / OpenVAS", domain: "vulnerability_management", bin: "gvmd", mode: "docker", auth: true, perms: "docker_group", deps: ["Greenbone Docker Compose"], hint: "Deploy Greenbone Community Containers via Docker" },
    { id: "wazuh", name: "Wazuh SIEM / XDR", domain: "security_monitoring", bin: "", mode: "rest_api", auth: false, perms: "API credentials", deps: ["Wazuh Manager"], hint: "Set WAZUH_API_URL in local configuration" },
    { id: "suricata", name: "Suricata IDS/IPS", domain: "network_security", bin: "suricata", mode: "native_cli", auth: true, perms: "CAP_NET_RAW / WSL2", deps: ["libpcap", "ET Open rules"], hint: hostOs === "windows" ? "Run via WSL2 Ubuntu or Docker" : "sudo apt install -y suricata" },
    { id: "zeek", name: "Zeek Network Monitor", domain: "network_security", bin: "zeek", mode: "native_cli", auth: true, perms: "CAP_NET_RAW / WSL2", deps: ["libpcap"], hint: "Install via OBS repo or Docker (zeek/zeek)" },
    { id: "misp", name: "MISP Threat Sharing", domain: "threat_intelligence", bin: "", mode: "rest_api", auth: false, perms: "MISP API key", deps: ["MISP server / Docker"], hint: "Set MISP_URL and MISP_API_KEY" },
    { id: "thehive", name: "TheHive Incident Response", domain: "incident_response", bin: "", mode: "rest_api", auth: false, perms: "TheHive API key", deps: ["TheHive server / Docker"], hint: "Set THEHIVE_URL" },
    { id: "cortex", name: "Cortex Observable Analyzer", domain: "malware_analysis", bin: "", mode: "rest_api", auth: false, perms: "Cortex API key", deps: ["Cortex server / Docker"], hint: "Set CORTEX_URL" },
  ];

  return defs.map((d) => {
    const available = d.bin ? commandExists(d.bin) : false;
    return {
      id: d.id,
      name: d.name,
      domain: d.domain,
      host_os: hostOs,
      available,
      execution_mode: available ? d.mode : hasDocker && d.mode === "docker" ? "docker" : d.mode,
      version: available ? "detected" : null,
      install_method: d.bin ? "native_package" : "docker_or_remote",
      requires_authorization: d.auth,
      required_permissions: d.perms,
      dependencies: d.deps,
      supported_os: ["windows", "linux"],
      install_hint: d.hint,
      reason: available ? "Detected in host PATH" : d.bin ? `'${d.bin}' not found in host PATH` : `Configure service endpoint or Docker container`,
    };
  });
}

export async function createServerApp() {
  const app = express();
  app.use(express.json());

  const tokenEnv = (process.env.LOCAL_API_TOKEN || process.env.API_TOKEN || "").trim();
  const stateManager = new InMemoryStateManager();
  let latestRun: { findings: ThreatFinding[]; correlations: CorrelationResult } =
    runPipelineInMemory(stateManager);

  const storeService = new GitHubToolStoreService(path.resolve("data"));
  const auditLogs: AuditEntry[] = [];
  const agentHistory: AgentHistoryItem[] = [];
  const jobRuns: Array<{
    id: string;
    adapter_id: string;
    target: string;
    status: string;
    authorized: boolean;
    started_at: string;
  }> = [];

  const addAudit = (action: string, resource: string, details = "") => {
    auditLogs.unshift({
      id: auditLogs.length + 1,
      actor: "local-user",
      action,
      resource,
      details,
      created_at: new Date().toISOString(),
    });
  };

  const authMiddleware = (req: Request, res: Response, next: NextFunction) => {
    if (tokenEnv) {
      const provided = req.header("x-local-token") || req.header("x-api-token") || "";
      const a = Buffer.from(provided);
      const b = Buffer.from(tokenEnv);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return res.status(401).json({ detail: "unauthorized" });
      }
    }
    return next();
  };

  // --- Original Preserved CTI Endpoints ---
  app.get("/health", (_req: Request, res: Response) => {
    res.json({
      status: "ok",
      os: os.platform(),
      db_path: "in-memory",
      db_available: true,
      version: "1.1.0",
    });
  });

  app.get("/threats", authMiddleware, (req: Request, res: Response) => {
    const rawLimit = Number(req.query.limit ?? 50);
    const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 500) : 50;
    res.json({ results: stateManager.getVulnerabilities(limit) });
  });

  app.get("/cves/:cve_id", authMiddleware, (req: Request, res: Response) => {
    const info = stateManager.getThreatAnalysisByCVE(String(req.params.cve_id || ""));
    if (!info) return res.status(404).json({ detail: "not found" });
    return res.json(info);
  });

  app.get("/iocs", authMiddleware, (req: Request, res: Response) => {
    const iocType = String(req.query.ioc_type ?? "ipv4");
    const rawLimit = Number(req.query.limit ?? 100);
    const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 500) : 100;
    const rows = iocType === "all" ? stateManager.getAllIOCs() : stateManager.getIOCsByType(iocType);
    res.json({ results: rows.slice(0, limit) });
  });

  app.get("/campaigns", authMiddleware, (_req: Request, res: Response) => {
    res.json({ results: stateManager.getCorrelationClusters() });
  });

  // --- Unified Desktop GUI API Endpoints ---
  app.get("/api/dashboard", authMiddleware, (_req: Request, res: Response) => {
    res.json({
      runtime: {
        mode: "web-preview",
        os: process.platform === "win32" ? "windows" : process.platform,
        backend_healthy: true,
        backend_version: "1.1.0",
        db_path: "in-memory",
        db_available: true,
        data_dir: path.resolve("data"),
      },
      stats: stateManager.getStats(),
      vulnerabilities: stateManager.getVulnerabilities(50),
      iocs: stateManager.getAllIOCs(),
      campaigns: stateManager.getCorrelationClusters(),
      tools: detectHostAdapters(),
      installed_store_tools: storeService.listInstalled(),
      jobs: jobRuns,
      audit_logs: auditLogs.slice(0, 30),
    });
  });

  app.post("/api/pipeline/run", authMiddleware, (req: Request, res: Response) => {
    if (req.body?.reset) stateManager.resetDatabase();
    latestRun = runPipelineInMemory(stateManager);
    addAudit("cti_pipeline_run", String(req.body?.mode || "test"), `findings=${latestRun.findings.length}`);
    res.json({
      status: "completed",
      findings_count: latestRun.findings.length,
      clusters_count: latestRun.correlations.total_clusters,
      stats: stateManager.getStats(),
    });
  });

  app.post("/api/tools/:tool_id/run", authMiddleware, (req: Request, res: Response) => {
    const toolId = String(req.params.tool_id || "");
    const target = String(req.body?.target || "").trim();
    const authorized = Boolean(req.body?.authorized);
    const adapter = detectHostAdapters().find((a) => a.id === toolId);
    if (!adapter) return res.status(404).json({ detail: "Adapter not found" });
    if (adapter.requires_authorization && !authorized) {
      return res.status(403).json({ detail: `Tool '${adapter.name}' requires explicit user authorization.` });
    }
    if (!/^[a-zA-Z0-9._:/-]+$/.test(target)) {
      return res.status(400).json({ detail: "Invalid target scope format." });
    }
    if (!adapter.available) {
      jobRuns.unshift({
        id: `job-${crypto.randomUUID().slice(0, 8)}`,
        adapter_id: toolId,
        target,
        status: "unavailable",
        authorized,
        started_at: new Date().toISOString(),
      });
      return res.status(400).json({
        detail: `${adapter.name} is not installed in this environment (${adapter.reason}). Install locally: ${adapter.install_hint}`,
      });
    }
    const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
    jobRuns.unshift({
      id: jobId,
      adapter_id: toolId,
      target,
      status: "completed",
      authorized,
      started_at: new Date().toISOString(),
    });
    addAudit("tool_execute", toolId, `target=${target}`);
    return res.json({ job_id: jobId, status: "completed", result: { target } });
  });

  app.get("/api/store/search", authMiddleware, async (req: Request, res: Response) => {
    const q = String(req.query.q || "cybersecurity threat intelligence").trim();
    const category = String(req.query.category || "all").trim();
    const limit = Math.min(Number(req.query.limit || 12), 30);
    try {
      const result = await storeService.search(q, category, limit);
      return res.json(result);
    } catch (err) {
      if (err instanceof GitHubRateLimitError) {
        return res.status(429).json({ detail: err.message });
      }
      return res.status(502).json({ detail: err instanceof Error ? err.message : "GitHub search failed" });
    }
  });

  app.post("/api/store/inspect", authMiddleware, async (req: Request, res: Response) => {
    const urlOrSlug = String(req.body?.url_or_slug || req.body?.url || req.body?.full_name || "").trim();
    try {
      const plan = await storeService.inspectRepo(urlOrSlug);
      addAudit("tool_inspect", plan.full_name, `risk=${plan.security_audit.risk_level}`);
      return res.json(plan);
    } catch (err) {
      if (err instanceof GitHubRateLimitError) {
        return res.status(429).json({ detail: err.message });
      }
      const msg = err instanceof Error ? err.message : "Repository inspection failed";
      return res.status(msg.includes("not found") ? 404 : 400).json({ detail: msg });
    }
  });

  app.get("/api/store/installed", authMiddleware, (_req: Request, res: Response) => {
    res.json({ results: storeService.listInstalled() });
  });

  app.post("/api/store/install", authMiddleware, async (req: Request, res: Response) => {
    const rawInput = String(req.body?.url || req.body?.full_name || "").trim();
    const confirmed = Boolean(req.body?.confirmed);
    const cloneReadonly = req.body?.clone_readonly !== false;
    const installDeps = req.body?.install_deps !== false;
    try {
      const record = await storeService.installTool({
        rawInput,
        confirmed,
        cloneReadonly,
        installDeps,
      });
      addAudit("tool_install", record.full_name, `method=${record.install_method} status=${record.status}`);
      return res.json(record);
    } catch (err) {
      if (err instanceof GitHubRateLimitError) {
        return res.status(429).json({ detail: err.message });
      }
      return res.status(400).json({ detail: err instanceof Error ? err.message : "Install failed" });
    }
  });

  app.post("/api/store/:tool_id/launch", authMiddleware, (req: Request, res: Response) => {
    const toolId = String(req.params.tool_id || "");
    const args = Array.isArray(req.body?.args) ? req.body.args.map(String) : ["--help"];
    try {
      const output = storeService.launchTool(toolId, args);
      addAudit("tool_launch", toolId, `exit=${output.exit_code}`);
      return res.json(output);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Launch failed";
      return res.status(msg === "Tool not found" ? 404 : 400).json({ detail: msg });
    }
  });

  app.post("/api/store/:tool_id/update", authMiddleware, (req: Request, res: Response) => {
    const toolId = String(req.params.tool_id || "");
    try {
      const updated = storeService.updateTool(toolId);
      addAudit("tool_update", updated.id);
      return res.json(updated);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Update failed";
      return res.status(msg === "Tool not found" ? 404 : 400).json({ detail: msg });
    }
  });

  app.delete("/api/store/:tool_id", authMiddleware, (req: Request, res: Response) => {
    const id = String(req.params.tool_id || "");
    if (!storeService.removeTool(id)) return res.status(404).json({ detail: "Tool not found" });
    addAudit("tool_remove", id);
    return res.json({ removed: true, id });
  });

  app.post("/api/agent/plan", authMiddleware, (req: Request, res: Response) => {
    const prompt = String(req.body?.prompt || "").trim();
    const target = String(req.body?.target || "").trim();
    const text = prompt.toLowerCase();
    const allTools = detectHostAdapters();
    const selected: typeof allTools = [];
    const match = (kws: string[], id: string) => {
      if (kws.some((k) => text.includes(k))) {
        const found = allTools.find((t) => t.id === id);
        if (found) selected.push(found);
      }
    };
    match(["port", "network", "scan", "host"], "nmap");
    match(["web", "http", "owasp", "xss", "sqli"], "owasp-zap");
    match(["malware", "yara", "binary", "forensic"], "yara");
    match(["exploit", "pentest", "metasploit"], "metasploit");
    match(["cve", "vulnerability", "openvas"], "openvas");
    if (selected.length === 0) {
      const fallback = allTools.filter((t) => t.id === "misp" || t.id === "yara");
      selected.push(...fallback);
    }
    const requiresAuth = selected.some((t) => t.requires_authorization);
    const planId = `plan-${crypto.randomUUID().slice(0, 8)}`;
    const summary = `Selected ${selected.map((s) => s.name).join(", ")}. ${
      requiresAuth
        ? "Explicit user authorization is required before active execution."
        : "Passive checks ready."
    }`;
    agentHistory.unshift({
      id: planId,
      prompt,
      recommended_tools: selected.map((s) => s.id),
      requires_authorization: requiresAuth,
      authorized: false,
      status: requiresAuth ? "awaiting_authorization" : "planned",
      response_summary: summary,
      created_at: new Date().toISOString(),
    });
    res.json({
      plan_id: planId,
      prompt,
      target,
      requires_authorization: requiresAuth,
      recommended_tools: selected,
      summary,
    });
  });

  app.get("/api/agent/history", authMiddleware, (_req: Request, res: Response) => {
    res.json({ results: agentHistory });
  });

  app.get("/api/search", authMiddleware, (req: Request, res: Response) => {
    const q = String(req.query.q || "").trim().toLowerCase();
    if (!q) return res.json({ results: [] });
    const hits: Array<{ record_type: string; ref_id: string; title: string; snippet: string }> = [];
    for (const v of stateManager.getVulnerabilities(200)) {
      if (v.cve_id.toLowerCase().includes(q) || v.description.toLowerCase().includes(q)) {
        hits.push({ record_type: "cve", ref_id: v.cve_id, title: `${v.cve_id} (${v.nist_severity})`, snippet: v.description.slice(0, 140) });
      }
    }
    for (const ioc of stateManager.getAllIOCs()) {
      if (ioc.value.toLowerCase().includes(q) || ioc.ioc_type.toLowerCase().includes(q)) {
        hits.push({ record_type: "ioc", ref_id: ioc.value, title: ioc.ioc_type.toUpperCase(), snippet: ioc.value });
      }
    }
    return res.json({ results: hits.slice(0, 50) });
  });

  app.get("/api/reports", authMiddleware, (req: Request, res: Response) => {
    const fmtParam = String(req.query.format || "json").toLowerCase();
    const fmt = fmtParam === "markdown" || fmtParam === "csv" || fmtParam === "stix" ? fmtParam : "json";
    const content = generateReport(latestRun.findings, latestRun.correlations, fmt);
    res.json({ format: fmt, content });
  });

  app.post("/api/system/backup", authMiddleware, (_req: Request, res: Response) => {
    const backupDir = path.resolve("data", "backups");
    fs.mkdirSync(backupDir, { recursive: true });
    const ts = new Date().toISOString().replace(/[:.]/g, "-");
    const dest = path.join(backupDir, `state_snapshot_${ts}.json`);
    fs.writeFileSync(
      dest,
      JSON.stringify(
        {
          exported_at: new Date().toISOString(),
          stats: stateManager.getStats(),
          vulnerabilities: stateManager.getVulnerabilities(500),
          iocs: stateManager.getAllIOCs(),
          campaigns: stateManager.getCorrelationClusters(),
        },
        null,
        2
      )
    );
    addAudit("db_backup", dest);
    res.json({ backup_path: dest });
  });

  // --- Mount Vite React 19 UI in Dev or Serve Built Client in Prod ---
  const clientDist = path.resolve("dist", "client");
  if (process.env.NODE_ENV === "production" && fs.existsSync(clientDist)) {
    app.use(express.static(clientDist));
    app.get("*", (_req: Request, res: Response) => {
      res.sendFile(path.join(clientDist, "index.html"));
    });
  } else {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  }

  return app;
}

const port = Number(process.env.PORT || 3000);
createServerApp().then((app) => {
  app.listen(port, "0.0.0.0", () => {
    console.log(`Security Agent Polytechnic running on http://0.0.0.0:${port}`);
  });
});
