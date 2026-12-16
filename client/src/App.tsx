import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import {
  Activity,
  AlertTriangle,
  Bot,
  Bug,
  CheckCircle2,
  Crosshair,
  Database,
  Download,
  FileSearch,
  FileText,
  Flame,
  FolderGit2,
  Globe,
  HardDrive,
  Menu,
  Moon,
  Network,
  Play,
  RefreshCw,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  Wrench,
  X,
} from "lucide-react";
import {
  apiClient,
  AuthenticationError,
  BackendConnectionError,
  HttpApiError,
  type BackendStatusInfo,
} from "./lib/api";
import { DataTable } from "./components/DataTable";
import { ThreatCharts } from "./components/ThreatCharts";
import { AuthorizationModal } from "./components/AuthorizationModal";
import { GitHubStoreSection } from "./components/GitHubStoreSection";
import { DiagnosticsSection } from "./components/DiagnosticsSection";
import { ErrorBoundary } from "./components/ErrorBoundary";
import type {
  AgentHistoryEntry,
  AgentPlanResponse,
  ConnectionPhase,
  DashboardData,
  IOCRow,
  NavSectionId,
  ToolAdapterInfo,
  VulnerabilityRow,
} from "./types";

interface NavItem {
  id: NavSectionId;
  label: string;
  group: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", group: "Core", icon: Activity },
  { id: "threat-intel", label: "Threat Intelligence", group: "Core", icon: Shield },
  { id: "vulnerabilities", label: "Vulnerabilities", group: "Core", icon: Bug },
  { id: "security-tools", label: "Security Tools", group: "Ecosystem", icon: Wrench },
  { id: "github-store", label: "GitHub Tool Store", group: "Ecosystem", icon: FolderGit2 },
  { id: "network-security", label: "Network Security", group: "Operations", icon: Network },
  { id: "penetration-testing", label: "Penetration Testing", group: "Operations", icon: Crosshair },
  { id: "osint", label: "OSINT", group: "Operations", icon: Globe },
  { id: "forensics", label: "Forensics", group: "Operations", icon: HardDrive },
  { id: "malware-analysis", label: "Malware Analysis", group: "Operations", icon: Flame },
  { id: "threat-hunting", label: "Threat Hunting", group: "Operations", icon: FileSearch },
  { id: "incident-response", label: "Incident Response", group: "Operations", icon: ShieldAlert },
  { id: "ai-agent", label: "AI Security Agent", group: "Automation", icon: Bot },
  { id: "reports", label: "Reports", group: "Automation", icon: FileText },
  { id: "settings", label: "Settings", group: "System", icon: Settings },
  { id: "diagnostics", label: "Diagnostics", group: "System", icon: Server },
];

const SEVERITY_TEXT: Record<string, string> = {
  critical: "text-red-600 dark:text-red-400 font-semibold",
  high: "text-amber-600 dark:text-amber-400 font-semibold",
  medium: "text-sky-600 dark:text-sky-400 font-medium",
  low: "text-emerald-600 dark:text-emerald-400 font-medium",
};

export function App() {
  const [section, setSection] = useState<NavSectionId>("overview");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(true);
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [connectionPhase, setConnectionPhase] = useState<ConnectionPhase>("starting");
  const [restartingBackend, setRestartingBackend] = useState(false);
  const [backendDiagnostics, setBackendDiagnostics] = useState<BackendStatusInfo>(() =>
    apiClient.getStatus()
  );
  const [banner, setBanner] = useState<{ type: "info" | "error"; message: string } | null>(null);
  const [pipelineRunning, setPipelineRunning] = useState(false);
  const isMountedRef = useRef(true);

  // AI Agent state
  const [agentPrompt, setAgentPrompt] = useState("");
  const [agentTarget, setAgentTarget] = useState("");
  const [agentPlan, setAgentPlan] = useState<AgentPlanResponse | null>(null);
  const [agentHistory, setAgentHistory] = useState<AgentHistoryEntry[]>([]);

  // Threat Hunting FTS5 search state
  const [huntQuery, setHuntQuery] = useState("");
  const [huntResults, setHuntResults] = useState<
    Array<{ record_type: string; ref_id: string; title: string; snippet: string }>
  >([]);

  // Reports state
  const [reportFormat, setReportFormat] = useState<"json" | "markdown" | "csv" | "stix">("json");
  const [reportContent, setReportContent] = useState("");

  // Authorization modal
  const [authTool, setAuthTool] = useState<ToolAdapterInfo | null>(null);
  const [manualToken, setManualToken] = useState("");

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add("dark");
    else root.classList.remove("dark");
  }, [darkMode]);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadDashboard = useCallback(async () => {
    if (!isMountedRef.current) return;
    setLoading(true);
    setConnectionPhase((prev) => (prev === "healthy" ? "healthy" : "connecting"));
    try {
      const dash = await apiClient.getDashboard();
      if (!isMountedRef.current) return;
      setData(dash);
      setBackendDiagnostics(apiClient.getStatus());
      setConnectionPhase("healthy");
      setBanner((prev) => (prev?.type === "error" ? null : prev));
      const hist = await apiClient.getAgentHistory().catch(() => ({ results: [] }));
      if (isMountedRef.current) {
        setAgentHistory(hist.results || []);
      }
    } catch (err) {
      if (!isMountedRef.current) return;
      const latestStatus =
        err instanceof BackendConnectionError || err instanceof HttpApiError
          ? err.diagnostics
          : apiClient.getStatus();
      setBackendDiagnostics(latestStatus);

      if (err instanceof AuthenticationError) {
        setConnectionPhase("auth-failure");
      } else if (err instanceof HttpApiError) {
        setConnectionPhase("api-error");
      } else {
        setConnectionPhase("unavailable");
      }

      setBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to connect to local backend",
      });
    } finally {
      if (isMountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  const handleRestartBackend = async () => {
    setRestartingBackend(true);
    setConnectionPhase("starting");
    setBanner(null);
    try {
      await apiClient.restartBackend();
      if (!isMountedRef.current) return;
      await loadDashboard();
      if (isMountedRef.current) {
        setBanner({ type: "info", message: "Local backend restarted and passed health checks." });
      }
    } catch (err) {
      if (!isMountedRef.current) return;
      if (err instanceof BackendConnectionError || err instanceof HttpApiError) {
        setBackendDiagnostics(err.diagnostics);
      } else {
        setBackendDiagnostics(apiClient.getStatus());
      }
      setConnectionPhase(err instanceof AuthenticationError ? "auth-failure" : "unavailable");
      setBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to restart local backend",
      });
    } finally {
      if (isMountedRef.current) {
        setRestartingBackend(false);
      }
    }
  };

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const handleRunPipeline = async (mode: "test" | "live" = "test") => {
    setPipelineRunning(true);
    setBanner(null);
    try {
      const res = await apiClient.runPipeline({ mode, use_mock_ai: true, enable_enrichment: true });
      setBanner({
        type: "info",
        message: `Pipeline completed (${mode} mode): ${res.findings_count} findings processed.`,
      });
      await loadDashboard();
    } catch (err) {
      setBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Pipeline execution failed",
      });
    } finally {
      setPipelineRunning(false);
    }
  };

  const handleAuthorizeToolRun = async (toolId: string, target: string) => {
    const res = await apiClient.runTool(toolId, { target, authorized: true });
    setBanner({ type: "info", message: `Job ${res.job_id} (${toolId}) finished.` });
    await loadDashboard();
  };

  const handleAgentPlan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!agentPrompt.trim()) return;
    setBanner(null);
    try {
      const plan = await apiClient.planAgentTask(agentPrompt, agentTarget);
      setAgentPlan(plan);
      await loadDashboard();
    } catch (err) {
      setBanner({ type: "error", message: err instanceof Error ? err.message : "Planning failed" });
    }
  };

  const handleHuntSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiClient.searchIntel(huntQuery);
      setHuntResults(res.results || []);
    } catch (err) {
      setBanner({ type: "error", message: err instanceof Error ? err.message : "Search failed" });
    }
  };

  const handleGenerateReport = async (fmt: "json" | "markdown" | "csv" | "stix") => {
    setReportFormat(fmt);
    try {
      const res = await apiClient.getReport(fmt);
      setReportContent(res.content);
    } catch (err) {
      setBanner({ type: "error", message: err instanceof Error ? err.message : "Report generation failed" });
    }
  };

  const handleDownloadReport = () => {
    if (!reportContent) return;
    const ext = reportFormat === "markdown" ? "md" : reportFormat;
    const blob = new Blob([reportContent], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cti-report.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleBackupDb = async () => {
    try {
      const res = await apiClient.backupDatabase();
      setBanner({ type: "info", message: `Local backup created: ${res.backup_path}` });
      await loadDashboard();
    } catch (err) {
      setBanner({ type: "error", message: err instanceof Error ? err.message : "Backup failed" });
    }
  };

  const vulnColumns = useMemo<LegacyColumnDef<VulnerabilityRow, unknown>[]>(
    () => [
      {
        accessorKey: "cve_id",
        header: "CVE ID",
        cell: (ctx) => (
          <span className="font-mono font-medium text-slate-900 dark:text-white">
            {String(ctx.getValue() || "N/A")}
          </span>
        ),
      },
      {
        accessorKey: "nist_severity",
        header: "Severity",
        cell: (ctx) => {
          const val = String(ctx.getValue() || "unknown").toLowerCase();
          return <span className={SEVERITY_TEXT[val] || "text-slate-500"}>{val.toUpperCase()}</span>;
        },
      },
      {
        accessorKey: "cvss_base_score",
        header: "CVSS",
        cell: (ctx) => <span className="font-mono tabular-nums">{Number(ctx.getValue() || 0).toFixed(1)}</span>,
      },
      {
        accessorKey: "description",
        header: "Summary",
        cell: (ctx) => (
          <p className="text-xs text-slate-600 dark:text-slate-300 max-w-xl line-clamp-2">
            {String(ctx.getValue() || "")}
          </p>
        ),
      },
      {
        accessorKey: "discovered_at",
        header: "Discovered",
        cell: (ctx) => (
          <span className="font-mono text-xs text-slate-500">
            {String(ctx.getValue() || "").slice(0, 19).replace("T", " ")}
          </span>
        ),
      },
    ],
    []
  );

  const iocColumns = useMemo<LegacyColumnDef<IOCRow, unknown>[]>(
    () => [
      {
        accessorKey: "ioc_type",
        header: "Type",
        cell: (ctx) => <span className="font-mono text-xs uppercase">{String(ctx.getValue())}</span>,
      },
      {
        accessorKey: "value",
        header: "Indicator",
        cell: (ctx) => <span className="font-mono text-xs break-all">{String(ctx.getValue())}</span>,
      },
      {
        accessorKey: "confidence_score",
        header: "Confidence",
        cell: (ctx) => (
          <span className="font-mono tabular-nums text-xs">
            {(Number(ctx.getValue() || 0) * 100).toFixed(0)}%
          </span>
        ),
      },
      {
        accessorKey: "extracted_at",
        header: "Extracted",
        cell: (ctx) => (
          <span className="font-mono text-xs text-slate-500">
            {String(ctx.getValue() || "").slice(0, 19).replace("T", " ")}
          </span>
        ),
      },
    ],
    []
  );

  const currentNav = NAV_ITEMS.find((n) => n.id === section) || NAV_ITEMS[0];
  const tools = data?.tools || [];

  const renderToolAdapterGrid = (filterDomains?: string[]) => {
    const filtered = filterDomains
      ? tools.filter((t) => filterDomains.includes(t.domain))
      : tools;

    if (filtered.length === 0) {
      return (
        <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-sm text-slate-500">
          No tool adapters registered for this discipline yet.
        </div>
      );
    }

    return (
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {filtered.map((tool) => (
          <div
            key={tool.id}
            className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col justify-between gap-4"
          >
            <div>
              <div className="flex items-start justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {tool.name}
                </h3>
                <span
                  className={`text-xs font-medium whitespace-nowrap ${
                    tool.available
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600 dark:text-amber-400"
                  }`}
                >
                  {tool.available ? "Ready" : "Not Installed"}
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                {tool.host_os} · {tool.execution_mode} · {tool.version || "uninstalled"}
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-300 mt-2.5 leading-relaxed">
                {tool.reason || tool.install_hint}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-2">
                Permissions: {tool.required_permissions}
              </p>
            </div>
            <div className="flex items-center justify-between gap-3 pt-3 border-t border-slate-200 dark:border-slate-800">
              <span className="text-xs text-slate-500">
                {tool.requires_authorization ? "Authorization required" : "Read-only / passive"}
              </span>
              <button
                type="button"
                onClick={() => setAuthTool(tool)}
                className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                Configure & Run
              </button>
            </div>
          </div>
        ))}
      </div>
    );
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Mobile Sidebar Backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Left Navigation Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col transition-transform duration-150 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <span className="text-sm font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
            Security Agent Polytechnic
          </span>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden p-1 text-slate-500"
            aria-label="Close sidebar"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {["Core", "Ecosystem", "Operations", "Automation", "System"].map((group) => (
            <div key={group}>
              <p className="px-3 mb-1.5 text-xs font-semibold text-slate-400 dark:text-slate-500">
                {group}
              </p>
              <div className="space-y-0.5">
                {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                  const Icon = item.icon;
                  const active = section === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setSection(item.id);
                        setSidebarOpen(false);
                      }}
                      className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                        active
                          ? "bg-emerald-600/10 text-emerald-700 dark:text-emerald-400"
                          : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100"
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>Runtime</span>
            <span className="font-mono text-slate-700 dark:text-slate-200">
              {data?.runtime.mode || backendDiagnostics.mode}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Host OS</span>
            <span className="font-mono text-slate-700 dark:text-slate-200">
              {data?.runtime.os || backendDiagnostics.os}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Status</span>
            <span
              className={`font-mono ${
                connectionPhase === "healthy"
                  ? "text-emerald-600 dark:text-emerald-400"
                  : connectionPhase === "starting" || connectionPhase === "connecting"
                    ? "text-sky-600 dark:text-sky-400"
                    : "text-red-600 dark:text-red-400"
              }`}
            >
              {connectionPhase}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb left, 1-2 actions right */}
        <header className="h-14 px-6 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-slate-200 dark:border-slate-700"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
              {currentNav.group} / {currentNav.label}
            </span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              aria-label="Toggle color theme"
              className="p-2 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <button
              type="button"
              onClick={() => void handleRunPipeline("test")}
              disabled={pipelineRunning}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" />
              {pipelineRunning ? "Running CTI..." : "Run CTI Pipeline"}
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto space-y-6">
          <ErrorBoundary onReset={() => void loadDashboard()}>
          {banner && (
            <div
              className={`p-3.5 rounded-lg border text-xs space-y-2 ${
                banner.type === "error"
                  ? "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300"
                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
              }`}
            >
              <div className="flex items-center justify-between gap-4">
                <span>{banner.message}</span>
                <div className="flex items-center gap-3 shrink-0">
                  {banner.type === "error" && (
                    <>
                      <button
                        type="button"
                        onClick={() => void loadDashboard()}
                        className="text-xs underline"
                      >
                        Retry
                      </button>
                      {backendDiagnostics.mode === "tauri-python" && (
                        <button
                          type="button"
                          onClick={() => void handleRestartBackend()}
                          disabled={restartingBackend}
                          className="text-xs underline disabled:opacity-50"
                        >
                          {restartingBackend ? "Restarting..." : "Restart Sidecar"}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setSection("diagnostics")}
                        className="text-xs underline"
                      >
                        Diagnostics
                      </button>
                    </>
                  )}
                  <button type="button" onClick={() => setBanner(null)} className="text-xs underline">
                    Dismiss
                  </button>
                </div>
              </div>
              {banner.type === "error" && backendDiagnostics.recentLogs.length > 0 && (
                <pre className="p-2 rounded bg-slate-950/60 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-36 whitespace-pre-wrap">
                  {backendDiagnostics.recentLogs.slice(-12).join("\n")}
                </pre>
              )}
            </div>
          )}

          {loading && !data && section !== "diagnostics" ? (
            <div className="space-y-4">
              <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-between gap-4">
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {connectionPhase === "starting"
                      ? "Application Starting — Launching Local Security Engine"
                      : "Connecting to Local Backend & Verifying Health"}
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Initializing SQLite database and waiting for loopback /health response...
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSection("diagnostics")}
                  className="px-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  Open Diagnostics
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                {[1, 2, 3, 4].map((n) => (
                  <div
                    key={n}
                    className="h-24 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse"
                  />
                ))}
              </div>
            </div>
          ) : null}

          {!loading && !data && section !== "diagnostics" ? (
            <div className="p-6 rounded-lg border border-red-500/40 bg-white dark:bg-slate-900 space-y-4">
              <div className="flex items-start gap-3">
                <AlertTriangle className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    {connectionPhase === "auth-failure"
                      ? "Backend Authentication Failure"
                      : connectionPhase === "api-error"
                        ? "Backend API Error"
                        : "Local Security Backend Unavailable"}
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-slate-300">
                    {backendDiagnostics.lastError ||
                      "Could not complete health verification with the local backend."}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs p-3.5 rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                <div>
                  <span className="text-slate-500 block">Runtime Mode</span>
                  <span className="font-mono">{backendDiagnostics.mode}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Backend Endpoint</span>
                  <span className="font-mono break-all">
                    {backendDiagnostics.backendUrl || "not assigned"}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Data Directory</span>
                  <span className="font-mono break-all">
                    {backendDiagnostics.dataDir || "default"}
                  </span>
                </div>
              </div>

              {connectionPhase === "auth-failure" && (
                <div className="flex items-center gap-2 max-w-md">
                  <input
                    type="password"
                    value={manualToken}
                    onChange={(e) => setManualToken(e.target.value)}
                    placeholder="Enter API_TOKEN for local server"
                    className="flex-1 px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      apiClient.setManualToken(manualToken);
                      void loadDashboard();
                    }}
                    className="px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Apply Token
                  </button>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void loadDashboard()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Retry Connection
                </button>
                {backendDiagnostics.mode === "tauri-python" && (
                  <button
                    type="button"
                    onClick={() => void handleRestartBackend()}
                    disabled={restartingBackend}
                    className="px-4 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                  >
                    {restartingBackend ? "Restarting Sidecar..." : "Restart Sidecar"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setSection("diagnostics")}
                  className="px-4 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  View Full Diagnostics
                </button>
              </div>
            </div>
          ) : null}

          {section === "diagnostics" && (
            <DiagnosticsSection
              phase={connectionPhase}
              status={backendDiagnostics}
              sanitizedReport={apiClient.getSanitizedDiagnostics(connectionPhase)}
              retrying={loading}
              restarting={restartingBackend}
              onRetry={loadDashboard}
              onRestartSidecar={handleRestartBackend}
            />
          )}

          {/* SECTION 1: OVERVIEW DASHBOARD */}
          {section === "overview" && data && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Tracked CVEs</p>
                  <p className="text-2xl font-bold font-mono tabular-nums mt-1">
                    {data.stats.total_vulnerabilities}
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    Storage · {data.stats.storage_mode}
                  </p>
                </div>
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Extracted IOCs</p>
                  <p className="text-2xl font-bold font-mono tabular-nums mt-1">
                    {data.stats.total_iocs}
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    Processed articles · {data.stats.total_processed}
                  </p>
                </div>
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Campaign Clusters</p>
                  <p className="text-2xl font-bold font-mono tabular-nums mt-1">
                    {data.stats.total_campaigns}
                  </p>
                  <p className="text-xs text-slate-500 mt-1">Correlation engine active</p>
                </div>
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <p className="text-xs text-slate-500 dark:text-slate-400">Local Tool Adapters</p>
                  <p className="text-2xl font-bold font-mono tabular-nums mt-1">
                    {tools.filter((t) => t.available).length} / {tools.length}
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    Backend · {data.runtime.backend_healthy ? "Healthy" : "Degraded"}
                  </p>
                </div>
              </div>

              <ThreatCharts vulnerabilities={data.vulnerabilities} iocs={data.iocs} />

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <h3 className="text-sm font-semibold mb-3">Campaign Correlations</h3>
                  {data.campaigns.length === 0 ? (
                    <p className="text-xs text-slate-500">No correlation clusters persisted yet.</p>
                  ) : (
                    <div className="space-y-3">
                      {data.campaigns.map((c) => (
                        <div
                          key={c.campaign_id}
                          className="pb-3 border-b border-slate-200 dark:border-slate-800 last:border-0 last:pb-0"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-mono font-medium">{c.campaign_id}</span>
                            <span className="text-xs font-mono tabular-nums text-amber-600 dark:text-amber-400">
                              Risk {c.risk_score}/100
                            </span>
                          </div>
                          <p className="text-xs text-slate-600 dark:text-slate-300 mt-1">
                            {c.explanation}
                          </p>
                          <p className="text-xs text-slate-500 mt-1">
                            Findings: {c.finding_titles.join(" · ")}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <h3 className="text-sm font-semibold mb-3">Recent Background Jobs</h3>
                  {data.jobs.length === 0 ? (
                    <p className="text-xs text-slate-500">
                      No external tool jobs executed in this session.
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {data.jobs.slice(0, 6).map((job) => (
                        <div
                          key={job.id}
                          className="flex items-center justify-between gap-3 text-xs pb-2 border-b border-slate-200 dark:border-slate-800 last:border-0"
                        >
                          <div>
                            <span className="font-mono font-medium">{job.adapter_id}</span>
                            <span className="text-slate-500"> · {job.target}</span>
                          </div>
                          <span className="font-mono">{job.status}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* SECTION 2: THREAT INTELLIGENCE */}
          {section === "threat-intel" && data && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-lg font-semibold">Cyber Threat Intelligence</h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Extracted Indicators of Compromise, threat feed ingestion, and campaign links
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleRunPipeline("test")}
                    className="px-3.5 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                  >
                    Ingest Mock Feed
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRunPipeline("live")}
                    className="px-3.5 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 whitespace-nowrap shrink-0"
                  >
                    Fetch Live RSS & KEV
                  </button>
                </div>
              </div>
              <DataTable
                data={data.iocs}
                columns={iocColumns}
                searchPlaceholder="Search IPv4, domains, hashes, URLs, or CVEs..."
                emptyTitle="No IOCs extracted yet"
                onEmptyAction={() => void handleRunPipeline("test")}
                emptyActionLabel="Run CTI Pipeline"
              />
            </div>
          )}

          {/* SECTION 3: VULNERABILITY MANAGEMENT */}
          {section === "vulnerabilities" && data && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold">Vulnerability & CVE Intelligence</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  CVSS v3.1 scoring, CISA KEV correlation, and remediation tracking
                </p>
              </div>
              <DataTable
                data={data.vulnerabilities}
                columns={vulnColumns}
                searchPlaceholder="Filter CVEs by ID, severity, or description..."
                emptyTitle="No CVEs stored"
                onEmptyAction={() => void handleRunPipeline("test")}
                emptyActionLabel="Populate CVE Intelligence"
              />
            </div>
          )}

          {/* SECTION 4: UNIVERSAL SECURITY TOOLS */}
          {section === "security-tools" && (
            <div className="space-y-6">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h2 className="text-lg font-semibold">Universal Security Tool Adapters</h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    OS-aware detection across native CLI binaries, Docker stacks, WSL2, and remote REST/RPC services
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void loadDashboard()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Rescan Host Tools
                </button>
              </div>
              {renderToolAdapterGrid()}
            </div>
          )}

          {/* SECTION 5: GITHUB TOOL STORE */}
          {section === "github-store" && data && (
            <GitHubStoreSection
              installedTools={data.installed_store_tools}
              onRefreshDashboard={loadDashboard}
              onBanner={setBanner}
            />
          )}

          {/* DISCIPLINE WORKSPACES */}
          {section === "network-security" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Network Security & Monitoring</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Nmap active discovery, Suricata EVE alerts, and Zeek connection logs
              </p>
              {renderToolAdapterGrid(["network_security"])}
            </div>
          )}

          {section === "penetration-testing" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Authorized Penetration Testing & Web App Security</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                OWASP ZAP and Metasploit Framework adapters — strict target authorization required before execution
              </p>
              {renderToolAdapterGrid(["penetration_testing", "web_security"])}
            </div>
          )}

          {section === "osint" && data && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">OSINT & Threat Intelligence Sharing</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                MISP threat sharing adapter and GitHub repository intelligence ({data.stats.total_iocs} local IOCs indexed)
              </p>
              {renderToolAdapterGrid(["threat_intelligence"])}
            </div>
          )}

          {section === "forensics" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Digital Forensics</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Local artifact triage and YARA signature scanning via non-destructive adapters
              </p>
              {renderToolAdapterGrid(["malware_analysis"])}
            </div>
          )}

          {section === "malware-analysis" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Malware Analysis</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                YARA static pattern matching and Cortex observable analysis
              </p>
              {renderToolAdapterGrid(["malware_analysis"])}
            </div>
          )}

          {section === "threat-hunting" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Threat Hunting (Local FTS5 Index)</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Full-text search across local CVEs, IOCs, and unified security findings
              </p>
              <form onSubmit={handleHuntSearch} className="flex items-center gap-3">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={huntQuery}
                    onChange={(e) => setHuntQuery(e.target.value)}
                    placeholder="Hunt for CVE-2026-1122, ransomware, kernel, or IP..."
                    className="w-full pl-9 pr-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                </div>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 whitespace-nowrap shrink-0"
                >
                  Search Intel
                </button>
              </form>
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 divide-y divide-slate-200 dark:divide-slate-800">
                {huntResults.length === 0 ? (
                  <p className="p-6 text-xs text-slate-500">
                    Enter a keyword or indicator above to query the local threat database.
                  </p>
                ) : (
                  huntResults.map((r, idx) => (
                    <div key={`${r.ref_id}-${idx}`} className="p-4">
                      <p className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
                        {r.record_type.toUpperCase()} · {r.ref_id}
                      </p>
                      <p className="text-sm font-medium mt-0.5">{r.title}</p>
                      <p className="text-xs text-slate-500 mt-1">{r.snippet}</p>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {section === "incident-response" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold">Incident Response & Monitoring</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Wazuh SIEM/XDR and TheHive case management adapters
              </p>
              {renderToolAdapterGrid(["incident_response", "security_monitoring"])}
            </div>
          )}

          {/* SECTION 13: AI SECURITY AGENT */}
          {section === "ai-agent" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold">AI Security Agent Orchestrator</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Plans security tasks, selects installed adapters, and enforces explicit user authorization before active operations
                </p>
              </div>

              <form
                onSubmit={handleAgentPlan}
                className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4"
              >
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="md:col-span-2">
                    <label className="block text-xs font-medium mb-1">Security Task Request</label>
                    <input
                      type="text"
                      value={agentPrompt}
                      onChange={(e) => setAgentPrompt(e.target.value)}
                      placeholder="e.g., Assess web vulnerabilities and open ports on authorized staging host"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1">Target Scope (Optional)</label>
                    <input
                      type="text"
                      value={agentTarget}
                      onChange={(e) => setAgentTarget(e.target.value)}
                      placeholder="e.g., staging.local"
                      className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                    />
                  </div>
                </div>
                <div className="flex justify-end">
                  <button
                    type="submit"
                    className="px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 whitespace-nowrap shrink-0"
                  >
                    Generate Execution Plan
                  </button>
                </div>
              </form>

              {agentPlan && (
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
                  <div className="flex items-center justify-between gap-3">
                    <h3 className="text-sm font-semibold">Proposed Plan · {agentPlan.plan_id}</h3>
                    <span className="text-xs font-medium text-amber-600 dark:text-amber-400">
                      {agentPlan.requires_authorization
                        ? "Explicit Authorization Required"
                        : "Passive Checks Only"}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300">{agentPlan.summary}</p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {agentPlan.recommended_tools.map((t) => (
                      <div
                        key={t.id}
                        className="p-3 rounded-md border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3"
                      >
                        <div>
                          <p className="text-xs font-semibold">{t.name}</p>
                          <p className="text-xs text-slate-500">
                            {t.available ? "Ready" : "Not Installed"} · {t.execution_mode}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => setAuthTool(t)}
                          className="px-3 py-1.5 text-xs rounded-md bg-emerald-600 text-white hover:bg-emerald-500 whitespace-nowrap shrink-0"
                        >
                          Authorize & Run
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                <h3 className="text-sm font-semibold mb-3">Planning & Analysis History</h3>
                {agentHistory.length === 0 ? (
                  <p className="text-xs text-slate-500">No agent tasks recorded yet.</p>
                ) : (
                  <div className="space-y-3">
                    {agentHistory.map((item) => (
                      <div
                        key={item.id}
                        className="pb-3 border-b border-slate-200 dark:border-slate-800 last:border-0 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium">{item.prompt}</span>
                          <span className="font-mono text-slate-500">{item.status}</span>
                        </div>
                        <p className="text-slate-500 mt-1">{item.response_summary}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* SECTION 14: REPORTS */}
          {section === "reports" && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-lg font-semibold">Security Reports & Exports</h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Generate and export CTI intelligence in JSON, Markdown, CSV, or STIX-like format
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {(["json", "markdown", "csv", "stix"] as const).map((fmt) => (
                    <button
                      key={fmt}
                      type="button"
                      onClick={() => void handleGenerateReport(fmt)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap shrink-0 ${
                        reportFormat === fmt && reportContent
                          ? "bg-emerald-600 text-white border-emerald-600"
                          : "border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                      }`}
                    >
                      {fmt.toUpperCase()}
                    </button>
                  ))}
                  {reportContent && (
                    <button
                      type="button"
                      onClick={handleDownloadReport}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 whitespace-nowrap shrink-0"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Export
                    </button>
                  )}
                </div>
              </div>

              <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                {reportContent ? (
                  <pre className="text-xs font-mono overflow-x-auto max-h-[520px] whitespace-pre-wrap text-slate-700 dark:text-slate-200">
                    {reportContent}
                  </pre>
                ) : (
                  <div className="py-12 text-center">
                    <p className="text-sm font-medium">Select a format above to generate a live report</p>
                    <button
                      type="button"
                      onClick={() => void handleGenerateReport("json")}
                      className="mt-3 px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500"
                    >
                      Preview JSON Report
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* SECTION 15: SETTINGS & LOCAL DATA */}
          {section === "settings" && data && (
            <div className="space-y-6">
              <div>
                <h2 className="text-lg font-semibold">Local System Settings & Diagnostics</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Local database backup, session authentication token, and audit log viewer
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
                  <div className="flex items-center gap-2">
                    <Database className="w-4 h-4 text-emerald-600" />
                    <h3 className="text-sm font-semibold">Local Database & Backup</h3>
                  </div>
                  <div className="text-xs space-y-1.5 text-slate-600 dark:text-slate-300">
                    <p>Storage Mode: <span className="font-mono">{data.stats.storage_mode}</span></p>
                    <p>Host OS: <span className="font-mono">{data.runtime.os}</span></p>
                    <p>
                      Data Directory:{" "}
                      <span className="font-mono">{data.runtime.data_dir || "local-workspace/data"}</span>
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleBackupDb()}
                    className="px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 whitespace-nowrap"
                  >
                    Create Atomic Backup
                  </button>
                </div>

                <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-emerald-600" />
                    <h3 className="text-sm font-semibold">Local API Token</h3>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    In Tauri desktop mode, an ephemeral token is injected automatically. In standalone API mode, supply your API_TOKEN here.
                  </p>
                  <div className="flex items-center gap-2">
                    <input
                      type="password"
                      value={manualToken}
                      onChange={(e) => setManualToken(e.target.value)}
                      placeholder="Optional API_TOKEN"
                      className="flex-1 px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        apiClient.setManualToken(manualToken);
                        void loadDashboard();
                      }}
                      className="inline-flex items-center gap-1 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Apply
                    </button>
                  </div>
                </div>
              </div>

              <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                <h3 className="text-sm font-semibold mb-3">Local Audit Logs</h3>
                {(data.audit_logs || []).length === 0 ? (
                  <p className="text-xs text-slate-500">No sensitive operations logged yet.</p>
                ) : (
                  <div className="space-y-2 text-xs font-mono">
                    {(data.audit_logs || []).map((log) => (
                      <div
                        key={log.id}
                        className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800 last:border-0"
                      >
                        <span>
                          {log.action} · {log.resource} {log.details ? `(${log.details})` : ""}
                        </span>
                        <span className="text-slate-500">{log.created_at.slice(0, 19)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
          </ErrorBoundary>
        </main>
      </div>

      <AuthorizationModal
        tool={authTool}
        defaultTarget={agentTarget}
        onClose={() => setAuthTool(null)}
        onConfirm={handleAuthorizeToolRun}
      />
    </div>
  );
}

export default App;
