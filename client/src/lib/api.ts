import type {
  AgentHistoryEntry,
  AgentPlanResponse,
  ConnectionPhase,
  DashboardData,
  GitHubRepoInspection,
  GitHubRepoItem,
  InstalledToolRecord,
  ToolLaunchOutput,
} from "../types";

export const APP_VERSION = "1.1.0";
export const FRONTEND_VERSION = "1.1.0";

export interface TauriBackendConnection {
  url: string;
  port: number;
  token: string;
  data_dir: string;
  data_dir_writable?: boolean;
  os: string;
  app_version?: string;
  healthy: boolean;
  starting: boolean;
  launch_mode: string;
  backend_version?: string | null;
  db_path?: string | null;
  db_available?: boolean;
  last_error?: string | null;
  last_exit_code?: number | null;
  recent_logs?: string[];
}

export interface HealthEndpointResponse {
  status: string;
  os: string;
  db_path?: string;
  db_available?: boolean;
  data_dir?: string;
  version?: string;
}

export interface BackendStatusInfo {
  mode: "tauri-python" | "web-preview";
  appVersion: string;
  frontendVersion: string;
  backendVersion: string | null;
  os: string;
  backendUrl: string;
  port: number | null;
  dataDir: string;
  dataDirWritable: boolean;
  dbPath: string | null;
  dbAvailable: boolean;
  healthy: boolean;
  starting: boolean;
  launchMode: string;
  lastExitCode: number | null;
  lastError: string | null;
  recentLogs: string[];
  healthCheckResult: HealthEndpointResponse | null;
}

export class BackendConnectionError extends Error {
  diagnostics: BackendStatusInfo;

  constructor(message: string, diagnostics: BackendStatusInfo) {
    super(message);
    this.name = "BackendConnectionError";
    this.diagnostics = diagnostics;
  }
}

export class BackendTimeoutError extends BackendConnectionError {
  constructor(message: string, diagnostics: BackendStatusInfo) {
    super(message, diagnostics);
    this.name = "BackendTimeoutError";
  }
}

export class AuthenticationError extends BackendConnectionError {
  constructor(message: string, diagnostics: BackendStatusInfo) {
    super(message, diagnostics);
    this.name = "AuthenticationError";
  }
}

export class HttpApiError extends Error {
  status: number;
  diagnostics: BackendStatusInfo;

  constructor(status: number, message: string, diagnostics: BackendStatusInfo) {
    super(message);
    this.name = "HttpApiError";
    this.status = status;
    this.diagnostics = diagnostics;
  }
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function validateTauriConnection(conn: TauriBackendConnection): void {
  if (!conn || typeof conn !== "object") {
    throw new Error("Tauri backend IPC returned an empty connection payload.");
  }
  const url = String(conn.url || "").trim();
  if (!url.startsWith("http://127.0.0.1:") && !url.startsWith("http://localhost:")) {
    throw new Error(`Refusing non-loopback or missing backend URL: ${url || "(empty)"}`);
  }
  if (!Number.isInteger(conn.port) || conn.port <= 0 || conn.port > 65535) {
    throw new Error(`Invalid local backend port returned by Tauri: ${String(conn.port)}`);
  }
  if (typeof conn.token !== "string" || conn.token.trim().length < 8) {
    throw new Error("Missing or invalid ephemeral backend authentication token.");
  }
  if (typeof conn.data_dir !== "string" || !conn.data_dir.trim()) {
    throw new Error("Missing application data directory from Tauri host.");
  }
}

export function normalizeDashboardData(
  raw: unknown,
  fallbackStatus: BackendStatusInfo
): DashboardData {
  const obj = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const rt = (obj.runtime && typeof obj.runtime === "object" ? obj.runtime : {}) as Record<string, unknown>;
  const st = (obj.stats && typeof obj.stats === "object" ? obj.stats : {}) as Record<string, unknown>;

  return {
    runtime: {
      mode: rt.mode === "tauri-python" ? "tauri-python" : fallbackStatus.mode,
      os: typeof rt.os === "string" && rt.os ? rt.os : fallbackStatus.os,
      backend_healthy: typeof rt.backend_healthy === "boolean" ? rt.backend_healthy : fallbackStatus.healthy,
      backend_version:
        typeof rt.backend_version === "string"
          ? rt.backend_version
          : fallbackStatus.backendVersion ?? undefined,
      db_path: typeof rt.db_path === "string" ? rt.db_path : fallbackStatus.dbPath ?? undefined,
      db_available:
        typeof rt.db_available === "boolean" ? rt.db_available : fallbackStatus.dbAvailable,
      data_dir: typeof rt.data_dir === "string" ? rt.data_dir : fallbackStatus.dataDir,
    },
    stats: {
      storage_mode: typeof st.storage_mode === "string" && st.storage_mode ? st.storage_mode : "sqlite-wal",
      total_processed: Number(st.total_processed ?? 0) || 0,
      total_vulnerabilities: Number(st.total_vulnerabilities ?? 0) || 0,
      total_iocs: Number(st.total_iocs ?? 0) || 0,
      total_campaigns: Number(st.total_campaigns ?? 0) || 0,
      latest_processed_at: typeof st.latest_processed_at === "string" ? st.latest_processed_at : "",
    },
    vulnerabilities: Array.isArray(obj.vulnerabilities) ? obj.vulnerabilities : [],
    iocs: Array.isArray(obj.iocs) ? obj.iocs : [],
    campaigns: Array.isArray(obj.campaigns) ? obj.campaigns : [],
    tools: Array.isArray(obj.tools) ? obj.tools : [],
    installed_store_tools: Array.isArray(obj.installed_store_tools) ? obj.installed_store_tools : [],
    jobs: Array.isArray(obj.jobs) ? obj.jobs : [],
    audit_logs: Array.isArray(obj.audit_logs) ? obj.audit_logs : [],
  };
}

class LocalApiClient {
  private baseUrl = "";
  private token = "";
  private initialized = false;
  private status: BackendStatusInfo = {
    mode: isTauriRuntime() ? "tauri-python" : "web-preview",
    appVersion: APP_VERSION,
    frontendVersion: FRONTEND_VERSION,
    backendVersion: null,
    os: "unknown",
    backendUrl: "",
    port: null,
    dataDir: "",
    dataDirWritable: true,
    dbPath: null,
    dbAvailable: false,
    healthy: !isTauriRuntime(),
    starting: isTauriRuntime(),
    launchMode: isTauriRuntime() ? "sidecar" : "web-preview",
    lastExitCode: null,
    lastError: null,
    recentLogs: [],
    healthCheckResult: null,
  };

  getStatus(): BackendStatusInfo {
    return this.status;
  }

  getSanitizedDiagnostics(phase: ConnectionPhase) {
    const s = this.status;
    return {
      app_version: s.appVersion,
      frontend_version: s.frontendVersion,
      backend_version: s.backendVersion || "unknown",
      runtime_mode: s.mode,
      operating_system: s.os,
      connection_phase: phase,
      backend_url: s.backendUrl || (s.mode === "web-preview" ? "same-origin (/api)" : "not-assigned"),
      backend_port: s.port,
      backend_healthy: s.healthy,
      backend_starting: s.starting,
      backend_process_mode: s.launchMode,
      backend_last_exit_code: s.lastExitCode,
      data_directory: s.dataDir || "not-set",
      data_directory_writable: s.dataDirWritable,
      database_path: s.dbPath || "unknown",
      database_available: s.dbAvailable,
      health_check_result: s.healthCheckResult,
      last_error: s.lastError,
      recent_logs: s.recentLogs,
    };
  }

  private applyTauriConnection(conn: TauriBackendConnection): BackendStatusInfo {
    validateTauriConnection(conn);
    this.baseUrl = conn.url.replace(/\/+$/, "");
    this.token = conn.token;
    this.status = {
      mode: "tauri-python",
      appVersion: conn.app_version || APP_VERSION,
      frontendVersion: FRONTEND_VERSION,
      backendVersion: conn.backend_version ?? this.status.backendVersion,
      os: conn.os || "unknown",
      backendUrl: this.baseUrl,
      port: conn.port,
      dataDir: conn.data_dir || "",
      dataDirWritable: conn.data_dir_writable ?? true,
      dbPath: conn.db_path ?? this.status.dbPath,
      dbAvailable: Boolean(conn.db_available ?? conn.healthy),
      healthy: Boolean(conn.healthy),
      starting: Boolean(conn.starting),
      launchMode: conn.launch_mode || "sidecar",
      lastExitCode: conn.last_exit_code ?? null,
      lastError: conn.last_error ?? null,
      recentLogs: Array.isArray(conn.recent_logs) ? conn.recent_logs.slice(-30) : [],
      healthCheckResult: this.status.healthCheckResult,
    };
    this.initialized = true;
    return this.status;
  }

  private async fetchWithTimeout(url: string, init: RequestInit, timeoutMs = 15000): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetch(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  async verifyHealth(): Promise<HealthEndpointResponse> {
    if (isTauriRuntime() && (!this.baseUrl || this.baseUrl === window.location.origin)) {
      throw new BackendConnectionError(
        "Desktop API client refuses to target the frontend origin when no local backend URL is bound.",
        this.status
      );
    }

    const url = `${this.baseUrl}/health`;
    let resp: Response;
    try {
      resp = await this.fetchWithTimeout(url, { method: "GET" }, 4000);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        this.status = {
          ...this.status,
          healthy: false,
          lastError: `Health check timed out against ${url}`,
        };
        throw new BackendTimeoutError(this.status.lastError!, this.status);
      }
      const msg = err instanceof Error ? err.message : "Health endpoint unreachable";
      this.status = {
        ...this.status,
        healthy: false,
        lastError: `Health check failed (${url}): ${msg}`,
      };
      throw new BackendConnectionError(this.status.lastError!, this.status);
    }

    let payload: HealthEndpointResponse = { status: resp.ok ? "ok" : "error", os: this.status.os };
    try {
      payload = (await resp.json()) as HealthEndpointResponse;
    } catch {
      // Keep default status
    }

    const healthy = resp.ok && payload.status === "ok";
    this.status = {
      ...this.status,
      healthy,
      backendVersion: payload.version ?? this.status.backendVersion,
      dbPath: payload.db_path ?? this.status.dbPath,
      dbAvailable: Boolean(payload.db_available ?? healthy),
      healthCheckResult: payload,
      lastError: healthy ? null : this.status.lastError || `Backend health status: ${payload.status}`,
    };

    if (!healthy) {
      throw new BackendConnectionError(
        this.status.lastError || "Backend health check reported an unhealthy database or service.",
        this.status
      );
    }
    return payload;
  }

  async waitForReady(maxWaitMs = 20000): Promise<BackendStatusInfo> {
    if (!isTauriRuntime()) {
      this.status = { ...this.status, mode: "web-preview" };
      this.initialized = true;
      await this.verifyHealth();
      return this.status;
    }

    let invoke: (<T>(cmd: string) => Promise<T>);
    try {
      const core = await import("@tauri-apps/api/core");
      invoke = core.invoke;
    } catch (err) {
      this.status = {
        ...this.status,
        mode: "tauri-python",
        healthy: false,
        starting: false,
        lastError: `Tauri IPC unavailable: ${err instanceof Error ? err.message : String(err)}`,
      };
      throw new BackendConnectionError(this.status.lastError!, this.status);
    }

    const deadline = Date.now() + maxWaitMs;
    let info: BackendStatusInfo;
    try {
      const rawConn = await invoke<TauriBackendConnection>("get_backend_connection");
      info = this.applyTauriConnection(rawConn);
    } catch (err) {
      this.status = {
        ...this.status,
        mode: "tauri-python",
        healthy: false,
        starting: false,
        lastError: err instanceof Error ? err.message : "Failed to query Tauri backend connection.",
      };
      throw new BackendConnectionError(this.status.lastError!, this.status);
    }

    while (!info.healthy && info.starting && Date.now() < deadline) {
      await sleep(300);
      const nextConn = await invoke<TauriBackendConnection>("get_backend_connection");
      info = this.applyTauriConnection(nextConn);
    }

    if (!info.healthy) {
      const detail =
        info.lastError ||
        (info.starting
          ? "Local Python sidecar is taking longer than expected to start."
          : "Local Python sidecar exited or failed to start.");
      this.status = { ...info, lastError: detail };
      throw new BackendConnectionError(detail, this.status);
    }

    await this.verifyHealth();
    return this.status;
  }

  async init(): Promise<BackendStatusInfo> {
    if (this.initialized && this.status.healthy) {
      return this.status;
    }
    return this.waitForReady();
  }

  async restartBackend(): Promise<BackendStatusInfo> {
    if (!isTauriRuntime()) {
      await this.verifyHealth();
      return this.status;
    }
    const { invoke } = await import("@tauri-apps/api/core");
    const conn = await invoke<TauriBackendConnection>("restart_backend");
    const info = this.applyTauriConnection(conn);
    if (!info.healthy) {
      const detail = info.lastError || "Local backend restarted but failed health verification.";
      this.status = { ...info, lastError: detail };
      throw new BackendConnectionError(detail, this.status);
    }
    await this.verifyHealth();
    return this.status;
  }

  setManualToken(token: string) {
    this.token = token.trim();
  }

  private async request<T>(path: string, options: RequestInit = {}): Promise<T> {
    await this.init();

    if (isTauriRuntime()) {
      if (!this.baseUrl || this.baseUrl === window.location.origin) {
        throw new BackendConnectionError(
          "Desktop backend URL is unconfigured; refusing to query frontend origin.",
          this.status
        );
      }
    }

    const headers = new Headers(options.headers || {});
    if (!headers.has("Content-Type") && options.body) {
      headers.set("Content-Type", "application/json");
    }
    if (this.token) {
      headers.set("x-local-token", this.token);
      headers.set("x-api-token", this.token);
    }

    const targetUrl = `${this.baseUrl}${path}`;
    let resp: Response;
    try {
      resp = await this.fetchWithTimeout(targetUrl, { ...options, headers }, 15000);
    } catch (err) {
      let sidecarFailureDetail: string | null = null;
      if (isTauriRuntime()) {
        try {
          const { invoke } = await import("@tauri-apps/api/core");
          const latest = await invoke<TauriBackendConnection>("get_backend_connection");
          this.applyTauriConnection(latest);
          sidecarFailureDetail = latest.last_error ?? null;
        } catch {
          // Keep default network error detail
        }
      }

      if (err instanceof DOMException && err.name === "AbortError") {
        const msg = `Request timed out calling ${path}`;
        this.status = { ...this.status, healthy: false, lastError: msg };
        throw new BackendTimeoutError(msg, this.status);
      }

      const netMsg = err instanceof Error ? err.message : "Network connection failed";
      const detail =
        sidecarFailureDetail ||
        `Unable to reach local backend at ${this.baseUrl || "same-origin"} (${netMsg})`;
      this.status = { ...this.status, healthy: false, lastError: detail };
      throw new BackendConnectionError(detail, this.status);
    }

    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const errBody = await resp.json();
        detail = typeof errBody.detail === "string" ? errBody.detail : errBody.error || detail;
      } catch {
        // Keep status message
      }

      if (resp.status === 401) {
        const msg = `Authentication failed: ${detail}. Verify local API token.`;
        this.status = { ...this.status, lastError: msg };
        throw new AuthenticationError(msg, this.status);
      }

      this.status = { ...this.status, lastError: detail };
      throw new HttpApiError(resp.status, detail, this.status);
    }

    this.status = { ...this.status, healthy: true, lastError: null };
    return (await resp.json()) as T;
  }

  async getDashboard(): Promise<DashboardData> {
    const raw = await this.request<unknown>("/api/dashboard");
    const normalized = normalizeDashboardData(raw, this.status);
    this.status = {
      ...this.status,
      healthy: normalized.runtime.backend_healthy,
      backendVersion: normalized.runtime.backend_version ?? this.status.backendVersion,
      dbPath: normalized.runtime.db_path ?? this.status.dbPath,
      dbAvailable: Boolean(normalized.runtime.db_available ?? normalized.runtime.backend_healthy),
      dataDir: normalized.runtime.data_dir || this.status.dataDir,
      lastError: null,
    };
    return normalized;
  }

  runPipeline(params: { mode?: "test" | "live"; use_mock_ai?: boolean; enable_enrichment?: boolean; reset?: boolean }) {
    return this.request<{ status: string; findings_count: number }>("/api/pipeline/run", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  runTool(toolId: string, payload: { target: string; authorized: boolean; options?: Record<string, unknown> }) {
    return this.request<{ job_id: string; status: string; result: unknown }>(`/api/tools/${encodeURIComponent(toolId)}/run`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  searchStore(query: string, category = "all") {
    return this.request<{
      total_count: number;
      rate_limit?: { remaining: number | null; limit: number; reset_at?: string | null };
      items: GitHubRepoItem[];
    }>(`/api/store/search?q=${encodeURIComponent(query)}&category=${encodeURIComponent(category)}&limit=12`);
  }

  inspectStoreRepo(urlOrSlug: string) {
    return this.request<GitHubRepoInspection>("/api/store/inspect", {
      method: "POST",
      body: JSON.stringify({ url_or_slug: urlOrSlug }),
    });
  }

  installStoreTool(payload: {
    url?: string;
    full_name?: string;
    confirmed: boolean;
    clone_readonly?: boolean;
    install_deps?: boolean;
  }) {
    return this.request<InstalledToolRecord>("/api/store/install", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  launchStoreTool(toolId: string, args: string[] = ["--help"]) {
    return this.request<ToolLaunchOutput>(`/api/store/${encodeURIComponent(toolId)}/launch`, {
      method: "POST",
      body: JSON.stringify({ args }),
    });
  }

  updateStoreTool(toolId: string) {
    return this.request<InstalledToolRecord>(`/api/store/${encodeURIComponent(toolId)}/update`, {
      method: "POST",
    });
  }

  removeStoreTool(toolId: string) {
    return this.request<{ removed: boolean }>(`/api/store/${encodeURIComponent(toolId)}`, {
      method: "DELETE",
    });
  }

  planAgentTask(prompt: string, target: string) {
    return this.request<AgentPlanResponse>("/api/agent/plan", {
      method: "POST",
      body: JSON.stringify({ prompt, target }),
    });
  }

  getAgentHistory() {
    return this.request<{ results: AgentHistoryEntry[] }>("/api/agent/history");
  }

  searchIntel(query: string) {
    return this.request<{ results: Array<{ record_type: string; ref_id: string; title: string; snippet: string }> }>(
      `/api/search?q=${encodeURIComponent(query)}`
    );
  }

  getReport(format: "json" | "markdown" | "csv" | "stix") {
    return this.request<{ format: string; content: string }>(`/api/reports?format=${encodeURIComponent(format)}`);
  }

  backupDatabase() {
    return this.request<{ backup_path: string }>("/api/system/backup", { method: "POST" });
  }
}

export const apiClient = new LocalApiClient();
