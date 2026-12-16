import type {
  AgentHistoryEntry,
  AgentPlanResponse,
  DashboardData,
  GitHubRepoInspection,
  GitHubRepoItem,
  InstalledToolRecord,
  ToolLaunchOutput,
} from "../types";

interface TauriBackendConnection {
  url: string;
  port: number;
  token: string;
  data_dir: string;
  os: string;
  healthy: boolean;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

class LocalApiClient {
  private baseUrl = "";
  private token = "";
  private mode: "tauri-python" | "web-preview" = "web-preview";
  private dataDir = "";
  private hostOs = "linux";
  private initialized = false;

  async init(): Promise<{ mode: "tauri-python" | "web-preview"; os: string; dataDir: string }> {
    if (this.initialized) {
      return { mode: this.mode, os: this.hostOs, dataDir: this.dataDir };
    }
    if (typeof window !== "undefined" && window.__TAURI_INTERNALS__) {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        const conn = await invoke<TauriBackendConnection>("get_backend_connection");
        this.baseUrl = conn.url;
        this.token = conn.token;
        this.dataDir = conn.data_dir;
        this.hostOs = conn.os;
        this.mode = "tauri-python";
      } catch {
        this.mode = "web-preview";
      }
    }
    this.initialized = true;
    return { mode: this.mode, os: this.hostOs, dataDir: this.dataDir };
  }

  setManualToken(token: string) {
    this.token = token.trim();
  }

  private async request<T>(path: string, options: RequestInit = {}): Promise<T> {
    await this.init();
    const headers = new Headers(options.headers || {});
    if (!headers.has("Content-Type") && options.body) {
      headers.set("Content-Type", "application/json");
    }
    if (this.token) {
      headers.set("x-local-token", this.token);
      headers.set("x-api-token", this.token);
    }
    const resp = await fetch(`${this.baseUrl}${path}`, { ...options, headers });
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const err = await resp.json();
        detail = err.detail || err.error || detail;
      } catch {
        // Keep status message
      }
      throw new Error(detail);
    }
    return (await resp.json()) as T;
  }

  getDashboard(): Promise<DashboardData> {
    return this.request<DashboardData>("/api/dashboard");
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
