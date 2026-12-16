export type NavSectionId =
  | "overview"
  | "threat-intel"
  | "vulnerabilities"
  | "security-tools"
  | "github-store"
  | "network-security"
  | "penetration-testing"
  | "osint"
  | "forensics"
  | "malware-analysis"
  | "threat-hunting"
  | "incident-response"
  | "ai-agent"
  | "reports"
  | "settings"
  | "diagnostics";

export type ConnectionPhase =
  | "starting"
  | "connecting"
  | "healthy"
  | "unavailable"
  | "auth-failure"
  | "api-error";

export interface VulnerabilityRow {
  id: number;
  cve_id: string;
  cvss_base_score: number;
  nist_severity: string;
  description: string;
  source: string;
  discovered_at: string;
}

export interface IOCRow {
  id: number;
  ioc_type: string;
  value: string;
  confidence_score: number;
  extracted_at: string;
}

export interface CampaignRow {
  id: number;
  campaign_id: string;
  related_cves: string[];
  risk_score: number;
  explanation: string;
  finding_titles: string[];
  created_at: string;
}

export interface ToolAdapterInfo {
  id: string;
  name: string;
  domain: string;
  host_os: string;
  available: boolean;
  execution_mode: string;
  version: string | null;
  install_method: string;
  requires_authorization: boolean;
  required_permissions: string;
  dependencies: string[];
  supported_os: string[];
  install_hint: string;
  reason: string;
}

export type AndroidClassification =
  | "android_native"
  | "termux_python"
  | "termux_node"
  | "native_termux_package"
  | "proot_linux"
  | "desktop_only"
  | "unsupported";

export interface TermuxCompatibilityReport {
  compatibility: "compatible" | "compatible_with_deps" | "proot_required" | "unsupported";
  android_classification?: AndroidClassification;
  classification_label?: string;
  app_type: string;
  termux_runtime_detected: boolean;
  root_required: boolean;
  recommended_pkg_commands: string[];
  recommended_install_commands: string[];
  blockers: string[];
  notes: string;
}

export interface GitHubRepoItem {
  id: string;
  full_name: string;
  name: string;
  owner?: {
    login: string;
    avatar_url?: string;
    html_url?: string;
  };
  description: string;
  html_url: string;
  stars: number;
  language: string;
  license: string;
  latest_release?: string;
  topics: string[];
  default_branch: string;
  updated_at: string;
  os_compatibility: string[];
}

export interface GitHubRepoInspection {
  id: string;
  full_name: string;
  name: string;
  owner: {
    login: string;
    avatar_url?: string;
    html_url?: string;
  };
  html_url: string;
  description: string;
  stars: number;
  license: string;
  default_branch: string;
  latest_release: string;
  updated_at: string;
  language: string;
  topics: string[];
  files: Array<{ name: string; type: string; size: number }>;
  detected_manifests: string[];
  dependencies: string[];
  readme_excerpt: string;
  readme_install_commands: string[];
  install_methods: string[];
  supported_os: string[];
  termux_compatibility: TermuxCompatibilityReport;
  security_audit: {
    risk_level: "low" | "medium" | "high";
    untrusted_scripts: Array<{ file: string; preview: string; risk_flags: string[] }>;
    warnings: string[];
  };
  warnings: string[];
  installation_plan: {
    requires_confirmation: boolean;
    isolated_path: string;
    selected_method: string;
    steps: string[];
    skipped_unsafe_steps: string[];
  };
}

export interface InstalledToolRecord {
  id: string;
  name: string;
  full_name?: string;
  source_url: string;
  version: string;
  install_method: string;
  install_path: string;
  isolated_env_path?: string;
  os_compatibility: string[];
  license: string;
  language?: string;
  status: string;
  entrypoint?: string;
  manifests?: string[];
  dependencies?: string[];
  warnings?: string[];
  install_log?: string[];
  termux_compatibility?: TermuxCompatibilityReport;
  config_json?: Record<string, unknown>;
  installed_at: string;
  updated_at: string;
}

export interface ToolLaunchOutput {
  tool_id: string;
  command: string;
  exit_code: number;
  duration_ms: number;
  stdout: string;
  stderr: string;
}

export interface AgentPlanResponse {
  plan_id: string;
  prompt: string;
  target: string;
  requires_authorization: boolean;
  recommended_tools: ToolAdapterInfo[];
  summary: string;
}

export interface AgentHistoryEntry {
  id: string;
  prompt: string;
  recommended_tools: string[];
  requires_authorization: number | boolean;
  authorized: number | boolean;
  status: string;
  response_summary: string;
  created_at: string;
}

export interface JobRunRecord {
  id: string;
  adapter_id: string;
  target: string;
  status: string;
  authorized: number | boolean;
  started_at: string;
  finished_at?: string;
  output_summary?: string;
  error_message?: string;
}

export interface AuditLogRow {
  id: number;
  actor: string;
  action: string;
  resource: string;
  details: string;
  created_at: string;
}

export interface DashboardData {
  runtime: {
    mode: "tauri-python" | "web-preview";
    os: string;
    backend_healthy: boolean;
    backend_version?: string;
    db_path?: string;
    db_available?: boolean;
    data_dir?: string;
  };
  stats: {
    storage_mode: string;
    total_processed: number;
    total_vulnerabilities: number;
    total_iocs: number;
    total_campaigns: number;
    latest_processed_at: string;
  };
  vulnerabilities: VulnerabilityRow[];
  iocs: IOCRow[];
  campaigns: CampaignRow[];
  tools: ToolAdapterInfo[];
  installed_store_tools: InstalledToolRecord[];
  jobs: JobRunRecord[];
  audit_logs: AuditLogRow[];
}
