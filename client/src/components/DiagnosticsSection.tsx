import { useState } from "react";
import { CheckCircle2, Copy, Database, RefreshCw, RotateCw, Server } from "lucide-react";
import type { BackendStatusInfo } from "../lib/api";
import type { ConnectionPhase } from "../types";

interface DiagnosticsSectionProps {
  phase: ConnectionPhase;
  status: BackendStatusInfo;
  sanitizedReport: Record<string, unknown>;
  retrying: boolean;
  restarting: boolean;
  onRetry: () => Promise<void>;
  onRestartSidecar: () => Promise<void>;
}

const PHASE_LABELS: Record<ConnectionPhase, { label: string; colorClass: string }> = {
  starting: { label: "Application Starting", colorClass: "text-sky-600 dark:text-sky-400" },
  connecting: { label: "Backend Connecting", colorClass: "text-sky-600 dark:text-sky-400" },
  healthy: { label: "Backend Healthy", colorClass: "text-emerald-600 dark:text-emerald-400" },
  unavailable: { label: "Backend Unavailable", colorClass: "text-red-600 dark:text-red-400" },
  "auth-failure": { label: "Authentication Failure", colorClass: "text-red-600 dark:text-red-400" },
  "api-error": { label: "API Error", colorClass: "text-amber-600 dark:text-amber-400" },
};

export function DiagnosticsSection({
  phase,
  status,
  sanitizedReport,
  retrying,
  restarting,
  onRetry,
  onRestartSidecar,
}: DiagnosticsSectionProps) {
  const [copied, setCopied] = useState(false);
  const phaseInfo = PHASE_LABELS[phase];

  const handleCopyDiagnostics = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(sanitizedReport, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold">System & Backend Diagnostics</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Runtime telemetry, local database path verification, and sidecar startup logs (tokens redacted)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void onRetry()}
            disabled={retrying}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${retrying ? "animate-spin" : ""}`} />
            {retrying ? "Checking..." : "Retry Connection"}
          </button>
          {status.mode === "tauri-python" && (
            <button
              type="button"
              onClick={() => void onRestartSidecar()}
              disabled={restarting}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              <RotateCw className={`w-3.5 h-3.5 ${restarting ? "animate-spin" : ""}`} />
              {restarting ? "Restarting..." : "Restart Sidecar"}
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleCopyDiagnostics()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {copied ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? "Copied Diagnostics" : "Copy Diagnostics"}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-emerald-600" />
            <h3 className="text-sm font-semibold">Application & Backend Process</h3>
          </div>
          <dl className="grid grid-cols-2 gap-y-2 text-xs">
            <dt className="text-slate-500">Status</dt>
            <dd className={`font-semibold ${phaseInfo.colorClass}`}>{phaseInfo.label}</dd>

            <dt className="text-slate-500">Application Version</dt>
            <dd className="font-mono">{status.appVersion}</dd>

            <dt className="text-slate-500">Frontend Version</dt>
            <dd className="font-mono">{status.frontendVersion}</dd>

            <dt className="text-slate-500">Backend Version</dt>
            <dd className="font-mono">{status.backendVersion || "unknown"}</dd>

            <dt className="text-slate-500">Runtime Mode</dt>
            <dd className="font-mono">{status.mode}</dd>

            <dt className="text-slate-500">Operating System</dt>
            <dd className="font-mono">{status.os}</dd>

            <dt className="text-slate-500">Process Mode</dt>
            <dd className="font-mono">{status.launchMode}</dd>

            <dt className="text-slate-500">Backend Endpoint</dt>
            <dd className="font-mono break-all">
              {status.backendUrl || (status.mode === "web-preview" ? "same-origin (/api)" : "not assigned")}
            </dd>

            <dt className="text-slate-500">Backend Port</dt>
            <dd className="font-mono">{status.port ?? "default"}</dd>

            <dt className="text-slate-500">Health Endpoint Result</dt>
            <dd className="font-mono">{status.healthCheckResult?.status || (status.healthy ? "ok" : "unavailable")}</dd>

            <dt className="text-slate-500">Last Exit Code</dt>
            <dd className="font-mono">{status.lastExitCode ?? "none"}</dd>
          </dl>
        </div>

        <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-emerald-600" />
            <h3 className="text-sm font-semibold">Storage, Database & Error Telemetry</h3>
          </div>
          <dl className="grid grid-cols-1 gap-y-2 text-xs">
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500 shrink-0">Database Availability</dt>
              <dd className={`font-mono font-medium ${status.dbAvailable ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400"}`}>
                {status.dbAvailable ? "Available (SQLite WAL)" : "Unavailable"}
              </dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500 shrink-0">Data Dir Writable</dt>
              <dd className="font-mono">{status.dataDirWritable ? "Yes" : "No"}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Application Data Directory</dt>
              <dd className="font-mono text-[11px] mt-0.5 break-all text-slate-700 dark:text-slate-300">
                {status.dataDir || "Default workspace data directory"}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Database File Path</dt>
              <dd className="font-mono text-[11px] mt-0.5 break-all text-slate-700 dark:text-slate-300">
                {status.dbPath || "Not reported yet"}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Last Connection Error</dt>
              <dd className="font-mono text-[11px] mt-0.5 break-words text-red-600 dark:text-red-400">
                {status.lastError || "None"}
              </dd>
            </div>
          </dl>
        </div>
      </div>

      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
        <h3 className="text-sm font-semibold">Recent Backend Startup Logs (Sanitized)</h3>
        {status.recentLogs.length === 0 ? (
          <p className="text-xs text-slate-500">No sidecar log lines recorded in this session.</p>
        ) : (
          <pre className="p-3 rounded-md bg-slate-950 text-slate-200 text-[11px] font-mono overflow-x-auto max-h-64 whitespace-pre-wrap">
            {status.recentLogs.join("\n")}
          </pre>
        )}
      </div>
    </div>
  );
}
