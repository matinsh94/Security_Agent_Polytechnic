import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileCode2,
  FolderGit2,
  Link2,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { apiClient } from "../lib/api";
import type {
  GitHubRepoInspection,
  GitHubRepoItem,
  InstalledToolRecord,
  ToolLaunchOutput,
} from "../types";

interface GitHubStoreSectionProps {
  installedTools: InstalledToolRecord[];
  onRefreshDashboard: () => Promise<void>;
  onBanner: (banner: { type: "info" | "error"; message: string } | null) => void;
}

const CATEGORIES = [
  { id: "all", label: "All Security Tools" },
  { id: "cti", label: "Threat Intelligence (CTI)" },
  { id: "scanner", label: "Vulnerability Scanners" },
  { id: "osint", label: "OSINT & Recon" },
  { id: "network", label: "Network Security" },
  { id: "web", label: "Web Security" },
  { id: "forensics", label: "Digital Forensics" },
  { id: "malware", label: "Malware & YARA" },
];

const TERMUX_STATUS_TEXT: Record<string, string> = {
  compatible: "text-emerald-600 dark:text-emerald-400",
  compatible_with_deps: "text-sky-600 dark:text-sky-400",
  proot_required: "text-amber-600 dark:text-amber-400",
  unsupported: "text-red-600 dark:text-red-400",
};

const TERMUX_STATUS_LABEL: Record<string, string> = {
  compatible: "Termux Native Compatible",
  compatible_with_deps: "Termux Compatible (Build/Pkg Deps)",
  proot_required: "Termux PRoot Ubuntu Required",
  unsupported: "Unsupported on Android/Termux",
};

export function GitHubStoreSection({
  installedTools,
  onRefreshDashboard,
  onBanner,
}: GitHubStoreSectionProps) {
  const [searchQuery, setSearchQuery] = useState("security scanner cti");
  const [category, setCategory] = useState("all");
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchResults, setSearchResults] = useState<GitHubRepoItem[]>([]);
  const [rateLimitInfo, setRateLimitInfo] = useState<{ remaining: number | null; limit: number } | null>(null);

  const [directUrl, setDirectUrl] = useState("");
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspection, setInspection] = useState<GitHubRepoInspection | null>(null);
  const [inspectionTab, setInspectionTab] = useState<"plan" | "files" | "readme" | "scripts" | "termux">("plan");
  const [installDeps, setInstallDeps] = useState(true);
  const [planConfirmed, setPlanConfirmed] = useState(false);
  const [installStage, setInstallStage] = useState<string | null>(null);

  const [launchArgs, setLaunchArgs] = useState("--help");
  const [launchOutput, setLaunchOutput] = useState<ToolLaunchOutput | null>(null);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);

  const handleSearch = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setSearchLoading(true);
    onBanner(null);
    try {
      const res = await apiClient.searchStore(searchQuery, category);
      setSearchResults(res.items || []);
      if (res.rate_limit) {
        setRateLimitInfo(res.rate_limit);
      }
    } catch (err) {
      onBanner({
        type: "error",
        message: err instanceof Error ? err.message : "GitHub Tool Store search failed",
      });
    } finally {
      setSearchLoading(false);
    }
  };

  const handleInspect = async (urlOrSlug: string) => {
    const cleaned = urlOrSlug.trim();
    if (!cleaned) {
      onBanner({ type: "error", message: "Enter a valid GitHub repository URL (e.g., https://github.com/owner/repo)." });
      return;
    }
    setInspectLoading(true);
    setPlanConfirmed(false);
    setInstallStage(null);
    onBanner(null);
    try {
      const plan = await apiClient.inspectStoreRepo(cleaned);
      setInspection(plan);
      setInspectionTab("plan");
    } catch (err) {
      onBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to inspect GitHub repository",
      });
    } finally {
      setInspectLoading(false);
    }
  };

  const handleConfirmInstall = async () => {
    if (!inspection) return;
    if (!planConfirmed) {
      onBanner({ type: "error", message: "Confirm the installation plan checkbox before proceeding." });
      return;
    }
    setInstallStage("Cloning repository & setting up isolated environment...");
    onBanner(null);
    try {
      const record = await apiClient.installStoreTool({
        url: inspection.html_url,
        full_name: inspection.full_name,
        confirmed: true,
        clone_readonly: true,
        install_deps: installDeps,
      });
      setInspection(null);
      setDirectUrl("");
      onBanner({
        type: "info",
        message: `Installed ${record.name} (${record.install_method}) cleanly into ${record.install_path || "local registry"}.`,
      });
      await onRefreshDashboard();
    } catch (err) {
      onBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Isolated installation failed",
      });
    } finally {
      setInstallStage(null);
    }
  };

  const handleLaunch = async (toolId: string) => {
    setActionBusyId(toolId);
    setLaunchOutput(null);
    onBanner(null);
    try {
      const argList = launchArgs
        .trim()
        .split(/\s+/)
        .filter(Boolean);
      const output = await apiClient.launchStoreTool(toolId, argList.length ? argList : ["--help"]);
      setLaunchOutput(output);
    } catch (err) {
      onBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Launch failed",
      });
    } finally {
      setActionBusyId(null);
    }
  };

  const handleUpdate = async (toolId: string) => {
    setActionBusyId(toolId);
    onBanner(null);
    try {
      await apiClient.updateStoreTool(toolId);
      onBanner({ type: "info", message: `Updated ${toolId} from upstream remote.` });
      await onRefreshDashboard();
    } catch (err) {
      onBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Update failed",
      });
    } finally {
      setActionBusyId(null);
    }
  };

  const handleRemove = async (toolId: string) => {
    setActionBusyId(toolId);
    onBanner(null);
    try {
      await apiClient.removeStoreTool(toolId);
      if (launchOutput?.tool_id === toolId) setLaunchOutput(null);
      onBanner({ type: "info", message: `Uninstalled ${toolId} and removed isolated directory.` });
      await onRefreshDashboard();
    } catch (err) {
      onBanner({
        type: "error",
        message: err instanceof Error ? err.message : "Uninstall failed",
      });
    } finally {
      setActionBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold">GitHub Security Tool Store</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Search GitHub repositories or install directly from a GitHub URL with file inspection, Termux compatibility checks, and isolated environments
          </p>
        </div>
        {rateLimitInfo && rateLimitInfo.remaining !== null && (
          <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
            GitHub API Quota · {rateLimitInfo.remaining} / {rateLimitInfo.limit} remaining
          </p>
        )}
      </div>

      {/* Entry Point 1 & 2 Side-by-Side */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Entry 1: Search GitHub */}
        <form
          onSubmit={handleSearch}
          className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3"
        >
          <div className="flex items-center gap-2">
            <Search className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            <h3 className="text-sm font-semibold">Search GitHub Repositories</h3>
          </div>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Tool name or keywords (e.g., sherlock, nuclei, yara)..."
              className="flex-1 px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 focus:outline-none focus:ring-2 focus:ring-emerald-600/40"
            />
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="px-3 py-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            >
              {CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={searchLoading}
              className="px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {searchLoading ? "Searching GitHub..." : "Search GitHub"}
            </button>
          </div>
        </form>

        {/* Entry 2: Direct GitHub URL Install */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleInspect(directUrl);
          }}
          className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3"
        >
          <div className="flex items-center gap-2">
            <Link2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            <h3 className="text-sm font-semibold">Install from Direct GitHub URL</h3>
          </div>
          <input
            type="text"
            value={directUrl}
            onChange={(e) => setDirectUrl(e.target.value)}
            placeholder="https://github.com/owner/repository (or owner/repo)"
            className="w-full px-3 py-2 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 focus:outline-none focus:ring-2 focus:ring-emerald-600/40"
          />
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Inspects README, scripts & manifests before installing
            </span>
            <button
              type="submit"
              disabled={inspectLoading}
              className="px-4 py-2 text-xs font-medium rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {inspectLoading ? "Inspecting..." : "Inspect & Plan Install"}
            </button>
          </div>
        </form>
      </div>

      {/* Inspection & Installation Plan Review Panel */}
      {inspection && (
        <div className="p-6 rounded-lg border border-emerald-600/40 bg-white dark:bg-slate-900 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <FolderGit2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <h3 className="text-base font-semibold">
                  Installation Plan · {inspection.full_name}
                </h3>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Owner: {inspection.owner.login} · Language: {inspection.language} · License: {inspection.license} · Release:{" "}
                <span className="font-mono">{inspection.latest_release}</span> · {inspection.stars.toLocaleString()} stars
              </p>
            </div>
            <div className="flex items-center gap-2">
              <a
                href={inspection.html_url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Open Repo
              </a>
              <button
                type="button"
                onClick={() => setInspection(null)}
                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Close inspection panel"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Inspection Sub-tabs */}
          <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-2">
            {[
              { id: "plan", label: "Plan & Security" },
              { id: "files", label: `Files (${inspection.files.length}) & Deps (${inspection.dependencies.length})` },
              { id: "readme", label: "README & Commands" },
              { id: "scripts", label: `Scripts Audit (${inspection.security_audit.untrusted_scripts.length})` },
              { id: "termux", label: "Android / Termux" },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setInspectionTab(t.id as typeof inspectionTab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap ${
                  inspectionTab === t.id
                    ? "bg-emerald-600/15 text-emerald-700 dark:text-emerald-400"
                    : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {inspectionTab === "plan" && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
              <div className="space-y-3">
                <p className="font-semibold text-slate-900 dark:text-slate-100">
                  Execution Steps (Isolated Environment)
                </p>
                <ol className="list-decimal pl-5 space-y-1.5 text-slate-600 dark:text-slate-300">
                  {inspection.installation_plan.steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
                <p className="text-slate-500">
                  Detected Methods: {inspection.install_methods.join(", ")} · OS Support: {inspection.supported_os.join(", ")}
                </p>
              </div>

              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">Security Review</span>
                  <span
                    className={`font-mono uppercase font-semibold ${
                      inspection.security_audit.risk_level === "high"
                        ? "text-red-600 dark:text-red-400"
                        : inspection.security_audit.risk_level === "medium"
                        ? "text-amber-600 dark:text-amber-400"
                        : "text-emerald-600 dark:text-emerald-400"
                    }`}
                  >
                    Risk · {inspection.security_audit.risk_level}
                  </span>
                </div>
                {inspection.warnings.length === 0 ? (
                  <p className="text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4" />
                    No untrusted install.sh, setup.py, or npm lifecycle hooks detected in repository root.
                  </p>
                ) : (
                  <ul className="space-y-1.5 text-amber-700 dark:text-amber-300">
                    {inspection.warnings.map((w, idx) => (
                      <li key={idx} className="flex items-start gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                        <span>{w}</span>
                      </li>
                    ))}
                  </ul>
                )}
                {inspection.installation_plan.skipped_unsafe_steps.length > 0 && (
                  <p className="text-slate-500">
                    Blocked from auto-execution: {inspection.installation_plan.skipped_unsafe_steps.join(", ")}
                  </p>
                )}
              </div>
            </div>
          )}

          {inspectionTab === "files" && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
              <div>
                <p className="font-semibold mb-2">Root Repository Files</p>
                <div className="max-h-56 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-md divide-y divide-slate-200 dark:divide-slate-800">
                  {inspection.files.map((f) => (
                    <div key={f.name} className="px-3 py-1.5 flex items-center justify-between font-mono">
                      <span className="flex items-center gap-1.5">
                        <FileCode2 className="w-3.5 h-3.5 text-slate-400" />
                        {f.name}
                      </span>
                      <span className="text-slate-500">{f.type === "dir" ? "dir" : `${f.size} B`}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div>
                <p className="font-semibold mb-2">
                  Manifests ({inspection.detected_manifests.join(", ") || "None"}) & Dependencies
                </p>
                {inspection.dependencies.length === 0 ? (
                  <p className="text-slate-500">No Python or Node.js dependencies declared in root manifests.</p>
                ) : (
                  <div className="max-h-56 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-md p-3 font-mono space-y-1">
                    {inspection.dependencies.map((d, i) => (
                      <div key={i}>{d}</div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {inspectionTab === "readme" && (
            <div className="space-y-3 text-xs">
              {inspection.readme_install_commands.length > 0 && (
                <div>
                  <p className="font-semibold mb-1.5">Extracted Setup Commands from README</p>
                  <pre className="p-3 rounded-md bg-slate-100 dark:bg-slate-950 font-mono overflow-x-auto">
                    {inspection.readme_install_commands.join("\n")}
                  </pre>
                </div>
              )}
              <div>
                <p className="font-semibold mb-1.5">README Excerpt</p>
                <pre className="p-3 rounded-md bg-slate-100 dark:bg-slate-950 font-mono max-h-60 overflow-auto whitespace-pre-wrap">
                  {inspection.readme_excerpt || "No README content retrieved."}
                </pre>
              </div>
            </div>
          )}

          {inspectionTab === "scripts" && (
            <div className="space-y-3 text-xs">
              {inspection.security_audit.untrusted_scripts.length === 0 ? (
                <p className="text-slate-500">No setup.py, install.sh, Makefile, or npm install hooks found in repository root.</p>
              ) : (
                inspection.security_audit.untrusted_scripts.map((s) => (
                  <div key={s.file} className="p-3 rounded-md border border-amber-500/30 bg-amber-500/5 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold">{s.file}</span>
                      <span className="text-amber-600 dark:text-amber-400">Never auto-executed</span>
                    </div>
                    {s.risk_flags.length > 0 && (
                      <p className="text-red-600 dark:text-red-400">Flags: {s.risk_flags.join(" · ")}</p>
                    )}
                    <pre className="p-2 rounded bg-slate-950 text-slate-200 font-mono overflow-x-auto max-h-40 whitespace-pre-wrap">
                      {s.preview}
                    </pre>
                  </div>
                ))
              )}
            </div>
          )}

          {inspectionTab === "termux" && (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Smartphone className="w-4 h-4 text-emerald-600" />
                <span className={`font-semibold ${TERMUX_STATUS_TEXT[inspection.termux_compatibility.compatibility]}`}>
                  {inspection.termux_compatibility.classification_label ||
                    TERMUX_STATUS_LABEL[inspection.termux_compatibility.compatibility]}
                </span>
                <span className="text-slate-500">
                  · Class: {inspection.termux_compatibility.android_classification || inspection.termux_compatibility.app_type} · Runtime detected:{" "}
                  {inspection.termux_compatibility.termux_runtime_detected ? "Yes (Termux)" : "Host Desktop/Server"}
                </span>
              </div>
              <p className="text-slate-600 dark:text-slate-300">{inspection.termux_compatibility.notes}</p>
              {inspection.termux_compatibility.blockers.length > 0 && (
                <ul className="list-disc pl-5 text-amber-600 dark:text-amber-400 space-y-1">
                  {inspection.termux_compatibility.blockers.map((b, i) => (
                    <li key={i}>{b}</li>
                  ))}
                </ul>
              )}
              {inspection.termux_compatibility.recommended_pkg_commands.length > 0 && (
                <div>
                  <p className="font-semibold mb-1">Termux pkg / PRoot Commands</p>
                  <pre className="p-2.5 rounded bg-slate-100 dark:bg-slate-950 font-mono overflow-x-auto">
                    {[
                      ...inspection.termux_compatibility.recommended_pkg_commands,
                      ...inspection.termux_compatibility.recommended_install_commands,
                    ].join("\n")}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* Confirmation Footer */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-2 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={installDeps}
                  onChange={(e) => setInstallDeps(e.target.checked)}
                />
                <span>Install dependencies inside isolated environment (.venv or npm --ignore-scripts)</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer font-medium text-slate-900 dark:text-slate-100">
                <input
                  type="checkbox"
                  checked={planConfirmed}
                  onChange={(e) => setPlanConfirmed(e.target.checked)}
                />
                <span>I reviewed the inspection & security warnings and confirm isolated installation</span>
              </label>
            </div>
            <button
              type="button"
              disabled={!planConfirmed || Boolean(installStage)}
              onClick={() => void handleConfirmInstall()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              {installStage ? installStage : "Confirm & Install Isolated"}
            </button>
          </div>
        </div>
      )}

      {/* Search Results Grid */}
      {searchResults.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {searchResults.map((repo) => (
            <div
              key={repo.id}
              className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col justify-between gap-4"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <a
                    href={repo.html_url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-sm font-semibold text-emerald-600 dark:text-emerald-400 hover:underline break-all"
                  >
                    {repo.full_name}
                  </a>
                  <span className="text-xs font-mono tabular-nums text-slate-500 shrink-0">
                    {repo.stars.toLocaleString()} stars
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Owner: {repo.owner?.login || repo.full_name.split("/")[0]} · {repo.language} · {repo.license}
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Release: <span className="font-mono">{repo.latest_release || repo.default_branch}</span> · Updated{" "}
                  {repo.updated_at ? repo.updated_at.slice(0, 10) : "N/A"}
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-300 mt-2 line-clamp-3">
                  {repo.description || "No repository description provided."}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleInspect(repo.html_url)}
                  disabled={inspectLoading}
                  className="flex-1 px-3 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  Inspect & Plan Install
                </button>
                <a
                  href={repo.html_url}
                  target="_blank"
                  rel="noreferrer"
                  className="p-2 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                  title="Open on GitHub"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Installed Applications Library */}
      <div className="p-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold">
            Installed Applications Library ({installedTools.length})
          </h3>
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-500">Launch Args:</span>
            <input
              type="text"
              value={launchArgs}
              onChange={(e) => setLaunchArgs(e.target.value)}
              className="w-36 px-2.5 py-1 font-mono text-xs rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>
        </div>

        {installedTools.length === 0 ? (
          <p className="text-xs text-slate-500">
            No GitHub tools installed yet. Search above or paste a GitHub URL to inspect and install safely.
          </p>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {installedTools.map((t) => {
              const busy = actionBusyId === t.id;
              return (
                <div key={t.id} className="py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <a
                        href={t.source_url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-sm font-semibold hover:underline"
                      >
                        {t.full_name || t.name}
                      </a>
                      <span className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
                        {t.status}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500">
                      {t.version} · {t.license} · {t.install_method}
                      {t.entrypoint ? ` · Entry: ${t.entrypoint}` : ""}
                      {t.termux_compatibility
                        ? ` · Android/Termux: ${t.termux_compatibility.compatibility}`
                        : ""}
                    </p>
                    {t.install_path && (
                      <p className="text-xs font-mono text-slate-400 truncate">
                        Path: {t.install_path}
                      </p>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleLaunch(t.id)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap"
                    >
                      <Play className="w-3 h-3" />
                      Launch
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleUpdate(t.id)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                    >
                      <RefreshCw className="w-3 h-3" />
                      Update
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleRemove(t.id)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs rounded-md border border-red-500/30 text-red-600 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-50 whitespace-nowrap"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Uninstall
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {launchOutput && (
          <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-emerald-400">
                <Terminal className="w-3.5 h-3.5" />
                {launchOutput.command}
              </span>
              <span>
                exit {launchOutput.exit_code} · {launchOutput.duration_ms}ms
              </span>
            </div>
            {launchOutput.stdout && (
              <pre className="max-h-56 overflow-auto whitespace-pre-wrap text-slate-200">
                {launchOutput.stdout}
              </pre>
            )}
            {launchOutput.stderr && (
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap text-amber-400">
                {launchOutput.stderr}
              </pre>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
