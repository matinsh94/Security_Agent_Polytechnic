import { useState } from "react";
import { ShieldAlert, X } from "lucide-react";
import type { ToolAdapterInfo } from "../types";

interface AuthorizationModalProps {
  tool: ToolAdapterInfo | null;
  defaultTarget?: string;
  onClose: () => void;
  onConfirm: (toolId: string, target: string) => Promise<void>;
}

export function AuthorizationModal({
  tool,
  defaultTarget = "",
  onClose,
  onConfirm,
}: AuthorizationModalProps) {
  const [target, setTarget] = useState(defaultTarget);
  const [attested, setAttested] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  if (!tool) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) {
      setError("Enter a valid hostname, IP address, or target scope.");
      return;
    }
    if (tool.requires_authorization && !attested) {
      setError("Explicit target authorization attestation is required.");
      return;
    }
    setError("");
    setSubmitting(true);
    try {
      await onConfirm(tool.id, target.trim());
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Execution failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/70 flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-amber-600 shrink-0" />
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Authorize Tool Execution: {tool.name}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tool.execution_mode} · {tool.required_permissions}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close authorization dialog"
            className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Target Scope (Hostname, IP, or URL)
            </label>
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="e.g., scanme.nmap.org or 192.168.56.10"
              className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-600/40"
            />
          </div>

          {tool.requires_authorization && (
            <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={attested}
                onChange={(e) => setAttested(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 dark:border-slate-700"
              />
              <span>
                I confirm I hold explicit authorization to test or scan this target, and this action will be recorded in the local audit log.
              </span>
            </label>
          )}

          {!tool.available && (
            <div className="p-3 rounded-md border border-amber-500/30 bg-amber-500/10 text-xs text-amber-700 dark:text-amber-300">
              Tool status on {tool.host_os}: {tool.reason || "Not detected locally."}
              {tool.install_hint ? ` Install: ${tool.install_hint}` : ""}
            </div>
          )}

          {error && (
            <p className="text-xs text-red-600 dark:text-red-400">{error}</p>
          )}

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {submitting ? "Executing..." : "Confirm & Run"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
