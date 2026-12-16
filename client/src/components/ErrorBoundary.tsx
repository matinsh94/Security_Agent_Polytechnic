import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, Copy, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
  children: ReactNode;
  title?: string;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  copied: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: "",
    copied: false,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      errorMessage: error?.message || "Unexpected rendering error",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("UI ErrorBoundary caught render error:", error, info.componentStack);
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: "", copied: false });
    this.props.onReset?.();
  };

  private handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(this.state.errorMessage);
      this.setState({ copied: true });
      setTimeout(() => this.setState({ copied: false }), 2000);
    } catch {
      // Ignore clipboard failures
    }
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-[320px] flex items-center justify-center p-6 bg-slate-950 text-slate-100">
          <div className="max-w-lg w-full p-6 rounded-lg border border-red-500/40 bg-slate-900 space-y-4">
            <div className="flex items-center gap-2.5 text-red-400">
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <h2 className="text-sm font-semibold">
                {this.props.title || "Interface Recovery Required"}
              </h2>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              An unexpected interface error occurred, but your local database and background engine were unaffected.
            </p>
            <div className="p-3 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-red-300 break-words">
              {this.state.errorMessage}
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={this.handleReset}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Reload View
              </button>
              <button
                type="button"
                onClick={() => void this.handleCopy()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-700 text-slate-200 hover:bg-slate-800"
              >
                <Copy className="w-3.5 h-3.5" />
                {this.state.copied ? "Copied" : "Copy Error"}
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
