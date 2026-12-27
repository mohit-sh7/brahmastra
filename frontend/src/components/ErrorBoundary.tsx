import { Component, ErrorInfo, ReactNode } from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
  operation?: string;
  path?: string | null;
}

export class ErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    message: "",
  };

  public static getDerivedStateFromError(error: Error): State {
    try {
      const parsed = JSON.parse(error.message);
      if (parsed && typeof parsed.error === "string" && parsed.operationType) {
        return {
          hasError: true,
          message: parsed.error,
          operation: String(parsed.operationType),
          path: parsed.path ?? null,
        };
      }
    } catch {
      // Non-JSON runtime error
    }
    return {
      hasError: true,
      message: error.message || "An unexpected interface error occurred.",
    };
  }

  public componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Application ErrorBoundary caught:", error, info.componentStack);
  }

  private handleReload = () => {
    this.setState({ hasError: false, message: "", operation: undefined, path: null });
  };

  public render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen w-full items-center justify-center bg-[#06080C] px-5 text-[#F4F7FA]">
          <div className="w-full max-w-md rounded-2xl border border-white/[0.1] bg-[#0D1117]/95 p-6 shadow-2xl">
            <div className="flex items-center gap-2.5 text-[#EF4444]">
              <AlertTriangle className="h-5 w-5 shrink-0" />
              <h1 className="text-base font-semibold text-[#F4F7FA]">
                Something interrupted this view
              </h1>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-[#A9B3C4]">
              {this.state.message}
            </p>
            {(this.state.operation || this.state.path) && (
              <div className="mt-3 rounded-lg border border-white/[0.06] bg-[#06080C] px-3 py-2 font-mono text-[11px] text-[#8A94A6]">
                {this.state.operation && <div>Operation: {this.state.operation}</div>}
                {this.state.path && <div className="truncate">Path: {this.state.path}</div>}
              </div>
            )}
            <div className="mt-5 flex items-center gap-2.5">
              <button
                type="button"
                onClick={this.handleReload}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#38BDF8] px-4 text-xs font-semibold text-[#04101A] transition-colors hover:bg-[#5CCBFA]"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Try Again
              </button>
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="h-9 rounded-lg border border-white/[0.12] bg-white/[0.04] px-4 text-xs font-medium text-[#D5DCE6] hover:bg-white/[0.08]"
              >
                Reload App
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
