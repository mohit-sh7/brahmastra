import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  GitBranch,
  Github,
  Loader2,
  Lock,
  LogOut,
  RefreshCw,
  Search,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import { Finding, ScanReport, Severity } from "@/src/types/scanner";
import { useFirebaseAuth } from "@/src/components/FirebaseProvider";
import { cn } from "@/src/lib/utils";

interface GitHubViewer {
  login: string;
  name: string | null;
  avatar_url: string | null;
  html_url: string;
}

interface GitHubRepo {
  id: number;
  full_name: string;
  owner: string;
  name: string;
  private: boolean;
  default_branch: string;
  description: string | null;
  language: string | null;
  updated_at: string;
  archived: boolean;
  size: number;
}

interface GitHubScanReport extends ScanReport {
  summary?: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    skippedSymlinks?: number;
    skippedUnsafePaths?: number;
    ref?: string;
  };
}

type RepoFilter = "all" | "public" | "private";
type SortField = "severity" | "cvss" | "location";

const SEV_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const SEV_BADGE: Record<Severity, string> = {
  critical: "border-[#EF4444]/40 bg-[#EF4444]/12 text-[#FCA5A5]",
  high: "border-[#F59E0B]/40 bg-[#F59E0B]/12 text-[#FCD34D]",
  medium: "border-[#38BDF8]/40 bg-[#38BDF8]/12 text-[#7DD3FC]",
  low: "border-white/[0.14] bg-white/[0.05] text-[#CBD5E1]",
};

function isTrustedOAuthOrigin(origin: string): boolean {
  return origin === window.location.origin;
}

export function GitHubConnectView({
  initialError,
  onClearInitialError,
  onOpenFullReport,
}: {
  initialError?: string | null;
  onClearInitialError?: () => void;
  onOpenFullReport?: (report: ScanReport) => void;
}) {
  const prefersReduced = useReducedMotion();
  const { user: firebaseUser } = useFirebaseAuth();

  const [checking, setChecking] = useState(true);
  const [configured, setConfigured] = useState(true);
  const [connected, setConnected] = useState(false);
  const [viewer, setViewer] = useState<GitHubViewer | null>(null);
  const [redirectUri, setRedirectUri] = useState("");
  const [copiedUri, setCopiedUri] = useState(false);

  const [connecting, setConnecting] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(initialError || null);

  const [repos, setRepos] = useState<GitHubRepo[]>([]);
  const [reposLoading, setReposLoading] = useState(false);
  const [reposError, setReposError] = useState<string | null>(null);
  const [repoFilter, setRepoFilter] = useState<RepoFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");

  const [selectedRepo, setSelectedRepo] = useState<GitHubRepo | null>(null);
  const [confirmOwnership, setConfirmOwnership] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const [report, setReport] = useState<GitHubScanReport | null>(null);
  const [scanEngine, setScanEngine] = useState<string | null>(null);
  const [pythonBackendReady, setPythonBackendReady] = useState<boolean | null>(null);
  const [sortBy, setSortBy] = useState<SortField>("severity");
  const [sortAsc, setSortAsc] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());

  const popupRef = useRef<Window | null>(null);
  const pollTimerRef = useRef<number | null>(null);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const loadRepos = useCallback(async () => {
    setReposLoading(true);
    setReposError(null);
    try {
      const res = await fetch("/api/github/repos", { credentials: "include" });
      const data = (await res.json().catch(() => ({}))) as { repos?: GitHubRepo[]; error?: string };
      if (!res.ok) {
        if (res.status === 401) {
          setConnected(false);
          setViewer(null);
          setRepos([]);
        }
        throw new Error(data.error || "Unable to fetch repositories.");
      }
      setRepos(Array.isArray(data.repos) ? data.repos : []);
    } catch (err) {
      setReposError(err instanceof Error ? err.message : "Unable to load repositories.");
    } finally {
      setReposLoading(false);
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const res = await fetch("/api/github/status", { credentials: "include" });
      if (!res.ok) throw new Error("Unable to verify connection status.");
      const data = (await res.json()) as {
        configured: boolean;
        connected: boolean;
        viewer: GitHubViewer | null;
        redirectUri?: string;
      };
      setConfigured(Boolean(data.configured));
      setConnected(Boolean(data.connected));
      setViewer(data.viewer ?? null);
      if (data.redirectUri) setRedirectUri(data.redirectUri);
      if (data.connected) {
        void loadRepos();
      } else {
        setRepos([]);
      }
    } catch {
      setConnected(false);
      setViewer(null);
    } finally {
      setChecking(false);
    }
  }, [loadRepos]);

  useEffect(() => {
    void refreshStatus();
    fetch("/api/backend/status", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { available?: boolean } | null) => {
        setPythonBackendReady(Boolean(d?.available));
      })
      .catch(() => setPythonBackendReady(false));
  }, [refreshStatus]);

  useEffect(() => {
    if (initialError) {
      setAuthError(initialError);
    }
  }, [initialError]);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (!isTrustedOAuthOrigin(event.origin)) return;
      if (!popupRef.current || event.source !== popupRef.current) return;

      if (event.data?.type === "OAUTH_AUTH_SUCCESS") {
        stopPolling();
        popupRef.current = null;
        setConnecting(false);
        setAuthError(null);
        onClearInitialError?.();
        void refreshStatus();
      } else if (event.data?.type === "OAUTH_AUTH_ERROR") {
        stopPolling();
        popupRef.current = null;
        setConnecting(false);
        setAuthError(
          typeof event.data.error === "string"
            ? event.data.error
            : "GitHub authorization was not completed. Please try again."
        );
      }
    };

    window.addEventListener("message", handleMessage);
    return () => {
      window.removeEventListener("message", handleMessage);
      stopPolling();
    };
  }, [refreshStatus, stopPolling, onClearInitialError]);

  const handleConnect = async () => {
    setAuthError(null);
    onClearInitialError?.();
    setConnecting(true);

    try {
      const res = await fetch("/api/github/auth/url", { credentials: "include" });
      const data = (await res.json().catch(() => ({}))) as {
        url?: string;
        configured?: boolean;
        error?: string;
        redirectUri?: string;
      };
      if (data.redirectUri) setRedirectUri(data.redirectUri);

      if (!res.ok || !data.url) {
        if (data.configured === false) setConfigured(false);
        setConnecting(false);
        setAuthError(data.error || "Could not start GitHub authorization.");
        return;
      }

      const popup = window.open(data.url, "github_oauth_popup", "width=600,height=700");
      if (!popup) {
        setConnecting(false);
        setAuthError("Popup was blocked by your browser. Please allow popups for this site and retry.");
        return;
      }

      popupRef.current = popup;
      stopPolling();
      pollTimerRef.current = window.setInterval(async () => {
        if (!popup.closed) return;
        stopPolling();
        popupRef.current = null;
        setConnecting(false);
        // Re-check status in case COOP severed window.opener
        await refreshStatus();
      }, 500);
    } catch (err) {
      setConnecting(false);
      setAuthError(err instanceof Error ? err.message : "Could not reach authorization server.");
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    setAuthError(null);
    try {
      const res = await fetch("/auth/github/disconnect", {
        method: "POST",
        credentials: "include",
      });
      if (!res.ok) {
        throw new Error("Could not disconnect GitHub session.");
      }
      setConnected(false);
      setViewer(null);
      setRepos([]);
      setSelectedRepo(null);
      setConfirmOwnership(false);
      setReport(null);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Could not disconnect session.");
    } finally {
      setDisconnecting(false);
    }
  };

  const handleSelectRepo = (repo: GitHubRepo) => {
    setSelectedRepo(repo);
    setConfirmOwnership(false);
    setScanError(null);
  };

  const handleRunScan = async () => {
    if (!selectedRepo || !confirmOwnership) return;
    if (!firebaseUser) {
      setScanError("Please sign in with Google before scanning a repository.");
      return;
    }
    setScanning(true);
    setScanError(null);
    setReport(null);
    setExpandedIds(new Set());

    try {
      const idToken = await firebaseUser.getIdToken();
      const res = await fetch("/api/github/scan", {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-Firebase-Token": idToken,
        },
        body: JSON.stringify({
          full_name: selectedRepo.full_name,
          ref: selectedRepo.default_branch,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        report?: GitHubScanReport;
        engine?: string;
        error?: string;
        target?: string;
        modules_run?: string[];
        executive_summary?: {
          total_risk_score?: number;
          suppressed_findings?: number;
          files_scanned?: number;
        };
        findings?: Array<{
          id?: string;
          fingerprint?: string;
          title?: string;
          module?: string;
          severity?: string;
          target?: string;
          description?: string;
          evidence?: string;
          remediation?: string;
          owasp_category?: string;
          cwe_id?: string;
          cvss_score?: number;
          cvss_vector?: string;
          llm_category?: string | null;
          confidence?: string;
          request_proof?: string;
          response_proof?: string;
        }>;
      };
      if (!res.ok) {
        throw new Error(data.error || "Repository scan failed.");
      }
      if (data.report) {
        setScanEngine(data.engine || null);
        setReport(data.report);
      } else if (Array.isArray(data.findings)) {
        const mappedFindings = data.findings.map((f) => {
          const sev = (f.severity || "low").toLowerCase();
          const severity =
            sev === "critical" || sev === "high" || sev === "medium" || sev === "low" ? sev : "low";
          const conf = (f.confidence || "medium").toLowerCase();
          const confidence =
            conf === "confirmed" || conf === "high" || conf === "medium" || conf === "low" ? conf : "medium";
          return {
            id: f.id || "BM-FINDING",
            fingerprint: f.fingerprint || `bm-${(f.id || "unknown").toLowerCase()}`,
            title: f.title || f.id || "Finding",
            severity,
            cvssScore: typeof f.cvss_score === "number" ? f.cvss_score : 0,
            cvssVector: f.cvss_vector || "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            confidence,
            moduleId: f.module || "MOD-02",
            moduleName: f.module || "Brahmastra Python Engine",
            cwe: f.cwe_id || "CWE-16",
            owasp: f.owasp_category || "A05:2021 - Security Misconfiguration",
            llmTag: f.llm_category || undefined,
            location: f.target || selectedRepo.full_name,
            description: f.description || "",
            remediation: f.remediation || "",
            proofRequest: f.request_proof || undefined,
            proofResponse: f.response_proof || f.evidence || undefined,
            sourceFile: f.target || undefined,
            baselineStatus: "new" as const,
            evidenceSource: "static" as const,
          };
        });
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        for (const f of mappedFindings) counts[f.severity] += 1;
        setScanEngine("python");
        setReport({
          id: `py-${Date.now().toString(36)}`,
          timestamp: Date.now(),
          durationMs: 0,
          target: data.target || `github:${selectedRepo.full_name}`,
          mode: "drop",
          activeStaging: false,
          oobCanary: false,
          endpointsCrawled: 0,
          filesScanned:
            typeof data.executive_summary?.files_scanned === "number"
              ? data.executive_summary.files_scanned
              : 0,
          modulesExecuted: Array.isArray(data.modules_run) ? data.modules_run.length : 0,
          suppressedCount: data.executive_summary?.suppressed_findings ?? 0,
          riskScore: data.executive_summary?.total_risk_score ?? 0,
          findings: mappedFindings,
          fixedCount: 0,
          newCount: mappedFindings.length,
          openCount: mappedFindings.length,
          fixedFindings: [],
          ignoreRules: [],
          summary: {
            total: mappedFindings.length,
            critical: counts.critical,
            high: counts.high,
            medium: counts.medium,
            low: counts.low,
            skippedSymlinks: 0,
            skippedUnsafePaths: 0,
            ref: selectedRepo.default_branch,
          },
        } as GitHubScanReport);
      } else {
        throw new Error(data.error || "Repository scan returned an unexpected response.");
      }
    } catch (err) {
      setScanError(err instanceof Error ? err.message : "Repository scan failed.");
    } finally {
      setScanning(false);
    }
  };

  const filteredRepos = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return repos.filter((r) => {
      if (repoFilter === "public" && r.private) return false;
      if (repoFilter === "private" && !r.private) return false;
      if (!q) return true;
      return (
        r.full_name.toLowerCase().includes(q) ||
        (r.description || "").toLowerCase().includes(q) ||
        (r.language || "").toLowerCase().includes(q)
      );
    });
  }, [repos, repoFilter, searchQuery]);

  const sortedFindings = useMemo<Finding[]>(() => {
    if (!report) return [];
    const list = [...report.findings];
    list.sort((a, b) => {
      let cmp = 0;
      if (sortBy === "severity") {
        cmp = SEV_ORDER[b.severity] - SEV_ORDER[a.severity] || b.cvssScore - a.cvssScore;
      } else if (sortBy === "cvss") {
        cmp = b.cvssScore - a.cvssScore;
      } else {
        cmp = a.location.localeCompare(b.location);
      }
      return sortAsc ? -cmp : cmp;
    });
    return list;
  }, [report, sortBy, sortAsc]);

  const toggleSort = (field: SortField) => {
    if (sortBy === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortBy(field);
      setSortAsc(field === "location");
    }
  };

  const toggleExpanded = (fp: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(fp)) next.delete(fp);
      else next.add(fp);
      return next;
    });
  };

  const displayRedirectUri = redirectUri || `${window.location.origin}/auth/callback`;

  const handleCopyUri = async () => {
    try {
      await navigator.clipboard.writeText(displayRedirectUri);
      setCopiedUri(true);
      window.setTimeout(() => setCopiedUri(false), 1600);
    } catch {
      // ignore
    }
  };

  const summary = useMemo(() => {
    if (!report) return null;
    if (report.summary) return report.summary;
    const active = report.findings.filter((f) => !f.suppressed);
    return {
      total: active.length,
      critical: active.filter((f) => f.severity === "critical").length,
      high: active.filter((f) => f.severity === "high").length,
      medium: active.filter((f) => f.severity === "medium").length,
      low: active.filter((f) => f.severity === "low").length,
    };
  }, [report]);

  if (checking) {
    return (
      <div className="mx-auto flex min-h-[60vh] w-full max-w-[960px] items-center justify-center">
        <div className="flex items-center gap-2.5 text-sm text-[#8A94A6]">
          <Loader2 className="h-4 w-4 animate-spin text-[#38BDF8]" />
          <span>Checking GitHub connection...</span>
        </div>
      </div>
    );
  }

  return (
    <motion.div
      initial={prefersReduced ? false : { opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.26 }}
      className="mx-auto w-full max-w-[1060px] space-y-6 pb-16"
    >
      {/* Error banner */}
      {authError && (
        <div
          role="alert"
          className="flex flex-col items-start justify-between gap-3 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/[0.08] px-4 py-3.5 text-xs text-[#FCA5A5] sm:flex-row sm:items-center"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
            <span>{authError}</span>
          </div>
          {!connected && (
            <button
              type="button"
              onClick={() => void handleConnect()}
              className="shrink-0 whitespace-nowrap rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/15 px-3 py-1.5 text-xs font-medium text-[#FEE2E2] transition-colors hover:bg-[#EF4444]/25"
            >
              Retry
            </button>
          )}
        </div>
      )}

      {/* UNCONNECTED STATE */}
      {!connected && (
        <div className="flex min-h-[58vh] items-center justify-center">
          <div className="glass-core w-full max-w-md rounded-2xl border border-white/[0.1] p-8 text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-white/[0.12] bg-white/[0.04] text-[#F4F7FA]">
              <Github className="h-6 w-6" />
            </div>
            <h1 className="mt-5 text-2xl font-semibold tracking-tight text-[#F4F7FA]">
              Connect with GitHub
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-[#8A94A6]">
              Authorize read access to pick any public or private repository and run a redacted BRAHMASTRA scan directly on the server.
            </p>
            {pythonBackendReady !== null && (
              <div className="mt-4 inline-flex items-center gap-2 rounded-full border border-white/[0.1] bg-white/[0.04] px-3 py-1 text-[11px] font-medium text-[#CBD5E1]">
                <span className={cn("h-1.5 w-1.5 rounded-full", pythonBackendReady ? "bg-emerald-400" : "bg-amber-400")} />
                {pythonBackendReady ? "Python Engine v0.3 Connected" : "JS Fallback Engine Active"}
                {scanEngine ? ` · Last: ${scanEngine}` : ""}
              </div>
            )}

            <button
              type="button"
              disabled={connecting}
              onClick={() => void handleConnect()}
              className="mt-7 inline-flex h-11 w-full items-center justify-center gap-2.5 rounded-xl bg-[#38BDF8] px-5 text-sm font-semibold text-[#04101A] transition-colors hover:bg-[#5CCBFA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] disabled:opacity-60"
            >
              {connecting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Waiting for GitHub...
                </>
              ) : (
                <>
                  <Github className="h-4 w-4" />
                  Connect with GitHub
                </>
              )}
            </button>

            <p className="mt-4 text-[11px] leading-relaxed text-[#64748B]">
              Tokens remain strictly server-side inside an encrypted HTTP-only session and are revoked on disconnect.
            </p>

            {!configured && (
              <div className="mt-5 rounded-xl border border-white/[0.08] bg-[#06080C]/90 p-3.5 text-left text-[11px] text-[#A9B3C4]">
                <div className="font-medium text-[#F4F7FA]">OAuth callback URL</div>
                <div className="mt-1.5 flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-white/[0.03] px-2.5 py-1.5 font-mono text-[10px] text-[#CBD5E1]">
                  <span className="truncate">{displayRedirectUri}</span>
                  <button
                    type="button"
                    onClick={() => void handleCopyUri()}
                    className="shrink-0 text-[#8A94A6] hover:text-[#38BDF8]"
                    aria-label="Copy callback URL"
                  >
                    {copiedUri ? <Check className="h-3.5 w-3.5 text-[#10B981]" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                </div>
                <p className="mt-2 text-[#64748B]">
                  Add <code className="text-[#CBD5E1]">GITHUB_CLIENT_ID</code> and <code className="text-[#CBD5E1]">GITHUB_CLIENT_SECRET</code> in Settings &gt; Secrets.
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* CONNECTED STATE */}
      {connected && (
        <>
          {/* Header with viewer + Disconnect */}
          <div className="flex flex-col justify-between gap-4 border-b border-white/[0.08] pb-5 sm:flex-row sm:items-center">
            <div className="flex items-center gap-3.5">
              {viewer?.avatar_url ? (
                <img
                  src={viewer.avatar_url}
                  alt={viewer.login}
                  referrerPolicy="no-referrer"
                  className="h-10 w-10 rounded-full border border-white/[0.15] object-cover"
                />
              ) : (
                <div className="flex h-10 w-10 items-center justify-center rounded-full border border-white/[0.15] bg-white/[0.05] text-[#F4F7FA]">
                  <Github className="h-5 w-5" />
                </div>
              )}
              <div>
                <h1 className="text-xl font-semibold tracking-tight text-[#F4F7FA]">
                  {viewer?.login ? `@${viewer.login}` : "GitHub Connected"}
                </h1>
                <p className="text-xs text-[#8A94A6]">
                  {repos.length} {repos.length === 1 ? "repository" : "repositories"} available
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              {!report && (
                <button
                  type="button"
                  disabled={reposLoading}
                  onClick={() => void loadRepos()}
                  className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3 text-xs font-medium text-[#D5DCE6] transition-colors hover:border-white/[0.22] hover:text-[#F4F7FA] disabled:opacity-50"
                >
                  <RefreshCw className={cn("h-3.5 w-3.5", reposLoading && "animate-spin")} />
                  Refresh
                </button>
              )}
              <button
                type="button"
                disabled={disconnecting}
                onClick={() => void handleDisconnect()}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3.5 text-xs font-medium text-[#D5DCE6] transition-colors hover:border-[#EF4444]/40 hover:text-[#FCA5A5] disabled:opacity-50"
              >
                <LogOut className="h-3.5 w-3.5" />
                {disconnecting ? "Disconnecting..." : "Disconnect"}
              </button>
            </div>
          </div>

          {/* RESULTS VIEW */}
          {report && summary ? (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setReport(null);
                    setSelectedRepo(null);
                    setConfirmOwnership(false);
                  }}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[#8A94A6] transition-colors hover:text-[#F4F7FA]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  Back to repositories
                </button>

                {onOpenFullReport && (
                  <button
                    type="button"
                    onClick={() => onOpenFullReport(report)}
                    className="h-8 rounded-lg border border-[#38BDF8]/40 bg-[#38BDF8]/[0.1] px-3 text-xs font-medium text-[#38BDF8] transition-colors hover:bg-[#38BDF8]/[0.18]"
                  >
                    Open Full Workbench
                  </button>
                )}
              </div>

              {/* Executive Summary */}
              <div className="glass-panel rounded-2xl p-6">
                <div className="flex flex-col justify-between gap-4 border-b border-white/[0.07] pb-5 sm:flex-row sm:items-end">
                  <div>
                    <div className="font-mono text-[11px] text-[#38BDF8]">{report.id}</div>
                    <h2 className="mt-1 text-xl font-semibold text-[#F4F7FA]">{report.target}</h2>
                    <p className="mt-1 font-mono text-xs text-[#8A94A6] tabular-nums">
                      {report.filesScanned} files analyzed · {(report.durationMs / 1000).toFixed(2)}s
                      {summary.skippedSymlinks ? ` · ${summary.skippedSymlinks} symlinks skipped` : ""}
                      {summary.skippedUnsafePaths ? ` · ${summary.skippedUnsafePaths} unsafe paths blocked` : ""}
                    </p>
                  </div>
                  <div className="text-left sm:text-right">
                    <div className="text-[11px] uppercase tracking-wider text-[#8A94A6]">Risk Score</div>
                    <div className="font-mono text-3xl font-semibold text-[#F4F7FA] tabular-nums">
                      {report.riskScore.toFixed(1)}
                      <span className="text-sm font-normal text-[#64748B]"> / 10</span>
                    </div>
                  </div>
                </div>

                <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-5">
                  <div className="rounded-xl border border-white/[0.07] bg-[#06080C]/70 p-3.5">
                    <div className="text-[11px] text-[#8A94A6]">Total</div>
                    <div className="mt-1 font-mono text-2xl font-semibold text-[#F4F7FA] tabular-nums">
                      {summary.total}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#EF4444]/25 bg-[#EF4444]/[0.06] p-3.5">
                    <div className="text-[11px] text-[#FCA5A5]">Critical</div>
                    <div className="mt-1 font-mono text-2xl font-semibold text-[#EF4444] tabular-nums">
                      {summary.critical}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#F59E0B]/25 bg-[#F59E0B]/[0.06] p-3.5">
                    <div className="text-[11px] text-[#FCD34D]">High</div>
                    <div className="mt-1 font-mono text-2xl font-semibold text-[#F59E0B] tabular-nums">
                      {summary.high}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#38BDF8]/25 bg-[#38BDF8]/[0.06] p-3.5">
                    <div className="text-[11px] text-[#7DD3FC]">Medium</div>
                    <div className="mt-1 font-mono text-2xl font-semibold text-[#38BDF8] tabular-nums">
                      {summary.medium}
                    </div>
                  </div>
                  <div className="rounded-xl border border-white/[0.08] bg-white/[0.03] p-3.5">
                    <div className="text-[11px] text-[#CBD5E1]">Low</div>
                    <div className="mt-1 font-mono text-2xl font-semibold text-[#D5DCE6] tabular-nums">
                      {summary.low}
                    </div>
                  </div>
                </div>
              </div>

              {/* Sort Controls & Findings List */}
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 className="text-sm font-semibold text-[#F4F7FA]">
                    Findings ({sortedFindings.length})
                  </h3>
                  <div className="flex items-center gap-1.5 text-xs">
                    <span className="mr-1 text-[#64748B]">Sort:</span>
                    {(
                      [
                        { id: "severity", label: "Severity" },
                        { id: "cvss", label: "CVSS" },
                        { id: "location", label: "File" },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => toggleSort(opt.id)}
                        className={cn(
                          "inline-flex h-7 items-center gap-1 rounded-md border px-2.5 text-xs transition-colors",
                          sortBy === opt.id
                            ? "border-[#38BDF8]/45 bg-[#38BDF8]/[0.1] text-[#F4F7FA]"
                            : "border-white/[0.08] bg-white/[0.02] text-[#8A94A6] hover:text-[#D5DCE6]"
                        )}
                      >
                        {opt.label}
                        {sortBy === opt.id && <ArrowUpDown className="h-3 w-3 text-[#38BDF8]" />}
                      </button>
                    ))}
                  </div>
                </div>

                {sortedFindings.length === 0 ? (
                  <div className="glass-panel flex flex-col items-center justify-center rounded-xl px-6 py-12 text-center">
                    <ShieldCheck className="h-8 w-8 text-[#10B981]" />
                    <p className="mt-3 text-sm font-medium text-[#F4F7FA]">
                      No security issues matched in this snapshot
                    </p>
                    <p className="mt-1 text-xs text-[#8A94A6]">
                      All scanned files passed static, secret, dependency, and IaC checks.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {sortedFindings.map((f) => {
                      const open = expandedIds.has(f.fingerprint);
                      return (
                        <div key={f.fingerprint} className="glass-panel overflow-hidden rounded-xl">
                          <button
                            type="button"
                            onClick={() => toggleExpanded(f.fingerprint)}
                            className="flex w-full items-start justify-between gap-4 px-4 py-3.5 text-left transition-colors hover:bg-white/[0.02]"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span
                                  className={cn(
                                    "rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                                    SEV_BADGE[f.severity]
                                  )}
                                >
                                  {f.severity} {f.cvssScore.toFixed(1)}
                                </span>
                                <span className="font-mono text-[10px] text-[#8A94A6]">{f.cwe}</span>
                                <span className="font-mono text-[10px] text-[#64748B]">{f.owasp}</span>
                                {f.suppressed && (
                                  <span className="font-mono text-[10px] text-[#64748B]">· Suppressed</span>
                                )}
                              </div>
                              <div className="mt-1.5 text-sm font-medium text-[#F4F7FA]">{f.title}</div>
                              <div className="mt-0.5 truncate font-mono text-xs text-[#8A94A6]">
                                {f.location}
                                {f.line ? `:${f.line}` : ""}
                              </div>
                            </div>
                            <span className="mt-1 shrink-0 text-[#64748B]">
                              {open ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                            </span>
                          </button>

                          <AnimatePresence initial={false}>
                            {open && (
                              <motion.div
                                initial={{ height: 0, opacity: 0 }}
                                animate={{ height: "auto", opacity: 1 }}
                                exit={{ height: 0, opacity: 0 }}
                                transition={{ duration: 0.18 }}
                                className="overflow-hidden border-t border-white/[0.06] bg-[#06080C]/70"
                              >
                                <div className="space-y-3 p-4 text-xs">
                                  <p className="leading-relaxed text-[#CBD5E1]">{f.description}</p>
                                  <div>
                                    <div className="font-medium text-[#F4F7FA]">Remediation</div>
                                    <p className="mt-1 leading-relaxed text-[#A9B3C4]">{f.remediation}</p>
                                  </div>
                                  {(f.proofRequest || f.proofResponse) && (
                                    <div>
                                      <div className="font-medium text-[#F4F7FA]">Redacted Evidence</div>
                                      <pre className="mt-1.5 overflow-x-auto rounded-lg border border-white/[0.07] bg-[#06080C] p-3 font-mono text-[11px] leading-relaxed text-[#CBD5E1]">
                                        {[f.proofRequest, f.proofResponse].filter(Boolean).join("\n")}
                                      </pre>
                                    </div>
                                  )}
                                </div>
                              </motion.div>
                            )}
                          </AnimatePresence>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          ) : (
            /* PICK REPO & SCAN CONFIRMATION VIEW */
            <div className="space-y-5">
              {/* Ownership Confirmation Panel */}
              <AnimatePresence>
                {selectedRepo && (
                  <motion.div
                    initial={{ opacity: 0, y: -8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -8 }}
                    className="rounded-2xl border border-[#38BDF8]/35 bg-[#0D1420]/90 p-5"
                  >
                    <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
                      <div>
                        <div className="font-mono text-[11px] text-[#38BDF8]">Ready to scan</div>
                        <h2 className="mt-0.5 text-lg font-semibold text-[#F4F7FA]">
                          {selectedRepo.full_name}
                        </h2>
                        <p className="mt-1 flex items-center gap-1.5 font-mono text-xs text-[#8A94A6]">
                          <GitBranch className="h-3.5 w-3.5" />
                          {selectedRepo.default_branch}
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={scanning}
                        onClick={() => setSelectedRepo(null)}
                        className="self-start text-xs text-[#8A94A6] hover:text-[#F4F7FA] disabled:opacity-50"
                      >
                        Cancel
                      </button>
                    </div>

                    <label className="mt-4 flex cursor-pointer items-start gap-3 rounded-xl border border-white/[0.08] bg-[#06080C]/70 p-3.5 text-xs text-[#CBD5E1]">
                      <input
                        type="checkbox"
                        checked={confirmOwnership}
                        disabled={scanning}
                        onChange={(e) => setConfirmOwnership(e.target.checked)}
                        className="mt-0.5 h-4 w-4 shrink-0 rounded border-white/25 bg-[#06080C] accent-[#38BDF8]"
                      />
                      <span>
                        I confirm I have permission to scan this repository
                      </span>
                    </label>

                    {scanError && (
                      <div className="mt-3 flex items-center gap-2 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/[0.08] px-3 py-2 text-xs text-[#FCA5A5]">
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#EF4444]" />
                        <span>{scanError}</span>
                      </div>
                    )}

                    <div className="mt-4 flex items-center justify-end gap-2.5">
                      <button
                        type="button"
                        disabled={!confirmOwnership || scanning}
                        onClick={() => void handleRunScan()}
                        className="inline-flex h-10 items-center gap-2 rounded-xl bg-[#38BDF8] px-5 text-xs font-semibold text-[#04101A] transition-colors hover:bg-[#5CCBFA] disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {scanning ? (
                          <>
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            Scanning repository snapshot...
                          </>
                        ) : (
                          "Run Scan"
                        )}
                      </button>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* Filters & Search */}
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="inline-flex items-center gap-1 rounded-xl border border-white/[0.08] bg-[#06080C]/80 p-1">
                  {(["all", "public", "private"] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setRepoFilter(tab)}
                      className={cn(
                        "rounded-lg px-3 py-1.5 text-xs font-medium capitalize transition-colors",
                        repoFilter === tab
                          ? "bg-[#38BDF8]/15 text-[#F4F7FA]"
                          : "text-[#8A94A6] hover:text-[#D5DCE6]"
                      )}
                    >
                      {tab}
                    </button>
                  ))}
                </div>

                <div className="relative w-full sm:w-72">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search repositories..."
                    className="h-9 w-full rounded-xl border border-white/[0.1] bg-[#06080C]/80 pl-9 pr-3 text-xs text-[#F4F7FA] placeholder:text-[#5B6577] focus:border-[#38BDF8]/60 focus:outline-none focus:ring-2 focus:ring-[#38BDF8]/20"
                  />
                </div>
              </div>

              {reposError && (
                <div className="rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/[0.08] px-4 py-3 text-xs text-[#FCA5A5]">
                  {reposError}
                </div>
              )}

              {/* Repo Rows */}
              {reposLoading ? (
                <div className="glass-panel flex items-center justify-center gap-2 rounded-2xl py-16 text-xs text-[#8A94A6]">
                  <Loader2 className="h-4 w-4 animate-spin text-[#38BDF8]" />
                  Loading your GitHub repositories...
                </div>
              ) : filteredRepos.length === 0 ? (
                <div className="glass-panel rounded-2xl py-14 text-center text-xs text-[#8A94A6]">
                  {repos.length === 0
                    ? "No repositories found on this GitHub account."
                    : "No repositories match your current filter."}
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredRepos.map((repo) => (
                    <div
                      key={repo.id}
                      className="glass-panel flex flex-col justify-between gap-3 rounded-xl px-4 py-3.5 transition-colors hover:border-white/[0.16] sm:flex-row sm:items-center"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-mono text-sm font-medium text-[#F4F7FA]">
                            {repo.full_name}
                          </span>
                          <span
                            className={cn(
                              "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium",
                              repo.private
                                ? "border-[#F59E0B]/30 bg-[#F59E0B]/[0.08] text-[#FCD34D]"
                                : "border-white/[0.1] bg-white/[0.04] text-[#94A3B8]"
                            )}
                          >
                            {repo.private ? <Lock className="h-2.5 w-2.5" /> : <Unlock className="h-2.5 w-2.5" />}
                            {repo.private ? "Private" : "Public"}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#8A94A6]">
                          <span className="inline-flex items-center gap-1">
                            <GitBranch className="h-3 w-3" />
                            {repo.default_branch}
                          </span>
                          {repo.language && (
                            <>
                              <span>·</span>
                              <span>{repo.language}</span>
                            </>
                          )}
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => handleSelectRepo(repo)}
                        className="h-8 shrink-0 whitespace-nowrap rounded-lg border border-white/[0.12] bg-white/[0.04] px-3.5 text-xs font-medium text-[#F4F7FA] transition-colors hover:border-[#38BDF8]/50 hover:bg-[#38BDF8]/[0.1]"
                      >
                        Scan Repo
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </motion.div>
  );
}
