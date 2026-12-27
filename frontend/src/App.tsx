import { Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { SpaceBackground, SpaceFlightMode } from "@/src/components/SpaceBackground";
import { TargetConsole } from "@/src/components/TargetConsole";
import { IntroSequence } from "@/src/components/IntroSequence";
import { useFirebaseAuth } from "@/src/components/FirebaseProvider";
import { SCAN_MODULES } from "@/src/data/modules";

const ScanTelemetryView = lazy(() =>
  import("@/src/components/ScanTelemetryView").then((m) => ({ default: m.ScanTelemetryView }))
);
const ResultsWorkbench = lazy(() =>
  import("@/src/components/ResultsWorkbench").then((m) => ({ default: m.ResultsWorkbench }))
);
const HistoryView = lazy(() =>
  import("@/src/components/SecondaryViews").then((m) => ({ default: m.HistoryView }))
);
const ModulesView = lazy(() =>
  import("@/src/components/SecondaryViews").then((m) => ({ default: m.ModulesView }))
);
const MethodologyView = lazy(() =>
  import("@/src/components/SecondaryViews").then((m) => ({ default: m.MethodologyView }))
);
const GitHubConnectView = lazy(() =>
  import("@/src/components/GitHubConnectView").then((m) => ({ default: m.GitHubConnectView }))
);
import {
  calculateRiskScore,
  deleteHistoryItem,
  executeScanEngine,
  loadBaseline,
  loadHistory,
  saveBaseline,
  saveReportToHistory,
} from "@/src/engine/analyzer";
import {
  CloudScanRecord,
  deleteCloudScan,
  importLocalHistoryToCloud,
  loadCloudBaselineScanId,
  loadCloudScanFindings,
  loadCloudScanHistory,
  saveCloudBaselineScanId,
  saveScanToCloud,
  updateCloudFindingSuppression,
} from "@/src/engine/cloudSync";
import {
  AppView,
  Finding,
  LiveScanMetrics,
  ScanReport,
  ScanStage,
  ScanTargetConfig,
  TelemetryLog,
} from "@/src/types/scanner";
import { cn } from "@/src/lib/utils";

const INITIAL_METRICS: LiveScanMetrics = {
  endpointsCrawled: 0,
  activeModules: 0,
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  suppressed: 0,
  riskScore: 0,
};

const NAV_ITEMS: { id: AppView; label: string }[] = [
  { id: "console", label: "Console" },
  { id: "github", label: "GitHub" },
  { id: "modules", label: "Modules" },
  { id: "history", label: "History" },
  { id: "methodology", label: "Methodology" },
];

const INTRO_SEEN_KEY = "brahmastra_intro_seen_v1";

export default function App() {
  const { user, authReady, isSigningIn, authError, signInWithGoogle, signOutUser, clearAuthError } =
    useFirebaseAuth();

  const [showIntro, setShowIntro] = useState<boolean>(() => {
    try {
      return !localStorage.getItem(INTRO_SEEN_KEY);
    } catch {
      return true;
    }
  });
  const [introWarpBurst, setIntroWarpBurst] = useState(false);

  const [view, setView] = useState<AppView>("console");
  const [stage, setStage] = useState<ScanStage>("idle");
  const [isDragging, setIsDragging] = useState(false);
  const [githubInitialError, setGithubInitialError] = useState<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const ghStatus = params.get("github");
    const ghError = params.get("github_error");
    if (ghStatus === "connected" || ghError) {
      setShowIntro(false);
      setView("github");
      if (ghError) setGithubInitialError(ghError);
      params.delete("github");
      params.delete("github_error");
      const nextSearch = params.toString();
      const nextUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`;
      window.history.replaceState({}, "", nextUrl);
    }
  }, []);

  const [localHistory, setLocalHistory] = useState<ScanReport[]>(() => loadHistory());
  const [cloudHistory, setCloudHistory] = useState<CloudScanRecord[]>([]);
  const [cloudStatus, setCloudStatus] = useState<"local" | "syncing" | "synced">("local");
  const [cloudError, setCloudError] = useState<string | null>(null);
  const [openingReportId, setOpeningReportId] = useState<string | null>(null);
  const [isImporting, setIsImporting] = useState(false);

  const [baselineId, setBaselineId] = useState<string | null>(() => loadBaseline()?.id ?? null);
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);

  const history = user ? cloudHistory : localHistory;

  const formatCloudError = useCallback((err: unknown): string => {
    if (err instanceof Error) {
      try {
        const parsed = JSON.parse(err.message);
        if (parsed && typeof parsed.error === "string") {
          return parsed.error.includes("Quota exceeded")
            ? "Cloud storage daily quota reached. Your scan remains saved locally until quota resets."
            : parsed.error;
        }
      } catch {
        // plain error
      }
      return err.message;
    }
    return "Cloud sync encountered an unexpected issue.";
  }, []);

  // Load cloud scan history and active baseline once auth is ready and user is signed in
  useEffect(() => {
    if (!authReady) return;
    if (!user) {
      setCloudHistory([]);
      setCloudStatus("local");
      setCloudError(null);
      setBaselineId(loadBaseline()?.id ?? null);
      return;
    }

    let cancelled = false;
    setCloudStatus("syncing");
    setCloudError(null);

    Promise.all([
      loadCloudScanHistory(user.uid),
      loadCloudBaselineScanId(user.uid),
    ])
      .then(([items, cloudBaseline]) => {
        if (cancelled) return;
        setCloudHistory(items);
        if (cloudBaseline !== null) {
          setBaselineId(cloudBaseline);
        }
        setCloudStatus("synced");
      })
      .catch((err) => {
        if (cancelled) return;
        setCloudError(formatCloudError(err));
        setCloudStatus("synced");
      });

    return () => {
      cancelled = true;
    };
  }, [authReady, user, formatCloudError]);

  // Live scanning telemetry state
  const [scanTargetLabel, setScanTargetLabel] = useState("");
  const [activeModuleIndex, setActiveModuleIndex] = useState(0);
  const [discoveredFindings, setDiscoveredFindings] = useState<Finding[]>([]);
  const [progress, setProgress] = useState(0);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [requestsSent, setRequestsSent] = useState(0);
  const [pingCount, setPingCount] = useState(0);
  const [resolving, setResolving] = useState(false);
  const [metrics, setMetrics] = useState<LiveScanMetrics>(INITIAL_METRICS);
  const [logs, setLogs] = useState<TelemetryLog[]>([]);

  const timersRef = useRef<number[]>([]);
  const clockIntervalRef = useRef<number | null>(null);
  const pendingReportRef = useRef<ScanReport | null>(null);
  const abortedRef = useRef(false);

  const clearTimers = useCallback(() => {
    for (const id of timersRef.current) {
      window.clearTimeout(id);
    }
    timersRef.current = [];
    if (clockIntervalRef.current !== null) {
      window.clearInterval(clockIntervalRef.current);
      clockIntervalRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => clearTimers();
  }, [clearTimers]);

  const finishScan = useCallback((report: ScanReport) => {
    clearTimers();
    setActiveReport(report);
    setLocalHistory(saveReportToHistory(report));
    setProgress(100);
    setStage("results");
    setView("console");

    if (user) {
      setCloudStatus("syncing");
      setCloudError(null);
      saveScanToCloud(user.uid, report)
        .then((saved) => {
          setCloudHistory((prev) => [saved, ...prev.filter((r) => r.id !== saved.id)].slice(0, 20));
          setCloudStatus("synced");
        })
        .catch((err) => {
          setCloudError(formatCloudError(err));
          setCloudStatus("synced");
        });
    }
  }, [clearTimers, user, formatCloudError]);

  const pushLog = useCallback((level: TelemetryLog["level"], module: string, message: string) => {
    setLogs((prev) => [
      ...prev,
      {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        ts: Date.now(),
        level,
        module,
        message,
      },
    ]);
  }, []);

  const handleStartScan = useCallback(
    async (config: ScanTargetConfig) => {
      if (!user) return;
      clearTimers();
      abortedRef.current = false;
      pendingReportRef.current = null;

      setView("console");
      setStage("scanning");
      setScanTargetLabel(config.targetLabel);
      setActiveModuleIndex(0);
      setDiscoveredFindings([]);
      setProgress(4);
      setElapsedMs(0);
      setRequestsSent(0);
      setPingCount(0);
      setResolving(false);
      setMetrics(INITIAL_METRICS);
      setLogs([
        {
          id: `init-${Date.now()}`,
          ts: Date.now(),
          level: "info",
          module: "CORE",
          message: `Initialized 13-module assessment targeting ${config.targetLabel}`,
        },
      ]);

      const startedAt = Date.now();
      clockIntervalRef.current = window.setInterval(() => {
        if (abortedRef.current) return;
        setElapsedMs(Date.now() - startedAt);
      }, 100);

      const scanPromise = executeScanEngine(config, startedAt);

      scanPromise
        .then(({ report, passiveProbe }) => {
          if (abortedRef.current) return;
          pendingReportRef.current = report;
          if (passiveProbe) {
            pushLog(
              passiveProbe.reachable ? "ok" : "warn",
              "MOD-01",
              passiveProbe.reachable
                ? `Passive HTTP probe returned ${passiveProbe.statusCode} in ${passiveProbe.elapsedMs}ms`
                : `Passive probe unreachable (${passiveProbe.error || "blocked"}); running static heuristics`
            );
          }
        })
        .catch(() => {
          // Graceful fallback handled below
        });

      const moduleActionMessage: Record<string, string> = {
        "MOD-00": `Crawling route graph, manifests, and exposed entrypoints on ${config.targetLabel}...`,
        "MOD-01": `Inspecting HSTS, CSP, X-Content-Type-Options, CORS & TLS posture...`,
        "MOD-02": `Running AST SAST, Shannon-entropy secret sweep & IaC (Docker/TF/K8s) rules...`,
        "MOD-03": `Validating session boundary entropy, fixation & cookie flags...`,
        "MOD-04": `Replaying object reference matrix for horizontal privilege escalation (IDOR)...`,
        "MOD-05": `Inspecting JWT signing algorithms, GraphQL introspection & API schemas...`,
        "MOD-06": config.oobCanary
          ? `Listening on OOB canary listener & testing outbound SSRF sinks...`
          : `Auditing outbound fetch/redirect sinks for SSRF exposure...`,
        "MOD-07": `Checking upload MIME validation, Zip Slip & path traversal sinks...`,
        "MOD-08": `Auditing 7-ecosystem lockfiles against OSV vulnerability advisories...`,
        "MOD-09": `Probing OWASP LLM Top 10 prompt injection, leakage & output handling...`,
        "MOD-10": `Evaluating Firestore security rules AST for wildcard access & missing claims...`,
        "MOD-11": `Normalizing SARIF 2.1.0, Semgrep, Gitleaks & Trivy findings...`,
        "MOD-12": `Deduplicating fingerprints, applying .brahmastraignore & redacting PII/tokens...`,
      };

      const stepInterval = 620;
      const discoveredSet = new Set<string>();

      SCAN_MODULES.forEach((mod, idx) => {
        const delay = 260 + idx * stepInterval;
        const tid = window.setTimeout(() => {
          if (abortedRef.current) return;

          setActiveModuleIndex(idx);
          const pct = Math.min(98, Math.round(((idx + 1) / SCAN_MODULES.length) * 96));
          setProgress(pct);
          setPingCount((p) => p + 1);
          setRequestsSent((r) => r + Math.max(3, Math.round(mod.checksCount * 0.45)));
          pushLog("info", mod.id, moduleActionMessage[mod.id] || `Running ${mod.name}...`);

          const ready = pendingReportRef.current;
          if (ready) {
            const modFindings = ready.findings.filter(
              (f) => f.moduleId === mod.id && !discoveredSet.has(f.fingerprint)
            );
            const finalExtras =
              idx === SCAN_MODULES.length - 1
                ? ready.findings.filter((f) => !discoveredSet.has(f.fingerprint))
                : [];
            const toReveal = [...modFindings, ...finalExtras];

            toReveal.forEach((f, fIdx) => {
              discoveredSet.add(f.fingerprint);
              const subTid = window.setTimeout(() => {
                if (abortedRef.current) return;
                setDiscoveredFindings((prev) => {
                  if (prev.some((x) => x.fingerprint === f.fingerprint)) return prev;
                  const next = [...prev, f];
                  const activeNext = next.filter((x) => !x.suppressed);
                  setMetrics({
                    endpointsCrawled: Math.round(
                      (ready.endpointsCrawled * (idx + 1)) / SCAN_MODULES.length
                    ),
                    activeModules: idx + 1,
                    critical: activeNext.filter((x) => x.severity === "critical").length,
                    high: activeNext.filter((x) => x.severity === "high").length,
                    medium: activeNext.filter((x) => x.severity === "medium").length,
                    low: activeNext.filter((x) => x.severity === "low").length,
                    suppressed: next.filter((x) => x.suppressed).length,
                    riskScore: calculateRiskScore(next),
                  });
                  return next;
                });
                pushLog(
                  f.severity === "critical" ? "crit" : f.severity === "high" ? "warn" : "info",
                  f.moduleId,
                  `Detected [${f.severity.toUpperCase()} ${f.cvssScore.toFixed(1)}] ${f.title} (${f.location})`
                );
              }, 160 + fIdx * 150);
              timersRef.current.push(subTid);
            });

            setMetrics((prev) => ({
              ...prev,
              endpointsCrawled: Math.max(
                prev.endpointsCrawled,
                Math.round((ready.endpointsCrawled * (idx + 1)) / SCAN_MODULES.length)
              ),
              activeModules: idx + 1,
            }));
          }
        }, delay);
        timersRef.current.push(tid);
      });

      const totalWait = 260 + SCAN_MODULES.length * stepInterval + 520;
      const finalTimer = window.setTimeout(async () => {
        if (abortedRef.current) return;
        const resolved = pendingReportRef.current ?? (await scanPromise).report;
        if (abortedRef.current) return;
        const active = resolved.findings.filter((f) => !f.suppressed);
        setDiscoveredFindings(resolved.findings);
        setProgress(100);
        setResolving(true);
        setMetrics({
          endpointsCrawled: resolved.endpointsCrawled,
          activeModules: 13,
          critical: active.filter((f) => f.severity === "critical").length,
          high: active.filter((f) => f.severity === "high").length,
          medium: active.filter((f) => f.severity === "medium").length,
          low: active.filter((f) => f.severity === "low").length,
          suppressed: resolved.suppressedCount,
          riskScore: resolved.riskScore,
        });
        pushLog("ok", "CORE", `All 13 modules complete — ${active.length} active findings verified and redacted.`);

        // Hold briefly so the emerald sigil resolve & shockwave ripple shine before morphing to report
        const revealTid = window.setTimeout(() => {
          if (!abortedRef.current) finishScan(resolved);
        }, 1150);
        timersRef.current.push(revealTid);
      }, totalWait);
      timersRef.current.push(finalTimer);
    },
    [clearTimers, finishScan, pushLog, user]
  );

  const handleSkipScan = useCallback(() => {
    if (pendingReportRef.current) {
      finishScan(pendingReportRef.current);
    }
  }, [finishScan]);

  const handleAbortScan = useCallback(() => {
    abortedRef.current = true;
    clearTimers();
    setStage("idle");
    setProgress(0);
    setLogs([]);
  }, [clearTimers]);

  const handleNewScan = useCallback(() => {
    abortedRef.current = true;
    clearTimers();
    setStage("idle");
    setView("console");
    setActiveReport(null);
    setIsDragging(false);
  }, [clearTimers]);

  const handleToggleSuppress = useCallback((fingerprint: string) => {
    setActiveReport((prev) => {
      if (!prev) return prev;
      let nextSuppressedState = false;
      const nextFindings = prev.findings.map((f) => {
        if (f.fingerprint === fingerprint) {
          nextSuppressedState = !f.suppressed;
          return { ...f, suppressed: nextSuppressedState };
        }
        return f;
      });
      const suppressedCount = nextFindings.filter((f) => f.suppressed).length;
      const activeNext = nextFindings.filter((f) => !f.suppressed);
      const updated: ScanReport = {
        ...prev,
        findings: nextFindings,
        suppressedCount,
        riskScore: calculateRiskScore(nextFindings),
      };
      setLocalHistory(saveReportToHistory(updated));

      if (user) {
        setCloudHistory((hist) =>
          hist.map((item) =>
            item.id === updated.id
              ? {
                  ...updated,
                  findingsLoaded: true,
                  summaryFindingsCount: nextFindings.length,
                  summaryCriticalCount: activeNext.filter((f) => f.severity === "critical").length,
                  summaryHighCount: activeNext.filter((f) => f.severity === "high").length,
                }
              : item
          )
        );
        updateCloudFindingSuppression(user.uid, updated, fingerprint, nextSuppressedState).catch(
          (err) => setCloudError(formatCloudError(err))
        );
      }

      return updated;
    });
  }, [user, formatCloudError]);

  const handleSetBaseline = useCallback(() => {
    if (!activeReport) return;
    saveBaseline(activeReport);
    setBaselineId(activeReport.id);
    if (user) {
      saveCloudBaselineScanId(user.uid, activeReport.id).catch((err) =>
        setCloudError(formatCloudError(err))
      );
    }
  }, [activeReport, user, formatCloudError]);

  const handleOpenHistoryReport = useCallback(async (report: ScanReport) => {
    clearTimers();
    const cloudRec = report as Partial<CloudScanRecord>;

    if (user && cloudRec.findingsLoaded === false) {
      setOpeningReportId(report.id);
      setCloudError(null);
      try {
        const { findings, fixedFindings } = await loadCloudScanFindings(user.uid, report.id);
        const hydrated: CloudScanRecord = {
          ...report,
          findings,
          fixedFindings,
          findingsLoaded: true,
          summaryFindingsCount: findings.length,
          summaryCriticalCount: findings.filter((f) => !f.suppressed && f.severity === "critical").length,
          summaryHighCount: findings.filter((f) => !f.suppressed && f.severity === "high").length,
        };
        setCloudHistory((prev) => prev.map((item) => (item.id === hydrated.id ? hydrated : item)));
        setActiveReport(hydrated);
        setStage("results");
        setView("console");
      } catch (err) {
        setCloudError(formatCloudError(err));
      } finally {
        setOpeningReportId(null);
      }
      return;
    }

    setActiveReport(report);
    setStage("results");
    setView("console");
  }, [clearTimers, user, formatCloudError]);

  const handleDeleteHistoryReport = useCallback((id: string) => {
    setLocalHistory(deleteHistoryItem(id));
    if (user) {
      setCloudHistory((prev) => prev.filter((item) => item.id !== id));
      deleteCloudScan(user.uid, id).catch((err) => setCloudError(formatCloudError(err)));
      if (baselineId === id) {
        setBaselineId(null);
        saveCloudBaselineScanId(user.uid, "").catch((err) => setCloudError(formatCloudError(err)));
      }
    }
    if (activeReport?.id === id) {
      setActiveReport(null);
      setStage("idle");
    }
  }, [activeReport?.id, baselineId, user, formatCloudError]);

  const localImportCandidates = user
    ? localHistory.filter((lr) => !cloudHistory.some((cr) => cr.id === lr.id))
    : [];

  const handleImportLocal = useCallback(async () => {
    if (!user || localImportCandidates.length === 0) return;
    setIsImporting(true);
    setCloudError(null);
    setCloudStatus("syncing");
    try {
      const existingIds = new Set(cloudHistory.map((c) => c.id));
      const uploaded = await importLocalHistoryToCloud(user.uid, localHistory, existingIds);
      if (uploaded.length > 0) {
        setCloudHistory((prev) =>
          [...uploaded, ...prev.filter((p) => !uploaded.some((u) => u.id === p.id))]
            .sort((a, b) => b.timestamp - a.timestamp)
            .slice(0, 20)
        );
      }
      setCloudStatus("synced");
    } catch (err) {
      setCloudError(formatCloudError(err));
      setCloudStatus("synced");
    } finally {
      setIsImporting(false);
    }
  }, [user, localImportCandidates.length, cloudHistory, localHistory, formatCloudError]);

  const handleEnterFromIntro = useCallback(() => {
    try {
      localStorage.setItem(INTRO_SEEN_KEY, "1");
    } catch {
      // ignore storage errors
    }
    setShowIntro(false);
  }, []);

  const handleReplayIntro = useCallback(() => {
    setIntroWarpBurst(false);
    setShowIntro(true);
  }, []);

  // Space warp canvas flight speed reacts directly to app state
  const flightMode: SpaceFlightMode =
    introWarpBurst || stage === "scanning"
      ? "scanning"
      : isDragging
        ? "drag"
        : stage === "results" || view !== "console"
          ? "results"
          : "idle";

  return (
    <MotionConfig reducedMotion="user">
      <div className="relative min-h-screen w-full overflow-x-hidden bg-[#06080C] text-[#F4F7FA]">
        {/* Persistent 60fps Deep Space Warp Starfield + Beams + Grain */}
        <SpaceBackground mode={flightMode} />

        {/* First-Visit Cinematic Intro Sequence */}
        <AnimatePresence>
          {showIntro && (
            <IntroSequence
              key="brahmastra-intro"
              onEnter={handleEnterFromIntro}
              onWarpBurst={setIntroWarpBurst}
            />
          )}
        </AnimatePresence>

        {/* Strict 3-Zone Top Navigation Bar */}
        <header
          className={cn(
            "sticky top-0 z-40 w-full border-b border-white/[0.06] bg-[#06080C]/65 backdrop-blur-xl transition-opacity duration-300",
            showIntro && "pointer-events-none opacity-0"
          )}
        >
          <div className="mx-auto flex h-16 max-w-[1280px] items-center justify-between gap-8 px-5 sm:px-8">
            {/* Zone 1: Single-line brand wordmark */}
            <button
              type="button"
              onClick={handleNewScan}
              className="whitespace-nowrap shrink-0 text-base font-semibold tracking-[0.18em] text-[#F4F7FA] transition-opacity hover:opacity-85 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] sm:text-lg"
            >
              BRAHMASTRA
            </button>

            {/* Zone 2: Clean single-line navigation links */}
            <nav
              aria-label="Primary navigation"
              className="hidden items-center gap-7 text-[13px] font-medium md:flex"
            >
              {NAV_ITEMS.map((item) => {
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setView(item.id)}
                    className={cn(
                      "relative whitespace-nowrap shrink-0 py-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]",
                      active ? "text-[#F4F7FA]" : "text-[#8A94A6] hover:text-[#E2E8F0]"
                    )}
                  >
                    {item.label}
                    {active && (
                      <motion.span
                        layoutId="nav-underline"
                        transition={{ type: "spring", stiffness: 380, damping: 32 }}
                        className="absolute inset-x-0 -bottom-[21px] h-px bg-[#38BDF8]"
                      />
                    )}
                  </button>
                );
              })}
            </nav>

            {/* Zone 3: Single primary action + quiet account trigger */}
            <div className="flex shrink-0 items-center gap-2.5">
              {authReady && (
                user ? (
                  <button
                    type="button"
                    onClick={() => setView("history")}
                    title={user.email || "Account"}
                    aria-label="Open synced scan history"
                    className="flex h-8 w-8 shrink-0 items-center justify-center overflow-hidden rounded-full border border-white/[0.15] bg-white/[0.06] text-[11px] font-semibold text-[#F4F7FA] transition-colors hover:border-[#38BDF8]/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
                  >
                    {user.photoURL ? (
                      <img
                        src={user.photoURL}
                        alt={user.displayName || user.email || "User"}
                        referrerPolicy="no-referrer"
                        className="h-full w-full object-cover"
                      />
                    ) : (
                      (user.email || "U").slice(0, 1).toUpperCase()
                    )}
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={isSigningIn}
                    onClick={() => void signInWithGoogle()}
                    className="whitespace-nowrap shrink-0 rounded-lg px-2.5 py-2 text-xs font-medium text-[#8A94A6] transition-colors hover:text-[#F4F7FA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] disabled:opacity-50"
                  >
                    {isSigningIn ? "Connecting..." : "Sign In"}
                  </button>
                )
              )}
              <button
                type="button"
                onClick={handleNewScan}
                className="whitespace-nowrap shrink-0 rounded-lg border border-white/[0.12] bg-white/[0.05] px-4 py-2 text-xs font-medium text-[#F4F7FA] transition-colors hover:border-[#38BDF8]/45 hover:bg-[#38BDF8]/[0.1] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              >
                New Scan
              </button>
            </div>
          </div>

          {/* Mobile Compact Nav Row */}
          <div className="flex items-center justify-center gap-6 border-t border-white/[0.05] px-4 py-2 text-xs font-medium md:hidden">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                className={cn(
                  "whitespace-nowrap transition-colors",
                  view === item.id ? "text-[#38BDF8]" : "text-[#8A94A6]"
                )}
              >
                {item.label}
              </button>
            ))}
          </div>
        </header>

        {/* Main Viewport Stage */}
        <main
          className={cn(
            "relative z-10 px-4 pt-10 transition-opacity duration-300 sm:px-8 sm:pt-14",
            showIntro && "pointer-events-none opacity-0"
          )}
        >
          {authError && !(view === "console" && stage === "idle") && view !== "history" && (
            <div className="mx-auto mb-6 flex max-w-[780px] items-start justify-between gap-3 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/[0.1] px-4 py-3 text-xs text-[#FCA5A5]">
              <span>{authError}</span>
              <button
                type="button"
                onClick={clearAuthError}
                className="shrink-0 font-medium text-[#FCA5A5] underline-offset-2 hover:underline"
              >
                Dismiss
              </button>
            </div>
          )}
          <Suspense
            fallback={
              <div className="flex min-h-[240px] items-center justify-center text-xs text-[#8A94A6]">
                Loading module...
              </div>
            }
          >
          <AnimatePresence mode="wait">
            {view === "console" && stage === "idle" && (
              <motion.section
                key="stage-idle"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0, y: -12 }}
                transition={{ duration: 0.25 }}
                className="flex min-h-[calc(100vh-140px)] flex-col items-center justify-center pb-16"
              >
                <div className="mb-8 max-w-2xl text-center sm:mb-10">
                  <motion.h1
                    initial={{ opacity: 0, y: 14 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
                    className="text-balance text-[clamp(2.25rem,4.6vw,3.75rem)] font-semibold leading-[1.08] tracking-[-0.025em] text-[#F4F7FA]"
                  >
                    Full-spectrum defensive vulnerability intelligence.
                  </motion.h1>
                  <motion.p
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.45, delay: 0.08, ease: [0.16, 1, 0.3, 1] }}
                    className="mx-auto mt-4 max-w-xl text-[15px] leading-relaxed text-[#8A94A6]"
                  >
                    Analyze source archives, IaC manifests, Firestore rules, API endpoints, and OWASP LLM Top 10 adapters with CVSS 3.1 precision and automatic secret redaction.
                  </motion.p>
                </div>

                <TargetConsole
                  onStartScan={handleStartScan}
                  onDragStateChange={setIsDragging}
                />

                {/* Quiet unboxed capability summary below the focal anchor */}
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ delay: 0.22, duration: 0.4 }}
                  className="mt-8 flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 text-center text-xs text-[#6E7A8D]"
                >
                  <span>OWASP Top 10</span>
                  <span aria-hidden="true">·</span>
                  <span>LLM Top 10</span>
                  <span aria-hidden="true">·</span>
                  <span>AST SAST &amp; Secrets</span>
                  <span aria-hidden="true">·</span>
                  <span>7-Lockfile SCA</span>
                  <span aria-hidden="true">·</span>
                  <span>SSRF / OOB Canary</span>
                  <span aria-hidden="true">·</span>
                  <span>SARIF 2.1.0 Export</span>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={handleReplayIntro}
                    className="text-[#8A94A6] underline-offset-4 transition-colors hover:text-[#38BDF8] hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
                  >
                    Replay Intro
                  </button>
                </motion.div>
              </motion.section>
            )}

            {view === "console" && stage === "scanning" && (
              <motion.section
                key="stage-scanning"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="flex min-h-[calc(100vh-140px)] flex-col items-center justify-center pb-16"
              >
                <ScanTelemetryView
                  targetLabel={scanTargetLabel}
                  activeModuleIndex={activeModuleIndex}
                  progress={progress}
                  elapsedMs={elapsedMs}
                  estimatedTotalMs={260 + SCAN_MODULES.length * 620 + 520}
                  requestsSent={requestsSent}
                  pingCount={pingCount}
                  resolving={resolving}
                  metrics={metrics}
                  discoveredFindings={discoveredFindings}
                  logs={logs}
                  onSkip={handleSkipScan}
                  onAbort={handleAbortScan}
                />
              </motion.section>
            )}

            {view === "console" && stage === "results" && activeReport && (
              <motion.section key="stage-results" className="pt-2">
                <ResultsWorkbench
                  report={activeReport}
                  baselineId={baselineId}
                  onToggleSuppress={handleToggleSuppress}
                  onSetBaseline={handleSetBaseline}
                  onNewScan={handleNewScan}
                />
              </motion.section>
            )}

            {view === "github" && (
              <GitHubConnectView
                key="view-github"
                initialError={githubInitialError}
                onClearInitialError={() => setGithubInitialError(null)}
                onOpenFullReport={finishScan}
              />
            )}

            {view === "modules" && (
              <ModulesView key="view-modules" onStartScan={handleNewScan} />
            )}

            {view === "history" && (
              <HistoryView
                key="view-history"
                history={history}
                baselineId={baselineId}
                onOpenReport={handleOpenHistoryReport}
                onDeleteReport={handleDeleteHistoryReport}
                onNewScan={handleNewScan}
                openingReportId={openingReportId}
                cloudStatus={cloudStatus}
                userEmail={user?.email ?? null}
                userPhotoUrl={user?.photoURL ?? null}
                isSigningIn={isSigningIn}
                authError={authError}
                cloudError={cloudError}
                localImportCount={localImportCandidates.length}
                isImporting={isImporting}
                onSignIn={() => void signInWithGoogle()}
                onSignOut={() => void signOutUser()}
                onImportLocal={() => void handleImportLocal()}
              />
            )}

            {view === "methodology" && <MethodologyView key="view-methodology" />}
          </AnimatePresence>
          </Suspense>
        </main>
      </div>
    </MotionConfig>
  );
}
