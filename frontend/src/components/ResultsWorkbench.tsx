import { useMemo, useState } from "react";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import {
  BookmarkCheck,
  Check,
  ChevronDown,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  RotateCcw,
  Search,
  ShieldCheck,
} from "lucide-react";
import { BaselineStatus, ExportFormat, Finding, ScanReport, Severity } from "@/src/types/scanner";
import { NumberTicker } from "@/src/components/NumberTicker";
import { buildBrahmastraIgnore, exportReport } from "@/src/engine/exporters";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/src/components/ui/dropdown-menu";
import { cn, downloadTextFile, formatDateShort } from "@/src/lib/utils";

interface ResultsWorkbenchProps {
  report: ScanReport;
  baselineId: string | null;
  onToggleSuppress: (fingerprint: string) => void;
  onSetBaseline: () => void;
  onNewScan: () => void;
}

const SEV_COLOR: Record<Severity, string> = {
  critical: "#EF4444",
  high: "#F59E0B",
  medium: "#EAB308",
  low: "#38BDF8",
};

const SEV_TEXT_CLASS: Record<Severity, string> = {
  critical: "text-[#EF4444]",
  high: "text-[#F59E0B]",
  medium: "text-[#EAB308]",
  low: "text-[#38BDF8]",
};

export function ResultsWorkbench({
  report,
  baselineId,
  onToggleSuppress,
  onSetBaseline,
  onNewScan,
}: ResultsWorkbenchProps) {
  const prefersReduced = useReducedMotion();
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [moduleFilter, setModuleFilter] = useState("all");
  const [tagFilter, setTagFilter] = useState("all");
  const [diffFilter, setDiffFilter] = useState<"all" | BaselineStatus>("all");
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(
    report.findings[0]?.fingerprint || null
  );
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [baselineSavedToast, setBaselineSavedToast] = useState(false);

  const activeFindings = useMemo(
    () => report.findings.filter((f) => !f.suppressed),
    [report.findings]
  );

  const counts = useMemo(
    () => ({
      critical: activeFindings.filter((f) => f.severity === "critical").length,
      high: activeFindings.filter((f) => f.severity === "high").length,
      medium: activeFindings.filter((f) => f.severity === "medium").length,
      low: activeFindings.filter((f) => f.severity === "low").length,
    }),
    [activeFindings]
  );

  const totalActive = activeFindings.length;
  const availableModules = useMemo(
    () => Array.from(new Set(report.findings.map((f) => f.moduleId))).sort(),
    [report.findings]
  );

  const availableTags = useMemo(() => {
    const set = new Set<string>();
    for (const f of report.findings) {
      set.add(f.cwe);
      if (f.owasp) set.add(f.owasp.split(" ")[0]);
      if (f.llmTag) set.add(f.llmTag.split(" ")[0]);
    }
    return Array.from(set).sort();
  }, [report.findings]);

  const displayedFindings = useMemo(() => {
    const source: Finding[] =
      diffFilter === "fixed"
        ? report.fixedFindings
        : report.findings.filter((f) => (showSuppressed ? true : !f.suppressed));

    const q = search.trim().toLowerCase();

    return source.filter((f) => {
      if (diffFilter !== "all" && diffFilter !== "fixed" && f.baselineStatus !== diffFilter) {
        return false;
      }
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (moduleFilter !== "all" && f.moduleId !== moduleFilter) return false;
      if (tagFilter !== "all") {
        const matches =
          f.cwe === tagFilter ||
          f.owasp.startsWith(tagFilter) ||
          (f.llmTag?.startsWith(tagFilter) ?? false);
        if (!matches) return false;
      }
      if (q) {
        const hay = `${f.title} ${f.location} ${f.cwe} ${f.owasp} ${f.moduleId} ${f.description} ${f.llmTag || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report.findings, report.fixedFindings, diffFilter, showSuppressed, severityFilter, moduleFilter, tagFilter, search]);

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard blocked in restricted contexts
    }
  };

  const handleSetBaseline = () => {
    onSetBaseline();
    setBaselineSavedToast(true);
    window.setTimeout(() => setBaselineSavedToast(false), 2000);
  };

  const handleExport = (fmt: ExportFormat) => {
    exportReport(report, fmt);
  };

  const gaugeRadius = 42;
  const gaugeCircumference = 2 * Math.PI * gaugeRadius;
  const gaugeStrokeColor =
    report.riskScore >= 8
      ? "#EF4444"
      : report.riskScore >= 6
        ? "#F59E0B"
        : report.riskScore >= 3
          ? "#EAB308"
          : "#10B981";
  const gaugeOffset = gaugeCircumference * (1 - Math.min(1, report.riskScore / 10));

  const isCurrentBaseline = baselineId === report.id;

  return (
    <motion.div
      initial={prefersReduced ? false : { opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.32, ease: [0.16, 1, 0.3, 1] }}
      className="mx-auto w-full max-w-[1200px] space-y-6 pb-16"
    >
      {/* Header Summary Strip */}
      <div className="flex flex-col justify-between gap-4 border-b border-white/[0.08] pb-5 md:flex-row md:items-end">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs text-[#8A94A6]">
            <span className="font-mono text-[#38BDF8]">{report.id}</span>
            <span aria-hidden="true">·</span>
            <span>{formatDateShort(report.timestamp)}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{(report.durationMs / 1000).toFixed(2)}s</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{report.filesScanned} source(s)</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{report.endpointsCrawled} endpoints</span>
          </div>
          <h1 className="mt-1.5 truncate text-2xl font-semibold tracking-tight text-[#F4F7FA] sm:text-3xl">
            {report.target}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={handleSetBaseline}
            className={cn(
              "inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg border px-3 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]",
              isCurrentBaseline || baselineSavedToast
                ? "border-[#10B981]/45 bg-[#10B981]/10 text-[#10B981]"
                : "border-white/[0.1] bg-white/[0.03] text-[#D5DCE6] hover:border-white/25 hover:text-[#F4F7FA]"
            )}
          >
            <BookmarkCheck className="h-3.5 w-3.5" />
            {baselineSavedToast
              ? "Baseline Saved"
              : isCurrentBaseline
                ? "Active Baseline"
                : "Set as Baseline"}
          </button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                className="inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.1] bg-white/[0.03] px-3 text-xs font-medium text-[#D5DCE6] transition-colors hover:border-[#38BDF8]/45 hover:text-[#F4F7FA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              >
                <Download className="h-3.5 w-3.5" />
                Export
                <ChevronDown className="h-3.5 w-3.5 opacity-70" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={() => handleExport("sarif")}>
                <span>SARIF 2.1.0</span>
                <span className="font-mono text-[10px] text-[#8A94A6]">.sarif.json</span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => handleExport("json")}>
                <span>JSON Report</span>
                <span className="font-mono text-[10px] text-[#8A94A6]">.json</span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => handleExport("markdown")}>
                <span>Markdown Summary</span>
                <span className="font-mono text-[10px] text-[#8A94A6]">.md</span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => handleExport("html")}>
                <span>Executive HTML</span>
                <span className="font-mono text-[10px] text-[#8A94A6]">.html</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onSelect={() =>
                  downloadTextFile(
                    ".brahmastraignore",
                    buildBrahmastraIgnore(report),
                    "text/plain"
                  )
                }
              >
                <span>Suppression Rules</span>
                <span className="font-mono text-[10px] text-[#8A94A6]">.brahmastraignore</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          <button
            type="button"
            onClick={onNewScan}
            className="inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg bg-[#38BDF8] px-3.5 text-xs font-semibold text-[#04101A] transition-colors hover:bg-[#5CCBFA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            New Scan
          </button>
        </div>
      </div>

      {/* Top KPI Strip: Animated CVSS Gauge + Severity Bar + Baseline Diff */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Radial CVSS Risk Gauge */}
        <div className="glass-panel flex items-center gap-5 rounded-2xl p-5 lg:col-span-4">
          <div className="relative h-24 w-24 shrink-0">
            <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
              <circle
                cx="50"
                cy="50"
                r={gaugeRadius}
                stroke="rgba(255,255,255,0.08)"
                strokeWidth="7"
                fill="none"
              />
              <motion.circle
                cx="50"
                cy="50"
                r={gaugeRadius}
                stroke={gaugeStrokeColor}
                strokeWidth="7"
                strokeLinecap="round"
                fill="none"
                strokeDasharray={gaugeCircumference}
                initial={{ strokeDashoffset: gaugeCircumference }}
                animate={{ strokeDashoffset: gaugeOffset }}
                transition={{ duration: 0.75, ease: [0.16, 1, 0.3, 1] }}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <NumberTicker
                value={report.riskScore}
                decimals={1}
                className="text-2xl font-semibold text-[#F4F7FA]"
              />
              <span className="font-mono text-[10px] text-[#8A94A6]">/ 10.0</span>
            </div>
          </div>

          <div className="min-w-0">
            <div className="text-xs text-[#8A94A6]">Cumulative Risk Score</div>
            <div className="mt-1 text-base font-semibold text-[#F4F7FA]">
              {report.riskScore >= 8
                ? "Critical Exposure"
                : report.riskScore >= 6
                  ? "Elevated Risk"
                  : report.riskScore >= 3
                    ? "Moderate Risk"
                    : "Hardened Posture"}
            </div>
            <div className="mt-1.5 text-xs text-[#8A94A6]">
              <span className="font-mono tabular-nums text-[#D5DCE6]">{totalActive}</span> active
              <span className="mx-1.5">·</span>
              <span className="font-mono tabular-nums text-[#D5DCE6]">{report.suppressedCount}</span> suppressed
            </div>
          </div>
        </div>

        {/* Severity Distribution Bar */}
        <div className="glass-panel flex flex-col justify-between rounded-2xl p-5 lg:col-span-5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-[#8A94A6]">Severity Distribution</span>
            <span className="font-mono tabular-nums text-[#CBD5E1]">{totalActive} findings</span>
          </div>

          <div className="my-3.5 flex h-3 w-full overflow-hidden rounded-full bg-white/[0.06]">
            {totalActive > 0 ? (
              (["critical", "high", "medium", "low"] as Severity[]).map((sev) => {
                const pct = (counts[sev] / totalActive) * 100;
                if (pct === 0) return null;
                return (
                  <motion.div
                    key={sev}
                    initial={{ width: 0 }}
                    animate={{ width: `${pct}%` }}
                    transition={{ duration: 0.55, ease: [0.16, 1, 0.3, 1] }}
                    style={{ backgroundColor: SEV_COLOR[sev] }}
                    title={`${sev}: ${counts[sev]}`}
                  />
                );
              })
            ) : (
              <div className="h-full w-full bg-[#10B981]/60" />
            )}
          </div>

          <div className="grid grid-cols-4 gap-2 text-xs">
            {(["critical", "high", "medium", "low"] as Severity[]).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter((cur) => (cur === sev ? "all" : sev))}
                className={cn(
                  "flex flex-col items-start rounded-lg px-2 py-1.5 text-left transition-colors",
                  severityFilter === sev ? "bg-white/[0.09]" : "hover:bg-white/[0.04]"
                )}
              >
                <span className={cn("capitalize text-[11px]", SEV_TEXT_CLASS[sev])}>
                  {sev}
                </span>
                <NumberTicker
                  value={counts[sev]}
                  className="mt-0.5 text-base font-semibold text-[#F4F7FA]"
                />
              </button>
            ))}
          </div>
        </div>

        {/* Baseline Diff Controls */}
        <div className="glass-panel flex flex-col justify-between rounded-2xl p-5 lg:col-span-3">
          <div className="text-xs text-[#8A94A6]">Baseline Diff</div>
          <div className="mt-3 grid grid-cols-2 gap-2">
            {(
              [
                { id: "all", label: "All", count: totalActive, color: "text-[#F4F7FA]" },
                { id: "new", label: "New", count: report.newCount, color: "text-[#F59E0B]" },
                { id: "open", label: "Still Open", count: report.openCount, color: "text-[#38BDF8]" },
                { id: "fixed", label: "Fixed", count: report.fixedCount, color: "text-[#10B981]" },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setDiffFilter(item.id)}
                className={cn(
                  "flex items-center justify-between rounded-lg border px-2.5 py-2 text-xs transition-colors",
                  diffFilter === item.id
                    ? "border-[#38BDF8]/50 bg-[#38BDF8]/[0.1]"
                    : "border-white/[0.06] bg-white/[0.02] hover:border-white/20"
                )}
              >
                <span className="text-[#A9B3C4]">{item.label}</span>
                <span className={cn("font-mono font-semibold tabular-nums", item.color)}>
                  {item.count}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col gap-3 rounded-2xl border border-white/[0.08] bg-[#0D1117]/65 p-3.5 lg:flex-row lg:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search title, CWE, OWASP, file path, or module..."
            aria-label="Search findings"
            className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#06080C]/85 pl-9 pr-3 text-xs text-[#F4F7FA] placeholder:text-[#5B6577] focus:border-[#38BDF8]/60 focus:outline-none focus:ring-1 focus:ring-[#38BDF8]/40"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as "all" | Severity)}
            aria-label="Filter by severity"
            className="h-9 rounded-lg border border-white/[0.08] bg-[#06080C]/90 px-2.5 text-xs text-[#D5DCE6] focus:border-[#38BDF8]/60 focus:outline-none"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            aria-label="Filter by module"
            className="h-9 rounded-lg border border-white/[0.08] bg-[#06080C]/90 px-2.5 font-mono text-xs text-[#D5DCE6] focus:border-[#38BDF8]/60 focus:outline-none"
          >
            <option value="all">All Modules</option>
            {availableModules.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>

          <select
            value={tagFilter}
            onChange={(e) => setTagFilter(e.target.value)}
            aria-label="Filter by OWASP, CWE, or LLM tag"
            className="h-9 rounded-lg border border-white/[0.08] bg-[#06080C]/90 px-2.5 font-mono text-xs text-[#D5DCE6] focus:border-[#38BDF8]/60 focus:outline-none"
          >
            <option value="all">All Tags</option>
            {availableTags.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          {report.suppressedCount > 0 && (
            <button
              type="button"
              onClick={() => setShowSuppressed((s) => !s)}
              className={cn(
                "inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 text-xs transition-colors",
                showSuppressed
                  ? "border-[#38BDF8]/45 bg-[#38BDF8]/10 text-[#38BDF8]"
                  : "border-white/[0.08] bg-white/[0.02] text-[#8A94A6] hover:text-[#F4F7FA]"
              )}
            >
              {showSuppressed ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
              {showSuppressed ? "Showing Suppressed" : `Hidden (${report.suppressedCount})`}
            </button>
          )}
        </div>
      </div>

      {/* Findings List */}
      <div className="space-y-2.5">
        {displayedFindings.length === 0 ? (
          <div className="glass-panel flex flex-col items-center justify-center rounded-2xl px-6 py-14 text-center">
            <ShieldCheck className="h-8 w-8 text-[#10B981]" />
            <h3 className="mt-3 text-base font-medium text-[#F4F7FA]">
              {report.findings.length === 0
                ? "Zero vulnerabilities detected"
                : "No findings match active filters"}
            </h3>
            <p className="mt-1 max-w-md text-xs text-[#8A94A6]">
              {report.findings.length === 0
                ? "All scanned files passed static, IaC, lockfile, and rules assertions without triggering known vulnerability signatures."
                : "Clear your search query or broaden severity, module, and diff selectors to inspect other entries."}
            </p>
            {(search || severityFilter !== "all" || moduleFilter !== "all" || tagFilter !== "all" || diffFilter !== "all") && (
              <button
                type="button"
                onClick={() => {
                  setSearch("");
                  setSeverityFilter("all");
                  setModuleFilter("all");
                  setTagFilter("all");
                  setDiffFilter("all");
                }}
                className="mt-4 rounded-lg border border-white/15 bg-white/[0.04] px-3.5 py-2 text-xs font-medium text-[#F4F7FA] hover:bg-white/[0.08]"
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          displayedFindings.map((finding, idx) => {
            const isOpen = expandedId === finding.fingerprint;
            const isFixed = finding.baselineStatus === "fixed";

            return (
              <motion.div
                key={finding.fingerprint}
                initial={prefersReduced ? false : { opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: Math.min(idx * 0.035, 0.25), duration: 0.24 }}
                className={cn(
                  "overflow-hidden rounded-xl border transition-colors",
                  isOpen
                    ? "border-white/[0.16] bg-[#0D1117]/90"
                    : "border-white/[0.08] bg-[#0D1117]/65 hover:border-white/[0.14]",
                  finding.suppressed && "opacity-65"
                )}
              >
                {/* Row Summary */}
                <button
                  type="button"
                  onClick={() => setExpandedId(isOpen ? null : finding.fingerprint)}
                  className="flex w-full items-start justify-between gap-4 px-5 py-4 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#38BDF8]"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] font-mono">
                      <span className={cn("font-semibold uppercase", SEV_TEXT_CLASS[finding.severity])}>
                        {finding.severity} {finding.cvssScore.toFixed(1)}
                      </span>
                      <span className="text-[#5B6577]">·</span>
                      <span className="text-[#CBD5E1]">{finding.moduleId}</span>
                      <span className="text-[#5B6577]">·</span>
                      <span className="text-[#8A94A6]">{finding.cwe}</span>
                      <span className="text-[#5B6577]">·</span>
                      <span className="text-[#8A94A6]">{finding.owasp}</span>
                      {finding.llmTag && (
                        <>
                          <span className="text-[#5B6577]">·</span>
                          <span className="text-[#38BDF8]">{finding.llmTag}</span>
                        </>
                      )}
                      {isFixed && (
                        <>
                          <span className="text-[#5B6577]">·</span>
                          <span className="text-[#10B981]">Fixed vs baseline</span>
                        </>
                      )}
                      {finding.suppressed && (
                        <>
                          <span className="text-[#5B6577]">·</span>
                          <span className="text-[#8A94A6]">Suppressed</span>
                        </>
                      )}
                    </div>

                    <div className="mt-1.5 text-[15px] font-medium text-[#F4F7FA]">
                      {finding.title}
                    </div>

                    <div className="mt-1 flex items-center gap-1.5 truncate font-mono text-xs text-[#8A94A6]">
                      <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#38BDF8]/80" />
                      <span className="truncate">
                        {finding.location}
                        {finding.line ? `:${finding.line}` : ""}
                      </span>
                    </div>
                  </div>

                  <div className="mt-1 flex shrink-0 items-center gap-3">
                    <span className="hidden text-[11px] capitalize text-[#8A94A6] sm:inline">
                      {finding.confidence} conf.
                    </span>
                    <ChevronDown
                      className={cn(
                        "h-4 w-4 text-[#8A94A6] transition-transform duration-200",
                        isOpen && "rotate-180 text-[#38BDF8]"
                      )}
                    />
                  </div>
                </button>

                {/* Expanded Detail Panel */}
                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div
                      initial={{ opacity: 0, height: 0 }}
                      animate={{ opacity: 1, height: "auto" }}
                      exit={{ opacity: 0, height: 0 }}
                      transition={{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }}
                      className="overflow-hidden border-t border-white/[0.07]"
                    >
                      <div className="space-y-5 px-5 py-5">
                        {/* Technical Attributes */}
                        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
                          <div className="rounded-lg bg-[#06080C]/75 p-3">
                            <div className="text-[#64748B]">CVSS 3.1 Vector</div>
                            <div className="mt-1 break-all font-mono text-[11px] text-[#E2E8F0]">
                              {finding.cvssVector}
                            </div>
                          </div>
                          <div className="rounded-lg bg-[#06080C]/75 p-3">
                            <div className="text-[#64748B]">Fingerprint</div>
                            <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-[#38BDF8]">
                              <span className="truncate">{finding.fingerprint}</span>
                              <button
                                type="button"
                                onClick={() => handleCopy(`fp-${finding.fingerprint}`, finding.fingerprint)}
                                className="text-[#8A94A6] hover:text-[#F4F7FA]"
                                aria-label="Copy fingerprint"
                              >
                                {copiedKey === `fp-${finding.fingerprint}` ? (
                                  <Check className="h-3.5 w-3.5 text-[#10B981]" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </button>
                            </div>
                          </div>
                          <div className="rounded-lg bg-[#06080C]/75 p-3">
                            <div className="text-[#64748B]">Evidence Source</div>
                            <div className="mt-1 capitalize text-[#E2E8F0]">
                              {finding.evidenceSource.replace("-", " ")} · {finding.confidence} confidence
                            </div>
                          </div>
                        </div>

                        {/* Analysis & Remediation */}
                        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
                          <div>
                            <h4 className="text-xs font-medium text-[#CBD5E1]">Impact & Analysis</h4>
                            <p className="mt-1.5 text-sm leading-relaxed text-[#A9B3C4]">
                              {finding.description}
                            </p>
                          </div>
                          <div>
                            <h4 className="text-xs font-medium text-[#10B981]">Recommended Remediation</h4>
                            <p className="mt-1.5 text-sm leading-relaxed text-[#CBD5E1]">
                              {finding.remediation}
                            </p>
                            {finding.patchExample && (
                              <pre className="mt-2.5 overflow-x-auto rounded-lg border border-[#10B981]/20 bg-[#06080C] p-3 font-mono text-[11px] leading-relaxed text-[#A7F3D0]">
                                {finding.patchExample}
                              </pre>
                            )}
                          </div>
                        </div>

                        {/* Redacted Request / Response Proof Viewer */}
                        {(finding.proofRequest || finding.proofResponse) && (
                          <div className="rounded-xl border border-white/[0.08] bg-[#06080C] p-4">
                            <div className="mb-2.5 flex items-center justify-between">
                              <span className="text-xs font-medium text-[#CBD5E1]">
                                Redacted Proof Evidence
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  handleCopy(
                                    `proof-${finding.fingerprint}`,
                                    [finding.proofRequest, finding.proofResponse]
                                      .filter(Boolean)
                                      .join("\n---\n")
                                  )
                                }
                                className="inline-flex items-center gap-1.5 text-xs text-[#8A94A6] transition-colors hover:text-[#F4F7FA]"
                              >
                                {copiedKey === `proof-${finding.fingerprint}` ? (
                                  <>
                                    <Check className="h-3.5 w-3.5 text-[#10B981]" />
                                    <span className="text-[#10B981]">Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3.5 w-3.5" />
                                    Copy Proof
                                  </>
                                )}
                              </button>
                            </div>
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                              {finding.proofRequest && (
                                <pre className="overflow-x-auto rounded-lg border border-white/[0.06] bg-[#0D1117]/80 p-3 font-mono text-[11px] leading-relaxed text-[#93C5FD]">
                                  {finding.proofRequest}
                                </pre>
                              )}
                              {finding.proofResponse && (
                                <pre className="overflow-x-auto rounded-lg border border-white/[0.06] bg-[#0D1117]/80 p-3 font-mono text-[11px] leading-relaxed text-[#E2E8F0]">
                                  {finding.proofResponse}
                                </pre>
                              )}
                            </div>
                          </div>
                        )}

                        {/* Row Actions */}
                        {!isFixed && (
                          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-3.5">
                            <span className="font-mono text-[11px] text-[#64748B]">
                              Status: {finding.baselineStatus === "open" ? "Still open vs baseline" : "New finding"}
                            </span>
                            <button
                              type="button"
                              onClick={() => onToggleSuppress(finding.fingerprint)}
                              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.03] px-3 text-xs text-[#D5DCE6] transition-colors hover:border-[#38BDF8]/40 hover:text-[#F4F7FA]"
                            >
                              {finding.suppressed ? (
                                <>
                                  <Eye className="h-3.5 w-3.5" />
                                  Restore Finding
                                </>
                              ) : (
                                <>
                                  <EyeOff className="h-3.5 w-3.5" />
                                  Suppress (.brahmastraignore)
                                </>
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </motion.div>
            );
          })
        )}
      </div>
    </motion.div>
  );
}
