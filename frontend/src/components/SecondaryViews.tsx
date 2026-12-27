import { motion, useReducedMotion } from "framer-motion";
import { ArrowUpRight, Copy, Check, Trash2, Shield, BookOpen, History } from "lucide-react";
import { useState } from "react";
import { SCAN_MODULES } from "@/src/data/modules";
import { ScanReport } from "@/src/types/scanner";
import { formatDateShort } from "@/src/lib/utils";

export function ModulesView({ onStartScan }: { onStartScan: () => void }) {
  const prefersReduced = useReducedMotion();

  return (
    <motion.div
      initial={prefersReduced ? false : { opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.28 }}
      className="mx-auto w-full max-w-[1180px] space-y-8 pb-16"
    >
      <div className="flex flex-col justify-between gap-4 border-b border-white/[0.08] pb-6 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight text-[#F4F7FA]">
            Detection Modules (0–12)
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#8A94A6]">
            Thirteen orchestrated defensive engines covering route discovery, static AST analysis, entropy secrets, infrastructure-as-code, API authorization matrices, OWASP LLM Top 10, and Firestore rules.
          </p>
        </div>
        <button
          type="button"
          onClick={onStartScan}
          className="inline-flex h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-[#38BDF8] px-4 text-xs font-semibold text-[#04101A] transition-colors hover:bg-[#5CCBFA]"
        >
          Open Console
          <ArrowUpRight className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {SCAN_MODULES.map((mod, idx) => (
          <motion.div
            key={mod.id}
            initial={prefersReduced ? false : { opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: Math.min(idx * 0.03, 0.3), duration: 0.22 }}
            className="glass-panel flex flex-col justify-between rounded-xl p-5 transition-colors hover:border-[#38BDF8]/30"
          >
            <div>
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-[#38BDF8]">{mod.id}</span>
                <span className="text-[#64748B]">Phase 0{mod.phase} · {mod.checksCount} checks</span>
              </div>
              <h2 className="mt-2 text-base font-medium text-[#F4F7FA]">{mod.name}</h2>
              <p className="mt-1.5 text-xs leading-relaxed text-[#8A94A6]">
                {mod.description}
              </p>
            </div>
            <div className="mt-4 flex flex-wrap gap-x-2 gap-y-1 border-t border-white/[0.06] pt-3 font-mono text-[11px] text-[#A9B3C4]">
              {mod.coverage.map((item, i) => (
                <span key={item}>
                  {item}
                  {i < mod.coverage.length - 1 && (
                    <span className="ml-2 text-[#475569]">·</span>
                  )}
                </span>
              ))}
            </div>
          </motion.div>
        ))}
      </div>
    </motion.div>
  );
}

export function HistoryView({
  history,
  baselineId,
  onOpenReport,
  onDeleteReport,
  onNewScan,
  openingReportId,
  cloudStatus,
  userEmail,
  userPhotoUrl,
  isSigningIn,
  authError,
  cloudError,
  localImportCount,
  isImporting,
  onSignIn,
  onSignOut,
  onImportLocal,
}: {
  history: (ScanReport & {
    findingsLoaded?: boolean;
    summaryFindingsCount?: number;
    summaryCriticalCount?: number;
    summaryHighCount?: number;
  })[];
  baselineId: string | null;
  onOpenReport: (report: ScanReport) => void;
  onDeleteReport: (id: string) => void;
  onNewScan: () => void;
  openingReportId?: string | null;
  cloudStatus: "local" | "syncing" | "synced";
  userEmail?: string | null;
  userPhotoUrl?: string | null;
  isSigningIn?: boolean;
  authError?: string | null;
  cloudError?: string | null;
  localImportCount?: number;
  isImporting?: boolean;
  onSignIn?: () => void;
  onSignOut?: () => void;
  onImportLocal?: () => void;
}) {
  const prefersReduced = useReducedMotion();

  return (
    <motion.div
      initial={prefersReduced ? false : { opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.28 }}
      className="mx-auto w-full max-w-[1060px] space-y-6 pb-16"
    >
      <div className="flex flex-col justify-between gap-4 border-b border-white/[0.08] pb-5 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight text-[#F4F7FA]">
            Scan History
          </h1>
          <p className="mt-1.5 text-sm text-[#8A94A6]">
            {cloudStatus === "local"
              ? "Stored locally in your browser. Sign in with Google to sync reports and baselines across devices."
              : "Synced to your private cloud account for baseline diff comparisons and report re-export."}
          </p>
        </div>
        <button
          type="button"
          onClick={onNewScan}
          className="inline-flex h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-[#38BDF8] px-4 text-xs font-semibold text-[#04101A] hover:bg-[#5CCBFA]"
        >
          New Scan
        </button>
      </div>

      {/* Cloud Sync & Account Bar */}
      <div className="glass-panel flex flex-col justify-between gap-4 rounded-xl px-5 py-3.5 sm:flex-row sm:items-center">
        <div className="flex min-w-0 items-center gap-3">
          {userEmail ? (
            <>
              {userPhotoUrl ? (
                <img
                  src={userPhotoUrl}
                  alt={userEmail}
                  referrerPolicy="no-referrer"
                  className="h-8 w-8 shrink-0 rounded-full border border-white/[0.15] object-cover"
                />
              ) : (
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[#38BDF8]/30 bg-[#38BDF8]/10 font-mono text-xs font-semibold text-[#38BDF8]">
                  {userEmail.slice(0, 1).toUpperCase()}
                </div>
              )}
              <div className="min-w-0">
                <div className="truncate text-xs font-medium text-[#F4F7FA]">{userEmail}</div>
                <div className="font-mono text-[11px] text-[#8A94A6]">
                  {cloudStatus === "syncing" ? "Syncing..." : "Cloud Synced"}
                </div>
              </div>
            </>
          ) : (
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#F4F7FA]">Local Only</div>
              <div className="text-[11px] text-[#8A94A6]">
                Your saved scans remain on this device until you sign in.
              </div>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {userEmail && localImportCount && localImportCount > 0 && onImportLocal ? (
            <button
              type="button"
              disabled={isImporting}
              onClick={onImportLocal}
              className="h-8 whitespace-nowrap rounded-lg border border-[#38BDF8]/40 bg-[#38BDF8]/[0.08] px-3 text-xs font-medium text-[#38BDF8] transition-colors hover:bg-[#38BDF8]/[0.16] disabled:opacity-50"
            >
              {isImporting
                ? "Importing..."
                : `Import ${localImportCount} Local ${localImportCount === 1 ? "Scan" : "Scans"}`}
            </button>
          ) : null}

          {userEmail && onSignOut ? (
            <button
              type="button"
              onClick={onSignOut}
              className="h-8 whitespace-nowrap rounded-lg border border-white/[0.12] bg-white/[0.04] px-3 text-xs font-medium text-[#D5DCE6] transition-colors hover:border-white/[0.22] hover:text-[#F4F7FA]"
            >
              Sign Out
            </button>
          ) : onSignIn ? (
            <button
              type="button"
              disabled={isSigningIn}
              onClick={onSignIn}
              className="h-8 whitespace-nowrap rounded-lg border border-white/[0.15] bg-white/[0.06] px-3.5 text-xs font-medium text-[#F4F7FA] transition-colors hover:border-[#38BDF8]/45 hover:bg-[#38BDF8]/[0.1] disabled:opacity-50"
            >
              {isSigningIn ? "Connecting..." : "Sign in with Google"}
            </button>
          ) : null}
        </div>
      </div>

      {(authError || cloudError) && (
        <div className="rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/[0.08] px-4 py-3 text-xs text-[#FCA5A5]">
          {authError || cloudError}
        </div>
      )}

      {history.length === 0 ? (
        <div className="glass-panel flex flex-col items-center justify-center rounded-2xl px-6 py-16 text-center">
          <History className="h-8 w-8 text-[#64748B]" />
          <h2 className="mt-3 text-base font-medium text-[#F4F7FA]">
            {cloudStatus === "syncing" ? "Loading saved scans..." : "No saved scans yet"}
          </h2>
          <p className="mt-1 max-w-sm text-xs text-[#8A94A6]">
            Run your first assessment from the Console to record baselines and track remediation progress over time.
          </p>
          <button
            type="button"
            onClick={onNewScan}
            className="mt-5 rounded-lg border border-white/15 bg-white/[0.05] px-4 py-2 text-xs font-medium text-[#F4F7FA] hover:bg-white/[0.09]"
          >
            Go to Console
          </button>
        </div>
      ) : (
        <div className="space-y-2.5">
          {history.map((item) => {
            const hasFindingsArray = item.findingsLoaded !== false;
            const active = hasFindingsArray ? item.findings.filter((f) => !f.suppressed) : [];
            const crit = hasFindingsArray
              ? active.filter((f) => f.severity === "critical").length
              : (item.summaryCriticalCount ?? 0);
            const high = hasFindingsArray
              ? active.filter((f) => f.severity === "high").length
              : (item.summaryHighCount ?? 0);
            const total = hasFindingsArray
              ? active.length
              : Math.max(0, (item.summaryFindingsCount ?? 0) - item.suppressedCount);
            const isOpening = openingReportId === item.id;

            return (
              <div
                key={item.id}
                className="glass-panel flex flex-col justify-between gap-4 rounded-xl px-5 py-4 transition-colors hover:border-white/[0.16] sm:flex-row sm:items-center"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#8A94A6]">
                    <span className="text-[#38BDF8]">{item.id}</span>
                    <span>·</span>
                    <span>{formatDateShort(item.timestamp)}</span>
                    <span>·</span>
                    <span className="uppercase">{item.mode}</span>
                    {baselineId === item.id && (
                      <>
                        <span>·</span>
                        <span className="text-[#10B981]">Active Baseline</span>
                      </>
                    )}
                  </div>
                  <div className="mt-1 truncate text-[15px] font-medium text-[#F4F7FA]">
                    {item.target}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs tabular-nums">
                    <span className="text-[#F4F7FA]">Risk {item.riskScore.toFixed(1)}</span>
                    <span className="text-[#475569]">·</span>
                    <span className="text-[#EF4444]">{crit} critical</span>
                    <span className="text-[#475569]">·</span>
                    <span className="text-[#F59E0B]">{high} high</span>
                    <span className="text-[#475569]">·</span>
                    <span className="text-[#8A94A6]">{total} total</span>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    disabled={isOpening}
                    onClick={() => onOpenReport(item)}
                    className="h-9 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3.5 text-xs font-medium text-[#F4F7FA] transition-colors hover:border-[#38BDF8]/45 disabled:opacity-50"
                  >
                    {isOpening ? "Loading..." : "Inspect"}
                  </button>
                  <button
                    type="button"
                    onClick={() => onDeleteReport(item.id)}
                    aria-label={`Delete scan ${item.id}`}
                    className="flex h-9 w-9 items-center justify-center rounded-lg border border-white/[0.08] text-[#8A94A6] transition-colors hover:border-[#EF4444]/40 hover:text-[#FCA5A5]"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </motion.div>
  );
}

const SAMPLE_TOML = `[scan]
max_concurrency = 12
redact_pii = true
passive_only = false

[oob]
enabled = false
callback_domain = "canary.example.internal"

[ignore]
fingerprints = [
  "bm-004a2b81f91c"
]
`;

export function MethodologyView() {
  const prefersReduced = useReducedMotion();
  const [copied, setCopied] = useState(false);

  const copyConfig = async () => {
    try {
      await navigator.clipboard.writeText(SAMPLE_TOML);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <motion.div
      initial={prefersReduced ? false : { opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.28 }}
      className="mx-auto w-full max-w-[980px] space-y-8 pb-16"
    >
      <div className="border-b border-white/[0.08] pb-6">
        <h1 className="text-3xl font-semibold tracking-tight text-[#F4F7FA]">
          Defensive Methodology
        </h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#8A94A6]">
          Built strictly for authorized defensive assessments, zero-retention secret redaction, and reproducible baseline diffing aligned with OWASP Top 10, OWASP LLM Top 10, CWE, and CVSS 3.1.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="glass-panel rounded-xl p-6">
          <div className="flex items-center gap-2 text-sm font-medium text-[#F4F7FA]">
            <Shield className="h-4 w-4 text-[#38BDF8]" />
            Authorization & Safety Boundaries
          </div>
          <p className="mt-2.5 text-xs leading-relaxed text-[#A9B3C4]">
            Remote HTTP probes enforce strict SSRF guards blocking loopback, RFC 1918 private networks, link-local ranges, and cloud metadata addresses. Active staging checks require explicit confirmation through the Ownership Confirmation Gate prior to dispatch.
          </p>
        </div>

        <div className="glass-panel rounded-xl p-6">
          <div className="flex items-center gap-2 text-sm font-medium text-[#F4F7FA]">
            <BookOpen className="h-4 w-4 text-[#38BDF8]" />
            Automatic Token & PII Redaction
          </div>
          <p className="mt-2.5 text-xs leading-relaxed text-[#A9B3C4]">
            Cloud keys (AWS, Stripe, GitHub, Google API), Bearer authorization headers, and email identifiers are masked before entering proof viewers or exported SARIF 2.1.0, Markdown, and HTML reports.
          </p>
        </div>
      </div>

      <div className="glass-panel rounded-xl p-6">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-medium text-[#F4F7FA]">
              Sample .brahmastra.toml Configuration
            </h2>
            <p className="mt-1 text-xs text-[#8A94A6]">
              Drop this file alongside source archives or reports to apply concurrency limits and fingerprint suppressions automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={copyConfig}
            className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3 text-xs text-[#D5DCE6] hover:text-[#F4F7FA]"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-[#10B981]" />
                <span className="text-[#10B981]">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy
              </>
            )}
          </button>
        </div>
        <pre className="mt-4 overflow-x-auto rounded-lg border border-white/[0.07] bg-[#06080C] p-4 font-mono text-xs leading-relaxed text-[#CBD5E1]">
          {SAMPLE_TOML}
        </pre>
      </div>
    </motion.div>
  );
}
