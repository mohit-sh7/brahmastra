import { useEffect, useRef } from "react";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import { Check, FastForward, Square } from "lucide-react";
import { Finding, LiveScanMetrics, Severity, TelemetryLog } from "@/src/types/scanner";
import { SCAN_MODULES } from "@/src/data/modules";
import { NumberTicker } from "@/src/components/NumberTicker";
import { useTypewriter } from "@/src/hooks/useTypewriter";
import { cn, formatTimestamp } from "@/src/lib/utils";

interface ScanTelemetryViewProps {
  targetLabel: string;
  activeModuleIndex: number; // 0..12
  progress: number; // 0..100
  elapsedMs: number;
  estimatedTotalMs: number;
  requestsSent: number;
  pingCount: number;
  resolving: boolean;
  metrics: LiveScanMetrics;
  discoveredFindings: Finding[];
  logs: TelemetryLog[];
  onSkip: () => void;
  onAbort: () => void;
}

const SEV_BORDER: Record<Severity, string> = {
  critical: "#EF4444",
  high: "#F59E0B",
  medium: "#EAB308",
  low: "#38BDF8",
};

const SEV_TEXT: Record<Severity, string> = {
  critical: "text-[#EF4444]",
  high: "text-[#F59E0B]",
  medium: "text-[#EAB308]",
  low: "text-[#38BDF8]",
};

function formatClock(ms: number): string {
  const clamped = Math.max(0, ms);
  const totalSec = Math.floor(clamped / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  const tenths = Math.floor((clamped % 1000) / 100);
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}.${tenths}`;
}

/** Regular hexagon SVG points helper */
function hexPoints(cx: number, cy: number, r: number, rotateDeg = -90): string {
  return Array.from({ length: 6 }, (_, i) => {
    const a = ((rotateDeg + i * 60) * Math.PI) / 180;
    return `${(cx + Math.cos(a) * r).toFixed(2)},${(cy + Math.sin(a) * r).toFixed(2)}`;
  }).join(" ");
}

/** Live terminal line with typewriter effect on the newest entry */
function TypewriterLogLine({
  line,
  isLatest,
}: {
  line: TelemetryLog;
  isLatest: boolean;
}) {
  const typed = useTypewriter(line.message, 12);
  const shown = isLatest ? typed : line.message;

  return (
    <div className="flex items-start gap-2.5 leading-relaxed">
      <span className="shrink-0 text-[#526072] tabular-nums">
        {formatTimestamp(line.ts)}
      </span>
      <span
        className={cn(
          "shrink-0 font-medium",
          line.level === "crit"
            ? "text-[#EF4444]"
            : line.level === "warn"
              ? "text-[#F59E0B]"
              : line.level === "ok"
                ? "text-[#10B981]"
                : "text-[#38BDF8]"
        )}
      >
        [{line.module}]
      </span>
      <span className="min-w-0 break-words text-[#CBD5E1]">
        {shown}
        {isLatest && typed.length < line.message.length && (
          <span className="ml-0.5 inline-block h-3 w-1.5 translate-y-[1px] bg-[#38BDF8] align-baseline" />
        )}
      </span>
    </div>
  );
}

/** Canvas 2D precision rotating radar sweep + outward check-completion pings */
function BrahmastraSigilCanvas({
  pingCount,
  resolving,
}: {
  pingCount: number;
  resolving: boolean;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const prefersReduced = useReducedMotion();
  const resolvingRef = useRef(resolving);
  const pingsRef = useRef<{ r: number; alpha: number; color: string; width: number }[]>([]);
  const lastPingSeenRef = useRef(pingCount);

  useEffect(() => {
    resolvingRef.current = resolving;
    if (resolving) {
      pingsRef.current.push({
        r: 16,
        alpha: 0.95,
        color: "16, 185, 129",
        width: 2.2,
      });
    }
  }, [resolving]);

  useEffect(() => {
    if (pingCount > lastPingSeenRef.current) {
      lastPingSeenRef.current = pingCount;
      pingsRef.current.push({
        r: 12,
        alpha: 0.85,
        color: resolvingRef.current ? "16, 185, 129" : "56, 189, 248",
        width: 1.5,
      });
    }
  }, [pingCount]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const size = 340;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const cx = size / 2;
    const cy = size / 2;
    const maxR = 148;

    let rafId = 0;
    let angle = -Math.PI / 2;
    let last = performance.now();
    let sweepAlpha = 1;

    const drawStatic = () => {
      ctx.clearRect(0, 0, size, size);
      const glow = ctx.createRadialGradient(cx, cy, 4, cx, cy, maxR);
      const rgb = resolvingRef.current ? "16, 185, 129" : "56, 189, 248";
      glow.addColorStop(0, `rgba(${rgb}, 0.16)`);
      glow.addColorStop(0.55, `rgba(${rgb}, 0.04)`);
      glow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(cx, cy, maxR, 0, Math.PI * 2);
      ctx.fill();
    };

    if (prefersReduced) {
      drawStatic();
      return;
    }

    const render = (now: number) => {
      const dt = Math.min(34, now - last) / 16.666;
      last = now;

      ctx.clearRect(0, 0, size, size);

      const isResolving = resolvingRef.current;
      const rgb = isResolving ? "16, 185, 129" : "56, 189, 248";

      // Soft ambient core glow
      const glow = ctx.createRadialGradient(cx, cy, 6, cx, cy, maxR);
      glow.addColorStop(0, `rgba(${rgb}, ${isResolving ? 0.28 : 0.15})`);
      glow.addColorStop(0.52, `rgba(${rgb}, 0.04)`);
      glow.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(cx, cy, maxR, 0, Math.PI * 2);
      ctx.fill();

      // Rotate sweep cone slowly; fade out smoothly on resolve
      if (isResolving) {
        sweepAlpha = Math.max(0, sweepAlpha - 0.045 * dt);
      } else {
        angle += 0.022 * dt;
        sweepAlpha = Math.min(1, sweepAlpha + 0.05 * dt);
      }

      if (sweepAlpha > 0.01) {
        const arcLen = 1.05;
        const segments = 24;
        for (let i = 0; i < segments; i++) {
          const t = i / segments;
          const a0 = angle - arcLen * (1 - t);
          const a1 = angle - arcLen * (1 - (i + 1) / segments);
          ctx.beginPath();
          ctx.moveTo(cx, cy);
          ctx.arc(cx, cy, maxR - 2, a0, a1);
          ctx.closePath();
          ctx.fillStyle = `rgba(56, 189, 248, ${(t * 0.22 * sweepAlpha).toFixed(3)})`;
          ctx.fill();
        }

        // Razor-sharp leading sweep line
        ctx.save();
        ctx.strokeStyle = `rgba(186, 230, 253, ${(0.9 * sweepAlpha).toFixed(3)})`;
        ctx.lineWidth = 1.4;
        ctx.shadowColor = "rgba(56, 189, 248, 0.85)";
        ctx.shadowBlur = 10;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(angle) * maxR, cy + Math.sin(angle) * maxR);
        ctx.stroke();
        ctx.restore();
      }

      // Expanding outward ping/blip ripples on every completed check
      const pings = pingsRef.current;
      for (let i = pings.length - 1; i >= 0; i--) {
        const p = pings[i];
        p.r += (isResolving ? 4.4 : 2.9) * dt;
        p.alpha *= Math.pow(0.958, dt);
        if (p.alpha < 0.02 || p.r > maxR + 18) {
          pings.splice(i, 1);
          continue;
        }
        ctx.strokeStyle = `rgba(${p.color}, ${p.alpha.toFixed(3)})`;
        ctx.lineWidth = p.width;
        ctx.beginPath();
        ctx.arc(cx, cy, p.r, 0, Math.PI * 2);
        ctx.stroke();
      }

      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(rafId);
  }, [prefersReduced]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="h-full w-full"
    />
  );
}

export function ScanTelemetryView({
  targetLabel,
  activeModuleIndex,
  progress,
  elapsedMs,
  estimatedTotalMs,
  requestsSent,
  pingCount,
  resolving,
  metrics,
  discoveredFindings,
  logs,
  onSkip,
  onAbort,
}: ScanTelemetryViewProps) {
  const prefersReduced = useReducedMotion();
  const findingsEndRef = useRef<HTMLDivElement | null>(null);
  const logsEndRef = useRef<HTMLDivElement | null>(null);

  const clampedIndex = Math.min(SCAN_MODULES.length - 1, Math.max(0, activeModuleIndex));
  const currentModule = SCAN_MODULES[clampedIndex];
  const remainingMs = resolving ? 0 : Math.max(0, estimatedTotalMs - elapsedMs);
  const activeFindingsCount = discoveredFindings.filter((f) => !f.suppressed).length;

  useEffect(() => {
    findingsEndRef.current?.scrollIntoView({
      behavior: prefersReduced ? "auto" : "smooth",
      block: "nearest",
    });
  }, [discoveredFindings.length, prefersReduced]);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({
      behavior: prefersReduced ? "auto" : "smooth",
      block: "end",
    });
  }, [logs.length, prefersReduced]);

  const stepperFillPct = resolving
    ? 100
    : Math.min(100, (clampedIndex / (SCAN_MODULES.length - 1)) * 100);

  return (
    <motion.div
      layoutId="brahmastra-core-shell"
      initial={prefersReduced ? false : { opacity: 0, scale: 0.985 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ type: "spring", stiffness: 280, damping: 28 }}
      className="relative mx-auto w-full max-w-[1160px]"
    >
      {/* Full-viewport completion shockwave flash when resolving into report */}
      <AnimatePresence>
        {resolving && !prefersReduced && (
          <motion.div
            key="resolve-flash"
            initial={{ opacity: 0, scale: 0.5 }}
            animate={{ opacity: [0, 0.36, 0], scale: [0.5, 2.6, 3.2] }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.95, ease: [0.16, 1, 0.3, 1] }}
            aria-hidden="true"
            className="pointer-events-none fixed inset-0 z-50 m-auto h-[420px] w-[420px] rounded-full border border-[#10B981]/60"
            style={{
              background:
                "radial-gradient(circle, rgba(16,185,129,0.22) 0%, rgba(16,185,129,0.06) 45%, transparent 72%)",
            }}
          />
        )}
      </AnimatePresence>

      <div className="core-beam-wrapper" data-active="true">
        <div className="glass-core rounded-[19px] p-5 sm:p-7">
          {/* 1. Top Status Bar: Live dot, elapsed/remaining clocks, running findings count, actions */}
          <div className="flex flex-col justify-between gap-4 border-b border-white/[0.08] pb-4 lg:flex-row lg:items-center">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                <span className={cn("inline-flex items-center gap-2 font-medium", resolving ? "text-[#10B981]" : "text-[#38BDF8]")}>
                  <motion.span
                    animate={
                      resolving || prefersReduced
                        ? undefined
                        : { scale: [1, 1.35, 1], opacity: [0.75, 1, 0.75] }
                    }
                    transition={{ duration: 1.4, repeat: Infinity, ease: "easeInOut" }}
                    className={cn(
                      "h-2 w-2 rounded-full",
                      resolving
                        ? "bg-[#10B981] shadow-[0_0_12px_#10B981]"
                        : "bg-[#38BDF8] shadow-[0_0_12px_#38BDF8]"
                    )}
                  />
                  {resolving ? "Scan Complete — Resolving Report" : "Scanning..."}
                </span>

                <span className="text-[#475569]">·</span>
                <span className="font-mono tabular-nums text-[#CBD5E1]">
                  Elapsed {formatClock(elapsedMs)}
                </span>
                <span className="text-[#475569]">·</span>
                <span className="font-mono tabular-nums text-[#8A94A6]">
                  {resolving ? "00:00.0 left" : `~${formatClock(remainingMs)} left`}
                </span>
              </div>

              <h2 className="mt-1 truncate font-mono text-sm text-[#F4F7FA]">
                {targetLabel}
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-3 shrink-0">
              {/* Running Counter ("X found so far") */}
              <div
                className={cn(
                  "flex items-baseline gap-1.5 rounded-lg border px-3 py-1.5 transition-colors",
                  resolving
                    ? "border-[#10B981]/40 bg-[#10B981]/[0.08]"
                    : activeFindingsCount > 0
                      ? "border-[#F59E0B]/35 bg-[#F59E0B]/[0.06]"
                      : "border-white/[0.08] bg-white/[0.03]"
                )}
              >
                <NumberTicker
                  value={activeFindingsCount}
                  className={cn(
                    "text-base font-semibold",
                    resolving
                      ? "text-[#10B981]"
                      : activeFindingsCount > 0
                        ? "text-[#F4F7FA]"
                        : "text-[#8A94A6]"
                  )}
                />
                <span className="text-xs text-[#A9B3C4]">found so far</span>
              </div>

              <button
                type="button"
                onClick={onSkip}
                className="inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.1] bg-white/[0.04] px-3 text-xs font-medium text-[#D5DCE6] transition-colors hover:border-[#38BDF8]/40 hover:text-[#F4F7FA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              >
                <FastForward className="h-3.5 w-3.5" />
                Skip
              </button>
              <button
                type="button"
                onClick={onAbort}
                className="inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg border border-white/[0.1] bg-white/[0.02] px-3 text-xs font-medium text-[#8A94A6] transition-colors hover:border-[#EF4444]/40 hover:text-[#FCA5A5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              >
                <Square className="h-3 w-3" />
                Abort
              </button>
            </div>
          </div>

          {/* 2. Horizontal Connected-Dot Module Stepper */}
          <div className="mt-5 overflow-x-auto pb-2">
            <div className="relative min-w-[780px] px-2 pt-2">
              {/* Hairline base connector */}
              <div className="absolute left-5 right-5 top-[19px] h-px bg-white/[0.1]" />
              {/* Filled glowing progress connector */}
              <motion.div
                className={cn(
                  "absolute left-5 right-5 top-[19px] h-[2px] origin-left rounded-full transition-colors duration-300",
                  resolving
                    ? "bg-[#10B981] shadow-[0_0_12px_rgba(16,185,129,0.75)]"
                    : "bg-gradient-to-r from-[#38BDF8]/70 via-[#38BDF8] to-[#BAE6FD] shadow-[0_0_10px_rgba(56,189,248,0.5)]"
                )}
                animate={{ scaleX: stepperFillPct / 100 }}
                transition={{ type: "spring", stiffness: 180, damping: 24 }}
              />

              <div className="relative grid grid-cols-[repeat(13,minmax(0,1fr))] gap-1">
                {SCAN_MODULES.map((mod, idx) => {
                  const isDone = resolving || idx < clampedIndex;
                  const isActive = !resolving && idx === clampedIndex;
                  return (
                    <div key={mod.id} className="flex flex-col items-center text-center">
                      <motion.div
                        animate={
                          isActive && !prefersReduced
                            ? { scale: [1, 1.18, 1] }
                            : { scale: 1 }
                        }
                        transition={
                          isActive
                            ? { duration: 1.25, repeat: Infinity, ease: "easeInOut" }
                            : { type: "spring", stiffness: 360, damping: 22 }
                        }
                        className={cn(
                          "relative z-10 flex h-5 w-5 items-center justify-center rounded-full border transition-colors duration-300",
                          isDone
                            ? resolving
                              ? "border-[#10B981] bg-[#10B981] text-[#04101A] shadow-[0_0_12px_rgba(16,185,129,0.75)]"
                              : "border-[#38BDF8] bg-[#38BDF8] text-[#04101A] shadow-[0_0_10px_rgba(56,189,248,0.65)]"
                            : isActive
                              ? "border-[#38BDF8] bg-[#06080C] shadow-[0_0_16px_rgba(56,189,248,0.8)]"
                              : "border-white/20 bg-[#0A0E15]"
                        )}
                      >
                        {isDone ? (
                          <motion.span
                            initial={{ scale: 0, opacity: 0 }}
                            animate={{ scale: 1, opacity: 1 }}
                            transition={{ type: "spring", stiffness: 420, damping: 22 }}
                          >
                            <Check className="h-3 w-3 stroke-[3]" />
                          </motion.span>
                        ) : isActive ? (
                          <span className="h-1.5 w-1.5 rounded-full bg-[#38BDF8]" />
                        ) : null}
                      </motion.div>

                      <span
                        className={cn(
                          "mt-2 w-full truncate font-mono text-[10px] transition-colors",
                          resolving
                            ? "text-[#10B981]"
                            : isActive
                              ? "font-medium text-[#38BDF8]"
                              : isDone
                                ? "text-[#CBD5E1]"
                                : "text-[#5B6577]"
                        )}
                      >
                        {mod.shortName.split("/")[0]}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* 3. Main Split Stage: Center Hexagonal Brahmastra Sigil | Right Real-Time Findings */}
          <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-12 lg:items-stretch">
            {/* Center Stage Focal Point — Glowing Hexagonal Brahmastra Sigil & Sweep */}
            <div className="relative flex flex-col items-center justify-between rounded-2xl border border-white/[0.08] bg-[#05070B]/85 px-5 py-6 lg:col-span-7">
              <div className="flex w-full items-center justify-between text-[11px] font-mono text-[#8A94A6]">
                <span className={resolving ? "text-[#10B981]" : "text-[#38BDF8]"}>
                  {resolving ? "ALL MODULES LOCKED" : `${currentModule.id} · PHASE 0${currentModule.phase}`}
                </span>
                <span className="tabular-nums">
                  <NumberTicker value={Math.round(progress)} />%
                </span>
              </div>

              {/* Large Circular/Hexagonal Sigil */}
              <div className="relative my-2 h-[300px] w-[300px] sm:h-[340px] sm:w-[340px]">
                {/* Canvas 2D rotating sweep + outward completion pings */}
                <BrahmastraSigilCanvas pingCount={pingCount} resolving={resolving} />

                {/* Crisp geometric SVG sigil & counter-rotating hexagons */}
                <svg
                  viewBox="0 0 340 340"
                  className="pointer-events-none absolute inset-0 h-full w-full"
                  fill="none"
                  aria-hidden="true"
                >
                  {/* Outer circular calibration ring */}
                  <circle
                    cx="170"
                    cy="170"
                    r="148"
                    stroke={resolving ? "rgba(16,185,129,0.55)" : "rgba(56,189,248,0.28)"}
                    strokeWidth="1.2"
                  />
                  <circle
                    cx="170"
                    cy="170"
                    r="134"
                    stroke="rgba(255,255,255,0.08)"
                    strokeWidth="1"
                    strokeDasharray="2 10"
                  />

                  {/* Outer slow-rotating Brahmastra hexagon */}
                  <motion.polygon
                    points={hexPoints(170, 170, 118, -90)}
                    stroke={resolving ? "rgba(16,185,129,0.72)" : "rgba(56,189,248,0.38)"}
                    strokeWidth="1.15"
                    animate={
                      resolving || prefersReduced
                        ? { rotate: 0 }
                        : { rotate: [0, 360] }
                    }
                    transition={
                      resolving
                        ? { type: "spring", stiffness: 120, damping: 20 }
                        : { duration: 42, repeat: Infinity, ease: "linear" }
                    }
                    style={{ transformOrigin: "170px 170px" }}
                  />

                  {/* Counter-rotating interlocking sacred star-hex (nod to Brahmastra sigil) */}
                  <motion.polygon
                    points={hexPoints(170, 170, 88, -60)}
                    stroke={resolving ? "rgba(16,185,129,0.6)" : "rgba(224,242,254,0.26)"}
                    strokeWidth="1"
                    animate={
                      resolving || prefersReduced
                        ? { rotate: 0 }
                        : { rotate: [360, 0] }
                    }
                    transition={
                      resolving
                        ? { type: "spring", stiffness: 120, damping: 20 }
                        : { duration: 28, repeat: Infinity, ease: "linear" }
                    }
                    style={{ transformOrigin: "170px 170px" }}
                  />

                  {/* Inner targeting reticle rings */}
                  <circle
                    cx="170"
                    cy="170"
                    r="56"
                    stroke={resolving ? "rgba(16,185,129,0.5)" : "rgba(56,189,248,0.22)"}
                    strokeWidth="1"
                  />
                  <line x1="170" y1="22" x2="170" y2="48" stroke={resolving ? "#10B981" : "#38BDF8"} strokeWidth="1.2" opacity="0.65" />
                  <line x1="170" y1="292" x2="170" y2="318" stroke={resolving ? "#10B981" : "#38BDF8"} strokeWidth="1.2" opacity="0.65" />
                  <line x1="22" y1="170" x2="48" y2="170" stroke={resolving ? "#10B981" : "#38BDF8"} strokeWidth="1.2" opacity="0.65" />
                  <line x1="292" y1="170" x2="318" y2="170" stroke={resolving ? "#10B981" : "#38BDF8"} strokeWidth="1.2" opacity="0.65" />

                  {/* Center lock jewel */}
                  <circle
                    cx="170"
                    cy="170"
                    r={resolving ? 9 : 5}
                    fill={resolving ? "#10B981" : "#F4F7FA"}
                    opacity="0.95"
                  />
                </svg>

                {/* Crisp center readout inside inner ring on resolve */}
                <AnimatePresence>
                  {resolving && (
                    <motion.div
                      initial={{ scale: 0, opacity: 0 }}
                      animate={{ scale: 1, opacity: 1 }}
                      transition={{ type: "spring", stiffness: 380, damping: 22 }}
                      className="pointer-events-none absolute inset-0 flex items-center justify-center"
                    >
                      <Check className="h-4 w-4 stroke-[3] text-[#04101A]" />
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              {/* Active Module Info + Rich Subheading directly under the Sigil */}
              <div className="w-full max-w-lg text-center">
                <AnimatePresence mode="wait">
                  <motion.div
                    key={resolving ? "resolved" : currentModule.id}
                    initial={prefersReduced ? false : { opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={prefersReduced ? undefined : { opacity: 0, y: -6 }}
                    transition={{ duration: 0.25 }}
                  >
                    <h3 className={cn("text-base font-semibold", resolving ? "text-[#10B981]" : "text-[#F4F7FA]")}>
                      {resolving ? "Assessment Verified — Opening Report" : currentModule.name}
                    </h3>
                    <p className="mt-1 text-xs leading-relaxed text-[#8A94A6]">
                      {resolving
                        ? `${activeFindingsCount} active finding${activeFindingsCount === 1 ? "" : "s"} normalized, deduplicated, and PII-redacted.`
                        : currentModule.description}
                    </p>
                  </motion.div>
                </AnimatePresence>
              </div>

              {/* Live Ticking Micro-Telemetry Row */}
              <div className="mt-5 grid w-full grid-cols-3 gap-3 border-t border-white/[0.07] pt-4 text-center">
                <div>
                  <div className="text-[11px] text-[#6E7A8D]">Requests Sent</div>
                  <NumberTicker
                    value={requestsSent}
                    className="mt-0.5 block text-base font-semibold text-[#F4F7FA]"
                  />
                </div>
                <div>
                  <div className="text-[11px] text-[#6E7A8D]">Endpoints Crawled</div>
                  <NumberTicker
                    value={metrics.endpointsCrawled}
                    className="mt-0.5 block text-base font-semibold text-[#F4F7FA]"
                  />
                </div>
                <div>
                  <div className="text-[11px] text-[#6E7A8D]">Risk Score</div>
                  <NumberTicker
                    value={metrics.riskScore}
                    decimals={1}
                    className={cn(
                      "mt-0.5 block text-base font-semibold",
                      resolving ? "text-[#10B981]" : "text-[#38BDF8]"
                    )}
                  />
                </div>
              </div>
            </div>

            {/* Right Panel — Real-Time Findings Sliding In From the Side */}
            <div className="flex flex-col rounded-2xl border border-white/[0.08] bg-[#06080C]/75 p-4 lg:col-span-5">
              <div className="flex items-center justify-between border-b border-white/[0.07] pb-3 text-xs">
                <span className="font-medium text-[#F4F7FA]">Live Findings</span>
                <span className="font-mono text-[11px] text-[#8A94A6] tabular-nums">
                  {metrics.critical}C · {metrics.high}H · {metrics.medium + metrics.low}M/L
                </span>
              </div>

              <div className="mt-3 flex h-[380px] flex-col gap-2.5 overflow-y-auto pr-1 lg:h-[420px]">
                {discoveredFindings.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center px-6 text-center">
                    <div className="text-xs font-medium text-[#CBD5E1]">
                      Listening for findings...
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-[#6E7A8D]">
                      Cards will slide in immediately as each module identifies an exposure.
                    </p>
                  </div>
                ) : (
                  <AnimatePresence initial={false}>
                    {discoveredFindings.map((f) => (
                      <motion.div
                        key={f.fingerprint}
                        initial={prefersReduced ? false : { opacity: 0, x: 30 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ type: "spring", stiffness: 320, damping: 28 }}
                        className="rounded-lg border border-white/[0.07] bg-[#0D1117]/90 px-3.5 py-3"
                        style={{
                          borderLeftWidth: "3px",
                          borderLeftColor: SEV_BORDER[f.severity],
                        }}
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                          <span className={cn("font-semibold uppercase", SEV_TEXT[f.severity])}>
                            {f.severity} {f.cvssScore.toFixed(1)}
                          </span>
                          <span className="text-[#6E7A8D]">
                            {f.moduleId} · {f.cwe}
                          </span>
                        </div>
                        <div className="mt-1 text-xs font-medium leading-snug text-[#F4F7FA]">
                          {f.title}
                        </div>
                        <div className="mt-1 truncate font-mono text-[10px] text-[#8A94A6]">
                          {f.location}
                          {f.line ? `:${f.line}` : ""}
                        </div>
                      </motion.div>
                    ))}
                  </AnimatePresence>
                )}
                <div ref={findingsEndRef} />
              </div>
            </div>
          </div>

          {/* 4. Bottom Third — Live Monospace Typewriter Terminal Feed */}
          <div className="mt-5 overflow-hidden rounded-xl border border-white/[0.08] bg-[#04060A]">
            <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-2 text-[11px] font-mono text-[#6E7A8D]">
              <span>Live Execution Log</span>
              <span className="tabular-nums">{logs.length} events</span>
            </div>
            <div className="terminal-mask flex h-36 flex-col gap-1 overflow-y-auto px-4 py-3 font-mono text-[11px]">
              {logs.slice(-18).map((line, idx, arr) => (
                <TypewriterLogLine
                  key={line.id}
                  line={line}
                  isLatest={idx === arr.length - 1}
                />
              ))}
              <div ref={logsEndRef} />
            </div>
          </div>
        </div>
      </div>
    </motion.div>
  );
}
