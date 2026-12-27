import { useEffect, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { ArrowRight } from "lucide-react";
import { ScrambleText } from "@/src/components/ScrambleText";

interface IntroSequenceProps {
  onEnter: () => void;
  onWarpBurst?: (active: boolean) => void;
}

const WORDMARK = "BRAHMASTRA".split("");

export function IntroSequence({ onEnter, onWarpBurst }: IntroSequenceProps) {
  const prefersReduced = useReducedMotion();
  const [exiting, setExiting] = useState(false);
  const [showSubtitle, setShowSubtitle] = useState(prefersReduced ?? false);
  const [showCta, setShowCta] = useState(prefersReduced ?? false);

  useEffect(() => {
    if (prefersReduced) return;
    const t1 = window.setTimeout(() => setShowSubtitle(true), 850);
    const t2 = window.setTimeout(() => setShowCta(true), 1650);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
    };
  }, [prefersReduced]);

  const handleLaunch = () => {
    if (exiting) return;
    setExiting(true);
    onWarpBurst?.(true);
    const delay = prefersReduced ? 60 : 520;
    window.setTimeout(() => {
      onWarpBurst?.(false);
      onEnter();
    }, delay);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Enter" || e.key === "Escape" || e.key === " ") {
        e.preventDefault();
        handleLaunch();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [exiting]);

  return (
    <motion.div
      role="dialog"
      aria-modal="true"
      aria-label="BRAHMASTRA introduction"
      initial={{ opacity: 0 }}
      animate={{ opacity: exiting ? 0 : 1 }}
      transition={{ duration: exiting ? 0.42 : 0.45, ease: [0.16, 1, 0.3, 1] }}
      className="fixed inset-0 z-50 flex flex-col items-center justify-center overflow-hidden px-6"
    >
      {/* Subtle atmospheric focus scrim so the starfield still rushes vividly behind */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 68% 58% at 50% 50%, rgba(6, 8, 12, 0.24) 0%, rgba(6, 8, 12, 0.62) 72%, rgba(6, 8, 12, 0.9) 100%)",
        }}
      />

      {/* Top-right quiet Skip action */}
      <button
        type="button"
        onClick={handleLaunch}
        className="fixed right-6 top-6 z-20 whitespace-nowrap text-xs font-medium tracking-wide text-[#8A94A6] transition-colors hover:text-[#F4F7FA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
      >
        Skip Intro
      </button>

      {/* Center Stage: Orbital Tactical Reticle + Monumental Wordmark */}
      <motion.div
        animate={
          exiting
            ? { scale: prefersReduced ? 1 : 1.24, opacity: 0 }
            : { scale: 1, opacity: 1 }
        }
        transition={{ duration: 0.48, ease: [0.16, 1, 0.3, 1] }}
        className="relative flex w-full max-w-[920px] flex-col items-center justify-center text-center"
      >
        {/* Concentric Orbital SVG Reticle */}
        <motion.div
          aria-hidden="true"
          className="pointer-events-none absolute left-1/2 top-1/2 h-[320px] w-[320px] -translate-x-1/2 -translate-y-1/2 sm:h-[460px] sm:w-[460px]"
          animate={exiting && !prefersReduced ? { scale: 1.9, opacity: 0 } : { scale: 1, opacity: 1 }}
          transition={{ duration: 0.52, ease: [0.16, 1, 0.3, 1] }}
        >
          <svg viewBox="0 0 460 460" className="h-full w-full" fill="none">
            {/* Outer segmented compass arc */}
            <motion.circle
              cx="230"
              cy="230"
              r="214"
              stroke="rgba(56, 189, 248, 0.16)"
              strokeWidth="1"
              strokeDasharray="6 14"
              initial={prefersReduced ? false : { rotate: -30, opacity: 0 }}
              animate={
                prefersReduced
                  ? { opacity: 1 }
                  : { rotate: [0, 360], opacity: [0, 1, 1] }
              }
              transition={
                prefersReduced
                  ? undefined
                  : {
                      rotate: { duration: 48, repeat: Infinity, ease: "linear" },
                      opacity: { duration: 0.9 },
                    }
              }
              style={{ transformOrigin: "230px 230px" }}
            />

            {/* Primary ice-cyan orbital ring drawing in */}
            <motion.circle
              cx="230"
              cy="230"
              r="182"
              stroke="rgba(56, 189, 248, 0.38)"
              strokeWidth="1.2"
              initial={prefersReduced ? false : { pathLength: 0, opacity: 0 }}
              animate={{ pathLength: 1, opacity: 1 }}
              transition={{ duration: 1.35, ease: [0.16, 1, 0.3, 1] }}
            />

            {/* Counter-rotating precision tick ring */}
            <motion.circle
              cx="230"
              cy="230"
              r="152"
              stroke="rgba(244, 247, 250, 0.12)"
              strokeWidth="1"
              strokeDasharray="2 18"
              animate={prefersReduced ? undefined : { rotate: [360, 0] }}
              transition={{ duration: 36, repeat: Infinity, ease: "linear" }}
              style={{ transformOrigin: "230px 230px" }}
            />

            {/* Corner lock ticks */}
            <motion.g
              stroke="rgba(56, 189, 248, 0.65)"
              strokeWidth="1.4"
              initial={prefersReduced ? false : { opacity: 0, scale: 0.85 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.8, delay: 0.25, ease: [0.16, 1, 0.3, 1] }}
              style={{ transformOrigin: "230px 230px" }}
            >
              <line x1="230" y1="22" x2="230" y2="42" />
              <line x1="230" y1="418" x2="230" y2="438" />
              <line x1="22" y1="230" x2="42" y2="230" />
              <line x1="418" y1="230" x2="438" y2="230" />
            </motion.g>
          </svg>
        </motion.div>

        {/* Central radial ice-cyan lens bloom */}
        <motion.div
          aria-hidden="true"
          initial={prefersReduced ? false : { opacity: 0, scale: 0.4 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 1.1, ease: [0.16, 1, 0.3, 1] }}
          className="pointer-events-none absolute left-1/2 top-1/2 h-48 w-[520px] -translate-x-1/2 -translate-y-1/2 rounded-full opacity-55 blur-3xl"
          style={{
            background:
              "radial-gradient(ellipse at center, rgba(56,189,248,0.22) 0%, rgba(56,189,248,0.06) 45%, transparent 75%)",
          }}
        />

        {/* Quiet top editorial descriptor */}
        <motion.div
          initial={prefersReduced ? false : { opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, delay: 0.2, ease: [0.16, 1, 0.3, 1] }}
          className="relative z-10 mb-4 text-xs font-medium tracking-[0.26em] text-[#38BDF8]"
        >
          DEFENSIVE SECURITY PLATFORM
        </motion.div>

        {/* Monumental staggered wordmark reveal */}
        <h1 className="relative z-10 flex items-center justify-center overflow-hidden font-semibold text-[#F4F7FA]">
          <span className="flex text-[clamp(2.4rem,8vw,5.5rem)] leading-none tracking-[0.14em] sm:tracking-[0.2em]">
            {WORDMARK.map((char, i) => (
              <motion.span
                key={`${char}-${i}`}
                initial={
                  prefersReduced
                    ? false
                    : { opacity: 0, y: 26, filter: "blur(8px)" }
                }
                animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                transition={{
                  duration: 0.65,
                  delay: 0.22 + i * 0.055,
                  ease: [0.16, 1, 0.3, 1],
                }}
                className="inline-block drop-shadow-[0_0_24px_rgba(56,189,248,0.22)]"
              >
                {char}
              </motion.span>
            ))}
          </span>
        </h1>

        {/* Razor-sharp horizontal laser horizon beam */}
        <motion.div
          aria-hidden="true"
          initial={prefersReduced ? false : { scaleX: 0, opacity: 0 }}
          animate={{ scaleX: 1, opacity: 1 }}
          transition={{ duration: 0.9, delay: 0.72, ease: [0.16, 1, 0.3, 1] }}
          className="relative z-10 my-5 h-px w-full max-w-[480px] origin-center"
          style={{
            background:
              "linear-gradient(90deg, transparent 0%, rgba(56,189,248,0.85) 35%, rgba(244,247,250,0.95) 50%, rgba(56,189,248,0.85) 65%, transparent 100%)",
            boxShadow: "0 0 18px rgba(56,189,248,0.5)",
          }}
        />

        {/* Cryptographic scrambled subtitle */}
        <div className="relative z-10 min-h-[22px] font-mono text-[11px] tracking-[0.14em] text-[#CBD5E1] sm:text-xs">
          {showSubtitle && (
            <ScrambleText text="FULL-SPECTRUM VULNERABILITY INTELLIGENCE" />
          )}
        </div>

        {/* Quiet unboxed capability summary */}
        <motion.p
          initial={prefersReduced ? false : { opacity: 0 }}
          animate={{ opacity: showSubtitle ? 1 : 0 }}
          transition={{ duration: 0.55, delay: 0.25 }}
          className="relative z-10 mt-3 max-w-lg text-xs leading-relaxed text-[#8A94A6]"
        >
          OWASP Top 10 · LLM Top 10 · CVSS 3.1 · AST SAST · IaC · 7-Lockfile SCA · SSRF / OOB · Firestore Rules
        </motion.p>

        {/* Primary Launch CTA */}
        <motion.div
          initial={prefersReduced ? false : { opacity: 0, y: 14 }}
          animate={{ opacity: showCta ? 1 : 0, y: showCta ? 0 : 14 }}
          transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
          className="relative z-10 mt-9"
        >
          <button
            type="button"
            onClick={handleLaunch}
            className="btn-sheen group relative inline-flex h-12 items-center gap-2.5 overflow-hidden rounded-full border border-[#7DD3FC]/55 bg-[#38BDF8] px-8 text-sm font-semibold text-[#04101A] shadow-[0_0_32px_rgba(56,189,248,0.34)] transition-all duration-200 hover:bg-[#5CCBFA] hover:shadow-[0_0_44px_rgba(56,189,248,0.5)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] focus-visible:ring-offset-2 focus-visible:ring-offset-[#06080C] active:scale-[0.98]"
          >
            <span className="relative z-10 whitespace-nowrap">Enter Console</span>
            <ArrowRight className="relative z-10 h-4 w-4 transition-transform duration-200 group-hover:translate-x-0.5" />
          </button>
          <div className="mt-3 text-[11px] text-[#64748B]">
            Press Enter to continue
          </div>
        </motion.div>
      </motion.div>
    </motion.div>
  );
}
