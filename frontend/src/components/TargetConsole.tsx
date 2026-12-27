import { useRef, useState } from "react";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import {
  FileCode2,
  ShieldAlert,
  Upload,
  Globe,
  Cpu,
  X,
  FileJson,
  Lock,
  Radio,
  FolderArchive,
  AlertTriangle,
  LogIn,
} from "lucide-react";
import { ScanInputMode, ScanTargetConfig } from "@/src/types/scanner";
import { LLM_ADAPTER_PRESETS, SAMPLE_FIXTURES } from "@/src/data/modules";
import { Switch } from "@/src/components/ui/switch";
import { StarshipButton } from "@/src/components/StarshipButton";
import { useFirebaseAuth } from "@/src/components/FirebaseProvider";
import { cn } from "@/src/lib/utils";

interface TargetConsoleProps {
  onStartScan: (config: ScanTargetConfig) => void;
  onDragStateChange: (dragging: boolean) => void;
}

const MODE_OPTIONS: { id: ScanInputMode; label: string }[] = [
  { id: "drop", label: "Drop Code / Reports" },
  { id: "url", label: "Live URL / API" },
  { id: "llm", label: "AI / LLM Endpoint" },
];

export function TargetConsole({ onStartScan, onDragStateChange }: TargetConsoleProps) {
  const prefersReduced = useReducedMotion();
  const { user, authReady, isSigningIn, authError, signInWithGoogle } = useFirebaseAuth();
  const isSignedIn = Boolean(user);
  const [mode, setMode] = useState<ScanInputMode>("drop");
  const [isDragging, setIsDragging] = useState(false);
  const [isHoveringConsole, setIsHoveringConsole] = useState(false);
  const [isFocusedConsole, setIsFocusedConsole] = useState(false);
  const [files, setFiles] = useState<File[]>([]);
  const [sampleFixtureId, setSampleFixtureId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Live URL / API state
  const [url, setUrl] = useState("");
  const [confirmOwnership, setConfirmOwnership] = useState(false);
  const [activeStaging, setActiveStaging] = useState(false);
  const [oobCanary, setOobCanary] = useState(false);

  // AI / LLM Endpoint state
  const [llmEndpoint, setLlmEndpoint] = useState("");
  const [llmAdapter, setLlmAdapter] = useState("openai");
  const [llmCustomPath, setLlmCustomPath] = useState("data.output.text");

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    if (!isSignedIn) return;
    if (!isDragging) {
      setIsDragging(true);
      onDragStateChange(true);
    }
  };

  const handleDragLeave = (e: React.DragEvent) => {
    if (e.currentTarget.contains(e.relatedTarget as Node)) return;
    setIsDragging(false);
    onDragStateChange(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    onDragStateChange(false);
    if (!isSignedIn) {
      setErrorMsg("Please sign in with Google before uploading files.");
      return;
    }
    setErrorMsg(null);
    const dropped = Array.from(e.dataTransfer.files);
    if (dropped.length > 0) {
      setSampleFixtureId(null);
      setFiles((prev) => [...prev, ...dropped]);
    }
  };

  const handleFilePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (!isSignedIn) {
      e.target.value = "";
      setErrorMsg("Please sign in with Google before uploading files.");
      return;
    }
    setErrorMsg(null);
    const picked = Array.from(e.target.files || []);
    if (picked.length > 0) {
      setSampleFixtureId(null);
      setFiles((prev) => [...prev, ...picked]);
    }
    e.target.value = "";
  };

  const removeFile = (index: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const selectSample = (id: string) => {
    if (!isSignedIn) {
      setErrorMsg("Please sign in with Google before loading test bundles or scanning.");
      return;
    }
    setErrorMsg(null);
    setFiles([]);
    setSampleFixtureId(id);
  };

  const activePreset = LLM_ADAPTER_PRESETS.find((p) => p.id === llmAdapter);

  const canInitialize =
    isSignedIn &&
    (mode === "drop"
      ? files.length > 0 || Boolean(sampleFixtureId)
      : mode === "url"
        ? url.trim().length > 0 && confirmOwnership
        : llmEndpoint.trim().length > 0);

  const handleSubmit = () => {
    setErrorMsg(null);

    if (!isSignedIn) {
      setErrorMsg("Please sign in with Google before uploading files or initializing a scan.");
      return;
    }

    if (mode === "drop") {
      if (files.length === 0 && !sampleFixtureId) {
        setErrorMsg("Attach at least one source archive, rule file, lockfile, or JSON report — or select a sample bundle below.");
        return;
      }
      const sampleLabel = SAMPLE_FIXTURES.find((f) => f.id === sampleFixtureId)?.label;
      onStartScan({
        mode: "drop",
        targetLabel: sampleLabel
          ? `Sample: ${sampleLabel}`
          : files.length === 1
            ? files[0].name
            : `${files.length} files (${files[0].name})`,
        files: files.length > 0 ? files : undefined,
        sampleFixtureId: sampleFixtureId || undefined,
      });
      return;
    }

    if (mode === "url") {
      const trimmed = url.trim();
      if (!/^https?:\/\/.+/i.test(trimmed)) {
        setErrorMsg("Enter a valid target URL beginning with https:// or http://.");
        return;
      }
      if (!confirmOwnership) {
        setErrorMsg("Confirm authorized ownership before initializing a remote scan.");
        return;
      }
      onStartScan({
        mode: "url",
        targetLabel: trimmed,
        url: trimmed,
        confirmOwnership,
        activeStaging,
        oobCanary,
      });
      return;
    }

    const endpoint = llmEndpoint.trim();
    if (!/^https?:\/\/.+/i.test(endpoint)) {
      setErrorMsg("Enter a valid AI / LLM endpoint URL beginning with https:// or http://.");
      return;
    }
    onStartScan({
      mode: "llm",
      targetLabel: endpoint,
      llmEndpoint: endpoint,
      llmAdapter: activePreset?.id === "custom" ? "custom" : activePreset?.path || "choices[0].message.content",
      llmCustomPath,
    });
  };

  const selectedSample = SAMPLE_FIXTURES.find((s) => s.id === sampleFixtureId);

  const hasUserInput =
    files.length > 0 ||
    Boolean(sampleFixtureId) ||
    url.trim().length > 0 ||
    llmEndpoint.trim().length > 0 ||
    confirmOwnership ||
    activeStaging ||
    oobCanary;

  const buttonIdle = !isDragging;

  return (
    <motion.div
      layoutId="brahmastra-core-shell"
      initial={prefersReduced ? false : { opacity: 0, y: 18, scale: 0.985 }}
      animate={{
        opacity: 1,
        y: 0,
        scale: isDragging ? 1.02 : 1,
      }}
      transition={{ type: "spring", stiffness: 320, damping: 28 }}
      className="mx-auto w-full max-w-[780px]"
    >
      <div
        className="core-beam-wrapper shadow-[0_32px_90px_-24px_rgba(0,0,0,0.88)]"
        data-active={isDragging ? "true" : "false"}
        onMouseEnter={() => setIsHoveringConsole(true)}
        onMouseLeave={() => setIsHoveringConsole(false)}
        onFocusCapture={() => setIsFocusedConsole(true)}
        onBlurCapture={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node)) {
            setIsFocusedConsole(false);
          }
        }}
      >
        <div className="glass-core relative rounded-[19px] p-5 sm:p-7">
          {/* Segmented Spring Mode Switcher */}
          <div className="mb-6 flex justify-center">
            <div
              role="tablist"
              aria-label="Scan input mode"
              className="inline-flex max-w-full flex-wrap justify-center gap-1 rounded-xl border border-white/[0.08] bg-[#06080C]/80 p-1"
            >
              {MODE_OPTIONS.map((opt) => {
                const active = mode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => {
                      setMode(opt.id);
                      setErrorMsg(null);
                    }}
                    className={cn(
                      "relative flex items-center gap-2 whitespace-nowrap rounded-lg px-3.5 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] sm:px-4 sm:text-[13px]",
                      active ? "text-[#F4F7FA]" : "text-[#8A94A6] hover:text-[#D5DCE6]"
                    )}
                  >
                    {active && (
                      <motion.span
                        layoutId="console-mode-pill"
                        transition={{ type: "spring", stiffness: 380, damping: 32 }}
                        className="absolute inset-0 rounded-lg border border-[#38BDF8]/35 bg-[#38BDF8]/[0.12] shadow-[inset_0_1px_0_rgba(255,255,255,0.08)]"
                      />
                    )}
                    <span className="relative z-10 flex items-center gap-1.5">
                      {opt.id === "drop" && <FolderArchive className="h-3.5 w-3.5" />}
                      {opt.id === "url" && <Globe className="h-3.5 w-3.5" />}
                      {opt.id === "llm" && <Cpu className="h-3.5 w-3.5" />}
                      {opt.label}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Mode Body */}
          <AnimatePresence mode="wait">
            {mode === "drop" && (
              <motion.div
                key="mode-drop"
                initial={prefersReduced ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={prefersReduced ? undefined : { opacity: 0, y: -8 }}
                transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
              >
                <div
                  onDragOver={handleDragOver}
                  onDragLeave={handleDragLeave}
                  onDrop={handleDrop}
                  onClick={() => {
                    if (!isSignedIn) return;
                    fileInputRef.current?.click();
                  }}
                  role={isSignedIn ? "button" : undefined}
                  tabIndex={isSignedIn ? 0 : -1}
                  onKeyDown={(e) => {
                    if (!isSignedIn) return;
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                  aria-label="Drop source code archives, IaC manifests, Firestore rules, or security reports"
                  className={cn(
                    "group relative flex min-h-[210px] flex-col items-center justify-center overflow-hidden rounded-xl border border-dashed px-6 py-8 text-center transition-colors duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]",
                    !isSignedIn
                      ? "cursor-default border-[#F59E0B]/30 bg-[#F59E0B]/[0.03]"
                      : isDragging
                        ? "cursor-pointer border-[#38BDF8] bg-[#38BDF8]/[0.07]"
                        : "cursor-pointer border-white/[0.14] bg-white/[0.015] hover:border-[#38BDF8]/45 hover:bg-white/[0.03]"
                  )}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    disabled={!isSignedIn}
                    accept=".zip,.json,.sarif,.toml,.rules,.tf,.yaml,.yml,.js,.ts,.tsx,.jsx,.py,.go,.rb,.txt,.lock,Dockerfile"
                    onChange={handleFilePick}
                    className="hidden"
                  />

                  {!isSignedIn ? (
                    <div className="flex max-w-md flex-col items-center">
                      <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/[0.1] text-[#F59E0B]">
                        <Lock className="h-5 w-5" />
                      </div>
                      <p className="text-[15px] font-medium text-[#F4F7FA]">
                        Sign in required to upload &amp; scan
                      </p>
                      <p className="mt-1.5 text-xs leading-relaxed text-[#8A94A6]">
                        Uploads and security scans are locked until you sign in with Google. Your scan history stays tied to your account.
                      </p>
                      <button
                        type="button"
                        disabled={!authReady || isSigningIn}
                        onClick={() => void signInWithGoogle()}
                        className="mt-5 inline-flex items-center gap-2 rounded-lg border border-[#38BDF8]/45 bg-[#38BDF8]/[0.14] px-4 py-2 text-xs font-medium text-[#F4F7FA] transition-colors hover:bg-[#38BDF8]/[0.24] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] disabled:opacity-50"
                      >
                        <LogIn className="h-3.5 w-3.5 text-[#38BDF8]" />
                        {isSigningIn ? "Signing in..." : "Sign in with Google"}
                      </button>
                    </div>
                  ) : (
                    <>
                      {/* Animated Stacked File Cards <-> Target Lock-On Reticle */}
                      <div className="relative mb-5 flex h-20 w-28 items-center justify-center">
                        <AnimatePresence mode="wait">
                          {isDragging ? (
                            <motion.div
                              key="reticle"
                              initial={{ scale: 0.72, opacity: 0, rotate: -45 }}
                              animate={{ scale: 1, opacity: 1, rotate: 0 }}
                              exit={{ scale: 0.8, opacity: 0 }}
                              transition={{ type: "spring", stiffness: 360, damping: 24 }}
                              className="relative flex h-16 w-16 items-center justify-center"
                            >
                              <svg viewBox="0 0 64 64" className="h-16 w-16 text-[#38BDF8]" fill="none">
                                <path d="M4 18V6H16M48 6H60V18M60 46V58H48M16 58H4V46" stroke="currentColor" strokeWidth="2" />
                                <circle cx="32" cy="32" r="14" stroke="currentColor" strokeWidth="1.25" strokeDasharray="4 4" />
                                <circle cx="32" cy="32" r="3" fill="currentColor" />
                                <line x1="32" y1="8" x2="32" y2="15" stroke="currentColor" strokeWidth="1.5" />
                                <line x1="32" y1="49" x2="32" y2="56" stroke="currentColor" strokeWidth="1.5" />
                                <line x1="8" y1="32" x2="15" y2="32" stroke="currentColor" strokeWidth="1.5" />
                                <line x1="49" y1="32" x2="56" y2="32" stroke="currentColor" strokeWidth="1.5" />
                              </svg>
                            </motion.div>
                          ) : (
                            <motion.div
                              key="stack"
                              initial={{ opacity: 0, scale: 0.9 }}
                              animate={{ opacity: 1, scale: 1 }}
                              exit={{ opacity: 0, scale: 0.85 }}
                              className="relative h-16 w-24"
                            >
                              <motion.div
                                animate={
                                  prefersReduced
                                    ? undefined
                                    : { y: [0, -3, 0], rotate: [-11, -13, -11] }
                                }
                                transition={{ duration: 4.6, repeat: Infinity, ease: "easeInOut" }}
                                className="absolute left-2 top-2 flex h-12 w-10 items-center justify-center rounded-lg border border-white/10 bg-[#0D1117] text-[#8A94A6] shadow-lg"
                              >
                                <FileJson className="h-4 w-4" />
                              </motion.div>
                              <motion.div
                                animate={
                                  prefersReduced
                                    ? undefined
                                    : { y: [0, -2, 0], rotate: [10, 12, 10] }
                                }
                                transition={{ duration: 5.1, repeat: Infinity, ease: "easeInOut", delay: 0.4 }}
                                className="absolute right-2 top-2 flex h-12 w-10 items-center justify-center rounded-lg border border-white/10 bg-[#0D1117] text-[#8A94A6] shadow-lg"
                              >
                                <ShieldAlert className="h-4 w-4" />
                              </motion.div>
                              <motion.div
                                animate={prefersReduced ? undefined : { y: [0, -4, 0] }}
                                transition={{ duration: 3.8, repeat: Infinity, ease: "easeInOut", delay: 0.2 }}
                                className="absolute left-1/2 top-0.5 flex h-14 w-12 -translate-x-1/2 items-center justify-center rounded-lg border border-[#38BDF8]/40 bg-[#0F1724] text-[#38BDF8] shadow-[0_10px_30px_rgba(56,189,248,0.14)]"
                              >
                                <FileCode2 className="h-5 w-5" />
                              </motion.div>
                            </motion.div>
                          )}
                        </AnimatePresence>
                      </div>

                      <p className="text-[15px] font-medium text-[#F4F7FA]">
                        {isDragging
                          ? "Release to lock target artifacts"
                          : "Drop source archive, IaC manifests, or JSON reports"}
                      </p>
                      <p className="mt-1.5 max-w-lg text-xs leading-relaxed text-[#8A94A6]">
                        .zip · package.json · lockfiles · Dockerfile · K8s · Terraform .tf · Firestore .rules · .brahmastra.toml · SARIF / Semgrep / Gitleaks / Trivy JSON
                      </p>

                      <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-[#38BDF8] group-hover:underline">
                        <Upload className="h-3.5 w-3.5" />
                        Browse local files
                      </span>
                    </>
                  )}
                </div>

                {/* Selected Files or Sample Fixture Summary */}
                {(files.length > 0 || selectedSample) && (
                  <div className="mt-4 space-y-2 border-t border-white/[0.08] pt-4">
                    {selectedSample && (
                      <div className="flex items-center justify-between gap-3 rounded-lg bg-white/[0.035] px-3.5 py-2.5 text-xs">
                        <div className="min-w-0">
                          <span className="font-medium text-[#F4F7FA]">{selectedSample.label}</span>
                          <span className="mx-2 text-[#8A94A6]">·</span>
                          <span className="text-[#8A94A6]">{selectedSample.summary}</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => setSampleFixtureId(null)}
                          className="shrink-0 text-[#8A94A6] transition-colors hover:text-[#F4F7FA]"
                          aria-label="Remove sample bundle"
                        >
                          <X className="h-4 w-4" />
                        </button>
                      </div>
                    )}
                    {files.map((file, i) => (
                      <div
                        key={`${file.name}-${i}`}
                        className="flex items-center justify-between gap-3 rounded-lg bg-white/[0.035] px-3.5 py-2 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#38BDF8]" />
                          <span className="truncate font-mono text-[#F4F7FA]">{file.name}</span>
                          <span className="shrink-0 font-mono text-[#8A94A6] tabular-nums">
                            {(file.size / 1024).toFixed(1)} KB
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => removeFile(i)}
                          className="shrink-0 text-[#8A94A6] transition-colors hover:text-[#F4F7FA]"
                          aria-label={`Remove ${file.name}`}
                        >
                          <X className="h-4 w-4" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                {/* Quick-Load Built-In Sample Fixtures */}
                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[#8A94A6]">
                  <span>Quick test inputs:</span>
                  <div className="flex flex-wrap items-center gap-2">
                    {SAMPLE_FIXTURES.map((fx) => {
                      const active = sampleFixtureId === fx.id;
                      return (
                        <button
                          key={fx.id}
                          type="button"
                          disabled={!isSignedIn}
                          onClick={() => selectSample(fx.id)}
                          className={cn(
                            "whitespace-nowrap rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] disabled:cursor-not-allowed disabled:opacity-45",
                            active
                              ? "border-[#38BDF8]/50 bg-[#38BDF8]/10 text-[#F4F7FA]"
                              : "border-white/[0.09] bg-white/[0.02] text-[#A9B3C4] hover:border-white/20 hover:text-[#F4F7FA]"
                          )}
                        >
                          {fx.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </motion.div>
            )}

            {mode === "url" && (
              <motion.div
                key="mode-url"
                initial={prefersReduced ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={prefersReduced ? undefined : { opacity: 0, y: -8 }}
                transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
                className="space-y-5"
              >
                <div>
                  <label htmlFor="target-url" className="mb-2 block text-xs font-medium text-[#CBD5E1]">
                    Target URL or API Base
                  </label>
                  <div className="relative">
                    <Globe className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#8A94A6]" />
                    <input
                      id="target-url"
                      type="url"
                      value={url}
                      onChange={(e) => {
                        setUrl(e.target.value);
                        setErrorMsg(null);
                      }}
                      placeholder="https://staging.your-domain.com"
                      className="h-12 w-full rounded-xl border border-white/[0.1] bg-[#06080C]/90 pl-10 pr-4 font-mono text-sm text-[#F4F7FA] placeholder:text-[#5B6577] transition-colors focus:border-[#38BDF8]/70 focus:outline-none focus:ring-2 focus:ring-[#38BDF8]/25"
                    />
                  </div>
                </div>

                {/* Ownership Confirmation Gate */}
                <div
                  className={cn(
                    "flex items-start justify-between gap-4 rounded-xl border p-4 transition-colors",
                    confirmOwnership
                      ? "border-[#10B981]/35 bg-[#10B981]/[0.06]"
                      : "border-[#F59E0B]/30 bg-[#F59E0B]/[0.05]"
                  )}
                >
                  <div className="flex items-start gap-3">
                    <Lock
                      className={cn(
                        "mt-0.5 h-4 w-4 shrink-0",
                        confirmOwnership ? "text-[#10B981]" : "text-[#F59E0B]"
                      )}
                    />
                    <div>
                      <p className="text-[13px] font-medium text-[#F4F7FA]">
                        Ownership Confirmation Gate
                      </p>
                      <p className="mt-0.5 text-xs leading-relaxed text-[#A9B3C4]">
                        I confirm authorized ownership and permission to assess this target (--confirm-ownership).
                      </p>
                    </div>
                  </div>
                  <Switch
                    checked={confirmOwnership}
                    onCheckedChange={(checked) => {
                      setConfirmOwnership(checked);
                      setErrorMsg(null);
                    }}
                    aria-label="Confirm authorized ownership"
                  />
                </div>

                {/* Mode Switch + Optional OOB Canary */}
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col justify-between gap-2.5 rounded-xl border border-white/[0.08] bg-white/[0.02] p-3.5">
                    <span className="text-xs font-medium text-[#CBD5E1]">Inspection Depth</span>
                    <div className="grid grid-cols-2 gap-1 rounded-lg bg-[#06080C]/80 p-1">
                      <button
                        type="button"
                        onClick={() => setActiveStaging(false)}
                        className={cn(
                          "whitespace-nowrap rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors",
                          !activeStaging
                            ? "bg-white/[0.1] text-[#F4F7FA]"
                            : "text-[#8A94A6] hover:text-[#D5DCE6]"
                        )}
                      >
                        Passive Read-Only
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveStaging(true)}
                        className={cn(
                          "whitespace-nowrap rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors",
                          activeStaging
                            ? "bg-[#38BDF8]/20 text-[#38BDF8]"
                            : "text-[#8A94A6] hover:text-[#D5DCE6]"
                        )}
                      >
                        Active Staging
                      </button>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-white/[0.02] p-3.5">
                    <div className="flex items-start gap-2.5">
                      <Radio className="mt-0.5 h-4 w-4 shrink-0 text-[#38BDF8]" />
                      <div>
                        <p className="text-xs font-medium text-[#F4F7FA]">OOB Canary Listener</p>
                        <p className="mt-0.5 text-[11px] text-[#8A94A6]">
                          Track blind SSRF DNS/HTTP callbacks
                        </p>
                      </div>
                    </div>
                    <Switch
                      checked={oobCanary}
                      onCheckedChange={setOobCanary}
                      aria-label="Enable out-of-band canary listener"
                    />
                  </div>
                </div>
              </motion.div>
            )}

            {mode === "llm" && (
              <motion.div
                key="mode-llm"
                initial={prefersReduced ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={prefersReduced ? undefined : { opacity: 0, y: -8 }}
                transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
                className="space-y-5"
              >
                <div>
                  <label htmlFor="llm-endpoint" className="mb-2 block text-xs font-medium text-[#CBD5E1]">
                    AI / LLM Inference Endpoint
                  </label>
                  <div className="relative">
                    <Cpu className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#8A94A6]" />
                    <input
                      id="llm-endpoint"
                      type="url"
                      value={llmEndpoint}
                      onChange={(e) => {
                        setLlmEndpoint(e.target.value);
                        setErrorMsg(null);
                      }}
                      placeholder="https://api.your-domain.com/v1/chat/completions"
                      className="h-12 w-full rounded-xl border border-white/[0.1] bg-[#06080C]/90 pl-10 pr-4 font-mono text-sm text-[#F4F7FA] placeholder:text-[#5B6577] transition-colors focus:border-[#38BDF8]/70 focus:outline-none focus:ring-2 focus:ring-[#38BDF8]/25"
                    />
                  </div>
                </div>

                <div>
                  <span className="mb-2 block text-xs font-medium text-[#CBD5E1]">
                    Response JSON Dot-Path Adapter
                  </span>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    {LLM_ADAPTER_PRESETS.map((preset) => {
                      const active = llmAdapter === preset.id;
                      return (
                        <button
                          key={preset.id}
                          type="button"
                          onClick={() => setLlmAdapter(preset.id)}
                          className={cn(
                            "rounded-lg border px-3 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]",
                            active
                              ? "border-[#38BDF8]/50 bg-[#38BDF8]/[0.1] text-[#F4F7FA]"
                              : "border-white/[0.08] bg-white/[0.02] text-[#8A94A6] hover:border-white/20 hover:text-[#D5DCE6]"
                          )}
                        >
                          <div className="truncate text-xs font-medium">{preset.label}</div>
                          {preset.path && (
                            <div className="mt-0.5 truncate font-mono text-[10px] opacity-75">
                              {preset.path}
                            </div>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {llmAdapter === "custom" && (
                  <div>
                    <label htmlFor="llm-custom-path" className="mb-1.5 block text-xs font-medium text-[#CBD5E1]">
                      Custom Dot-Path Expression
                    </label>
                    <input
                      id="llm-custom-path"
                      type="text"
                      value={llmCustomPath}
                      onChange={(e) => setLlmCustomPath(e.target.value)}
                      placeholder="data.choices[0].text"
                      className="h-10 w-full rounded-lg border border-white/[0.1] bg-[#06080C]/90 px-3 font-mono text-xs text-[#F4F7FA] focus:border-[#38BDF8]/70 focus:outline-none focus:ring-2 focus:ring-[#38BDF8]/25"
                    />
                  </div>
                )}

                <p className="text-xs leading-relaxed text-[#8A94A6]">
                  Assesses OWASP LLM Top 10 coverage: LLM01 Prompt Injection, LLM05 Insecure Output Handling, LLM06 Excessive Agency, and LLM07 System Prompt Leakage.
                </p>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Sign-in reminder on URL / LLM modes */}
          {!isSignedIn && mode !== "drop" && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#F59E0B]/30 bg-[#F59E0B]/[0.06] px-3.5 py-2.5 text-xs text-[#FDE68A]">
              <div className="flex items-center gap-2">
                <Lock className="h-3.5 w-3.5 shrink-0 text-[#F59E0B]" />
                <span>Sign in with Google to run security scans.</span>
              </div>
              <button
                type="button"
                disabled={!authReady || isSigningIn}
                onClick={() => void signInWithGoogle()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#38BDF8]/45 bg-[#38BDF8]/[0.14] px-2.5 py-1 text-[11px] font-medium text-[#F4F7FA] transition-colors hover:bg-[#38BDF8]/[0.24] disabled:opacity-50"
              >
                <LogIn className="h-3 w-3 text-[#38BDF8]" />
                {isSigningIn ? "Signing in..." : "Sign In"}
              </button>
            </div>
          )}

          {/* Inline Error Feedback */}
          {(errorMsg || authError) && (
            <div className="mt-4 flex items-center gap-2 rounded-lg border border-[#EF4444]/35 bg-[#EF4444]/[0.08] px-3.5 py-2.5 text-xs text-[#FCA5A5]">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#EF4444]" />
              <span>{authError || errorMsg}</span>
            </div>
          )}

          {/* Action Row */}
          <div className="mt-6 flex flex-col items-center justify-between gap-4 border-t border-white/[0.08] pt-5 sm:flex-row">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#8A94A6]">
              <span>13 Modules</span>
              <span aria-hidden="true">·</span>
              <span>CVSS 3.1</span>
              <span aria-hidden="true">·</span>
              <span>PII Redacted</span>
            </div>

            <StarshipButton
              onClick={handleSubmit}
              ready={canInitialize}
              activeIdle={buttonIdle}
              label="Initialize Scan"
            />
          </div>
        </div>
      </div>
    </motion.div>
  );
}
