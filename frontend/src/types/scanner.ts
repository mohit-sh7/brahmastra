export type Severity = "critical" | "high" | "medium" | "low";
export type Confidence = "confirmed" | "high" | "medium" | "low";
export type ScanInputMode = "drop" | "url" | "llm";
export type BaselineStatus = "new" | "open" | "fixed";
export type ExportFormat = "json" | "sarif" | "markdown" | "html";
export type AppView = "console" | "github" | "modules" | "history" | "methodology";
export type ScanStage = "idle" | "scanning" | "results";

export interface Finding {
  id: string;
  fingerprint: string;
  title: string;
  severity: Severity;
  cvssScore: number;
  cvssVector: string;
  confidence: Confidence;
  moduleId: string; // e.g., "MOD-02"
  moduleName: string;
  cwe: string;
  owasp: string;
  llmTag?: string;
  location: string;
  line?: number;
  description: string;
  remediation: string;
  patchExample?: string;
  proofRequest?: string;
  proofResponse?: string;
  sourceFile?: string;
  suppressed?: boolean;
  baselineStatus?: BaselineStatus;
  evidenceSource: "static" | "report" | "passive-http" | "heuristic";
}

export interface ModuleDefinition {
  id: string;
  code: number;
  name: string;
  shortName: string;
  phase: number;
  description: string;
  coverage: string[];
  checksCount: number;
}

export interface ScanPhase {
  id: number;
  label: string;
  modules: string;
  summary: string;
  checks: string[];
}

export interface TelemetryLog {
  id: string;
  ts: number;
  level: "info" | "warn" | "crit" | "ok";
  module: string;
  message: string;
}

export interface ScanTargetConfig {
  mode: ScanInputMode;
  targetLabel: string;
  files?: File[];
  sampleFixtureId?: string;
  url?: string;
  confirmOwnership?: boolean;
  activeStaging?: boolean;
  oobCanary?: boolean;
  llmEndpoint?: string;
  llmAdapter?: string;
  llmCustomPath?: string;
}

export interface ScanReport {
  id: string;
  timestamp: number;
  durationMs: number;
  target: string;
  mode: ScanInputMode;
  activeStaging: boolean;
  oobCanary: boolean;
  endpointsCrawled: number;
  filesScanned: number;
  modulesExecuted: number;
  suppressedCount: number;
  riskScore: number;
  findings: Finding[];
  fixedCount: number;
  newCount: number;
  openCount: number;
  fixedFindings: Finding[];
  ignoreRules: string[];
}

export interface LiveScanMetrics {
  endpointsCrawled: number;
  activeModules: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  suppressed: number;
  riskScore: number;
}

export interface PassiveProbeResult {
  reachable: boolean;
  url: string;
  statusCode?: number;
  server?: string;
  contentType?: string;
  redirectedToHttps?: boolean;
  headers: Record<string, string>;
  elapsedMs: number;
  error?: string;
  findings: Finding[];
}
