import {
  Timestamp,
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from "firebase/firestore";
import { OperationType, db, handleFirestoreError } from "@/src/lib/firebase";
import { calculateRiskScore, redactSecrets } from "@/src/engine/analyzer";
import { BaselineStatus, Confidence, Finding, ScanInputMode, ScanReport, Severity } from "@/src/types/scanner";

// Blueprint-synchronized validation constants (must match firebase-blueprint.json verbatim)
const ID_SAFE_RE = /[^a-zA-Z0-9_\-]/g;
const MAX_ID = 64;
const MAX_TARGET = 256;
const MAX_TITLE = 240;
const MAX_VECTOR = 120;
const MAX_MODULE_NAME = 64;
const MAX_CWE = 32;
const MAX_OWASP = 80;
const MAX_LLM_TAG = 80;
const MAX_LOCATION = 256;
const MAX_DESCRIPTION = 1200;
const MAX_REMEDIATION = 1200;
const MAX_PATCH = 1500;
const MAX_PROOF = 1500;
const MAX_SOURCE_FILE = 256;
const MAX_IGNORE_RULES = 50;
const MAX_IGNORE_ITEM = 200;
const MAX_FINDINGS_PER_SCAN = 150;
const HISTORY_LIMIT = 20;

const MOD_ID_RE = /^MOD-[0-9]{2}$/;

function sanitizeId(raw: string, fallbackPrefix: string): string {
  const cleaned = String(raw || "").replace(ID_SAFE_RE, "-").slice(0, MAX_ID);
  return cleaned.length > 0 ? cleaned : `${fallbackPrefix}-${Date.now().toString(36)}`;
}

function clampStr(raw: unknown, maxLen: number, fallback = ""): string {
  const str = typeof raw === "string" && raw.length > 0 ? raw : fallback;
  return str.slice(0, maxLen);
}

function clampNum(raw: unknown, min: number, max: number, fallback = 0): number {
  const num = typeof raw === "number" && Number.isFinite(raw) ? raw : fallback;
  return Math.min(max, Math.max(min, num));
}

function validMode(mode: unknown): ScanInputMode {
  return mode === "drop" || mode === "url" || mode === "llm" ? mode : "drop";
}

function validSeverity(sev: unknown): Severity {
  return sev === "critical" || sev === "high" || sev === "medium" || sev === "low" ? sev : "medium";
}

function validConfidence(conf: unknown): Confidence {
  return conf === "confirmed" || conf === "high" || conf === "medium" || conf === "low" ? conf : "medium";
}

function validBaselineStatus(st: unknown): BaselineStatus {
  return st === "new" || st === "open" || st === "fixed" ? st : "new";
}

function validEvidenceSource(src: unknown): Finding["evidenceSource"] {
  return src === "static" || src === "report" || src === "passive-http" || src === "heuristic"
    ? src
    : "static";
}

function validModuleId(id: unknown): string {
  const str = typeof id === "string" ? id.trim() : "";
  return MOD_ID_RE.test(str) ? str : "MOD-00";
}

export interface CloudScanRecord extends ScanReport {
  findingsLoaded: boolean;
  summaryFindingsCount: number;
  summaryCriticalCount: number;
  summaryHighCount: number;
}

function buildFindingPayload(uid: string, scanId: string, finding: Finding, statusOverride?: BaselineStatus) {
  const safeFingerprint = sanitizeId(finding.fingerprint, "bm");
  const findingId = safeFingerprint;
  const payload: Record<string, unknown> = {
    ownerId: uid,
    scanId,
    findingId,
    fingerprint: safeFingerprint,
    title: clampStr(finding.title, MAX_TITLE, "Security Finding"),
    severity: validSeverity(finding.severity),
    cvssScore: clampNum(finding.cvssScore, 0, 10, 0),
    cvssVector: clampStr(finding.cvssVector, MAX_VECTOR, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    confidence: validConfidence(finding.confidence),
    moduleId: validModuleId(finding.moduleId),
    moduleName: clampStr(finding.moduleName, MAX_MODULE_NAME, "Core"),
    cwe: clampStr(finding.cwe, MAX_CWE, "CWE-200"),
    owasp: clampStr(finding.owasp, MAX_OWASP, "A05:2021 Security Misconfiguration"),
    location: clampStr(finding.location, MAX_LOCATION, "unknown"),
    description: clampStr(finding.description, MAX_DESCRIPTION, ""),
    remediation: clampStr(finding.remediation, MAX_REMEDIATION, ""),
    suppressed: Boolean(finding.suppressed),
    baselineStatus: validBaselineStatus(statusOverride ?? finding.baselineStatus),
    evidenceSource: validEvidenceSource(finding.evidenceSource),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  if (typeof finding.llmTag === "string" && finding.llmTag.length > 0) {
    payload.llmTag = finding.llmTag.slice(0, MAX_LLM_TAG);
  }
  if (typeof finding.line === "number" && Number.isFinite(finding.line) && finding.line >= 0) {
    payload.line = clampNum(Math.round(finding.line), 0, 10000000, 0);
  }
  if (typeof finding.patchExample === "string" && finding.patchExample.length > 0) {
    payload.patchExample = finding.patchExample.slice(0, MAX_PATCH);
  }
  if (typeof finding.proofRequest === "string" && finding.proofRequest.length > 0) {
    payload.proofRequest = redactSecrets(finding.proofRequest).slice(0, MAX_PROOF);
  }
  if (typeof finding.proofResponse === "string" && finding.proofResponse.length > 0) {
    payload.proofResponse = redactSecrets(finding.proofResponse).slice(0, MAX_PROOF);
  }
  if (typeof finding.sourceFile === "string" && finding.sourceFile.length > 0) {
    payload.sourceFile = finding.sourceFile.slice(0, MAX_SOURCE_FILE);
  }

  return { findingId, payload };
}

function mapDocToFinding(id: string, data: Record<string, unknown>): Finding {
  return {
    id: String(data.fingerprint || id).replace(/^bm-/, "").slice(0, 8).toUpperCase(),
    fingerprint: String(data.fingerprint || id),
    title: String(data.title || "Security Finding"),
    severity: validSeverity(data.severity),
    cvssScore: clampNum(data.cvssScore, 0, 10, 0),
    cvssVector: String(data.cvssVector || ""),
    confidence: validConfidence(data.confidence),
    moduleId: String(data.moduleId || "MOD-00"),
    moduleName: String(data.moduleName || "Core"),
    cwe: String(data.cwe || "CWE-200"),
    owasp: String(data.owasp || ""),
    llmTag: typeof data.llmTag === "string" ? data.llmTag : undefined,
    location: String(data.location || "unknown"),
    line: typeof data.line === "number" ? data.line : undefined,
    description: String(data.description || ""),
    remediation: String(data.remediation || ""),
    patchExample: typeof data.patchExample === "string" ? data.patchExample : undefined,
    proofRequest: typeof data.proofRequest === "string" ? data.proofRequest : undefined,
    proofResponse: typeof data.proofResponse === "string" ? data.proofResponse : undefined,
    sourceFile: typeof data.sourceFile === "string" ? data.sourceFile : undefined,
    suppressed: Boolean(data.suppressed),
    baselineStatus: validBaselineStatus(data.baselineStatus),
    evidenceSource: validEvidenceSource(data.evidenceSource),
  };
}

function toTimestampMs(val: unknown): number {
  if (val instanceof Timestamp) return val.toMillis();
  if (typeof val === "number" && Number.isFinite(val)) return val;
  return Date.now();
}

export async function saveScanToCloud(uid: string, report: ScanReport): Promise<CloudScanRecord> {
  const safeScanId = sanitizeId(report.id, "SCAN");
  const scanPath = `users/${uid}/scans/${safeScanId}`;

  const activeFindings = report.findings.filter((f) => !f.suppressed);
  const criticalCount = activeFindings.filter((f) => f.severity === "critical").length;
  const highCount = activeFindings.filter((f) => f.severity === "high").length;

  const ignoreRules = (Array.isArray(report.ignoreRules) ? report.ignoreRules : [])
    .filter((r): r is string => typeof r === "string")
    .map((r) => r.slice(0, MAX_IGNORE_ITEM))
    .slice(0, MAX_IGNORE_RULES);

  const summaryPayload = {
    ownerId: uid,
    scanId: safeScanId,
    target: clampStr(report.target, MAX_TARGET, "Unnamed Target"),
    mode: validMode(report.mode),
    activeStaging: Boolean(report.activeStaging),
    oobCanary: Boolean(report.oobCanary),
    durationMs: clampNum(Math.round(report.durationMs), 0, 86400000, 0),
    endpointsCrawled: clampNum(Math.round(report.endpointsCrawled), 0, 100000, 0),
    filesScanned: clampNum(Math.round(report.filesScanned), 0, 100000, 0),
    modulesExecuted: clampNum(Math.round(report.modulesExecuted), 0, 13, 13),
    suppressedCount: clampNum(Math.round(report.suppressedCount), 0, 1000, 0),
    riskScore: clampNum(report.riskScore, 0, 10, 0),
    newCount: clampNum(Math.round(report.newCount), 0, 1000, 0),
    openCount: clampNum(Math.round(report.openCount), 0, 1000, 0),
    fixedCount: clampNum(Math.round(report.fixedCount), 0, 1000, 0),
    findingsCount: clampNum(report.findings.length, 0, 1000, 0),
    criticalCount: clampNum(criticalCount, 0, 1000, 0),
    highCount: clampNum(highCount, 0, 1000, 0),
    ignoreRules,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  const combinedFindings: { finding: Finding; status: BaselineStatus }[] = [
    ...report.findings.map((finding) => ({
      finding,
      status: (finding.baselineStatus === "open" ? "open" : "new") as BaselineStatus,
    })),
    ...report.fixedFindings.map((finding) => ({
      finding,
      status: "fixed" as BaselineStatus,
    })),
  ].slice(0, MAX_FINDINGS_PER_SCAN);

  try {
    const batch = writeBatch(db);
    const scanRef = doc(db, "users", uid, "scans", safeScanId);
    batch.set(scanRef, summaryPayload);

    const seenFindingIds = new Set<string>();
    for (const item of combinedFindings) {
      const { findingId, payload } = buildFindingPayload(uid, safeScanId, item.finding, item.status);
      if (seenFindingIds.has(findingId)) continue;
      seenFindingIds.add(findingId);
      const findingRef = doc(db, "users", uid, "scans", safeScanId, "findings", findingId);
      batch.set(findingRef, payload);
    }

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, scanPath);
  }

  return {
    ...report,
    id: safeScanId,
    findingsLoaded: true,
    summaryFindingsCount: report.findings.length,
    summaryCriticalCount: criticalCount,
    summaryHighCount: highCount,
  };
}

export async function loadCloudScanHistory(uid: string): Promise<CloudScanRecord[]> {
  const path = `users/${uid}/scans`;
  try {
    const q = query(
      collection(db, "users", uid, "scans"),
      where("ownerId", "==", uid),
      limit(HISTORY_LIMIT)
    );
    const snap = await getDocs(q);
    const items: CloudScanRecord[] = snap.docs.map((d) => {
      const data = d.data() as Record<string, unknown>;
      return {
        id: String(data.scanId || d.id),
        timestamp: toTimestampMs(data.createdAt),
        durationMs: clampNum(data.durationMs, 0, 86400000, 0),
        target: String(data.target || "Unnamed Target"),
        mode: validMode(data.mode),
        activeStaging: Boolean(data.activeStaging),
        oobCanary: Boolean(data.oobCanary),
        endpointsCrawled: clampNum(data.endpointsCrawled, 0, 100000, 0),
        filesScanned: clampNum(data.filesScanned, 0, 100000, 0),
        modulesExecuted: clampNum(data.modulesExecuted, 0, 13, 13),
        suppressedCount: clampNum(data.suppressedCount, 0, 1000, 0),
        riskScore: clampNum(data.riskScore, 0, 10, 0),
        findings: [],
        newCount: clampNum(data.newCount, 0, 1000, 0),
        openCount: clampNum(data.openCount, 0, 1000, 0),
        fixedCount: clampNum(data.fixedCount, 0, 1000, 0),
        fixedFindings: [],
        ignoreRules: Array.isArray(data.ignoreRules)
          ? data.ignoreRules.filter((r): r is string => typeof r === "string")
          : [],
        findingsLoaded: false,
        summaryFindingsCount: clampNum(data.findingsCount, 0, 1000, 0),
        summaryCriticalCount: clampNum(data.criticalCount, 0, 1000, 0),
        summaryHighCount: clampNum(data.highCount, 0, 1000, 0),
      };
    });
    items.sort((a, b) => b.timestamp - a.timestamp);
    return items;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function loadCloudScanFindings(
  uid: string,
  scanId: string
): Promise<{ findings: Finding[]; fixedFindings: Finding[] }> {
  const safeScanId = sanitizeId(scanId, "SCAN");
  const path = `users/${uid}/scans/${safeScanId}/findings`;
  try {
    const q = query(
      collection(db, "users", uid, "scans", safeScanId, "findings"),
      where("ownerId", "==", uid),
      where("scanId", "==", safeScanId),
      limit(MAX_FINDINGS_PER_SCAN)
    );
    const snap = await getDocs(q);
    const sevWeight: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
    const findings: Finding[] = [];
    const fixedFindings: Finding[] = [];

    for (const d of snap.docs) {
      const f = mapDocToFinding(d.id, d.data() as Record<string, unknown>);
      if (f.baselineStatus === "fixed") {
        fixedFindings.push(f);
      } else {
        findings.push(f);
      }
    }

    findings.sort((a, b) => {
      if (sevWeight[b.severity] !== sevWeight[a.severity]) {
        return sevWeight[b.severity] - sevWeight[a.severity];
      }
      return b.cvssScore - a.cvssScore;
    });

    return { findings, fixedFindings };
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function updateCloudFindingSuppression(
  uid: string,
  updatedReport: ScanReport,
  fingerprint: string,
  suppressed: boolean
): Promise<void> {
  const safeScanId = sanitizeId(updatedReport.id, "SCAN");
  const safeFindingId = sanitizeId(fingerprint, "bm");
  const path = `users/${uid}/scans/${safeScanId}/findings/${safeFindingId}`;

  const activeFindings = updatedReport.findings.filter((f) => !f.suppressed);
  const suppressedCount = updatedReport.findings.filter((f) => f.suppressed).length;
  const criticalCount = activeFindings.filter((f) => f.severity === "critical").length;
  const highCount = activeFindings.filter((f) => f.severity === "high").length;
  const riskScore = calculateRiskScore(updatedReport.findings);

  try {
    const batch = writeBatch(db);
    const findingRef = doc(db, "users", uid, "scans", safeScanId, "findings", safeFindingId);
    const scanRef = doc(db, "users", uid, "scans", safeScanId);

    batch.update(findingRef, {
      suppressed: Boolean(suppressed),
      updatedAt: serverTimestamp(),
    });
    batch.update(scanRef, {
      suppressedCount: clampNum(suppressedCount, 0, 1000, 0),
      riskScore: clampNum(riskScore, 0, 10, 0),
      criticalCount: clampNum(criticalCount, 0, 1000, 0),
      highCount: clampNum(highCount, 0, 1000, 0),
      updatedAt: serverTimestamp(),
    });

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteCloudScan(uid: string, scanId: string): Promise<void> {
  const safeScanId = sanitizeId(scanId, "SCAN");
  const path = `users/${uid}/scans/${safeScanId}`;
  try {
    const q = query(
      collection(db, "users", uid, "scans", safeScanId, "findings"),
      where("ownerId", "==", uid),
      where("scanId", "==", safeScanId),
      limit(MAX_FINDINGS_PER_SCAN)
    );
    const snap = await getDocs(q);
    const batch = writeBatch(db);
    for (const d of snap.docs) {
      batch.delete(d.ref);
    }
    batch.delete(doc(db, "users", uid, "scans", safeScanId));
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadCloudBaselineScanId(uid: string): Promise<string | null> {
  const path = `users/${uid}/settings/preferences`;
  try {
    const snap = await getDoc(doc(db, "users", uid, "settings", "preferences"));
    if (!snap.exists()) return null;
    const val = snap.data().baselineScanId;
    return typeof val === "string" && val.length > 0 ? val : null;
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function saveCloudBaselineScanId(uid: string, baselineScanId: string): Promise<void> {
  const path = `users/${uid}/settings/preferences`;
  const safeBaseline = baselineScanId ? sanitizeId(baselineScanId, "SCAN") : "";
  const ref = doc(db, "users", uid, "settings", "preferences");

  try {
    const existing = await getDoc(ref);
    if (existing.exists()) {
      await updateDoc(ref, {
        baselineScanId: safeBaseline,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(ref, {
        ownerId: uid,
        baselineScanId: safeBaseline,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function importLocalHistoryToCloud(
  uid: string,
  localReports: ScanReport[],
  existingCloudIds: Set<string>
): Promise<CloudScanRecord[]> {
  const toUpload = localReports
    .filter((r) => !existingCloudIds.has(sanitizeId(r.id, "SCAN")))
    .slice(0, 10);

  const uploaded: CloudScanRecord[] = [];
  for (const report of toUpload) {
    const saved = await saveScanToCloud(uid, report);
    uploaded.push(saved);
  }
  return uploaded;
}
