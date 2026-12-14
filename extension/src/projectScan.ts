/**
 * Project scan orchestration (M7).
 *
 * The Python engine remains the only detection authority and the protocol is
 * unchanged: a project scan is a sequence of documented `scan.file` requests,
 * one at a time, against the same engine process.  Nothing here parses source or
 * decides severity; it aggregates engine results, classifies failures by the
 * engine's documented error codes and supports real cancellation (the caller
 * stops the engine, which terminates the scanner child).
 *
 * Pure module: no `vscode`, no Node imports, no wall-clock dependency beyond the
 * injected `now`.  Exercised by `extension/test/projectScan.test.mjs`.
 */

import { compareFindings, findingId, isWorkspaceRelativePath } from "./findingModel";
import type {
  DependencyManifestInventory,
  Finding,
  ProjectScanState,
  ScanFailure,
  ScanNote,
  ScannerDescription,
  ScannerCoverage,
  ScannerOutcome,
  SemanticEvidence,
} from "./types";

export const DEFAULT_PROJECT_FILE_LIMIT = 2000;

/**
 * Directories never scanned for project files.  `findFiles` excludes are not
 * trusted on their own: an editor or workspace setting can change how the
 * search provider interprets them, and a virtual environment can then fill the
 * discovery cap before a single source file is seen.  Filtering the returned
 * workspace-relative paths here is deterministic and testable.
 */
export const EXCLUDED_PROJECT_SEGMENTS: readonly string[] = [
  "node_modules",
  ".git",
  ".sentinel",
  ".venv",
  "venv",
  "__pycache__",
  "dist",
  "build",
  ".verify",
  ".freebuff",
  ".codex",
  ".agents",
  ".pytest_cache",
  "site-packages",
  "vendor",
  "model-store",
  "models",
  ".ollama",
  ".cache",
];

const TEXT_EXTENSIONS = ["py", "txt", "json", "yaml", "yml", "toml", "ini", "cfg", "conf", "properties", "env",
  "pem", "key", "sh", "bash", "zsh", "fish", "ps1", "cmd", "bat", "lock", "tf", "tfvars", "xml", "md",
  "js", "ts", "html", "sql", "csv", "service"];

export function isScannablePath(path: string): boolean {
  const name = path.split("/").at(-1)?.toLowerCase() ?? "";
  return !!name && (!name.slice(1).includes(".") || name.startsWith(".env.") || name.endsWith(".env.local") ||
    TEXT_EXTENSIONS.some((extension) => name.endsWith("." + extension)));
}

export function isExcludedProjectPath(relative: string): boolean {
  const name = relative.toLowerCase();
  if (name === ".git/config") return false;
  return name.split("/").some((segment) => EXCLUDED_PROJECT_SEGMENTS.includes(segment));
}

export interface ProjectFileSelection {
  files: string[];
  /** True when the limit stopped the selection covering every candidate. */
  truncated: boolean;
}

/**
 * Filter excluded directories, de-duplicate, sort deterministically, then cap.
 * Sorting before the cap makes the chosen subset stable across runs.
 */
export function selectProjectFiles(
  paths: readonly string[],
  limit: number = DEFAULT_PROJECT_FILE_LIMIT
): ProjectFileSelection {
  const seen = new Set<string>();
  const candidates: string[] = [];
  for (const relative of paths) {
    if (!isWorkspaceRelativePath(relative) || !isScannablePath(relative) ||
        isExcludedProjectPath(relative) || seen.has(relative)) {
      continue;
    }
    seen.add(relative);
    candidates.push(relative);
  }
  candidates.sort();
  return {
    files: candidates.slice(0, limit),
    truncated: candidates.length > limit,
  };
}

export interface ProjectScanBatch {
  findings: Finding[];
  /** Findings the schema guard rejected; counted, never rendered. */
  rejected: number;
  scanner: ScannerDescription;
  scanners?: ScannerOutcome[];
  evidence?: SemanticEvidence[];
  dependencyInventory?: DependencyManifestInventory;
}

export interface ProjectScanDeps {
  /** Must be the engine's `scan.file` for a workspace-relative path. */
  scanFile(path: string): Promise<ProjectScanBatch>;
  /** Checked before every file and after every failed request. */
  isCancelled(): boolean;
  onProgress?(processed: number, total: number, path: string): void;
  now?(): number;
}

export type TerminalScanPhase = Exclude<ProjectScanState["phase"], "idle" | "running">;

export interface ProjectScanOutcome {
  phase: TerminalScanPhase;
  findings: Finding[];
  evidence: SemanticEvidence[];
  dependencyInventories?: DependencyManifestInventory[];
  dependencyInventoryTruncated?: boolean;
  fileCoverage?: Record<string, Record<string, string>>;
  counts: {
    scanned: number;
    skipped: number;
    failed: number;
  };
  skipped: ScanNote[];
  failures: ScanFailure[];
  scanner: ScannerDescription | null;
  scanners: ScannerCoverage[];
  durationMs: number;
  message: string | null;
  invalidFindings: number;
}

export type ScanErrorAction = "skip" | "fail" | "abort";

export interface ClassifiedScanError {
  action: ScanErrorAction;
  reason: string;
  code: number | null;
}

function numericCode(error: unknown): number | null {
  if (typeof error === "object" && error !== null) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "number" && Number.isInteger(code)) {
      return code;
    }
  }
  return null;
}

function errorText(error: unknown): string {
  if (error instanceof Error) {
    return error.message.split("\n")[0].trim();
  }
  return "";
}

/**
 * Map a failed `scan.file` onto the project scan policy.  Codes are the
 * contract from `docs/02-architecture.md` §5; nothing is invented for an
 * unknown one.
 */
export function classifyScanError(error: unknown): ClassifiedScanError {
  const code = numericCode(error);
  switch (code) {
    case -32013:
      return {
        action: "skip",
        reason: "File is larger than the engine's 512 KiB scan limit.",
        code,
      };
    case -32012:
      return { action: "skip", reason: "File is outside supported text scope, binary, or linked.", code };
    case -32010:
      return {
        action: "abort",
        reason: "The engine refused a path outside the workspace.",
        code,
      };
    case -32014:
      return {
        action: "abort",
        reason:
          "The scanner is unavailable. Check the Python interpreter and that Bandit is installed.",
        code,
      };
    case -32015:
      return {
        action: "abort",
        reason: "Another scan was already in progress.",
        code,
      };
    case -32011:
      return {
        action: "fail",
        reason: "File could not be read (it may have been removed or is inaccessible).",
        code,
      };
    case null: {
      // No JSON-RPC code means the channel itself failed (startup failure or the
      // engine exiting mid-scan).  Continuing would fail every remaining file
      // for the same reason, so the scan is stopped with the engine's own text.
      const detail = errorText(error);
      return {
        action: "abort",
        reason:
          detail === ""
            ? "The analysis engine stopped unexpectedly."
            : "The analysis engine stopped unexpectedly: " + detail,
        code: null,
      };
    }
    default: {
      const detail = errorText(error);
      return {
        action: "fail",
        reason:
          detail === ""
            ? "The engine returned error " + String(code) + " for this file."
            : "Engine error " + String(code) + ": " + detail,
        code,
      };
    }
  }
}

/**
 * Run a project scan over a deterministic list of workspace-relative files.
 * The caller owns engine lifecycle and cancellation; this function only
 * observes it, so cancelling always stops the loop as soon as the current
 * request settles.
 */
export async function runProjectScan(
  files: readonly string[],
  deps: ProjectScanDeps
): Promise<ProjectScanOutcome> {
  const now = deps.now ?? (() => Date.now());
  const started = now();

  const uniqueFindings = new Map<string, Finding>();
  const evidence = new Map<string, SemanticEvidence>();
  const dependencies: DependencyManifestInventory[] = [];
  let dependencyInventoryTruncated = false;
  const skipped: ScanNote[] = [];
  const failures: ScanFailure[] = [];
  let scanned = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let rejected = 0;
  let scanner: ScannerDescription | null = null;
  const coverage = new Map<string, ScannerCoverage>();
  const fileCoverage = new Map<string, Record<string, string>>();
  let incompleteCoverage = false;
  let phase: TerminalScanPhase = "completed";
  let message: string | null = null;

  for (const file of files) {
    if (deps.isCancelled()) {
      phase = "cancelled";
      break;
    }

    try {
      const batch = await deps.scanFile(file);
      const complete = (batch.scanners ?? []).filter(({ status, version }) => status === "complete" && version);
      if (!batch.rejected && complete.length) fileCoverage.set(file, Object.fromEntries(complete.map(({ name, version }) => [name, version!])));
      if (batch.dependencyInventory) {
        if (dependencies.length < 64) dependencies.push(batch.dependencyInventory);
        else dependencyInventoryTruncated = true;
      }
      if (batch.scanners === undefined || batch.scanners.some(({ status }) => status === "complete" || status === "partial")) {
        scanned += 1;
      } else {
        failedCount += 1;
        failures.push({ path: file, code: null, reason: "No applicable scanner completed this file." });
      }
      rejected += batch.rejected;
      if (scanner === null) {
        scanner = batch.scanner;
      }
      for (const { name, version, available, status, detail, durationMs } of batch.scanners ?? []) {
        const entry: ScannerCoverage = coverage.get(name) ?? { name, version, available, counts: {}, details: [] };
        entry.version ??= version;
        if (status !== "not-applicable" && durationMs !== undefined && Number.isFinite(durationMs) && durationMs >= 0) {
          entry.durationMs = (entry.durationMs ?? 0) + durationMs;
        }
        entry.counts[status] = (entry.counts[status] ?? 0) + 1;
        const locations = (entry.locations ??= {});
        const sample = (locations[status] ??= []);
        if (sample.length < 5) sample.push(file);
        if (detail !== null && !entry.details.includes(detail)) {
          entry.details.push(detail);
        }
        coverage.set(name, entry);
        incompleteCoverage ||= status !== "complete" && status !== "not-applicable";
      }
      for (const finding of batch.findings) {
        // Defensive de-duplication: the same finding never appears twice, even
        // if a scanner report were repeated.
        const id = findingId(finding);
        if (!uniqueFindings.has(id)) {
          uniqueFindings.set(id, finding);
        }
      }
      for (const item of batch.evidence ?? []) {
        if (item !== null && typeof item === "object") evidence.set(JSON.stringify(item), item);
      }
    } catch (error) {
      if (deps.isCancelled()) {
        phase = "cancelled";
        break;
      }
      const classified = classifyScanError(error);
      if (classified.action === "abort") {
        phase = "failed";
        message = classified.reason;
        break;
      }
      if (classified.action === "skip") {
        skippedCount += 1;
        skipped.push({ path: file, reason: classified.reason });
      } else {
        failedCount += 1;
        failures.push({
          path: file,
          code: classified.code,
          reason: classified.reason,
        });
      }
    }

    deps.onProgress?.(scanned + skippedCount + failedCount, files.length, file);
  }

  if (phase === "completed") {
    if (files.length > 0 && scanned === 0 && (failedCount > 0 || skippedCount > 0)) {
      phase = "failed";
      message =
        failedCount > 0
          ? "No file could be scanned. See the per-file failures for the engine's reason."
          : "No file could be scanned because every file was skipped.";
    } else if (failedCount > 0 || skippedCount > 0 || rejected > 0 || incompleteCoverage) {
      phase = "partial";
      message = incompleteCoverage ? "Some scanners could not cover all applicable files. Review scanner coverage." : null;
    }
  }

  const findings = [...uniqueFindings.values()].sort(compareFindings);

  return {
    phase,
    findings,
    evidence: [...evidence.values()],
    ...(dependencies.length ? { dependencyInventories: dependencies } : {}),
    ...(dependencyInventoryTruncated ? { dependencyInventoryTruncated } : {}),
    fileCoverage: Object.fromEntries(fileCoverage),
    counts: { scanned, skipped: skippedCount, failed: failedCount },
    skipped,
    failures,
    scanner,
    scanners: [...coverage.values()],
    durationMs: Math.max(0, Math.round(now() - started)),
    message,
    invalidFindings: rejected,
  };
}
