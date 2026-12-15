/** Local two-pass comparison with the existing single-file scanner suite. */
import * as fs from "fs";
import { tmpdir } from "os";
import * as path from "path";
import { EngineClient } from "./engineClient";
import { parseScanFindings } from "./findings";
import { findingScanner } from "./findingModel";
import type { FixPlan } from "./fixModel";
import { applyPlanToText, SUPPORTED_FIX_RULES } from "./fixModel";
import { decodeSource, encodeSource } from "./recovery";
import type { Finding, FindingView, FixSimulationComparison, ScannerOutcome, ScanResult } from "./types";

export const MAX_SIMULATION_BYTES = 512 * 1024;
const candidateName = "candidate.py";
const scanners = ["bandit", "semantic", "opengrep", "gitleaks"] as const;

function groupFindings(findings: readonly Finding[]) {
  const counts = new Map<string, { ruleId: string; line: number; count: number }>();
  for (const { ruleId, line } of findings) {
    const key = `${ruleId}:${line}`;
    const previous = counts.get(key);
    if (previous) previous.count++;
    else counts.set(key, { ruleId, line, count: 1 });
  }
  return counts;
}

function findingDifference(before: readonly Finding[], after: readonly Finding[]) {
  const earlier = groupFindings(before);
  const changes = [...groupFindings(after)].flatMap(([key, entry]) => {
    const count = entry.count - (earlier.get(key)?.count ?? 0);
    return count > 0 ? [{ ...entry, count }] : [];
  }).sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  return { groups: changes.length, locations: changes.slice(0, 5) };
}

export interface FixScanEvidence {
  findings: Finding[];
  coverage: ScannerOutcome[];
  syntaxValid?: boolean;
  syntaxErrorLine?: number | null;
}

function syntaxProblem(before: Pick<ScanResult, "syntaxValid" | "syntaxErrorLine">,
    after: Pick<ScanResult, "syntaxValid" | "syntaxErrorLine">): string {
  const location = (line?: number | null) => line && Number.isSafeInteger(line) && line > 0 ? " at line " + line : "";
  if (after.syntaxValid !== false) return "Python syntax could not be checked. Recheck the engine and retry.";
  if (before.syntaxValid === false) {
    return "The saved file already fails Python syntax validation" + location(before.syntaxErrorLine) +
      ". The proposed file also fails" + location(after.syntaxErrorLine) +
      ". Fix the original Python file and rescan, or edit the proposal to correct both errors.";
  }
  return "The proposed Python file fails syntax validation" + location(after.syntaxErrorLine) + ". Edit or regenerate the fix.";
}

async function scanCandidate(worker: EngineClient, validateSyntax: boolean) {
  const result = await worker.request<ScanResult>("scan.file", {
    path: candidateName, profile: "all", dependencyAudit: false, validateSyntax,
  });
  const { findings, rejected } = parseScanFindings(result);
  if (result.path !== candidateName || !Array.isArray(result.scanners) || rejected || findings.some(({ path, ruleId }) =>
    path !== candidateName || !scanners.some((scanner) => scanner === findingScanner(ruleId)))) {
    throw new Error("The engine did not return valid single-file evidence.");
  }
  return { findings, coverage: result.scanners, syntaxValid: result.syntaxValid, syntaxErrorLine: result.syntaxErrorLine };
}

/** Require the original observation and comparable syntax/scanner evidence on both images. */
export function assessAiFix(finding: FindingView, required: readonly string[],
    before: FixScanEvidence, after: FixScanEvidence,
    edits: readonly { line: number; replacement: string }[] = [], originalText?: string): { status: "verified" | "incomplete" | "unresolved" | "regression"; message: string; scanners: string[] } {
  const checked: string[] = [];
  const result = (status: "verified" | "incomplete" | "unresolved" | "regression", message: string) =>
    ({ status, message, scanners: checked });
  if (after.syntaxValid !== true) {
    return result("incomplete", syntaxProblem(before, after));
  }
  let incomplete = before.syntaxValid === true ? "" : "The original Python syntax could not be validated.";
  // Project only unchanged lines. A replaced line can survive inside a multiline
  // replacement, but two identical copies cannot be matched unambiguously.
  const lines = originalText?.split(/\r?\n/);
  const projected = (line: number) => {
    let offset = 0;
    for (const edit of edits) {
      if (edit.line > line) break;
      const parts = edit.replacement === "" ? [] : edit.replacement.split("\n");
      if (edit.line < line) offset += parts.length - 1;
      else if (lines) {
        const index = parts.indexOf(lines[line - 1]);
        if (index < 0 || parts.lastIndexOf(lines[line - 1]) !== index) return null;
        offset += index;
      }
    }
    return line + offset;
  };
  for (const scanner of scanners) {
    const first = before.coverage.filter(({ name }) => name === scanner);
    const second = after.coverage.filter(({ name }) => name === scanner);
    const statuses = [...first, ...second].map(({ status }) => status);
    const needed = required.includes(scanner) || statuses.some((status) => !["unavailable", "disabled", "not-applicable"].includes(status));
    if (!needed) continue;
    if (first.length !== 1 || second.length !== 1 || first[0].status !== "complete" ||
        second[0].status !== "complete" || !first[0].version || first[0].version !== second[0].version) {
      incomplete ||= "Scanner comparison unavailable. " + scanner + " needs complete results from the same version before and after the change. " +
        "Coverage was " + (first[0]?.status ?? "unavailable") + " before and " + (second[0]?.status ?? "unavailable") + " after.";
      continue;
    }
    checked.push(scanner);
  }
  if (required.some((name) => !checked.includes(name))) {
    incomplete ||= "The target scanner cannot be verified in a single-file simulation.";
  }
  const observations = [finding, ...(finding.related ?? []).filter(({ ruleId }) => !ruleId.startsWith("AI-"))];
  const targets = new Set<Finding>();
  for (const target of observations) {
    const matches = ({ ruleId, line, col }: Finding) => ruleId === target.ruleId && line === target.line && col === target.col;
    const original = before.findings.filter(({ ruleId }) => ruleId === target.ruleId);
    const remaining = after.findings.filter(({ ruleId }) => ruleId === target.ruleId);
    const matched = original.filter(matches);
    for (const entry of matched) targets.add(entry);
    if (matched.length !== 1) {
      incomplete ||= "The original " + target.ruleId + " finding could not be reproduced unambiguously.";
      if (!remaining.length) continue;
    }
    if (remaining.length >= original.length) {
      return result("unresolved", "The target " + target.ruleId + " finding remains or may have moved.");
    }
  }
  // Multiline edits move later observations. Match only their exact projected locations.
  const observed = new Map<string, number>();
  const key = (entry: Finding) => JSON.stringify([entry.ruleId, entry.line, entry.col, entry.cwe, entry.message]);
  for (const entry of before.findings) {
    const line = projected(entry.line);
    if (line === null || targets.has(entry)) continue;
    const id = key({ ...entry, line });
    observed.set(id, (observed.get(id) ?? 0) + 1);
  }
  for (const entry of after.findings) {
    const id = key(entry);
    const count = observed.get(id) ?? 0;
    if (count < 1) {
      if (observations.some((target) => entry.ruleId === target.ruleId))
        return result("unresolved", "The " + entry.ruleId + " warning at line " + entry.line + " may be the original finding at a new location. Review the change.");
      return result("regression", "Review " + entry.ruleId + " at line " + entry.line +
        (entry.ruleId === "B603" ? ". Even without a shell, an unexpected executable or unsafe option can change what runs. Check the executable path and allowed arguments." :
          ". This warning could not be matched to an existing finding. Edit the fix and simulate again."));
    }
    observed.set(id, count - 1);
  }
  if (incomplete) return result("incomplete", incomplete);
  return result("verified", "Security checks passed. The finding cleared and no new warnings appeared.");
}

interface IsolatedFixOptions {
  pythonPath: string;
  workspaceRoots: string[];
  originalBytes: Uint8Array;
  signal: AbortSignal;
}

export function compareFixInIsolation(options: IsolatedFixOptions & { postText: string; syntaxOnly: true }): Promise<string | null>;
export function compareFixInIsolation(options: IsolatedFixOptions & { plan: FixPlan }): Promise<FixSimulationComparison>;
export function compareFixInIsolation(options: IsolatedFixOptions & { postText: string }): Promise<{ before: FixScanEvidence; after: FixScanEvidence }>;
export async function compareFixInIsolation(options: IsolatedFixOptions & ({ plan: FixPlan } | { postText: string; syntaxOnly?: boolean })): Promise<
  string | null | FixSimulationComparison | { before: FixScanEvidence; after: FixScanEvidence }> {
  const { originalBytes } = options;
  const plan = "plan" in options ? options.plan : undefined;
  const syntaxOnly = "syntaxOnly" in options && options.syntaxOnly;
  const signal = AbortSignal.any([options.signal, AbortSignal.timeout(60_000)]);
  signal.throwIfAborted();
  if (originalBytes.byteLength > MAX_SIMULATION_BYTES || (plan && !SUPPORTED_FIX_RULES.includes(plan.ruleId))) {
    throw new Error("Simulation requires a supported fix in a Python file no larger than 512 KiB.");
  }
  const image = decodeSource(originalBytes);
  const text = image && ("postText" in options ? options.postText : applyPlanToText(image.text, options.plan));
  const candidate = image && text !== null ? encodeSource(text, image.encoding) : null;
  if (!candidate || candidate.byteLength > MAX_SIMULATION_BYTES) throw new Error("The isolated candidate could not be prepared.");

  const base = fs.realpathSync(tmpdir());
  for (const root of options.workspaceRoots) {
    const relative = path.relative(fs.realpathSync(root), base);
    if (relative === "" || (relative !== ".." && !relative.startsWith(".." + path.sep) && !path.isAbsolute(relative))) {
      throw new Error("The operating system's temporary folder must be outside the open workspace.");
    }
  }
  const directory = await fs.promises.mkdtemp(path.join(base, "sentinel-simulation-"));
  let worker: EngineClient | undefined;
  const cancel = () => { void worker?.stop(); };
  try {
    signal.throwIfAborted();
    const file = path.join(directory, candidateName);
    await fs.promises.writeFile(file, syntaxOnly ? candidate : originalBytes, { mode: 0o600, flag: "wx" });
    signal.throwIfAborted();
    worker = new EngineClient(options.pythonPath, directory, () => undefined, undefined, options.workspaceRoots);
    signal.addEventListener("abort", cancel, { once: true });
    if (syntaxOnly) {
      const syntax = async () => {
        const result = await worker!.request<ScanResult>("scan.file", {
          path: candidateName, profile: "all", dependencyAudit: false, validateSyntax: true, syntaxOnly: true,
        });
        signal.throwIfAborted();
        if (result.path !== candidateName) throw new Error("Unexpected syntax validation target.");
        return result;
      };
      const after = await syntax();
      if (after.syntaxValid === true) return null;
      await fs.promises.writeFile(file, originalBytes, { flag: "w" });
      return syntaxProblem(await syntax(), after);
    }
    const before = await scanCandidate(worker, !plan);
    signal.throwIfAborted();
    await fs.promises.writeFile(file, candidate, { mode: 0o600, flag: "w" });
    signal.throwIfAborted();
    const after = await scanCandidate(worker, !plan);
    signal.throwIfAborted();
    if (!plan) return { before, after };
    const checks = scanners.map((name) => {
      const first = before.coverage.find((entry) => entry.name === name);
      const second = after.coverage.find((entry) => entry.name === name);
      return { name, before: first?.status ?? "unavailable", after: second?.status ?? "unavailable",
        comparable: first?.status === "complete" && second?.status === "complete" && !!first.version && first.version === second.version,
        beforeFindings: before.findings.filter(({ ruleId }) => findingScanner(ruleId) === name).length,
        afterFindings: after.findings.filter(({ ruleId }) => findingScanner(ruleId) === name).length } as const;
    });
    const comparable = new Set<string>(checks.filter(({ comparable }) => comparable).map(({ name }) => name));
    const version = before.coverage.find(({ name }) => name === "bandit")?.version;
    if (!comparable.has("bandit") || !version) throw new Error("Bandit could not verify comparable coverage for the target rule.");
    const qualified = (findings: Finding[]) => findings.filter(({ ruleId }) => comparable.has(findingScanner(ruleId)));
    const summarize = (findings: Finding[]) => ({
      findings: findings.length,
      target: findings.filter(({ ruleId, line }) => ruleId === plan.ruleId && line === plan.lineIndex + 1).length,
      version,
    });
    const original = qualified(before.findings);
    const edited = qualified(after.findings);
    return { before: summarize(original), after: summarize(edited), checks,
      added: findingDifference(original, edited), removed: findingDifference(edited, original) };
  } finally {
    signal.removeEventListener("abort", cancel);
    try {
      await worker?.stop();
    } finally {
      await fs.promises.rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
}
