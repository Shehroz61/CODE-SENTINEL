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
import type { Finding, FixSimulationComparison, ScanResult } from "./types";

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

async function scanCandidate(worker: EngineClient) {
  const result = await worker.request<ScanResult>("scan.file", { path: candidateName, profile: "all", dependencyAudit: false });
  const { findings, rejected } = parseScanFindings(result);
  if (result.path !== candidateName || !Array.isArray(result.scanners) || rejected || findings.some(({ path, ruleId }) =>
    path !== candidateName || !scanners.some((scanner) => scanner === findingScanner(ruleId)))) {
    throw new Error("The engine did not return valid single-file evidence.");
  }
  return { findings, coverage: result.scanners };
}

export async function compareFixInIsolation(options: {
  pythonPath: string;
  workspaceRoots: string[];
  originalBytes: Uint8Array;
  plan: FixPlan;
  signal: AbortSignal;
}): Promise<FixSimulationComparison> {
  const { originalBytes, plan } = options;
  const signal = AbortSignal.any([options.signal, AbortSignal.timeout(60_000)]);
  signal.throwIfAborted();
  if (originalBytes.byteLength > MAX_SIMULATION_BYTES || !SUPPORTED_FIX_RULES.includes(plan.ruleId)) {
    throw new Error("Simulation requires a supported fix in a Python file no larger than 512 KiB.");
  }
  const image = decodeSource(originalBytes);
  const text = image && applyPlanToText(image.text, plan);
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
    await fs.promises.writeFile(file, originalBytes, { mode: 0o600, flag: "wx" });
    signal.throwIfAborted();
    worker = new EngineClient(options.pythonPath, directory, () => undefined);
    signal.addEventListener("abort", cancel, { once: true });
    const before = await scanCandidate(worker);
    signal.throwIfAborted();
    await fs.promises.writeFile(file, candidate, { mode: 0o600, flag: "w" });
    signal.throwIfAborted();
    const after = await scanCandidate(worker);
    signal.throwIfAborted();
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
