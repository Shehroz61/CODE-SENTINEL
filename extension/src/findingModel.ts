/**
 * Pure finding presentation model (M7).
 *
 * No `vscode` and no Node imports, so this module can be bundled for the
 * webview and exercised by `node --test` against the built ESM bundle.
 *
 * Identity.  A finding's id is derived only from the engine's canonical fields;
 * nothing here invents a severity, confidence or location.  Identical findings
 * share an id, which is what makes selection stable while the list is filtered
 * and sorted.
 */

import type { Finding, FindingFixInfo, FindingView, SemanticEvidence, Severity } from "./types";

export const SEVERITIES: readonly Severity[] = ["high", "medium", "low", "undefined"];

export const SEVERITY_LABELS: Record<Severity, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  undefined: "Undefined",
};

const FINDING_TITLES = new Map([
  ["B101", "Assertion used for a runtime check"],
  ["B105", "Hardcoded password or secret"],
  ["B106", "Hardcoded password argument"],
  ["B107", "Hardcoded password default"],
  ["B110", "Exception ignored without handling"],
  ["B112", "Exception skipped without handling"],
  ["B201", "Flask debug mode enabled"],
  ["B301", "Unsafe object deserialization with pickle"],
  ["B302", "Unsafe data deserialization with marshal"],
  ["B303", "Weak hashing algorithm"],
  ["B306", "Insecure temporary file creation"],
  ["B307", "Dynamic expression evaluation with eval"],
  ["B311", "Predictable random number generation"],
  ["B324", "Weak cryptographic hash"],
  ["B403", "Pickle import requires deserialization review"],
  ["B404", "Subprocess import requires command review"],
  ["B602", "Subprocess launched through a shell"],
  ["B603", "Check the executable and command arguments"],
  ["B604", "Shell execution enabled"],
  ["B605", "Command executed through a shell"],
  ["B606", "External program execution"],
  ["B607", "Executable resolved from the search path"],
  ["OG-python-yaml-unsafe-load", "Unsafe YAML loading"],
  ["OG-python-tls-verification-disabled", "TLS certificate verification is disabled"],
  ["B501", "TLS certificate verification is disabled"],
  ["B323", "TLS context does not verify peer certificates"],
  ["B506", "Unsafe YAML loading"],
  ["B608", "SQL query built from a string"],
  ["CS-SQL-TAINT", "Untrusted input reaches a SQL query"],
  ["CS-COMMAND-TAINT", "Untrusted input reaches a command"],
]);

export function findingTitle(finding: Finding): string {
  if (finding.ruleId.startsWith("GL-")) return "Possible exposed credential";
  return FINDING_TITLES.get(finding.ruleId) ?? (finding.ruleName
    ? finding.ruleName.replace(/_/g, " ") : finding.message);
}

/** Higher means more severe; `undefined` is the engine's explicit unknown. */
export const SEVERITY_RANK: Record<Severity, number> = {
  high: 3,
  medium: 2,
  low: 1,
  undefined: 0,
};

export function severityPolicyCounts(findings: readonly FindingView[], threshold: Exclude<Severity, "undefined">,
  stale: (finding: FindingView) => boolean) {
  const counts = { active: 0, suppressed: 0, outdated: 0 };
  for (const finding of findings) {
    if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[threshold]) continue;
    if (stale(finding)) counts.outdated++;
    else if (finding.suppression) counts.suppressed++;
    else counts.active++;
  }
  return counts;
}

export type FindingSortKey = "priority" | "severity" | "confidence" | "file" | "rule" | "location";
export type SortDirection = "asc" | "desc";
export type FindingGroupKey = "file" | "rule" | "severity" | "none";

export interface FindingFilters {
  source?: string;
  /** Case-insensitive text over the title, rule, message, rule name and path. */
  search: string;
  /** Selected severities.  An empty list matches nothing. */
  severities: Severity[];
  /** Inclusive confidence floor; `"any"` disables the filter. */
  minConfidence: Severity | "any";
}

export interface FindingGroup {
  key: string;
  label: string;
  count: number;
  findings: FindingView[];
}

/**
 * Stable, collision-resistant identity built from canonical fields only.
 * `JSON.stringify` of a fixed tuple is unambiguous even when a message
 * contains the separator characters a naive join would use.
 */
export function findingId(finding: Finding): string {
  return JSON.stringify([
    finding.path,
    finding.ruleId,
    finding.ruleName,
    finding.severity,
    finding.confidence,
    finding.cwe,
    finding.message,
    finding.line,
    finding.col,
    finding.lineRange,
  ]);
}

export function toFindingView(
  finding: Finding,
  fix?: FindingFixInfo
): FindingView {
  const view: FindingView = { ...finding, id: findingId(finding) };
  if (fix !== undefined) {
    view.fix = fix;
  }
  return view;
}

export function findingScanner(ruleId: string): string {
  if (ruleId.startsWith("AI-")) return "ai";
  if (ruleId.startsWith("CS-")) return "semantic";
  if (ruleId.startsWith("OG-")) return "opengrep";
  if (ruleId.startsWith("GL-")) return "gitleaks";
  if (ruleId.startsWith("PA-")) return "pip-audit";
  return "bandit";
}

/** Transparent triage order, with bounded bonuses for supported evidence. */
export function priorityScore(finding: FindingView): number {
  return SEVERITY_RANK[finding.severity] * 20 + SEVERITY_RANK[finding.confidence] * 6 +
    (finding.trace ? 10 : 0) + (finding.related?.length ? 5 : 0);
}

const TRACE_KINDS = new Set(["source", "assignment", "argument", "return", "call result", "sink"]);
const CORRELATABLE = new Map([["B608", 89], ["B602", 78], ["B604", 78], ["B605", 78],
  ["B501", 295], ["B506", 502], ["B301", 502], ["B307", 94], ["B324", 327], ["B311", 338]]);

function anchor(finding: Pick<Finding, "path" | "line" | "col" | "ruleId">): string {
  return JSON.stringify([finding.path, finding.line, finding.col, finding.ruleId]);
}

/** Group only unambiguous same-line observations for the same weakness class. */
export function correlateFindings(findings: readonly Finding[], evidence: readonly SemanticEvidence[]): FindingView[] {
  const traces = new Map<string, SemanticEvidence["trace"]>();
  for (const item of evidence) {
    if (item === null || typeof item !== "object" || !Array.isArray(item.trace) ||
        item.trace.length < 2 || item.trace.length > 20) continue;
    const last = item.trace.at(-1);
    if (item.trace[0]?.kind !== "source" || last?.kind !== "sink" ||
        last.path !== item.path || last.line !== item.line ||
        !item.trace.every((step) => step !== null && typeof step === "object" &&
          typeof step.path === "string" && isWorkspaceRelativePath(step.path) &&
          Number.isSafeInteger(step.line) && step.line > 0 && TRACE_KINDS.has(step.kind))) continue;
    const key = anchor(item);
    // One deterministic representative when separate entry points reach the
    // same sink. The normalized finding identity stays independent of traces.
    const trace = item.trace.map(({ path, line, kind }) => ({ path, line, kind }));
    if (!traces.has(key) || JSON.stringify(trace) < JSON.stringify(traces.get(key))) traces.set(key, trace);
  }
  const unique = new Map<string, Finding>();
  for (const finding of findings) {
    const semantic = findingScanner(finding.ruleId) === "semantic";
    const key = semantic ? "sink:" + anchor(finding) : findingId(finding);
    const existing = unique.get(key);
    if (!existing || (semantic && SEVERITY_RANK[finding.confidence] < SEVERITY_RANK[existing.confidence])) {
      unique.set(key, finding);
    }
  }
  const views = [...unique.values()].sort(compareFindings).map((finding) => {
    const view = toFindingView(finding);
    const trace = findingScanner(view.ruleId) === "semantic" ? traces.get(anchor(view)) : undefined;
    if (trace) view.trace = trace;
    return view;
  });
  const bySink = new Map<string, FindingView[]>();
  for (const view of views) {
    if (!view.trace) continue;
    const key = JSON.stringify([view.path, view.line, view.cwe]);
    const sameLine = bySink.get(key) ?? [];
    sameLine.push(view);
    bySink.set(key, sameLine);
  }
  const withTraces = views.filter((view) => {
    if ((CORRELATABLE.get(view.ruleId) !== view.cwe && !view.ruleId.startsWith("OG-")) ||
        !isWorkspaceRelativePath(view.path)) return true;
    const matches = bySink.get(JSON.stringify([view.path, view.line, view.cwe]));
    if (matches?.length !== 1) return true;
    (matches[0].related ??= []).push({
      scanner: findingScanner(view.ruleId), ruleId: view.ruleId, path: view.path, line: view.line, col: view.col,
      severity: view.severity, confidence: view.confidence,
    });
    return false;
  });
  const observations = new Map<string, FindingView[]>();
  for (const view of withTraces) {
    const scanner = findingScanner(view.ruleId);
    if (scanner === "ai") continue;
    const key = JSON.stringify([view.path, view.line, view.cwe]);
    const matches = observations.get(key) ?? [];
    matches.push(view);
    observations.set(key, matches);
  }
  // Weakness and line may identify one observation. Keep ambiguous cases
  // visible independently, including separate operations on the same line.
  const duplicates = new Set<string>();
  for (const view of withTraces) {
    const scanner = findingScanner(view.ruleId);
    if ((scanner !== "ai" && scanner !== "opengrep") || view.cwe === null) continue;
    const candidates = observations.get(JSON.stringify([view.path, view.line, view.cwe])) ?? [];
    const matches = candidates.filter((other) => scanner === "ai" ? !duplicates.has(other.id) :
      findingScanner(other.ruleId) === "bandit" && (other.col === null || other.col === view.col));
    if (matches.length !== 1 || (scanner === "opengrep" && candidates.filter((other) =>
      findingScanner(other.ruleId) === "opengrep").length !== 1)) continue;
    (matches[0].related ??= []).push({ scanner, ruleId: view.ruleId, path: view.path,
      line: view.line, col: view.col, severity: view.severity, confidence: view.confidence });
    duplicates.add(view.id);
  }
  return withTraces.filter((view) => !duplicates.has(view.id));
}

/** Ascending canonical presentation order; `null` column sorts last. */
export function compareFindings(a: Finding, b: Finding): number {
  if (a.path !== b.path) {
    return a.path < b.path ? -1 : 1;
  }
  if (a.line !== b.line) {
    return a.line - b.line;
  }
  const aCol = a.col === null ? Number.MAX_SAFE_INTEGER : a.col;
  const bCol = b.col === null ? Number.MAX_SAFE_INTEGER : b.col;
  if (aCol !== bCol) {
    return aCol - bCol;
  }
  if (a.ruleId !== b.ruleId) {
    return a.ruleId < b.ruleId ? -1 : 1;
  }
  if (a.message !== b.message) {
    return a.message < b.message ? -1 : 1;
  }
  return 0;
}

function compareForSort(
  a: FindingView,
  b: FindingView,
  key: FindingSortKey
): number {
  switch (key) {
    case "priority": {
      const score = priorityScore(a) - priorityScore(b);
      return score || compareFindings(a, b) || (a.id === b.id ? 0 : a.id < b.id ? -1 : 1);
    }
    case "severity": {
      const rank = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      return rank !== 0 ? rank : compareFindings(a, b);
    }
    case "confidence": {
      const rank = SEVERITY_RANK[a.confidence] - SEVERITY_RANK[b.confidence];
      return rank !== 0 ? rank : compareFindings(a, b);
    }
    case "rule": {
      if (a.ruleId !== b.ruleId) {
        return a.ruleId < b.ruleId ? -1 : 1;
      }
      return compareFindings(a, b);
    }
    case "file":
    case "location":
    default:
      return compareFindings(a, b);
  }
}

export function sortFindings(
  findings: readonly FindingView[],
  key: FindingSortKey,
  direction: SortDirection
): FindingView[] {
  const factor = direction === "asc" ? 1 : -1;
  // `compareFindings` is a total order, so the sorted array is unique.
  return [...findings].sort((a, b) => factor * compareForSort(a, b, key));
}

function confidenceMeetsFloor(confidence: Severity, floor: Severity | "any"): boolean {
  if (floor === "any") {
    return true;
  }
  return SEVERITY_RANK[confidence] >= SEVERITY_RANK[floor];
}

export function matchesFilters(finding: FindingView, filters: FindingFilters): boolean {
  if (filters.source && findingScanner(finding.ruleId) !== filters.source &&
      !finding.related?.some(({ scanner }) => scanner === filters.source)) return false;
  if (!filters.severities.includes(finding.severity)) {
    return false;
  }
  if (!confidenceMeetsFloor(finding.confidence, filters.minConfidence)) {
    return false;
  }
  const search = filters.search.trim().toLowerCase();
  if (search === "") {
    return true;
  }
  const haystack = [
    findingTitle(finding),
    finding.ruleId,
    finding.ruleName,
    finding.message,
    finding.path,
    finding.cwe === null ? "" : "CWE-" + finding.cwe,
  ]
    .join("\n")
    .toLowerCase();
  return haystack.includes(search);
}

export function filterFindings(
  findings: readonly FindingView[],
  filters: FindingFilters
): FindingView[] {
  return findings.filter((finding) => matchesFilters(finding, filters));
}

export function countBySeverity(
  findings: readonly FindingView[]
): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    high: 0,
    medium: 0,
    low: 0,
    undefined: 0,
  };
  for (const finding of findings) {
    counts[finding.severity] += 1;
  }
  return counts;
}

/** Files with at least one finding, measured from the result set. */
export function countAffectedFiles(findings: readonly FindingView[]): number {
  const paths = new Set<string>();
  for (const finding of findings) {
    paths.add(finding.path);
  }
  return paths.size;
}

export function groupKeyFor(finding: FindingView, group: FindingGroupKey): string {
  switch (group) {
    case "severity":
      return finding.severity;
    case "rule":
      return finding.ruleId;
    case "file":
      return finding.path;
    case "none":
    default:
      return "";
  }
}

function groupLabelFor(key: string, group: FindingGroupKey, findings: FindingView[]): string {
  if (group === "severity") {
    return SEVERITY_LABELS[key as Severity] ?? key;
  }
  if (group === "rule") {
    const named = findings.find((finding) => finding.ruleName !== "");
    return named !== undefined && named.ruleName !== "" ? key + " · " + named.ruleName : key;
  }
  return key;
}

/**
 * Groups already-sorted findings while preserving the input order inside each
 * group.  Group order is deterministic: file/rule alphabetically, severity by
 * rank (high first), and a single unnamed group for `none`.
 */
export function groupFindings(
  findings: readonly FindingView[],
  group: FindingGroupKey
): FindingGroup[] {
  if (group === "none") {
    return [
      {
        key: "",
        label: "",
        count: findings.length,
        findings: [...findings],
      },
    ];
  }

  const buckets = new Map<string, FindingView[]>();
  for (const finding of findings) {
    const key = groupKeyFor(finding, group);
    const bucket = buckets.get(key);
    if (bucket === undefined) {
      buckets.set(key, [finding]);
    } else {
      bucket.push(finding);
    }
  }

  const keys = [...buckets.keys()];
  if (group === "severity") {
    keys.sort((a, b) => SEVERITY_RANK[b as Severity] - SEVERITY_RANK[a as Severity]);
  } else {
    keys.sort();
  }

  return keys.map((key) => {
    const bucket = buckets.get(key) ?? [];
    return {
      key,
      label: groupLabelFor(key, group, bucket),
      count: bucket.length,
      findings: bucket,
    };
  });
}

/** Human-facing `path:line[:column]`; the schema column is 0-based. */
export function formatLocation(finding: Finding): string {
  const column = finding.col === null ? "" : ":" + String(finding.col + 1);
  return finding.path + ":" + String(finding.line) + column;
}

/**
 * A workspace-relative finding path must stay inside the workspace if it is
 * joined to a folder: no absolute paths, drive letters, backslashes, `..`
 * segments, or empty segments.  The engine already enforces containment; this
 * is the extension's own fail-closed check before opening a document.
 */
export function isWorkspaceRelativePath(value: string): boolean {
  if (value === "" || value.startsWith("/")) {
    return false;
  }
  if (value.includes("\\") || /^[A-Za-z]:/.test(value)) {
    return false;
  }
  for (const segment of value.split("/")) {
    if (segment === "" || segment === "." || segment === "..") {
      return false;
    }
  }
  return true;
}
