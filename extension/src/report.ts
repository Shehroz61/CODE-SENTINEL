/** Local report and remediation evidence formats. Neither includes source text. */
import { compareFindings, findingScanner, priorityScore } from "./findingModel";
import { sha256Text, type RecoveryOutcome, type RecoverySnapshot } from "./recovery";
import { receiptChecksum, type ReceiptFields } from "./receipt";
import type { ProjectScanState } from "./types";

export function remediationEvidence(snapshot: RecoverySnapshot, outcome: RecoveryOutcome, at: string) {
  if (outcome.category !== "applied" && outcome.category !== "undo-restored") return null;
  const applying = outcome.category === "applied";
  const verification = applying ? outcome.verification?.outcome ?? "unavailable" :
    outcome.verified ? "finding-observed-after-undo" : "finding-not-confirmed-after-undo";
  const fields: ReceiptFields = {
    schemaVersion: 2, recordedAt: at, operation: applying ? "apply" : "undo",
    path: snapshot.path, line: snapshot.targetLine ?? snapshot.lineIndex + 1, ruleId: snapshot.ruleId,
    planDigest: snapshot.planDigest,
    beforeSha256: applying ? snapshot.pre.sha256 : snapshot.post.sha256,
    afterSha256: applying ? snapshot.post.sha256 : snapshot.pre.sha256,
    diskWriteVerified: true,
    scanVerification: verification,
    targetFindingsAfter: verification === "fixed" || verification === "not-fixed"
      ? outcome.verification?.remaining ?? null : null,
  };
  return { ...fields, receiptSha256: receiptChecksum(fields) };
}

export type RemediationEvidence = NonNullable<ReturnType<typeof remediationEvidence>>;

export function buildProjectReport(
  scan: ProjectScanState, receipt?: RemediationEvidence, savedSuppressions = 0, stalePaths: ReadonlySet<string> = new Set(),
) {
  const incomplete = scan.phase !== "completed" || scan.fileLimitReached ||
    scan.invalidFindings > 0 || scan.counts.scanned !== scan.counts.discovered;
  return {
    schemaVersion: 1, workspace: scan.rootName,
    mode: scan.mode ?? "standard",
    analysis: scan.mode === "ai" ? "AI review of masked Python" :
      "Static scanners for Python, dependency manifests and supported text" + (scan.mode === "hybrid" ? " with AI review of masked Python" : ""),
    ...(scan.aiScan ? { ai: scan.aiScan } : {}),
    scanner: scan.scanner, scanners: scan.scanners, phase: scan.phase,
    startedAt: scan.startedAt, finishedAt: scan.finishedAt, durationMs: scan.durationMs,
    coverage: {
      ...scan.counts, incomplete, fileLimitReached: scan.fileLimitReached,
      rejectedFindings: scan.invalidFindings, skippedPaths: scan.skipped.map(({ path }) => path),
      failedFiles: scan.failures.map(({ path, code }) => ({ path, code })),
    },
    findings: [...scan.findings].sort(compareFindings).map((finding) => ({
      fingerprint: sha256Text(finding.id), priority: priorityScore(finding), trace: finding.trace ?? [],
      related: finding.related ?? [], aiReview: finding.aiReview, path: finding.path, line: finding.line, col: finding.col,
      lineRange: finding.lineRange, ruleId: finding.ruleId, severity: finding.severity,
      confidence: finding.confidence, cwe: finding.cwe,
      ...(finding.suppression ? { suppression: finding.suppression } : {}),
      ...(stalePaths.has(finding.path) || finding.trace?.some(({ path }) => stalePaths.has(path)) ? { stale: true } : {}),
    })),
    suppressionSummary: { saved: savedSuppressions, observed: scan.findings.filter((finding) => finding.suppression).length },
    history: scan.history?.comparison ?? null, findingsRefreshed: scan.findingsRefreshed === true,
    ...(receipt ? { remediationEvidence: receipt } : {}),
  };
}

function md(value: string): string {
  return value.replace(/[\r\n\t]/g, " ").replace(/[\\`*_{}\[\]()<>|#!:]/g, "\\$&");
}

export function buildSarif(report: ReturnType<typeof buildProjectReport>) {
  const physical = (path: string, line: number) => ({
    artifactLocation: { uri: path.split("/").map(encodeURIComponent).join("/") },
    region: { startLine: line },
  });
  const ruleIds = [...new Set(report.findings.map(({ ruleId }) => ruleId))].sort();
  const ruleIndexes = new Map(ruleIds.map((rule, index) => [rule, index]));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "CODE SENTINEL", rules: ruleIds.map((id) => ({ id })) } },
      invocations: [{ executionSuccessful: !report.coverage.incomplete }],
      properties: { phase: report.phase, incomplete: report.coverage.incomplete,
        scanners: report.scanners, filesAnalyzed: report.coverage.scanned, suppression: report.suppressionSummary },
      results: report.findings.map((finding) => ({
        ruleId: finding.ruleId,
        ruleIndex: ruleIndexes.get(finding.ruleId),
        level: finding.severity === "high" ? "error" : finding.severity === "medium" ? "warning" : "note",
        message: { text: finding.ruleId + (finding.cwe === null ? "" : " (CWE-" + finding.cwe + ")") },
        locations: [{ physicalLocation: physical(finding.path, finding.line) }],
        fingerprints: { "codeSentinel/v1": finding.fingerprint },
        properties: { scanner: findingScanner(finding.ruleId), priority: finding.priority,
          confidence: finding.confidence, related: finding.related,
          ...(finding.aiReview ? { aiReview: finding.aiReview } : {}), ...(finding.stale ? { stale: true } : {}) },
        ...(finding.suppression ? { suppressions: [{
          kind: "external", status: "accepted", justification: finding.suppression.reason,
        }] } : {}),
        ...(finding.trace.length ? { codeFlows: [{
          message: { text: "Inferred source-to-sink path" },
          threadFlows: [{ locations: finding.trace.map((step) => ({
            location: { message: { text: step.kind }, physicalLocation: physical(step.path, step.line) },
          })) }],
        }] } : {}),
      })),
    }],
  };
}

export function renderProjectMarkdown(report: ReturnType<typeof buildProjectReport>): string {
  const coverage = report.coverage;
  const lines = [
    "# Code Sentinel security report", "",
    "- Workspace: " + md(report.workspace ?? "Unknown"),
    "- Scan status: " + md(report.phase) + (coverage.incomplete ? " (incomplete coverage)" : ""),
    "- Completed: " + md(report.finishedAt ?? "Unknown"),
    "- Files analyzed: " + coverage.scanned + " of " + coverage.discovered + " discovered",
    "- Observed suppressions: " + report.suppressionSummary.observed + " · Saved decisions: " + report.suppressionSummary.saved,
    "- Skipped: " + coverage.skipped + " · Failed: " + coverage.failed + " · Invalid findings: " + coverage.rejectedFindings,
    ...(coverage.fileLimitReached ? ["- The project discovery limit was reached."] : []),
    ...(report.findingsRefreshed ? ["- Some findings were refreshed after the original project scan."] : []),
    "", "## Scanner coverage", "",
  ];
  for (const entry of report.scanners) {
    const counts = Object.entries(entry.counts).map(([status, count]) => count + " " + status);
    lines.push("- " + md(entry.name + (entry.version ? " " + entry.version : "")) + " — " +
      (counts.length ? counts.join(", ") : "no coverage data"));
  }
  if (report.scanners.length === 0) lines.push("No scanner coverage was recorded.");
  if (report.history) {
    const history = report.history;
    lines.push("", "## History comparison", "",
      "- New: " + history.new + " · Recurring: " + history.recurring,
      "- Potentially resolved: " + (history.potentiallyResolved ?? "comparison unavailable"));
    if (history.potentiallyResolved === null) {
      lines.push("- A resolution comparison requires compatible completed checks for the finding's evidence locations.");
    }
    if (history.suppressed !== undefined) lines.push("- Suppressed at scan time: " + history.suppressed);
    if (history.unobserved != null) lines.push("- Unobserved: " + history.unobserved);
    if (history.possiblyMoved) lines.push("- Possibly moved (included in unobserved): " + history.possiblyMoved);
    if (history.advisoriesNotObserved) lines.push("- External advisories no longer observed: " + history.advisoriesNotObserved);
    if (history.advisoriesWithChangedDeclarations) lines.push("- Of those, on manifests with changed exact declarations: " + history.advisoriesWithChangedDeclarations);
    if (history.suppressedNotObserved) lines.push("- Suppressed and unobserved: " + history.suppressedNotObserved);
    const resolved = history.potentiallyResolvedFindings ?? [];
    for (const item of resolved.slice(0, 20)) {
      lines.push("  - " + md(item.ruleId + " · " + item.path + ":" + item.line));
    }
    if (resolved.length > 20) lines.push("  - " + (resolved.length - 20) + " more in the JSON report.");
  }
  lines.push("", "## Findings (" + report.findings.length + ")", "");
  if (!report.findings.length) lines.push("No findings were recorded within the observed coverage.");
  for (const finding of [...report.findings].sort((a, b) => b.priority - a.priority)) {
    lines.push("### " + md(finding.ruleId + " · " + finding.path + ":" + finding.line), "",
      "- Priority: " + finding.priority + "/93 · Severity: " + finding.severity + " · Confidence: " + finding.confidence);
    if (finding.suppression) lines.push("- Suppressed observation: " + md(finding.suppression.reason));
    if (finding.stale) lines.push("- Needs a re-scan. A file in this finding changed after analysis.");
    if (finding.trace.length) {
      lines.push("- Inferred source-to-sink path:");
      for (const step of finding.trace) lines.push("  - " + md(step.kind + " · " + step.path + ":" + step.line));
    }
    for (const item of finding.related) lines.push("- Related observation: " + md(item.scanner + " " + item.ruleId));
    if (finding.aiReview) lines.push("- AI evidence review " + md(finding.aiReview.assessment.replaceAll("-", " ") + " at line " + finding.aiReview.line));
    lines.push("");
  }
  const receipt = report.remediationEvidence;
  if (receipt) {
    lines.push("## Latest remediation evidence", "",
      "- " + md(receipt.operation + " · " + receipt.ruleId + " · " + receipt.path + ":" + receipt.line),
      "- Before SHA-256: `" + receipt.beforeSha256 + "`",
      "- After SHA-256: `" + receipt.afterSha256 + "`",
      "- Scan verification: " + md(receipt.scanVerification), "");
  }
  return lines.join("\n").trimEnd() + "\n";
}
