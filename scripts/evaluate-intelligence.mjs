import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EngineClient } from "../extension/dist/engineClient.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const corpusName = process.argv.includes("--holdout") ? "intelligence-holdout" : "intelligence";
const corpus = path.join(root, "benchmark", corpusName);
const python = process.env.SENTINEL_TEST_PYTHON ?? path.join(root, ".sentinel", "venv",
  ...(process.platform === "win32" ? ["Scripts", "python.exe"] : ["bin", "python"]));
const { cases } = JSON.parse(await readFile(path.join(corpus, "manifest.json"), "utf8"));
const rules = {
  bandit: { 89: ["B608"], 78: ["B602", "B604", "B605"], 295: ["B501"] },
  semantic: { 89: ["CS-SQL-TAINT"], 78: ["CS-COMMAND-TAINT"] },
  opengrep: { 295: ["OG-python-tls-verification-disabled"] },
};
const client = new EngineClient(python, corpus, () => {});
const results = [];
const scopes = new Map();

try {
  for (const testCase of cases) {
    const applicable = Object.keys(rules).filter((name) => rules[name][testCase.cwe]);
    assert.ok(applicable.length > 0, "No evaluator rules for CWE-" + testCase.cwe);
    const coverage = Object.fromEntries(applicable.map((name) => [name, true]));
    const detected = {};
    const localized = {};
    let elapsedMs = 0;
    for (const relative of testCase.files) {
      const result = await client.request("scan.file", { path: relative, profile: "all" });
      elapsedMs += result.durationMs;
      assert.ok(Array.isArray(result.scanners), "The installed engine must support multi-scanner results.");
      for (const scanner of result.scanners) {
        const stats = scopes.get(scanner.name) ?? { version: null, statuses: {}, durationMs: 0 };
        stats.version ??= scanner.version;
        stats.statuses[scanner.status] = (stats.statuses[scanner.status] ?? 0) + 1;
        if (scanner.status !== "not-applicable") stats.durationMs += scanner.durationMs ?? 0;
        scopes.set(scanner.name, stats);
      }
      for (const name of applicable) {
        coverage[name] &&= result.scanners.some((scanner) => scanner.name === name && scanner.status === "complete");
        const matches = result.findings.filter(({ ruleId }) => rules[name][testCase.cwe].includes(ruleId));
        detected[name] ||= matches.length > 0;
        localized[name] ||= matches.some(({ path, line }) => !testCase.expected ||
          (path === testCase.sink[0] && line === testCase.sink[1]));
      }
    }
    const complete = applicable.every((name) => coverage[name]);
    const perScanner = (observed) => Object.fromEntries(Object.keys(rules).map((name) =>
      [name, coverage[name] ? observed[name] : null]));
    results.push({
      case: testCase.id, cwe: testCase.cwe, expected: testCase.expected, files: testCase.files.length,
      ...(testCase.scopeNote ? { scopeNote: testCase.scopeNote } : {}),
      consideredScanners: applicable,
      detection: { ...perScanner(detected), combined: complete ? applicable.some((name) => detected[name]) : null },
      exactSink: { ...perScanner(localized), combined: complete ? applicable.some((name) => localized[name]) : null },
      engineMs: Math.round(elapsedMs),
    });
  }
} finally {
  await client.stop();
}
assert.equal(client.exitCode, 0);

function metrics(name, field) {
  let tp = 0, fp = 0, fn = 0, tn = 0, incomplete = 0, outOfScope = 0;
  for (const result of results) {
    const detected = result[field][name];
    if (name !== "combined" && !result.consideredScanners.includes(name)) outOfScope += 1;
    else if (detected === null) incomplete += 1;
    else if (detected && result.expected) tp += 1;
    else if (detected) fp += 1;
    else if (result.expected) fn += 1;
    else tn += 1;
  }
  const divide = (a, b) => b === 0 ? null : a / b;
  return {
    compared: tp + fp + fn + tn, incomplete, outOfScope, tp, fp, fn, tn,
    precision: divide(tp, tp + fp), recall: divide(tp, tp + fn), f1: divide(2 * tp, 2 * tp + fp + fn),
  };
}

console.log(JSON.stringify({
  corpus: corpusName,
  unit: "one labeled case and CWE",
  caseCount: results.length,
  fileScans: results.reduce((sum, result) => sum + result.files, 0),
  metrics: Object.fromEntries([...Object.keys(rules), "combined"].map((name) => [name, metrics(name, "detection")])),
  sinkLocalized: Object.fromEntries([...Object.keys(rules), "combined"].map((name) => [name, metrics(name, "exactSink")])),
  scannerCoverage: Object.fromEntries(scopes),
  cases: results,
}, null, 2));
