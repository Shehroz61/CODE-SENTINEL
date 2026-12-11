import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EngineClient } from "../extension/dist/engineClient.mjs";
import { parseFindings } from "../extension/dist/findings.mjs";
import { compareFindings } from "../extension/dist/findingModel.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const corpus = path.join(root, "benchmark", "corpus");
const { tasks } = JSON.parse(readFileSync(path.join(corpus, "manifest.json"), "utf8"));
const python = process.env.SENTINEL_TEST_PYTHON ?? path.join(root, ".sentinel", "venv",
  ...(process.platform === "win32" ? ["Scripts", "python.exe"] : ["bin", "python"]));
assert.ok(existsSync(python), "Set SENTINEL_TEST_PYTHON to the interpreter with the engine installed.");

const runs = [];
for (let run = 0; run < 3; run += 1) {
  const client = new EngineClient(python, corpus, (line) => console.error(line));
  const results = [];
  try {
    for (const task of tasks) {
      const result = await client.request("scan.file", { path: task.path });
      assert.equal(result.path, task.path);
      const parsed = parseFindings(result.findings);
      assert.equal(parsed.rejected, 0);
      assert.equal(parsed.findings.length, result.findings.length);
      for (const finding of result.findings) {
        assert.equal(finding.path, task.path);
        assert.ok(finding.message.trim() && !/[\r\n]/.test(finding.message));
        assert.deepEqual(finding.lineRange, [...new Set(finding.lineRange)].sort((a, b) => a - b));
      }
      assert.deepEqual(result.findings, [...result.findings].sort(compareFindings));
      results.push(result);
    }
  } finally {
    await client.stop();
  }
  assert.equal(client.exitCode, 0);
  runs.push(results);
}

let truePositives = 0;
let falsePositives = 0;
let falseNegatives = 0;
const perTask = tasks.map((task, index) => {
  const results = runs.map((run) => run[index]);
  const first = results[0];
  for (const result of results.slice(1)) {
    assert.deepEqual(result.findings, first.findings, task.id + " findings changed across runs");
    assert.deepEqual(result.scanner, first.scanner, task.id + " scanner changed across runs");
  }
  const actual = new Set(first.findings.map(({ ruleId }) => ruleId));
  const expected = new Set(task.expectedRuleIds);
  truePositives += [...actual].filter((rule) => expected.has(rule)).length;
  falsePositives += [...actual].filter((rule) => !expected.has(rule)).length;
  falseNegatives += [...expected].filter((rule) => !actual.has(rule)).length;
  return {
    id: task.id,
    expectedRules: [...expected],
    observedRules: [...actual].sort(),
    findingCount: first.findings.length,
    durationMsByRun: results.map(({ durationMs }) => durationMs),
  };
});

const divide = (numerator, denominator) => denominator === 0 ? null : numerator / denominator;
console.log(JSON.stringify({
  scanner: runs[0][0].scanner,
  countingUnit: "task and rule ID",
  truePositives,
  falsePositives,
  falseNegatives,
  precision: divide(truePositives, truePositives + falsePositives),
  recall: divide(truePositives, truePositives + falseNegatives),
  f1: divide(2 * truePositives, 2 * truePositives + falsePositives + falseNegatives),
  perTask,
}, null, 2));

if (process.argv.includes("--write-sample")) {
  const findings = runs[0].flatMap((result) => result.findings).sort(compareFindings);
  writeFileSync(path.join(root, "docs", "evidence", "a8-findings-sample.json"),
    JSON.stringify(findings, null, 2) + "\n", "utf8");
}
