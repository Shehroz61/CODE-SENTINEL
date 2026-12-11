// Runs with the built-in Node test runner: `node --test test`.
//
// It imports the *bundled* pure module (dist/findings.mjs), which is why
// `npm run build` has to run first.  When the bundle is absent the tests skip
// with an explanation instead of failing: nothing in this repository pretends a
// build has happened when it has not.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "findings.mjs");
const samplePath = path.join(here, "..", "..", "docs", "evidence", "a8-findings-sample.json");

const bundleMissing = existsSync(bundlePath)
  ? false
  : "dist/findings.mjs is missing: run `npm run build` first";
const sampleMissing = existsSync(samplePath)
  ? false
  : "docs/evidence/a8-findings-sample.json is PENDING (it is produced by a real scan)";

let guard;

async function loadGuard() {
  if (guard === undefined) {
    guard = await import(pathToFileURL(bundlePath).href);
  }
  return guard;
}

function sampleFinding(overrides = {}) {
  return {
    path: "tasks/T01/app.py",
    ruleId: "B608",
    ruleName: "hardcoded_sql_expressions",
    severity: "medium",
    confidence: "medium",
    cwe: 89,
    message: "Possible SQL injection vector through string-based query construction.",
    line: 4,
    col: null,
    lineRange: [4],
    ...overrides,
  };
}

test("the bundle exposes the canonical field list in order", { skip: bundleMissing }, async () => {
  const { FINDING_FIELDS } = await loadGuard();
  assert.deepEqual([...FINDING_FIELDS], [
    "path",
    "ruleId",
    "ruleName",
    "severity",
    "confidence",
    "cwe",
    "message",
    "line",
    "col",
    "lineRange",
  ]);
});

test("a canonical finding is accepted", { skip: bundleMissing }, async () => {
  const { isValidFinding } = await loadGuard();
  assert.equal(isValidFinding(sampleFinding()), true);
});

test("an unknown key is rejected", { skip: bundleMissing }, async () => {
  const { isValidFinding } = await loadGuard();
  assert.equal(isValidFinding(sampleFinding({ endCol: 12 })), false);
});

test("a missing key is rejected", { skip: bundleMissing }, async () => {
  const { isValidFinding, parseFindings } = await loadGuard();
  const incomplete = sampleFinding();
  delete incomplete.lineRange;
  assert.equal(isValidFinding(incomplete), false);

  const parsed = parseFindings([sampleFinding(), incomplete]);
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.rejected, 1);
});

test("invalid values are rejected rather than coerced", { skip: bundleMissing }, async () => {
  const { isValidFinding } = await loadGuard();
  assert.equal(isValidFinding(sampleFinding({ line: 0 })), false);
  assert.equal(isValidFinding(sampleFinding({ col: -1 })), false);
  assert.equal(isValidFinding(sampleFinding({ severity: "Severe" })), false);
  assert.equal(isValidFinding(sampleFinding({ message: "" })), false);
  assert.equal(isValidFinding(null), false);
});

// The two null rules: `col` is 0-based (Bandit's `-1` must already be `null`),
// and `cwe` starts at 1 (`0` means unset).  A finding violating either must not
// reach diagnostic range construction.
test("col and cwe honour their lower bounds", { skip: bundleMissing }, async () => {
  const { isValidFinding } = await loadGuard();

  assert.equal(isValidFinding(sampleFinding({ col: 0 })), true);
  assert.equal(isValidFinding(sampleFinding({ col: null })), true);
  assert.equal(isValidFinding(sampleFinding({ col: -1 })), false);
  assert.equal(isValidFinding(sampleFinding({ col: 1.5 })), false);

  assert.equal(isValidFinding(sampleFinding({ cwe: 1 })), true);
  assert.equal(isValidFinding(sampleFinding({ cwe: null })), true);
  assert.equal(isValidFinding(sampleFinding({ cwe: 0 })), false);
  assert.equal(isValidFinding(sampleFinding({ cwe: -89 })), false);
  assert.equal(isValidFinding(sampleFinding({ cwe: 89.5 })), false);
});

test("the recorded engine output passes the guard", { skip: bundleMissing || sampleMissing }, async () => {
  const { parseFindings } = await loadGuard();
  const payload = JSON.parse(readFileSync(samplePath, "utf8"));
  const findings = Array.isArray(payload) ? payload : payload.findings;

  const parsed = parseFindings(findings);
  assert.equal(parsed.rejected, 0);
  assert.equal(parsed.findings.length, findings.length);
});

test("legacy Bandit reports cannot expose raw messages in the VS Code scan flow", { skip: bundleMissing }, async () => {
  const { parseScanFindings } = await loadGuard();
  const finding = sampleFinding({ ruleId: "B105", message: "fixture-only secret" });
  const legacy = parseScanFindings({ findings: [finding] });
  assert.equal(legacy.findings.length, 1);
  assert.equal(legacy.findings[0].ruleId, "B105");
  assert.ok(!JSON.stringify(legacy).includes("fixture-only secret"));
  const current = parseScanFindings({ findings: [sampleFinding()], scanners: [] });
  assert.deepEqual(current.findings, [sampleFinding()]);
});
