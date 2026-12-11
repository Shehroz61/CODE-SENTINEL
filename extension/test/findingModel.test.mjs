// M7 finding presentation model: stable identity, filtering, sorting, grouping
// and location formatting.  Imports the built ESM bundle (dist/findingModel.mjs).

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "findingModel.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/findingModel.mjs is missing: run `npm run build` first";

let model;

async function load() {
  if (model === undefined) {
    model = await import(pathToFileURL(bundlePath).href);
  }
  return model;
}

function sample(overrides = {}) {
  return {
    path: "tasks/T01/app.py",
    ruleId: "B608",
    ruleName: "hardcoded_sql_expressions",
    severity: "medium",
    confidence: "medium",
    cwe: 89,
    message: "Possible SQL injection vector through string-based query construction.",
    line: 4,
    col: 0,
    lineRange: [4],
    ...overrides,
  };
}

test("finding identity is stable and derived only from engine fields", { skip: missing }, async () => {
  const { findingId, toFindingView } = await load();
  const first = sample();
  const second = sample();
  assert.equal(findingId(first), findingId(second));

  const view = toFindingView(first);
  assert.equal(view.id, findingId(first));
  assert.equal(view.message, first.message);

  assert.notEqual(findingId(first), findingId(sample({ line: 5 })));
  assert.notEqual(findingId(first), findingId(sample({ severity: "high" })));
  assert.notEqual(findingId(first), findingId(sample({ message: "Different." })));

  // A message containing separators must not create a collision.
  const pipe = sample({ message: "a|b", ruleId: "B1" });
  const shifted = sample({ message: "a", ruleId: "b|B1" });
  assert.notEqual(findingId(pipe), findingId(shifted));
});

test("correlation preserves provenance and prioritizes a supported flow deterministically", { skip: missing }, async () => {
  const { correlateFindings, findingId, priorityScore, sortFindings } = await load();
  const heuristic = sample();
  const semantic = sample({ ruleId: "CS-SQL-TAINT", severity: "high", confidence: "low" });
  const trace = [
    { path: "entry.py", line: 8, kind: "source" },
    { path: semantic.path, line: semantic.line, kind: "sink" },
  ];
  const evidence = [{ ...semantic, trace }];
  const other = sample({ line: 5 });
  const grouped = correlateFindings([heuristic, semantic, other, { ...semantic, confidence: "medium" }], evidence);
  assert.equal(grouped.length, 2);
  assert.equal(grouped[0].id, findingId(semantic));
  assert.deepEqual(grouped[0].related.map(({ scanner, ruleId }) => [scanner, ruleId]), [["bandit", "B608"]]);
  assert.equal(priorityScore(grouped[0]), 81);
  assert.deepEqual(sortFindings(grouped, "priority", "desc").map(({ id }) => id), [findingId(semantic), findingId(other)]);
  assert.deepEqual(correlateFindings([other, semantic, heuristic], evidence), grouped);
});

test("ambiguous sinks and invalid evidence leave scanner observations independent", { skip: missing }, async () => {
  const { correlateFindings } = await load();
  const one = sample({ ruleId: "CS-SQL-TAINT" });
  const two = { ...one, col: 10 };
  const trace = [{ path: one.path, line: 1, kind: "source" }, { path: one.path, line: 4, kind: "sink" }];
  const findings = [sample(), one, two];
  assert.equal(correlateFindings(findings, [{ ...one, trace }, { ...two, trace }]).length, 3);
  const invalid = [{ ...one, trace: [{ ...trace[0], path: "../private.py" }, trace[1]] }];
  assert.ok(correlateFindings(findings, invalid).every((item) => item.trace === undefined));
});

test("severity sorting puts high first by default and is deterministic", { skip: missing }, async () => {
  const { toFindingView, sortFindings } = await load();
  const findings = [
    toFindingView(sample({ ruleId: "B105", severity: "low", line: 2 })),
    toFindingView(sample({ ruleId: "B602", severity: "high", line: 9 })),
    toFindingView(sample({ ruleId: "B110", severity: "undefined", line: 1 })),
    toFindingView(sample({ ruleId: "B608", severity: "medium", line: 4 })),
  ];

  const descending = sortFindings(findings, "severity", "desc");
  assert.deepEqual(
    descending.map((finding) => finding.severity),
    ["high", "medium", "low", "undefined"]
  );

  const ascending = sortFindings(findings, "severity", "asc");
  assert.deepEqual(
    ascending.map((finding) => finding.severity),
    ["undefined", "low", "medium", "high"]
  );

  const again = sortFindings([...findings].reverse(), "severity", "desc");
  assert.deepEqual(
    again.map((finding) => finding.id),
    descending.map((finding) => finding.id)
  );
});

test("confidence sorting and location sorting use canonical fields", { skip: missing }, async () => {
  const { toFindingView, sortFindings } = await load();
  const low = toFindingView(sample({ ruleId: "B1", confidence: "low", line: 3 }));
  const high = toFindingView(sample({ ruleId: "B2", confidence: "high", line: 1 }));
  const result = sortFindings([low, high], "confidence", "desc");
  assert.deepEqual(result.map((finding) => finding.confidence), ["high", "low"]);

  const later = toFindingView(sample({ ruleId: "B3", line: 10, col: 2 }));
  const earlier = toFindingView(sample({ ruleId: "B4", line: 10, col: null }));
  const located = sortFindings([later, earlier], "location", "asc");
  assert.deepEqual(
    located.map((finding) => finding.col),
    [2, null],
    "a null column sorts last"
  );
});

test("search matches the displayed title, message, rule, rule name and path", { skip: missing }, async () => {
  const { toFindingView, filterFindings } = await load();
  const findings = [
    toFindingView(sample()),
    toFindingView(
      sample({
        ruleId: "B105",
        ruleName: "hardcoded_password_string",
        severity: "low",
        message: "Possible hardcoded password: 'hunter2'",
        path: "config.py",
        line: 1,
      })
    ),
  ];
  const filters = { search: "HARDCODED", severities: ["high", "medium", "low", "undefined"], minConfidence: "any" };
  const matched = filterFindings(findings, filters);
  // Both rule names contain "hardcoded", so the rule-name field is searched too.
  assert.equal(matched.length, 2);

  const byMessage = filterFindings(findings, { ...filters, search: "hunter2" });
  assert.equal(byMessage.length, 1);
  assert.equal(byMessage[0].ruleId, "B105");

  assert.equal(filterFindings(findings, { ...filters, search: "tasks/T01" }).length, 1);
  assert.equal(filterFindings(findings, { ...filters, search: "sql injection" }).length, 1);
  assert.equal(filterFindings(findings, { ...filters, search: "SQL query built from a string" })[0]?.ruleId, "B608");
  assert.equal(filterFindings(findings, { ...filters, search: "nothing here" }).length, 0);
});

test("severity selection and confidence floor filter independently", { skip: missing }, async () => {
  const { toFindingView, filterFindings } = await load();
  const findings = [
    toFindingView(sample({ severity: "high", confidence: "high", ruleId: "B1" })),
    toFindingView(sample({ severity: "medium", confidence: "low", ruleId: "B2" })),
    toFindingView(sample({ severity: "low", confidence: "medium", ruleId: "B3" })),
  ];
  assert.equal(
    filterFindings(findings, { search: "", severities: ["medium"], minConfidence: "any" }).length,
    1
  );
  assert.equal(
    filterFindings(findings, { search: "", severities: ["high", "medium", "low"], minConfidence: "medium" })
      .length,
    2
  );
  assert.equal(
    filterFindings(findings, { search: "", severities: [], minConfidence: "any" }).length,
    0,
    "an empty severity selection matches nothing rather than silently showing all"
  );
});

test("counts are measured from the supplied findings", { skip: missing }, async () => {
  const { toFindingView, countBySeverity, countAffectedFiles } = await load();
  const findings = [
    toFindingView(sample({ severity: "high", path: "a.py" })),
    toFindingView(sample({ severity: "high", path: "b.py", line: 2 })),
    toFindingView(sample({ severity: "low", path: "a.py", line: 3 })),
    toFindingView(sample({ severity: "undefined", path: "c.py", line: 4 })),
  ];
  assert.deepEqual(countBySeverity(findings), { high: 2, medium: 0, low: 1, undefined: 1 });
  assert.equal(countAffectedFiles(findings), 3);
});

test("grouping is deterministic for file, rule and severity", { skip: missing }, async () => {
  const { toFindingView, groupFindings } = await load();
  const findings = [
    toFindingView(sample({ path: "b.py", ruleId: "B608", severity: "medium", line: 1 })),
    toFindingView(sample({ path: "a.py", ruleId: "B105", severity: "high", line: 2 })),
    toFindingView(sample({ path: "a.py", ruleId: "B105", severity: "high", line: 3 })),
  ];

  const byFile = groupFindings(findings, "file");
  assert.deepEqual(byFile.map((group) => group.label), ["a.py", "b.py"]);
  assert.equal(byFile[0].count, 2);

  const byRule = groupFindings(findings, "rule");
  assert.deepEqual(byRule.map((group) => group.key), ["B105", "B608"]);
  assert.match(byRule[0].label, /B105/);

  const bySeverity = groupFindings(findings, "severity");
  assert.deepEqual(bySeverity.map((group) => group.key), ["high", "medium"]);

  const none = groupFindings(findings, "none");
  assert.equal(none.length, 1);
  assert.equal(none[0].count, 3);
});

test("location formatting is one-based for display and tolerant of a null column", { skip: missing }, async () => {
  const { formatLocation } = await load();
  assert.equal(formatLocation(sample({ path: "a.py", line: 7, col: 0 })), "a.py:7:1");
  assert.equal(formatLocation(sample({ path: "a.py", line: 7, col: 4 })), "a.py:7:5");
  assert.equal(formatLocation(sample({ path: "a.py", line: 7, col: null })), "a.py:7");
});

test("workspace-relative paths are validated fail-closed", { skip: missing }, async () => {
  const { isWorkspaceRelativePath } = await load();
  assert.equal(isWorkspaceRelativePath("tasks/T01/app.py"), true);
  assert.equal(isWorkspaceRelativePath("a.py"), true);
  assert.equal(isWorkspaceRelativePath(""), false);
  assert.equal(isWorkspaceRelativePath("/etc/passwd"), false);
  assert.equal(isWorkspaceRelativePath("C:/Windows/system.ini"), false);
  assert.equal(isWorkspaceRelativePath("a\\b.py"), false);
  assert.equal(isWorkspaceRelativePath("../secret.py"), false);
  assert.equal(isWorkspaceRelativePath("tasks/../secret.py"), false);
  assert.equal(isWorkspaceRelativePath("tasks//app.py"), false);
});
