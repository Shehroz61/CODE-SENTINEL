// M8 deterministic remediation model: eligibility, exact patch ranges, stale
// and ambiguous refusal, click-free apply to text, undo guards and verification
// classification.  Imports the built ESM bundle (dist/fixModel.mjs).

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "fixModel.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/fixModel.mjs is missing: run `npm run build` first";

let model;

async function load() {
  if (model === undefined) {
    model = await import(pathToFileURL(bundlePath).href);
  }
  return model;
}

function finding(overrides = {}) {
  return {
    path: "app.py",
    ruleId: "B506",
    ruleName: "yaml_load",
    severity: "medium",
    confidence: "high",
    cwe: null,
    message: "Use of unsafe yaml load.",
    line: 4,
    col: 11,
    lineRange: [4],
    ...overrides,
  };
}

const SOURCE = [
  "import yaml",
  "",
  "def load(text):",
  "    return yaml.load(text)",
  "",
];

test("a supported single-line call yields the exact one-token patch", { skip: missing }, async () => {
  const { planFix, SUPPORTED_FIX_RULES, FIX_LABEL_B506 } = await load();
  assert.deepEqual(SUPPORTED_FIX_RULES, ["B506", "B501", "B201", "B323"]);

  const result = planFix(finding(), SOURCE, 7);
  assert.equal(result.available, true, JSON.stringify(result));
  const plan = result.plan;
  assert.equal(plan.lineIndex, 3);
  assert.equal(plan.startCharacter, 16, "the `load` attribute starts after `yaml.`");
  assert.equal(plan.endCharacter, 20);
  assert.equal(plan.before, "load");
  assert.equal(plan.after, "safe_load");
  assert.equal(plan.lineText, "    return yaml.load(text)");
  assert.equal(plan.documentVersion, 7);
  assert.equal(plan.label, FIX_LABEL_B506);
  assert.equal(plan.summary.indexOf("safe_load") >= 0, true);
});

test("Flask debug fix accepts only an exact launcher and the recorded byte column", { skip: missing }, async () => {
  const { applyPlanToText, planFix } = await load();
  const lines = ["from flask import Flask", "app = Flask(__name__)", "", "if __name__ == '__main__':", "    app.run(debug=True)"];
  const target = finding({ ruleId: "B201", line: 5, col: 4 });
  const result = planFix(target, lines, 8);
  assert.equal(result.available, true);
  assert.equal(applyPlanToText(lines.join("\r\n"), result.plan), lines.join("\r\n").replace("debug=True", "debug=False"));
  assert.equal(planFix({ ...target, col: 7 }, lines, 8).code, "stale-document");
  for (const unsafe of [
    lines.with(0, "from flask import Flask as App"), lines.with(1, "app = custom_app()"),
    lines.with(4, "    another.run(debug=True)"), lines.with(4, "    app.run(debug=enabled)"),
    lines.with(4, "    app.run(debug=True, **options)"), lines.with(4, "    app.run(debug=False)"),
    [...lines, "app.run(debug=True)"],
  ]) assert.equal(planFix(target, unsafe, null).available, false);
});

test("TLS context fix requires a direct argument-free standard-library factory", { skip: missing }, async () => {
  const { applyPlanToText, planFix } = await load();
  const lines = ["import ssl", "", "def client_context():", "    return ssl._create_unverified_context()"];
  const target = finding({ ruleId: "B323" });
  const { plan } = planFix(target, lines, 7);
  const original = lines.join("\r\n");
  assert.equal(applyPlanToText(original, plan), original.replace("_create_unverified_context", "create_default_context"));
  assert.equal(planFix({ ...target, col: 12 }, lines, 7).code, "stale-document");
  for (const variant of [
    lines.with(0, "from vendor import ssl"),
    lines.with(2, "def ssl():"),
    lines.with(3, "    return ssl._create_unverified_context(cert_reqs=0)"),
    lines.with(3, "    return ssl.create_default_context()"),
    [...lines, "ssl = another_module"],
  ]) assert.equal(planFix(target, variant, null).available, false);
});

test("TLS fix only accepts the exact Requests wrapper and Bandit column", { skip: missing }, async () => {
  const { planFix, applyPlanToText } = await load();
  const lines = ["import requests", "", "def fetch(url):", "    return requests.get(url, verify=False, timeout=5)", ""];
  const target = finding({ ruleId: "B501" });
  const match = planFix(target, lines, 7);
  assert.equal(match.available, true);
  assert.equal(applyPlanToText(lines.join("\r\n"), match.plan), lines.join("\r\n").replace("False", "True"));
  assert.equal(planFix({ ...target, col: null }, lines, 7).available, false);
  assert.equal(planFix({ ...target, col: 12 }, lines, 7).available, false);
  for (const variant of [
    [...lines, "requests = another"],
    lines.map((line) => line.replace("def fetch", "def requests")),
    lines.map((line) => line.replace("requests.get", "requests.Session().get")),
    lines.map((line) => line.replace("timeout=5", "**options")),
    lines.map((line) => line.replace("verify=False", "verify=True")),
  ]) assert.equal(planFix(target, variant, 7).available, false);
});

test("applying the plan changes exactly one token and preserves everything else", { skip: missing }, async () => {
  const { planFix, applyPlanToText } = await load();
  const source = SOURCE.join("\n") + "\n";
  const result = planFix(finding(), SOURCE, null);
  assert.equal(result.available, true);
  const output = applyPlanToText(source, result.plan);
  assert.equal(
    output,
    "import yaml\n\ndef load(text):\n    return yaml.safe_load(text)\n\n"
  );
  assert.equal(output.length, source.length + "safe_".length);
});

test("a CRLF file keeps its line endings and untouched bytes", { skip: missing }, async () => {
  const { planFix, applyPlanToText } = await load();
  const lines = ["x = 1", "def f():", "\treturn yaml.load(data)"];
  const result = planFix(finding({ line: 3, col: 8 }), lines, null);
  assert.equal(result.available, true, JSON.stringify(result));
  const source = lines.join("\r\n") + "\r\n";
  const output = applyPlanToText(source, result.plan);
  assert.equal(output, "x = 1\r\ndef f():\r\n\treturn yaml.safe_load(data)\r\n");
});

test("an unsupported rule is refused with a reason and no plan", { skip: missing }, async () => {
  const { planFix, fixInfoFor } = await load();
  const result = planFix(finding({ ruleId: "B608" }), SOURCE, null);
  assert.equal(result.available, false);
  assert.equal(result.code, "unsupported-rule");
  assert.match(result.reason, /No verified automatic fix/);
  assert.equal("plan" in result, false);

  const info = fixInfoFor(finding({ ruleId: "B110" }), SOURCE);
  assert.equal(info.status, "unavailable");
  assert.match(info.reason, /B110/);
});

test("two calls on one line are ambiguous without a column and resolvable with one", { skip: missing }, async () => {
  const { planFix, applyPlanToText } = await load();
  const line = "a = yaml.load(x) + yaml.load(y)";
  const lines = [line];

  const ambiguous = planFix(finding({ line: 1, col: null }), lines, null);
  assert.equal(ambiguous.available, false);
  assert.equal(ambiguous.code, "ambiguous-match");

  // Second `yaml` starts at character 19.
  const second = planFix(finding({ line: 1, col: 19 }), lines, null);
  assert.equal(second.available, true, JSON.stringify(second));
  assert.equal(second.plan.startCharacter, 24);
  assert.equal(
    applyPlanToText(line, second.plan),
    "a = yaml.load(x) + yaml.safe_load(y)"
  );

  const first = planFix(finding({ line: 1, col: 4 }), lines, null);
  assert.equal(first.available, true, JSON.stringify(first));
  assert.equal(
    applyPlanToText(line, first.plan),
    "a = yaml.safe_load(x) + yaml.load(y)"
  );
});

test("calls with options, extra arguments or unpacking are refused", { skip: missing }, async () => {
  const { planFix } = await load();
  const cases = [
    "value = yaml.load(text, Loader=yaml.FullLoader)",
    "value = yaml.load(first, second)",
    "value = yaml.load(*args)",
    "value = yaml.load(**options)",
    "value = yaml.load()",
  ];
  for (const line of cases) {
    const result = planFix(finding({ line: 1, col: line.indexOf("yaml") }), [line], null);
    assert.equal(result.available, false, line);
    assert.equal(result.code, "unsupported-arguments", line);
  }
});

test("a nested single argument is still a proven shape", { skip: missing }, async () => {
  const { planFix } = await load();
  const line = "value = yaml.load(read(path, mode='r'))";
  const result = planFix(finding({ line: 1, col: line.indexOf("yaml") }), [line], null);
  assert.equal(result.available, true, JSON.stringify(result));
});

test("a call that spans lines is refused", { skip: missing }, async () => {
  const { planFix } = await load();
  const lines = ["value = yaml.load(", "    text,", ")"];
  const result = planFix(finding({ line: 1, col: 8, lineRange: [1, 2, 3] }), lines, null);
  assert.equal(result.available, false);
  assert.equal(result.code, "multi-line-call");
});

test("comments, strings and docstrings cannot produce a fix", { skip: missing }, async () => {
  const { planFix } = await load();
  const cases = [
    "# value = yaml.load(text)",
    'value = "yaml.load(text)"',
    "value = 'yaml.load(text)'",
    'value = """yaml.load(text)"""',
    "value = f\"{yaml.load(text)}\"",
  ];
  for (const line of cases) {
    const result = planFix(finding({ line: 1, col: line.indexOf("yaml") }), [line], null);
    assert.equal(result.available, false, line);
    assert.equal(result.code, "no-match", line);
  }
});

test("a column that no longer matches the line is a stale document", { skip: missing }, async () => {
  const { planFix } = await load();
  const result = planFix(finding({ col: 0 }), SOURCE, null);
  assert.equal(result.available, false);
  assert.equal(result.code, "stale-document");
});

test("out-of-range lines, an empty line and an already-safe call are refused", { skip: missing }, async () => {
  const { planFix } = await load();
  assert.equal(planFix(finding({ line: 99 }), SOURCE, null).code, "line-out-of-range");
  assert.equal(planFix(finding({ line: 1 }), null, null).code, "no-line-text");
  assert.equal(
    planFix(finding({ line: 1, col: 11 }), ["    return yaml.safe_load(text)"], null).code,
    "already-safe"
  );
  assert.equal(planFix(finding({ line: 1 }), [""], null).code, "no-match");
});

test("applyPlanToText refuses a source that no longer matches the plan", { skip: missing }, async () => {
  const { planFix, applyPlanToText } = await load();
  const result = planFix(finding(), SOURCE, null);
  assert.equal(result.available, true);
  assert.equal(applyPlanToText("changed\n", result.plan), null);
  assert.equal(
    applyPlanToText("import yaml\n\ndef load(text):\n    return yaml.load(other)\n", result.plan),
    null
  );
});

test("planIsCurrent rejects a changed line or document version", { skip: missing }, async () => {
  const { planFix, planIsCurrent } = await load();
  const result = planFix(finding(), SOURCE, 3);
  assert.equal(result.available, true);
  assert.equal(planIsCurrent(result.plan, "    return yaml.load(text)", 3), true);
  assert.equal(planIsCurrent(result.plan, "    return yaml.load(text)", 4), false);
  assert.equal(planIsCurrent(result.plan, "    return yaml.load(text) # edit", 3), false);
});

test("the legacy fingerprint helper accepts only the text the fix wrote", { skip: missing }, async () => {
  const { planFix, applyPlanToText, makeUndoRecord, canUndo } = await load();
  const original = SOURCE.join("\n") + "\n";
  const result = planFix(finding(), SOURCE, null);
  const applied = applyPlanToText(original, result.plan);
  const record = makeUndoRecord(result.plan, original, applied, "2026-12-08T00:00:00.000Z");

  assert.equal(record.ruleId, "B506");
  assert.equal(record.line, 4);
  assert.deepEqual(canUndo(record, applied), { ok: true });

  const edited = applied + "\n# user edit\n";
  const refused = canUndo(record, edited);
  assert.equal(refused.ok, false);
  assert.match(refused.reason, /changed after the fix/);

  assert.equal(canUndo({ ...record, originalHash: "00000000" }, applied).ok, false);
  assert.equal(canUndo({ ...record, appliedHash: "00000000" }, applied).ok, false);
});

test("verification distinguishes fixed, not-fixed, failed and unavailable", { skip: missing }, async () => {
  const { classifyVerification } = await load();
  const target = { targetRuleId: "B506", targetLine: 4 };

  const fixed = classifyVerification({
    ...target,
    scanSucceeded: true,
    cancelled: false,
    schemaRejected: 0,
    findings: [],
  });
  assert.equal(fixed.outcome, "fixed");
  assert.equal(fixed.remaining, 0);

  const stillThere = classifyVerification({
    ...target,
    scanSucceeded: true,
    cancelled: false,
    schemaRejected: 0,
    findings: [finding()],
  });
  assert.equal(stillThere.outcome, "not-fixed");
  assert.equal(stillThere.remaining, 1);

  // A different rule at the same line is not "the target survived".
  const different = classifyVerification({
    ...target,
    scanSucceeded: true,
    cancelled: false,
    schemaRejected: 0,
    findings: [finding({ ruleId: "B110", message: "other" })],
  });
  assert.equal(different.outcome, "fixed");
  assert.equal(different.otherFindings, 1);
  assert.match(different.message, /1 other finding/);

  const failed = classifyVerification({
    ...target,
    scanSucceeded: true,
    cancelled: false,
    schemaRejected: 1,
    findings: [],
  });
  assert.equal(failed.outcome, "verification-failed");

  const unavailable = classifyVerification({
    ...target,
    scanSucceeded: false,
    cancelled: false,
    schemaRejected: 0,
    findings: [],
  });
  assert.equal(unavailable.outcome, "verification-unavailable");
  assert.match(unavailable.message, /could not re-scan/);

  const cancelled = classifyVerification({
    ...target,
    scanSucceeded: false,
    cancelled: true,
    schemaRejected: 0,
    findings: [],
  });
  assert.equal(cancelled.outcome, "verification-unavailable");
});

test("a multiline docstring masks unsafe-looking calls on every covered line", { skip: missing }, async () => {
  const { planFix } = await load();
  const lines = [
    '\"\"\"Example document.',
    "yaml.load(text)",
    '\"\"\"',
    "value = yaml.load(text)",
  ];
  const inside = planFix(finding({ line: 2, col: 0 }), lines, null);
  assert.equal(inside.available, false);
  assert.equal(inside.code, "no-match");

  const after = planFix(finding({ line: 4, col: 8 }), lines, null);
  assert.equal(after.available, true, JSON.stringify(after));
  assert.equal(after.plan.lineIndex, 3);

  // An unterminated docstring masks the rest of the file instead of exposing it.
  const open = ['\"\"\"never closed', "yaml.load(text)"];
  assert.equal(planFix(finding({ line: 2, col: 0 }), open, null).code, "no-match");
});

test("a line with both a safe and an unsafe call is not classified already safe", { skip: missing }, async () => {
  const { planFix } = await load();
  const line = "a = yaml.safe_load(x); b = yaml.load(y)";
  const lines = [line];

  const withColumn = planFix(finding({ line: 1, col: 27 }), lines, null);
  assert.equal(withColumn.available, true, JSON.stringify(withColumn));
  assert.equal(withColumn.plan.startCharacter, 32);

  const withoutColumn = planFix(finding({ line: 1, col: null }), lines, null);
  assert.equal(withoutColumn.available, true, JSON.stringify(withoutColumn));

  const onlySafe = planFix(finding({ line: 1, col: null }), ["a = yaml.safe_load(x)"], null);
  assert.equal(onlySafe.available, false);
  assert.equal(onlySafe.code, "already-safe");
});

test("fix availability is reported without touching the finding", { skip: missing }, async () => {
  const { fixInfoFor } = await load();
  const input = finding();
  const info = fixInfoFor(input, SOURCE);
  assert.equal(info.status, "available");
  assert.match(info.reason, /Verified deterministic fix/);
  assert.equal(input.line, 4);
  assert.equal(input.ruleId, "B506");

  const unreadable = fixInfoFor(input, null);
  assert.equal(unreadable.status, "unavailable");
  assert.match(unreadable.reason, /could not be read/);
});

test("a non-ASCII prefix identifies the finding by its UTF-8 byte column", { skip: missing }, async () => {
  const { planFix } = await load();
  // `café` and `数据` are multi-byte, so the UTF-8 byte column of `yaml` is
  // larger than its UTF-16 editor column.  Bandit reports the byte column.
  const latin = "    café = yaml.load(text)";
  const latinByteCol = latin.indexOf("yaml") + 1; // one extra byte for `é`
  assert.equal(latinByteCol, 12);
  const latinPlan = planFix(finding({ line: 1, col: latinByteCol }), [latin], null);
  assert.equal(latinPlan.available, true, JSON.stringify(latinPlan));
  assert.equal(latinPlan.plan.startCharacter, latin.indexOf("load"));
  assert.equal(latinPlan.plan.startCharacter, 16);

  const cjk = "    数据 = yaml.load(text)";
  const cjkByteCol = cjk.indexOf("yaml") + 4; // each CJK character adds 2 bytes
  const cjkPlan = planFix(finding({ line: 1, col: cjkByteCol }), [cjk], null);
  assert.equal(cjkPlan.available, true, JSON.stringify(cjkPlan));
  assert.equal(cjkPlan.plan.startCharacter, cjk.indexOf("load"));

  // The UTF-16 column is not a valid byte column when non-ASCII precedes it.
  const wrong = planFix(finding({ line: 1, col: latin.indexOf("yaml") }), [latin], null);
  assert.equal(wrong.available, false);
  assert.equal(wrong.code, "stale-document");
});
