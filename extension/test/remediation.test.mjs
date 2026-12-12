// M7 guidance content: rule-specific where a stable entry exists, an honest
// generic fallback otherwise.  The finding itself is never rewritten.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "remediation.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/remediation.mjs is missing: run `npm run build` first";

let module;

async function load() {
  if (module === undefined) {
    module = await import(pathToFileURL(bundlePath).href);
  }
  return module;
}

function finding(ruleId) {
  return {
    path: "a.py",
    ruleId,
    ruleName: "",
    severity: "medium",
    confidence: "medium",
    cwe: null,
    message: "engine text",
    line: 1,
    col: null,
    lineRange: [],
  };
}

test("a known rule returns rule-specific guidance", { skip: missing }, async () => {
  const { guidanceFor } = await load();
  const guidance = guidanceFor(finding("B608"));
  assert.equal(guidance.general, true, "all bundled guidance is labelled general");
  assert.match(guidance.title, /SQL/);
  assert.ok(guidance.steps.length >= 2);
});

test("the fallback is generic and never invents rule detail", { skip: missing }, async () => {
  const { guidanceFor } = await load();
  const guidance = guidanceFor(finding("B9999"));
  assert.equal(guidance.general, true);
  assert.match(guidance.summary, /No rule-specific guidance/);
  assert.ok(guidance.steps.length >= 1);
});

test("guidance does not mutate or depend on the finding's message", { skip: missing }, async () => {
  const { guidanceFor } = await load();
  const input = finding("B608");
  const guidance = guidanceFor(input);
  assert.equal(input.message, "engine text");
  assert.ok(guidance.summary.indexOf("engine text") < 0);
});

test("dependency advice uses the exact matching advisory and supplies no invented upgrade", { skip: missing }, async () => {
  const { guidanceFor } = await load();
  const pin = { ruleId: "PA-CVE-2023-32681", message: "requests 2.19.1 matches advisory CVE-2023-32681." };
  const guide = guidanceFor(pin);
  assert.match(guide.summary, /requests 2\.19\.1 matches advisory CVE-2023-32681/);
  assert.doesNotMatch(guide.steps.join(" "), /\d+\.\d+\.\d+/);
  assert.doesNotMatch(guidanceFor({ ...pin, message: "untrusted output" }).summary, /untrusted output/);
});
