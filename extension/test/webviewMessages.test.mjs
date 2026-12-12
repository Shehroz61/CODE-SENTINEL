// M7 boundary validation: only exact, known webview messages are accepted.
// Anything malformed, unknown or oversized is ignored.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "webviewMessages.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/webviewMessages.mjs is missing: run `npm run build` first";

let module;

async function load() {
  if (module === undefined) {
    module = await import(pathToFileURL(bundlePath).href);
  }
  return module;
}

test("the known parameterless messages are accepted", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  for (const type of [
    "ready",
    "scanProject",
    "cancelScan",
    "runDiagnostics",
    "openSettings",
    "showOutput",
  ]) {
    assert.deepEqual(parseWebviewMessage({ type }), { type });
  }
});

test("setup accepts only the managed component names and no path or URL", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  assert.deepEqual(parseWebviewMessage({ type: "setupEngine" }), { type: "setupEngine" });
  for (const name of ["engine", "bandit", "pip-audit", "opengrep", "gitleaks"]) {
    assert.deepEqual(parseWebviewMessage({ type: "repairComponent", name }), { type: "repairComponent", name });
  }
  assert.equal(parseWebviewMessage({ type: "repairComponent", name: "../scanner" }), null);
  assert.equal(parseWebviewMessage({ type: "repairComponent", name: "gitleaks", url: "https://example.invalid" }), null);
  assert.equal(parseWebviewMessage({ type: "setupEngine", repair: true }), null);
});

test("export report accepts only the fixed action", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  assert.deepEqual(parseWebviewMessage({ type: "exportReport" }), { type: "exportReport" });
  assert.equal(parseWebviewMessage({ type: "exportReport", path: "attacker-defined.md" }), null);
});

test("messages with an id require a non-empty bounded string", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  assert.deepEqual(parseWebviewMessage({ type: "openFinding", id: "abc" }), {
    type: "openFinding",
    id: "abc",
  });
  assert.deepEqual(parseWebviewMessage({ type: "selectWorkspace", id: "file:///x" }), {
    type: "selectWorkspace",
    id: "file:///x",
  });

  assert.equal(parseWebviewMessage({ type: "openFinding" }), null);
  assert.equal(parseWebviewMessage({ type: "openFinding", id: "" }), null);
  assert.equal(parseWebviewMessage({ type: "openFinding", id: 7 }), null);
  assert.equal(parseWebviewMessage({ type: "openFinding", id: "x".repeat(4097) }), null);
});

test("M8 remediation messages are accepted only in their exact shapes", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  assert.deepEqual(parseWebviewMessage({ type: "undoLastFix" }), { type: "undoLastFix" });
  assert.deepEqual(parseWebviewMessage({ type: "previewFix", id: "abc" }), {
    type: "previewFix",
    id: "abc",
  });
  assert.equal(parseWebviewMessage({ type: "previewFix" }), null);
  assert.equal(parseWebviewMessage({ type: "previewFix", id: "" }), null);
  assert.equal(parseWebviewMessage({ type: "previewFix", id: 7 }), null);
  assert.deepEqual(
    parseWebviewMessage({ type: "previewFix", id: "a", path: "b.py" }),
    { type: "previewFix", id: "a" },
    "extra fields are ignored; the id is resolved against current findings"
  );
  assert.deepEqual(
    parseWebviewMessage({ type: "undoLastFix", id: "a" }),
    { type: "undoLastFix" },
    "undo carries no arguments; extras are dropped"
  );
});

test("unknown types and non-object payloads are rejected", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  assert.equal(parseWebviewMessage({ type: "applyPatch", path: "a.py" }), null);
  assert.equal(parseWebviewMessage({ type: "__proto__" }), null);
  assert.equal(parseWebviewMessage(null), null);
  assert.equal(parseWebviewMessage(undefined), null);
  assert.equal(parseWebviewMessage("scanProject"), null);
  assert.equal(parseWebviewMessage(["scanProject"]), null);
  assert.equal(parseWebviewMessage({}), null);
  assert.equal(parseWebviewMessage({ type: 42 }), null);
});

test("extra fields cannot smuggle a different action", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  const parsed = parseWebviewMessage({
    type: "openFinding",
    id: "finding-1",
    command: "workbench.action.terminal.new",
  });
  assert.deepEqual(parsed, { type: "openFinding", id: "finding-1" });
});

test("AI controls accept bounded setting values and exact provider IDs", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  const accepted = [
    { type: "setAiMode", mode: "auto" }, { type: "setAiProvider", provider: "ollama" },
    { type: "setAiSourceContext", enabled: false }, { type: "selectAiModel", model: "qwen3:1.7b" },
    { type: "ollamaAction", action: "start" }, { type: "ollamaAction", action: "download" },
    { type: "setOllamaAutoStart", enabled: true },
    { type: "refreshAiModels" }, { type: "editAiEndpoint" }, { type: "manageAiKey" }, { type: "scanActiveFile" },
  ];
  for (const message of accepted) assert.deepEqual(parseWebviewMessage(message), message);
  for (const message of [
    { type: "setAiMode", mode: "remote" }, { type: "setAiProvider", provider: "https://example.invalid" },
    { type: "ollamaAction", action: "download", model: "arbitrary" }, { type: "ollamaAction", action: "execute" },
    { type: "setOllamaAutoStart", enabled: "true" },
    { type: "setAiSourceContext", enabled: "true" }, { type: "selectAiModel", model: "a".repeat(151) },
    { type: "selectAiModel", model: "qwen3:1.7b", endpoint: "https://example.invalid" },
    { type: "editAiEndpoint", endpoint: "http://example.invalid" }, { type: "manageAiKey", key: "fixture" },
  ]) assert.equal(parseWebviewMessage(message), null);
});

test("trace navigation takes only the current finding ID and a bounded evidence index", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  for (const type of ["openTraceStep", "openRelatedObservation"]) {
    const node = { type, id: "found", index: 0 };
    assert.deepEqual(parseWebviewMessage(node), node);
    for (const index of [-1, 20, 1.5, "0", undefined]) {
      assert.equal(parseWebviewMessage({ ...node, index }), null);
    }
    assert.equal(parseWebviewMessage({ ...node, path: "other.py" }), null);
  }
});

test("what-if commands accept only a finding ID or a parameterless cancellation", { skip: missing }, async () => {
  const { parseWebviewMessage } = await load();
  assert.deepEqual(parseWebviewMessage({ type: "simulateFix", id: "finding" }), { type: "simulateFix", id: "finding" });
  assert.deepEqual(parseWebviewMessage({ type: "cancelFixSimulation" }), { type: "cancelFixSimulation" });
  assert.equal(parseWebviewMessage({ type: "simulateFix", id: "finding", source: "modified" }), null);
  assert.equal(parseWebviewMessage({ type: "cancelFixSimulation", id: "finding" }), null);
});
