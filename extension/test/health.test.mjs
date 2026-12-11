// M7 offline health/configuration diagnostics.  The report is built from
// supplied facts, so every state is asserted without spawning an engine.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "health.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/health.mjs is missing: run `npm run build` first";

let module;

async function load() {
  if (module === undefined) {
    module = await import(pathToFileURL(bundlePath).href);
  }
  return module;
}

function input(overrides = {}) {
  return {
    workspace: { folderNames: ["project"], trusted: true },
    configuredPythonPath: "",
    interpreter: {
      pythonPath: "C:/project/.sentinel/venv/Scripts/python.exe",
      source: "workspace-venv",
      fileExists: true,
    },
    engine: {
      checked: true,
      ok: true,
      handshakeMs: 42,
      scanner: { name: "bandit", version: "1.9.4" },
      message: null,
    },
    ...overrides,
  };
}

function item(report, id) {
  const found = report.items.find((entry) => entry.id === id);
  assert.ok(found !== undefined, "missing health item " + id);
  return found;
}

test("a healthy workspace reports ok without inventing measurements", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(input());
  assert.equal(report.level, "ok");
  assert.equal(report.items.length, 6);
  assert.equal(item(report, "engine").level, "ok");
  assert.match(item(report, "engine").detail, /42 ms/);
  assert.match(item(report, "scanner").detail, /bandit 1\.9\.4/);
});

test("no workspace folder is an error, not an optimistic state", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(
    input({
      workspace: { folderNames: [], trusted: true },
      interpreter: null,
      engine: { checked: false, ok: false, handshakeMs: null, scanner: null, message: null },
    })
  );
  assert.equal(report.level, "error");
  assert.equal(item(report, "workspace").level, "error");
  assert.equal(item(report, "trust").level, "unknown");
  assert.equal(item(report, "interpreter").level, "unknown");
  assert.equal(item(report, "engine").level, "unknown");
  assert.equal(item(report, "engine").action, "runDiagnostics");
  assert.equal(report.checkedAt, null);
});

test("a missing interpreter is actionable", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(
    input({
      configuredPythonPath: "C:/missing/python.exe",
      interpreter: {
        pythonPath: "C:/missing/python.exe",
        source: "setting",
        fileExists: false,
      },
    })
  );
  const interpreter = item(report, "interpreter");
  assert.equal(interpreter.level, "error");
  assert.equal(interpreter.action, "openSettings");
  assert.match(interpreter.detail, /does not exist/);
  assert.equal(report.level, "error");
});

test("PATH discovery is a warning until the engine has answered", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(
    input({
      interpreter: { pythonPath: "python", source: "path", fileExists: null },
      engine: { checked: false, ok: false, handshakeMs: null, scanner: null, message: null },
    })
  );
  const interpreter = item(report, "interpreter");
  assert.equal(interpreter.level, "warning");
  assert.match(interpreter.detail, /PATH/);
  assert.equal(report.level, "warning");
  const verified = buildHealthReport(input({ interpreter: { pythonPath: "python", source: "path", fileExists: true } }));
  assert.equal(item(verified, "interpreter").level, "ok");
});

test("an unavailable scanner is an error with settings guidance", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(
    input({ engine: { checked: true, ok: true, handshakeMs: 10, scanner: { name: "bandit", version: null }, message: null } })
  );
  const scanner = item(report, "scanner");
  assert.equal(scanner.level, "error");
  assert.equal(scanner.action, "openSettings");
  assert.match(scanner.detail, /-32014/);
});

test("an engine startup failure keeps the engine's message and points at the output", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(
    input({
      engine: {
        checked: true,
        ok: false,
        handshakeMs: null,
        scanner: null,
        message: "the engine exited during startup (code 1, signal null)",
      },
    })
  );
  const engine = item(report, "engine");
  assert.equal(engine.level, "error");
  assert.equal(engine.action, "showOutput");
  assert.match(engine.detail, /exited during startup/);
  assert.equal(item(report, "scanner").level, "unknown");
  assert.equal(report.level, "error");
});

test("restricted mode is a warning and never blocks the report", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(input({ workspace: { folderNames: ["project"], trusted: false } }));
  assert.equal(item(report, "trust").level, "warning");
  assert.equal(report.level, "warning");
});

test("configuration reports a custom interpreter without claiming it works", { skip: missing }, async () => {
  const { buildHealthReport } = await load();
  const report = buildHealthReport(input({ configuredPythonPath: "  C:/py/python.exe " }));
  assert.equal(item(report, "configuration").level, "ok");
  assert.match(item(report, "configuration").detail, /C:\/py\/python\.exe/);
});

test("the pre-check report is unknown, never ok", { skip: missing }, async () => {
  const { emptyHealthReport } = await load();
  const report = emptyHealthReport();
  assert.equal(report.level, "unknown");
  assert.equal(report.checkedAt, null);
  assert.deepEqual(report.items, []);
});
