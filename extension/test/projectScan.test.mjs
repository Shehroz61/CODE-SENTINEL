// M7 project scan orchestration: aggregation, de-duplication, partial/skip/fail
// classification, abort behaviour and cancellation.  No engine process is
// spawned: `scanFile` is injected, so each case is deterministic.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "projectScan.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/projectScan.mjs is missing: run `npm run build` first";

let module;

async function load() {
  if (module === undefined) {
    module = await import(pathToFileURL(bundlePath).href);
  }
  return module;
}

function finding(overrides = {}) {
  return {
    path: "a.py",
    ruleId: "B608",
    ruleName: "hardcoded_sql_expressions",
    severity: "medium",
    confidence: "medium",
    cwe: 89,
    message: "Possible SQL injection vector.",
    line: 1,
    col: 0,
    lineRange: [1],
    ...overrides,
  };
}

function engineError(code) {
  const error = new Error("engine said no");
  error.name = "EngineError";
  error.code = code;
  return error;
}

const scanner = { name: "bandit", version: "1.9.4" };

function deps(overrides) {
  return {
    scanFile: async () => ({ findings: [], rejected: 0, scanner }),
    isCancelled: () => false,
    ...overrides,
  };
}

test("aggregation preserves findings and progress when the schema rejects a finding", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const progress = [];
  const shared = finding();

  const outcome = await runProjectScan(["a.py", "b.py"], {
    scanFile: async (file) => ({
      findings: file === "a.py" ? [shared, shared] : [finding({ path: "b.py", line: 2 })],
      rejected: file === "b.py" ? 1 : 0,
      scanner,
    }),
    isCancelled: () => false,
    onProgress: (done, total, file) => progress.push([done, total, file]),
  });

  assert.equal(outcome.phase, "partial");
  assert.equal(outcome.counts.scanned, 2);
  assert.equal(outcome.findings.length, 2, "the repeated finding appears once");
  assert.equal(outcome.invalidFindings, 1);
  assert.deepEqual(outcome.findings.map((entry) => entry.path), ["a.py", "b.py"]);
  assert.equal(outcome.scanner.name, "bandit");
  assert.deepEqual(progress, [
    [1, 2, "a.py"],
    [2, 2, "b.py"],
  ]);
});

test("scanner unavailability preserves other findings and reports coverage by tool", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const scanners = [
    { ...scanner, available: true, status: "complete", detail: null },
    { name: "opengrep", version: null, available: false, status: "unavailable", detail: "Not installed" },
  ];
  const result = await runProjectScan(["a.py", "b.py"], deps({
    scanFile: async (path) => ({ findings: [finding({ path })], rejected: 0, scanner, scanners }),
  }));
  assert.equal(result.phase, "partial");
  assert.equal(result.counts.scanned, 2);
  assert.equal(result.findings.length, 2);
  assert.deepEqual(result.scanners[1].counts, { unavailable: 2 });
  assert.deepEqual(result.scanners[1].details, ["Not installed"]);
  assert.deepEqual(result.scanners[1].locations.unavailable, ["a.py", "b.py"]);
});

test("a file with no completed scanner does not count as a successful scan", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const scanners = [{ ...scanner, available: false, status: "unavailable", detail: "Not installed" }];
  const result = await runProjectScan(["a.py"], deps({
    scanFile: async () => ({ findings: [], rejected: 0, scanner, scanners }),
  }));
  assert.equal(result.phase, "failed");
  assert.deepEqual(result.counts, { scanned: 0, failed: 1, skipped: 0 });
});

test("skipped and failed files produce a partial scan with honest counts", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const outcome = await runProjectScan(["ok.py", "big.py", "gone.py"], {
    scanFile: async (file) => {
      if (file === "big.py") throw engineError(-32013);
      if (file === "gone.py") throw engineError(-32011);
      return { findings: [finding({ path: file })], rejected: 0, scanner };
    },
    isCancelled: () => false,
  });

  assert.equal(outcome.phase, "partial");
  assert.deepEqual(outcome.counts, { scanned: 1, skipped: 1, failed: 1 });
  assert.equal(outcome.skipped[0].path, "big.py");
  assert.match(outcome.skipped[0].reason, /512 KiB/);
  assert.equal(outcome.failures[0].path, "gone.py");
  assert.equal(outcome.failures[0].code, -32011);
  assert.equal(outcome.findings.length, 1);
});

test("a non-Python file is skipped, not failed", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const outcome = await runProjectScan(["notes.txt"], {
    scanFile: async () => {
      throw engineError(-32012);
    },
    isCancelled: () => false,
  });
  assert.equal(outcome.phase, "failed", "nothing was scanned at all");
  assert.equal(outcome.counts.skipped, 1);
  assert.equal(outcome.counts.failed, 0);
  assert.match(outcome.message, /every file was skipped/);
});

test("scanner unavailability aborts the whole scan", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  let calls = 0;
  const outcome = await runProjectScan(["a.py", "b.py", "c.py"], {
    scanFile: async () => {
      calls += 1;
      throw engineError(-32014);
    },
    isCancelled: () => false,
  });
  assert.equal(outcome.phase, "failed");
  assert.equal(calls, 1, "the abort stops before the next file");
  assert.match(outcome.message, /scanner is unavailable/i);
  assert.equal(outcome.counts.scanned, 0);
});

test("an outside-workspace refusal aborts and is surfaced", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const outcome = await runProjectScan(["a.py", "b.py"], {
    scanFile: async () => {
      throw engineError(-32010);
    },
    isCancelled: () => false,
  });
  assert.equal(outcome.phase, "failed");
  assert.match(outcome.message, /outside the workspace/);
});

test("a lost engine channel aborts with the engine's own reason", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const outcome = await runProjectScan(["a.py"], {
    scanFile: async () => {
      throw new Error("engine exited (code 1, signal null)");
    },
    isCancelled: () => false,
  });
  assert.equal(outcome.phase, "failed");
  assert.match(outcome.message, /engine stopped unexpectedly/i);
  assert.match(outcome.message, /code 1/);
});

test("an unknown engine error counts as a failed file and continues", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const outcome = await runProjectScan(["a.py", "b.py"], {
    scanFile: async (file) => {
      if (file === "a.py") throw engineError(-32603);
      return { findings: [], rejected: 0, scanner };
    },
    isCancelled: () => false,
  });
  assert.equal(outcome.phase, "partial");
  assert.equal(outcome.counts.failed, 1);
  assert.equal(outcome.failures[0].code, -32603);
});

test("cancellation stops before the next file and keeps collected findings", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  let cancelled = false;
  const seen = [];
  const outcome = await runProjectScan(["a.py", "b.py", "c.py"], {
    scanFile: async (file) => {
      seen.push(file);
      cancelled = true;
      return { findings: [finding({ path: file })], rejected: 0, scanner };
    },
    isCancelled: () => cancelled,
  });
  assert.equal(outcome.phase, "cancelled");
  assert.deepEqual(seen, ["a.py"]);
  assert.equal(outcome.counts.scanned, 1);
  assert.equal(outcome.findings.length, 1);
});

test("a cancellation during a failed request is not reported as a file failure", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  let cancelled = false;
  const outcome = await runProjectScan(["a.py", "b.py"], {
    scanFile: async () => {
      cancelled = true;
      throw new Error("the engine client was closed");
    },
    isCancelled: () => cancelled,
  });
  assert.equal(outcome.phase, "cancelled");
  assert.equal(outcome.counts.failed, 0);
  assert.equal(outcome.failures.length, 0);
});

test("an empty file list is a completed scan with zero counts", { skip: missing }, async () => {
  const { runProjectScan } = await load();
  const outcome = await runProjectScan([], deps({}));
  assert.equal(outcome.phase, "completed");
  assert.deepEqual(outcome.counts, { scanned: 0, skipped: 0, failed: 0 });
  assert.deepEqual(outcome.findings, []);
  assert.equal(outcome.scanner, null);
  assert.equal(outcome.message, null);
});

test("project discovery rejects generated and environment directories explicitly", { skip: missing }, async () => {
  const { selectProjectFiles, isExcludedProjectPath } = await load();

  assert.equal(isExcludedProjectPath("src/app.py"), false);
  assert.equal(isExcludedProjectPath(".sentinel/venv/Lib/site-packages/x.py"), true);
  assert.equal(isExcludedProjectPath(".venv/Lib/x.py"), true);
  assert.equal(isExcludedProjectPath("venv/x.py"), true);
  assert.equal(isExcludedProjectPath("node_modules/pkg/x.py"), true);
  assert.equal(isExcludedProjectPath("engine/build/lib/x.py"), true);
  assert.equal(isExcludedProjectPath("dist/x.py"), true);
  assert.equal(isExcludedProjectPath("pkg/__pycache__/x.py"), true);
  assert.equal(isExcludedProjectPath("BUILD/x.py"), true, "segment matching is case-insensitive");
  assert.equal(isExcludedProjectPath(".git/config"), false);
  assert.equal(isExcludedProjectPath(".git/objects/ab/cd"), true);
  assert.equal(isExcludedProjectPath("nested/.git/config"), true);
  assert.deepEqual(selectProjectFiles([".git-credentials", ".env.prod", "id_rsa", "payload.bin",
    ".git/config", ".git/objects/12/345", "models/model.json"]).files,
    [".env.prod", ".git-credentials", ".git/config", "id_rsa"]);

  const selection = selectProjectFiles(
    [
      ".sentinel/venv/Lib/site-packages/big.py",
      "z.py",
      "src/b.py",
      "src/b.py",
      "a.py",
      "engine/build/lib/old.py",
    ],
    10
  );
  assert.deepEqual(selection.files, ["a.py", "src/b.py", "z.py"]);
  assert.equal(selection.truncated, false);
});

test("the scan cap is applied after filtering and sorting", { skip: missing }, async () => {
  const { selectProjectFiles } = await load();
  const paths = [
    ".venv/ignored.py",
    "c.py",
    "b.py",
    "a.py",
  ];
  const selection = selectProjectFiles(paths, 2);
  assert.deepEqual(selection.files, ["a.py", "b.py"]);
  assert.equal(selection.truncated, true);
});
