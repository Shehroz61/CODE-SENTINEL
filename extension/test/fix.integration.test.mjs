// M8 end-to-end: a deterministic plan, a real file write and a real re-scan.
//
// The scanner remains the authority.  This test proves that the plan's output is
// what makes Bandit stop reporting B506, and that restoring the original text
// makes the finding come back, using the packaged engine through the extension's
// own client.
//
// The fixture lives in the git-ignored `.verify/` directory inside the
// workspace (the engine is workspace-scoped) and is removed afterwards.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as wait } from "node:timers/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const clientBundle = path.join(repoRoot, "extension", "dist", "engineClient.mjs");
const fixBundle = path.join(repoRoot, "extension", "dist", "fixModel.mjs");
const findingsBundle = path.join(repoRoot, "extension", "dist", "findings.mjs");
const simulationBundle = path.join(repoRoot, "extension", "dist", "fixSimulation.mjs");
const workspace = repoRoot;

const python = [
  process.env.SENTINEL_TEST_PYTHON,
  path.join(repoRoot, ".sentinel", "venv", "Scripts", "python.exe"),
  path.join(repoRoot, ".sentinel", "venv", "bin", "python"),
].find((candidate) => candidate !== undefined && existsSync(candidate));

const skip = !existsSync(clientBundle)
  ? "dist/engineClient.mjs is missing: run `npm --prefix extension run build` first"
  : !existsSync(fixBundle)
    ? "dist/fixModel.mjs is missing: run `npm --prefix extension run build` first"
    : !existsSync(findingsBundle)
      ? "dist/findings.mjs is missing: run `npm --prefix extension run build` first"
      : python === undefined
        ? "no interpreter found: run scripts/setup.ps1, or set SENTINEL_TEST_PYTHON"
        : false;

let modules;

async function load() {
  if (modules === undefined) {
    modules = {
      ...(await import(pathToFileURL(clientBundle).href)),
      ...(await import(pathToFileURL(fixBundle).href)),
      ...(await import(pathToFileURL(findingsBundle).href)),
    };
  }
  return modules;
}

const ORIGINAL = [
  '"""M8 fixture: one unsafe YAML load, one unrelated line."""',
  "",
  "import yaml",
  "",
  "",
  "def load_document(payload):",
  "    items = [item.strip() for item in payload.split(',')]",
  "    return yaml.load(items)",
  "",
].join("\n");

const simulationSkip = skip || (!existsSync(simulationBundle) && "build the fix simulation bundle first");

async function simulationSetup() {
  const { planFix } = await load();
  const { compareFixInIsolation } = await import(pathToFileURL(simulationBundle).href);
  const original = [
    'raise RuntimeError("this file must never execute")',
    'import yaml',
    'assert __name__',
    'def load(payload):',
    '    return yaml.load(payload)',
    '',
  ].join("\n");
  const { plan } = planFix({ ruleId: "B506", line: 5, col: 11, path: "fixture.py" }, original.split("\n"), 1);
  assert.ok(plan);
  return {
    compareFixInIsolation, original,
    options: { pythonPath: python, workspaceRoots: [workspace], originalBytes: Buffer.from(original), plan },
  };
}

const scratchFolders = () => readdirSync(tmpdir()).filter((name) => name.startsWith("sentinel-simulation-"));

test("what-if compares a real Bandit baseline and candidate without executing source or retaining a copy", { skip: simulationSkip }, async () => {
  const { compareFixInIsolation, original, options } = await simulationSetup();
  const folders = scratchFolders();
  const result = await compareFixInIsolation({ ...options, signal: new AbortController().signal });
  assert.equal(result.before.target, 1);
  assert.equal(result.after.target, 0);
  assert.equal(result.before.version, result.after.version);
  assert.ok(result.checks.some(({ name, before, after, comparable }) => name === "semantic" &&
    before === "partial" && after === "partial" && !comparable), "unsupported syntax remains separate from completed checks");
  assert.ok(result.after.findings >= 1, "an unrelated rule is still present");
  assert.deepEqual(result.added, { groups: 0, locations: [] });
  assert.ok(result.removed.locations.some(({ ruleId, line, count }) => ruleId === "B506" && line === 5 && count === 1));
  if (process.env.SENTINEL_OPENGREP) {
    assert.ok(result.checks.some(({ name, comparable, beforeFindings, afterFindings }) =>
      name === "opengrep" && comparable && beforeFindings > afterFindings));
  }
  assert.equal(options.originalBytes.toString(), original);
  assert.deepEqual(scratchFolders(), folders);
});

test("what-if rejects workspace copies and stale plans, and cleans up after cancellation", { skip: simulationSkip }, async () => {
  const { compareFixInIsolation, options, original } = await simulationSetup();
  const abort = new AbortController();
  const folders = scratchFolders();
  await assert.rejects(compareFixInIsolation({ ...options, workspaceRoots: [tmpdir()], signal: abort.signal }), /outside the open workspace/);
  await assert.rejects(compareFixInIsolation({ ...options, originalBytes: Buffer.from(original.replace("yaml.load", "yaml.safe_load")),
    signal: abort.signal }), /candidate could not be prepared/);
  const pending = assert.rejects(compareFixInIsolation({ ...options, signal: abort.signal }));
  try {
    for (let attempt = 0; attempt < 100 && !scratchFolders().some((name) => !folders.includes(name)); attempt++) await wait(5);
  } finally {
    abort.abort();
    await pending;
  }
  assert.deepEqual(scratchFolders(), folders);
});

test("Bandit reproduces and clears the eligible Flask debug finding in simulation", { skip: simulationSkip }, async () => {
  const { EngineClient, planFix, parseFindings } = await load();
  const { compareFixInIsolation, MAX_SIMULATION_BYTES } = await import(pathToFileURL(simulationBundle).href);
  const relative = ".verify/flask-launcher-check.py";
  const full = path.join(workspace, relative);
  const original = "from flask import Flask\napp = Flask(__name__)\nif __name__ == '__main__':\n    app.run(debug=True)\n";
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, original, { flag: "wx" });
  const client = new EngineClient(python, workspace, () => {});
  try {
    const scan = await client.request("scan.file", { path: relative });
    const target = parseFindings(scan.findings).findings.find(({ ruleId }) => ruleId === "B201");
    assert.ok(target);
    const { plan } = planFix(target, original.split("\n"), null);
    assert.ok(plan, "the actual Bandit column must match the allowed patch");
    const args = { pythonPath: python, workspaceRoots: [workspace], plan, signal: new AbortController().signal };
    const { before, after } = await compareFixInIsolation({ ...args, originalBytes: Buffer.from(original) });
    assert.equal(before.target, 1);
    assert.equal(after.target, 0);
    assert.equal(readFileSync(full, "utf8"), original);
    await assert.rejects(compareFixInIsolation({ ...args, originalBytes: new Uint8Array(MAX_SIMULATION_BYTES + 1) }), /512 KiB/);
  } finally {
    await client.stop();
    rmSync(full, { force: true });
  }
});

test("the plan's output resolves the real finding and the original restores it", { skip }, async () => {
  const loaded = await load();
  const dir = path.join(repoRoot, ".verify");
  const file = path.join(dir, "m8-b506.py");
  const relative = ".verify/m8-b506.py";
  mkdirSync(dir, { recursive: true });
  writeFileSync(file, ORIGINAL, "utf8");

  const stderr = [];
  const client = new loaded.EngineClient(python, workspace, (line) => stderr.push(line));
  try {
    const before = await client.request("scan.file", { path: relative });
    const parsedBefore = loaded.parseFindings(before.findings);
    assert.equal(parsedBefore.rejected, 0);
    const targets = parsedBefore.findings.filter((finding) => finding.ruleId === "B506");
    assert.equal(targets.length, 1, JSON.stringify(parsedBefore.findings));
    const target = targets[0];
    assert.equal(target.line, 8);
    assert.equal(target.col, 11, "Bandit points at the `yaml` attribute");

    const lines = readFileSync(file, "utf8").split(/\r?\n/);
    const result = loaded.planFix(target, lines, null);
    assert.equal(result.available, true, JSON.stringify(result));

    const applied = loaded.applyPlanToText(readFileSync(file, "utf8"), result.plan);
    assert.ok(applied !== null);
    // Unrelated content survives exactly.
    assert.ok(applied.includes("items = [item.strip() for item in payload.split(',')]"));
    assert.ok(applied.includes("return yaml.safe_load(items)"));
    assert.ok(!applied.includes("yaml.load("));
    writeFileSync(file, applied, "utf8");

    const after = await client.request("scan.file", { path: relative });
    const parsedAfter = loaded.parseFindings(after.findings);
    const verification = loaded.classifyVerification({
      targetRuleId: "B506",
      targetLine: target.line,
      scanSucceeded: true,
      cancelled: false,
      schemaRejected: parsedAfter.rejected,
      findings: parsedAfter.findings,
    });
    assert.equal(verification.outcome, "fixed", verification.message);
    assert.equal(parsedAfter.rejected, 0);

    // Undo restores the original text and the scanner reports it again (U4).
    writeFileSync(file, ORIGINAL, "utf8");
    const restored = await client.request("scan.file", { path: relative });
    const parsedRestored = loaded.parseFindings(restored.findings);
    const again = parsedRestored.findings.filter((finding) => finding.ruleId === "B506");
    assert.equal(again.length, 1, "undo must restore the vulnerable state");
    assert.equal(again[0].line, target.line);
    assert.equal(readFileSync(file, "utf8"), ORIGINAL);
  } finally {
    await client.stop();
    rmSync(file, { force: true });
  }
  assert.equal(client.exitCode, 0, "engine exit; stderr: " + stderr.join(" | "));
});

test("an unsupported finding is never given a plan, even from real output", { skip }, async () => {
  const loaded = await load();
  const file = path.join(repoRoot, "benchmark", "corpus", "tasks", "T01", "app.py");
  const stderr = [];
  const client = new loaded.EngineClient(python, workspace, (line) => stderr.push(line));
  try {
    const scan = await client.request("scan.file", { path: "benchmark/corpus/tasks/T01/app.py" });
    const parsed = loaded.parseFindings(scan.findings);
    assert.ok(parsed.findings.length > 0);
    const lines = readFileSync(file, "utf8").split(/\r?\n/);
    for (const finding of parsed.findings) {
      const result = loaded.planFix(finding, lines, null);
      assert.equal(result.available, false, finding.ruleId);
      assert.equal(result.code, "unsupported-rule", finding.ruleId);
    }
  } finally {
    await client.stop();
  }
  assert.equal(client.exitCode, 0, "engine exit; stderr: " + stderr.join(" | "));
});

test("an unverified application still compiles candidate bytes in isolation without running them", { skip: simulationSkip }, async () => {
  const { compareFixInIsolation, original, options } = await simulationSetup();
  const check = (postText) => compareFixInIsolation({ pythonPath: options.pythonPath, originalBytes: options.originalBytes,
    workspaceRoots: options.workspaceRoots, postText, syntaxOnly: true, signal: AbortSignal.timeout(15000) });
  assert.equal(await check(original), null);
  assert.match(await check("return 123\n"), /proposed Python file fails syntax validation/);
  assert.match(await check("def invalid(:\n"), /proposed Python file fails syntax validation/);
  const shell = "cd 'folder'\n@'\nimport yaml\n";
  const checkMixed = (postText) => compareFixInIsolation({ pythonPath: options.pythonPath,
    originalBytes: Buffer.from(shell), workspaceRoots: options.workspaceRoots,
    postText, syntaxOnly: true, signal: AbortSignal.timeout(15000) });
  assert.match(await checkMixed(shell + "x = 1\n"), /saved file already fails Python syntax validation/);
  assert.equal(await checkMixed("import yaml\nx = 1\n"), null);
});
