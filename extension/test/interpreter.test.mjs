import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { engineInterpreters, engineSetupMessage, MANAGED_POINTER } from "../dist/interpreter.mjs";
import { compatibleEngineVersion, engineCapabilityStatus } from "../dist/engineClient.mjs";

const windows = process.platform === "win32";
const python = windows ? "python.exe" : "python3.14";
const installPython = windows ? ["Scripts", "python.exe"] : ["bin", "python"];

function fixture(run) {
  const root = mkdtempSync(path.join(os.tmpdir(), "sentinel-interpreter-"));
  const touch = (...parts) => {
    const file = path.join(root, ...parts);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, "");
    return file;
  };
  try {
    run(root, touch);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("an explicit interpreter is tried before the managed engine; an invalid relative setting is not launched", () => fixture((root, touch) => {
  const managed = path.join(root, "managed");
  const installed = touch("managed", ...installPython);
  const picked = path.join(root, "chosen", python);
  const env = { SENTINEL_ENGINE_HOME: managed };
  assert.deepEqual(engineInterpreters(picked, [], env), [
    { pythonPath: picked, source: "setting" }, { pythonPath: installed, source: "installed" },
  ]);
  assert.deepEqual(engineInterpreters("./python", [], env), [{ pythonPath: installed, source: "installed" }]);
}));

test("managed pointer takes precedence and cannot redirect discovery outside its engine root", () => fixture((root, touch) => {
  const current = touch("managed", "runtime-a1b2c3", "Scripts", "python.exe");
  const legacy = touch("managed", ...installPython);
  const marker = touch("managed", MANAGED_POINTER);
  const env = { SENTINEL_ENGINE_HOME: path.join(root, "managed") };
  writeFileSync(marker, "runtime-a1b2c3");
  assert.deepEqual(engineInterpreters("", [], env).map(({ pythonPath }) => pythonPath), [current, legacy]);
  writeFileSync(marker, "../untrusted");
  assert.deepEqual(engineInterpreters("", [], env).map(({ pythonPath }) => pythonPath), [legacy]);
}));

test("a managed installation is discovered from an unrelated workspace", () => fixture((root, touch) => {
  const expected = touch("user-data", "CodeSentinel", "engine", ...installPython);
  const shell = touch("bin", python);
  touch("project", ".venv", ...installPython);
  const userData = path.join(root, "user-data");
  const env = { [windows ? "LOCALAPPDATA" : "XDG_DATA_HOME"]: userData, PATH: path.dirname(shell) };
  assert.deepEqual(engineInterpreters("", [path.join(root, "project")], env), [
    { pythonPath: expected, source: "installed" }, { pythonPath: shell, source: "path" },
  ]);
}));

test("only bounded absolute PATH candidates outside the workspace are tested", () => fixture((root, touch) => {
  const unsafe = touch("project", "venv", python);
  const external = Array.from({ length: 4 }, (_, index) => touch("bin" + index, python));
  const paths = [".", path.dirname(unsafe), ...external.map((file) => path.dirname(file))];
  const choices = engineInterpreters("", [path.join(root, "project")], { PATH: paths.join(path.delimiter) });
  assert.deepEqual(choices, external.slice(0, 3).map((pythonPath) => ({ pythonPath, source: "path" })));
}));

test("startup diagnostics distinguish missing engines, dependencies, Python and protocol failures", () => {
  assert.match(engineSetupMessage(new Error("engine exited\nPython: No module named sentinel_engine")), /engine is missing/);
  assert.match(engineSetupMessage(new Error("ModuleNotFoundError: No module named 'bandit'")), /dependencies/);
  assert.match(engineSetupMessage(new Error("spawn python ENOENT")), /Python could not be found/);
  assert.match(engineSetupMessage(new Error("unsupported engine protocol version: 0")), /incompatible/);
  assert.match(engineSetupMessage(new Error("unsupported engine release")), /incompatible/);
  assert.match(engineSetupMessage(new Error("engine startup timed out waiting for initialize")), /did not answer.*Repair Engine/);
  assert.match(engineSetupMessage(new Error("Unable to write into user settings.")), /passed verification.*could not save/);
});

test("compatibility recognizes verified legacy engines and requires current engine capabilities", () => {
  const common = { name: "sentinel-engine", protocolVersion: 1, capabilities: { scanFile: true, multiScanner: true } };
  assert.equal(compatibleEngineVersion({ ...common, scanners: [{ name: "semantic", version: "3" }] }), "0.2.0");
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.3.0" }), "0.3.0");
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.4.0", capabilities: {
    ...common.capabilities, changeImpact: true, dependencyInventory: true,
  } }), "0.4.0");
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.5.0", capabilities: {
    ...common.capabilities, changeImpact: true, dependencyInventory: true, perFindingHistory: true,
  } }), "0.5.0");
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.6.0", capabilities: {
    ...common.capabilities, changeImpact: true, dependencyInventory: true, perFindingHistory: true,
  } }), "0.6.0");
  const current = { ...common, engineVersion: "0.7.0", capabilities: { ...common.capabilities,
    changeImpact: true, dependencyInventory: true, perFindingHistory: true, historyEvidence: true } };
  assert.equal(compatibleEngineVersion(current), "0.7.0");
  assert.equal(compatibleEngineVersion({ ...current, capabilities: { ...current.capabilities, historyEvidence: false } }), null);
  assert.equal(engineCapabilityStatus(current).upgrade, true);
  assert.equal(engineCapabilityStatus({ ...current, engineVersion: "0.7.1" }).upgrade, true);
  const next = { ...current, engineVersion: "0.8.0" };
  assert.equal(compatibleEngineVersion(next), null);
  assert.equal(engineCapabilityStatus({ ...next, capabilities: { ...next.capabilities, patchSyntaxValidation: true } }).upgrade, false);
  const older = engineCapabilityStatus({ ...common, engineVersion: "0.3.0" });
  assert.equal(older.upgrade, true);
  assert.match(older.message, /engine 0\.3\.0.*change impact.*dependency inventory.*History.*Update Engine/);
  assert.match(engineCapabilityStatus({ ...common, scanners: [{ name: "semantic", version: "3" }] }).message,
    /inferred from legacy capabilities/);
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.2.1" }), "0.2.1");
  assert.equal(compatibleEngineVersion({ ...common, scanners: [{ name: "semantic", version: "2" }] }), null);
  for (const engineVersion of [null, 3, "0.1.0", "0.4.0", "0.5.0", "0.6.0", "1.0.0", "not a release", "0.3.0-extra"]) {
    assert.equal(compatibleEngineVersion({ ...common, engineVersion }), null);
  }
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.3.0", protocolVersion: 2 }), null);
  assert.equal(compatibleEngineVersion({ ...common, engineVersion: "0.3.0", capabilities: null }), null);
});

test("an explicit legacy workspace executable cannot displace a working managed runtime", () => fixture((root, touch) => {
  const embedded = touch("workspace", ".venv", ...installPython);
  const installed = touch("managed", ...installPython);
  const env = { SENTINEL_ENGINE_HOME: path.join(root, "managed") };
  assert.deepEqual(engineInterpreters(embedded, [path.join(root, "workspace")], env),
    [{ pythonPath: installed, source: "installed" }]);
}));
