"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const vscode = require("vscode");

exports.run = async () => {
  const installed = vscode.extensions.getExtension("code-sentinel-fyp.code-sentinel");
  assert.ok(installed?.extensionPath.toLowerCase().startsWith(process.env.SENTINEL_SMOKE_EXTENSIONS));
  const api = createRequire(path.join(installed.extensionPath, "dist/extension.js"))("vscode");
  const warnings = [];
  const output = [];
  let approval = false;
  let cancelNext = false;
  let prompts = 0;
  api.window.showWarningMessage = async (message, options, ...items) => {
    warnings.push(String(message));
    const answer = items.find((item) => item === "Install missing components" || item === "Repair component");
    if (!answer) return undefined;
    assert.ok(options.modal && /PyPI.*GitHub/i.test(options.detail));
    prompts++;
    return approval ? answer : undefined;
  };
  const progress = api.window.withProgress;
  api.window.withProgress = (options, task) => {
    if (!cancelNext) return progress(options, task);
    cancelNext = false;
    const cancellation = new vscode.CancellationTokenSource();
    cancellation.cancel();
    return Promise.resolve(task({ report() {} }, cancellation.token)).finally(() => cancellation.dispose());
  };
  const create = api.window.createOutputChannel;
  api.window.createOutputChannel = (name, ...args) => {
    const channel = create(name, ...args);
    if (name !== "CODE SENTINEL") return channel;
    return new Proxy(channel, {
      get(target, key) {
        if (key === "appendLine") return (line) => { output.push(line); target.appendLine(line); };
        const value = target[key];
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  };
  await installed.activate();
  const command = (id, ...args) => vscode.commands.executeCommand("codeSentinel." + id, ...args);
  const home = process.env.SENTINEL_ENGINE_HOME;
  const wheelhouse = process.env.SENTINEL_ENGINE_WHEELHOUSE;
  const engineMarker = path.join(home, "active-runtime.txt");
  const pointer = (file) => fs.readFileSync(file, "utf8").trim();
  const toolMarker = (name) => path.join(home, "tools", name, "active.txt");
  const toolExe = (name) => path.join(path.dirname(toolMarker(name)), pointer(toolMarker(name)), name + ".exe");
  const mode = process.env.SENTINEL_SMOKE_MODE;
  const checkAudit = () => {
    const executable = path.join(home, pointer(engineMarker), "Scripts", "python.exe");
    assert.equal(execFileSync(executable, ["-I", "-m", "pip_audit", "--version"], { encoding: "utf8", timeout: 10_000 }).trim(), "pip-audit 2.10.1");
    assert.match(execFileSync(executable, ["-I", "-m", "pip", "check"], { encoding: "utf8", timeout: 10_000 }), /No broken requirements/);
    return executable;
  };
  assert.equal(process.env.SENTINEL_OPENGREP, undefined);
  assert.equal(process.env.SENTINEL_GITLEAKS, undefined);
  if (mode === "install") {
    assert.equal(await command("setupEngine"), false);
    assert.equal(prompts, 1);
    assert.equal(fs.existsSync(home), false);
    approval = true;
    cancelNext = true;
    assert.deepEqual(await Promise.all([command("setupEngine"), command("setupEngine")]), [false, false]);
    assert.equal(prompts, 2, "concurrent setup attempts must share the in-flight guard");
    assert.equal(fs.existsSync(home), false, "cancelled setup must not create a managed environment");
    assert.equal(await command("setupEngine"), false, warnings.join("\n"));
    const core = pointer(engineMarker);
    assert.ok(warnings.some((message) => /Setup is partial/.test(message)));
    checkAudit();
    assert.ok(!fs.existsSync(toolMarker("opengrep")) && !fs.existsSync(toolMarker("gitleaks")));

    const archives = process.env.SENTINEL_SMOKE_ARCHIVES;
    for (const name of ["opengrep_windows_x86.zip", "gitleaks_8.30.1_windows_x64.zip"]) {
      fs.copyFileSync(path.join(archives, name), path.join(wheelhouse, name));
    }
    assert.equal(await command("setupEngine"), true, warnings.join("\n"));
    assert.equal(pointer(engineMarker), core, "native setup must reuse the working Python runtime");
    const opengrep = pointer(toolMarker("opengrep"));
    const gitleaks = pointer(toolMarker("gitleaks"));

    const gitleaksArchive = path.join(wheelhouse, "gitleaks_8.30.1_windows_x64.zip");
    fs.writeFileSync(gitleaksArchive, "test corrupt archive");
    assert.equal(await command("repairComponent", "gitleaks"), false);
    assert.equal(pointer(toolMarker("gitleaks")), gitleaks);
    fs.copyFileSync(path.join(archives, path.basename(gitleaksArchive)), gitleaksArchive);
    assert.equal(await command("repairComponent", "gitleaks"), true, warnings.join("\n"));
    assert.notEqual(pointer(toolMarker("gitleaks")), gitleaks);
    assert.equal(pointer(toolMarker("opengrep")), opengrep);
    assert.equal(pointer(engineMarker), core);

    // Simulate an earlier managed runtime that does not contain the optional
    // audit extra. This mutates only the runtime made inside this test profile.
    const oldRuntime = checkAudit();
    execFileSync(oldRuntime, ["-I", "-m", "pip", "uninstall", "--yes", "pip-audit"], { timeout: 10_000 });
    await command("runDiagnostics");
    assert.equal(await command("setupEngine"), true, warnings.join("\n"));
    const upgraded = pointer(engineMarker);
    assert.notEqual(upgraded, core);
    checkAudit();
    assert.equal(await command("repairComponent", "pip-audit"), true, warnings.join("\n"));
    const repaired = pointer(engineMarker);
    assert.notEqual(repaired, upgraded);
    assert.equal(pointer(toolMarker("opengrep")), opengrep);

    const auditWheel = fs.readdirSync(wheelhouse).find((name) => name.startsWith("pip_audit-2.10.1-"));
    assert.ok(auditWheel);
    const requiredWheel = path.join(wheelhouse, auditWheel);
    fs.renameSync(requiredWheel, requiredWheel + ".offline");
    try {
      assert.equal(await command("repairComponent", "pip-audit"), false);
      assert.equal(pointer(engineMarker), repaired);
      checkAudit();
    } finally {
      fs.renameSync(requiredWheel + ".offline", requiredWheel);
    }
  } else {
    const first = JSON.parse(fs.readFileSync(process.env.SENTINEL_SMOKE_FIRST, "utf8"));
    assert.equal(pointer(engineMarker), first.engineSlot);
    assert.equal(pointer(toolMarker("opengrep")), first.opengrepSlot);
    assert.equal(pointer(toolMarker("gitleaks")), first.gitleaksSlot);
    await command("runDiagnostics");
  }

  const runtime = checkAudit();
  for (const [name, args, expected] of [
    ["opengrep", ["--version"], "2.1.0"], ["gitleaks", ["version"], "8.30.1"],
  ]) {
    assert.equal(execFileSync(toolExe(name), args, { encoding: "utf8", timeout: 10_000 }).trim(), expected);
  }

  const [{ uri: folder }] = vscode.workspace.workspaceFolders;
  const observations = {};
  for (const file of ["config.py", "demo.env", "requirements.txt"]) {
    const uri = vscode.Uri.joinPath(folder, file);
    await vscode.window.showTextDocument(uri);
    await command("scanActiveFile");
    observations[file] = vscode.languages.getDiagnostics(uri).filter(({ source }) => source === "code-sentinel")
      .map(({ code }) => code);
  }
  assert.ok(observations["config.py"].includes("B506"), output.join("\n"));
  assert.ok(observations["config.py"].includes("OG-python-yaml-unsafe-load"), output.join("\n"));
  assert.ok(observations["demo.env"].some((rule) => String(rule).startsWith("GL-")), output.join("\n"));
  assert.ok(!observations["requirements.txt"].some((rule) => String(rule).startsWith("PA-")));
  assert.equal(vscode.workspace.getConfiguration("codeSentinel").get("dependencyAudit"), false);
  assert.ok(output.some((line) => line.toLowerCase().includes(runtime.toLowerCase()) && line.includes("(installed)")), output.join("\n"));
  if (mode === "restart") assert.equal(prompts, 0);
  fs.writeFileSync(process.env.SENTINEL_SMOKE_RESULT, JSON.stringify({
    mode, vscode: vscode.version, prompts, engineSlot: pointer(engineMarker),
    opengrepSlot: pointer(toolMarker("opengrep")), gitleaksSlot: pointer(toolMarker("gitleaks")),
    observations, pipAudit: "2.10.1", advisoryLookup: false,
  }, null, 2));
};
