/** Installed M13 smoke with isolated VS Code profiles, wheelhouse and workspaces. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const [code, vsix, wheels, archives] = process.argv.slice(2).map((value) => path.resolve(value));
if (!code || !vsix || !wheels || !archives) throw Error("Pass Code.exe, VSIX, wheelhouse and native archive directory.");
const root = mkdtempSync(path.join(process.env.SENTINEL_SMOKE_ROOT ?? tmpdir(), "sentinel-m13-"));
const driver = path.join(root, "driver");
const extensions = path.join(root, "extensions");
const profile = path.join(root, "profile");
const offline = path.join(root, "wheelhouse");
for (const directory of [driver, extensions, offline, path.join(profile, "User")]) mkdirSync(directory, { recursive: true });
const here = path.dirname(fileURLToPath(import.meta.url));
writeFileSync(path.join(driver, "package.json"), JSON.stringify({
  name: "sentinel-setup-test", publisher: "local-test", version: "0.0.1", engines: { vscode: "^1.146.0" },
}));
copyFileSync(path.join(here, "managedSetupRunner.cjs"), path.join(driver, "runner.cjs"));
writeFileSync(path.join(profile, "User", "settings.json"), JSON.stringify({
  "update.mode": "none", "extensions.autoUpdate": false, "extensions.autoCheckUpdates": false,
}));
for (const name of readdirSync(wheels)) {
  if (name.endsWith(".whl") && !name.startsWith("sentinel_engine-")) copyFileSync(path.join(wheels, name), path.join(offline, name));
}
const options = ["--user-data-dir=" + profile, "--extensions-dir=" + extensions];
const codeDirectory = path.dirname(code);
const cli = [codeDirectory, ...readdirSync(codeDirectory).filter((name) => /^[a-f0-9]{8,40}$/i.test(name))
  .map((name) => path.join(codeDirectory, name))].map((directory) => path.join(directory, "resources", "app", "out", "cli.js"))
  .find(existsSync);
assert.ok(cli, "Could not locate the bundled VS Code command-line entry point");
const installed = spawnSync(code, [cli, "--install-extension", vsix, "--force", ...options], {
  env: { ...process.env, ELECTRON_RUN_AS_NODE: "1", VSCODE_DEV: "" },
  timeout: 60_000, stdio: "inherit", windowsHide: true,
});
assert.ifError(installed.error);
assert.equal(installed.status, 0, "VSIX install failed");
const env = { ...process.env, SENTINEL_ENGINE_HOME: path.join(root, "managed"), SENTINEL_ENGINE_WHEELHOUSE: offline,
  SENTINEL_SMOKE_EXTENSIONS: extensions.toLowerCase(), SENTINEL_SMOKE_ARCHIVES: archives,
  SENTINEL_SMOKE_FIRST: path.join(root, "install.json") };
delete env.SENTINEL_OPENGREP;
delete env.SENTINEL_GITLEAKS;
for (const mode of ["install", "restart"]) {
  const workspace = path.join(root, mode);
  const result = path.join(root, mode + ".json");
  mkdirSync(workspace);
  writeFileSync(path.join(workspace, "config.py"), "import yaml\n\ndef parse(data):\n    return yaml.load(data)\n");
  copyFileSync(path.join(here, "..", "..", "benchmark", "scanners", "synthetic.env"), path.join(workspace, "demo.env"));
  writeFileSync(path.join(workspace, "requirements.txt"), "requests==2.19.1\n");
  const log = path.join(root, mode + ".log");
  const output = openSync(log, "w");
  try {
    const child = spawnSync(code, [
      workspace, ...options, "--extensionDevelopmentPath=" + driver, "--extensionTestsPath=" + path.join(driver, "runner.cjs"),
      "--disable-gpu", "--disable-workspace-trust", "--skip-welcome", "--skip-release-notes", "--disable-telemetry", "--new-window",
    ], {
      env: { ...env, SENTINEL_SMOKE_MODE: mode, SENTINEL_SMOKE_RESULT: result },
      timeout: 240_000, stdio: ["ignore", output, output],
    });
    if (child.error || child.status || !existsSync(result)) console.error(readFileSync(log, "utf8").split(/\r?\n/).slice(-35).join("\n"));
    assert.ifError(child.error);
    assert.equal(child.status, 0);
    console.log(readFileSync(result, "utf8"));
  } finally {
    closeSync(output);
  }
}
console.log("Smoke evidence directory " + root);
