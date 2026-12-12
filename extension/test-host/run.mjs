#!/usr/bin/env node
"use strict";

/**
 * Launch a real VS Code Extension Development Host and run `runner.js` in it.
 *
 * Why this launcher instead of a new dependency: the host already exposes the
 * `--extensionDevelopmentPath` / `--extensionTestsPath` pair, which is the same
 * mechanism the `@vscode/test-electron` wrapper uses.  Driving the installed
 * binary directly means no download, no added dependency and no pinned VS Code
 * copy -- the extension is verified against the VS Code that is actually
 * installed (see `engines.vscode` in `package.json`).
 *
 * A fresh `--user-data-dir` and `--extensions-dir` are used so the test run is
 * isolated from the developer's profile and no other extension loads.
 *
 * Usage:
 *   node test-host/run.mjs [--keep-temp] [--timeout <seconds>]
 *   SENTINEL_VSCODE=/path/to/Code.exe node test-host/run.mjs
 *
 * Exit code 0 only when the in-host tests pass *and* no engine process
 * survives the host's shutdown (deactivation evidence).
 */

import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import scope from "./processScope.cjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const extensionDir = path.resolve(here, "..");
const repoRoot = path.resolve(extensionDir, "..");
const runnerPath = path.join(here, "runner.js");

const args = process.argv.slice(2);
const keepTemp = args.includes("--keep-temp");
const timeoutIndex = args.indexOf("--timeout");
const timeoutSeconds = timeoutIndex >= 0 ? Number(args[timeoutIndex + 1]) : 240;

function findCode() {
  if (process.env.SENTINEL_VSCODE) {
    return process.env.SENTINEL_VSCODE;
  }
  if (process.platform === "win32") {
    const candidates = [
      process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, "Programs", "Microsoft VS Code", "Code.exe"),
      process.env.ProgramFiles && path.join(process.env.ProgramFiles, "Microsoft VS Code", "Code.exe"),
    ].filter(Boolean);
    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        return candidate;
      }
    }
  }
  return "code";
}

/**
 * Engine processes (`pid|name|commandLine`), name-restricted: a
 * command-line-only filter matches the PowerShell process running the query,
 * whose own command line contains the search text.
 */
function engineProcesses() {
  if (process.platform === "win32") {
    const script =
      "Get-CimInstance Win32_Process | Where-Object { " +
      "$_.CommandLine -ne $null -and ( " +
      "(( $_.Name -eq 'python.exe' -or $_.Name -eq 'bandit.exe') -and " +
      "($_.CommandLine -like '*sentinel_engine*' -or $_.CommandLine -like '*-m bandit*' -or $_.CommandLine -like '*-m pip_audit*')) -or " +
      "($_.Name -eq 'opengrep.exe' -and $_.CommandLine -like '*opengrep_rules.yml*') -or " +
      "($_.Name -eq 'gitleaks.exe' -and $_.CommandLine -like '*gitleaks.toml*')) } | " +
      "ForEach-Object { $_.ProcessId.ToString() + '|' + $_.Name + '|' + $_.CommandLine }";
    return runQuery("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script]);
  }
  return runQuery("pgrep", ["-af", "sentinel_engine|opengrep.*opengrep_rules.yml|gitleaks.*gitleaks.toml|-m pip_audit"]);
}

function runQuery(command, commandArgs) {
  return new Promise((resolve, reject) => {
    execFile(command, commandArgs, { timeout: 4500, maxBuffer: 512 * 1024, windowsHide: true }, (error, out) => {
      if (error && !(command === "pgrep" && error.code === 1)) {
        reject(new Error("Could not verify the test process inventory: " + error.message));
        return;
      }
      resolve(
        out
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => line !== "")
      );
    });
  });
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function main() {
  if (!existsSync(runnerPath)) {
    throw new Error("runner.js is missing next to this launcher");
  }
  if (!existsSync(path.join(extensionDir, "dist", "extension.js"))) {
    throw new Error("dist/extension.js is missing: run `npm run build` in extension/ first");
  }

  const code = findCode();
  const tempRoot = mkdtempSync(path.join(os.tmpdir(), "sentinel-host-"));
  const userDataDir = path.join(tempRoot, "user-data");
  const extensionsDir = path.join(tempRoot, "extensions");
  const resultsFile = path.join(tempRoot, "results.json");

  const before = (await engineProcesses()).filter((line) => scope.inWorkspace(line, repoRoot));

  const launchArgs = [
    repoRoot,
    "--extensionDevelopmentPath=" + extensionDir,
    "--extensionTestsPath=" + runnerPath,
    "--user-data-dir=" + userDataDir,
    "--extensions-dir=" + extensionsDir,
    "--disable-gpu",
    "--disable-workspace-trust",
    "--skip-welcome",
    "--skip-release-notes",
    "--disable-telemetry",
    "--new-window",
  ];

  console.log("[host] code: " + code);
  console.log("[host] workspace: " + repoRoot);
  console.log("[host] temp profile: " + tempRoot);
  console.log("[host] engine processes before launch: " + (before.length === 0 ? "none" : before.join(" ; ")));

  const baselinePids = before
    .map((line) => Number(line.split("|")[0]))
    .filter((value) => Number.isInteger(value) && value > 0)
    .join(",");

  const child = spawn(code, launchArgs, {
    cwd: repoRoot,
    env: {
      ...process.env,
      SENTINEL_HOST_RESULTS: resultsFile,
      SENTINEL_HOST_BASELINE: baselinePids,
    },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: false,
  });

  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
    process.stdout.write(chunk);
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
    process.stderr.write(chunk);
  });

  const timedOut = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(true), timeoutSeconds * 1000);
    child.on("exit", () => {
      clearTimeout(timer);
      resolve(false);
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      console.error("[host] could not start VS Code: " + error.message);
      resolve(false);
    });
  });

  let exitCode = child.exitCode;
  if (timedOut) {
    console.error("[host] timed out after " + timeoutSeconds + " s; terminating the host");
    if (process.platform === "win32" && process.env.SystemRoot && child.pid && child.exitCode === null) {
      // A hard stop of the Code main process alone leaves Extension Host
      // children and their scanner workers behind on Windows.
      await new Promise((resolve) => {
        const taskkill = path.join(process.env.SystemRoot, "System32", "taskkill.exe");
        execFile(taskkill, ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 5_000 }, (error) => {
          if (error && child.exitCode === null) child.kill();
          resolve();
        });
      });
    } else if (child.exitCode === null) {
      child.kill();
    }
    exitCode = 124;
  }

  let payload = null;
  if (existsSync(resultsFile)) {
    payload = JSON.parse(readFileSync(resultsFile, "utf8"));
  }

  // Deactivation evidence: the host calls `deactivate()` on shutdown, which must
  // stop the engine.  Give the OS a moment to reap the process tree.
  // Only processes this run started count as a leak.  A pre-existing engine
  // (for example the user's own VS Code window) is reported, not blamed.
  const baseline = new Set(
    baselinePids
      .split(",")
      .map((value) => Number(value))
      .filter((value) => Number.isInteger(value) && value > 0)
  );
  let leftover = [];
  for (let attempt = 0; attempt < 40; attempt += 1) {
    leftover = (await engineProcesses()).filter(
      (line) => scope.inWorkspace(line, repoRoot) && !baseline.has(Number(line.split("|")[0]))
    );
    if (leftover.length === 0) {
      break;
    }
    await delay(250);
  }

  console.log("\n[host] host exit code: " + String(exitCode));
  console.log("[host] engine processes after host exit: " + (leftover.length === 0 ? "none" : leftover.join(" ; ")));

  if (payload === null) {
    console.error(timedOut ? "[host] timeout before a final results file was written" :
      "[host] the host exited before writing a final results file");
    if (stderr.trim() !== "") {
      console.error("[host] stderr tail:\n" + stderr.split("\n").slice(-20).join("\n"));
    }
    if (!keepTemp) {
      rmSync(tempRoot, { recursive: true, force: true });
    }
    process.exit(1);
  }

  console.log("[host] vscode version: " + payload.vscodeVersion);
  console.log("[host] interception: " + JSON.stringify(payload.interception));
  for (const entry of payload.results) {
    console.log("  " + entry.status.toUpperCase() + " :: " + entry.name);
    if (entry.detail !== "") {
      console.log("      " + entry.detail.replace(/\n/g, "\n      "));
    }
  }

  const failed = payload.results.filter((entry) => entry.status === "fail").length;
  const skipped = payload.results.filter((entry) => entry.status === "skipped").length;
  const passed = payload.results.filter((entry) => entry.status === "pass").length;

  if (keepTemp) {
    console.log("[host] kept temp profile: " + tempRoot);
  } else {
    rmSync(tempRoot, { recursive: true, force: true });
  }

  console.log(
    "\n[host] results: " + passed + " passed, " + failed + " failed, " + skipped + " skipped"
  );
  if (leftover.length > 0) {
    console.log("[host] FAIL: engine process(es) still running after host shutdown: " + leftover.join(" ; "));
  }
  const ok = exitCode === 0 && failed === 0 && leftover.length === 0;
  console.log("[host] verdict: " + (ok ? "PASS" : "FAIL"));
  process.exit(ok ? 0 : 1);
}

main().catch((error) => {
  console.error("[host] launcher error: " + ((error && error.stack) || error));
  process.exit(1);
});
