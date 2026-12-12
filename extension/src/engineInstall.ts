import { execFile, spawn } from "child_process";
import { randomUUID } from "crypto";
import * as fs from "fs";
import * as path from "path";
import { ENGINE_RELEASE } from "./engineClient";
import { managedEngineHome, MANAGED_POINTER, outsideWorkspace } from "./interpreter";
import { terminateProcess } from "./processCleanup";
import type { NativeToolName, SetupComponent } from "./types";

export class EngineInstallError extends Error {
  constructor(message: string, readonly needsPython = false) { super(message); }
}

function available(candidate: string, roots: readonly string[], directory = false): boolean {
  try {
    return path.isAbsolute(candidate) && !candidate.startsWith("\\") &&
      (directory ? fs.statSync(candidate).isDirectory() : fs.statSync(candidate).isFile()) &&
      outsideWorkspace(candidate, roots);
  } catch {
    return false;
  }
}

async function findPython(roots: readonly string[], signal: AbortSignal) {
  const windows = process.env.SystemRoot ?? "";
  const local = process.env.LOCALAPPDATA ?? "";
  const dirs = (process.env.PATH ?? process.env.Path ?? "").split(path.delimiter)
    .slice(0, 80).map((dir) => dir.replace(/^"(.*)"$/, "$1"))
    .filter((dir) => path.isAbsolute(dir) && !/[/\\]WindowsApps(?:[/\\]|$)/i.test(dir));
  const files = [path.join(local, "Programs", "Python", "Python314", "python.exe"),
    path.join(windows, "py.exe"), path.join(local, "Programs", "Python", "Launcher", "py.exe"),
    ...dirs.flatMap((dir) => [path.join(dir, "python.exe"), path.join(dir, "py.exe")])];
  const known = new Set<string>();
  const candidates = files.filter((file) => {
    const key = file.toLowerCase();
    if (known.has(key) || !available(file, roots)) return false;
    known.add(key);
    return true;
  }).slice(0, 8);
  for (const file of candidates) {
    signal.throwIfAborted();
    const launcher = path.basename(file).toLowerCase() === "py.exe";
    const args = [...(launcher ? ["-3.14"] : []), "-I", "-c",
      "import sys,struct; print(sys.implementation.name, *sys.version_info[:2], struct.calcsize('P'))"];
    const valid = await new Promise<boolean>((resolve) => {
      execFile(file, args, { cwd: path.dirname(process.execPath), timeout: 5_000, windowsHide: true, maxBuffer: 1024 },
        (error, stdout) => resolve(!error && stdout.trim() === "cpython 3 14 8"));
    });
    if (valid) return { file, launcher };
  }
  throw new EngineInstallError("Install 64-bit CPython 3.14, then select Install Engine again.", true);
}

async function runSetupProcess(executable: string, args: string[], signal: AbortSignal,
    options: { timeout: number; roots?: readonly string[]; capture?: boolean }) {
  signal.throwIfAborted();
  const child = spawn(executable, args, { cwd: path.dirname(process.execPath), windowsHide: true,
    stdio: options.capture ? ["ignore", "pipe", "ignore"] : "ignore",
    env: { ...process.env, SENTINEL_SCAN_ROOTS: JSON.stringify(options.roots ?? []) } });
  let response = "";
  let cancellation: Promise<void> | undefined;
  const stop = () => { cancellation ??= terminateProcess(child); };
  signal.addEventListener("abort", stop, { once: true });
  const timer = setTimeout(stop, options.timeout);
  child.stdout?.setEncoding("utf8");
  child.stdout?.on("data", (chunk) => {
    if (response.length + chunk.length > 4096) stop();
    else response += chunk;
  });
  if (signal.aborted) stop();
  try {
    const code = await new Promise<number | null>((resolve, reject) => {
      child.on("close", resolve);
      child.on("error", reject);
    });
    await cancellation;
    signal.throwIfAborted();
    if (cancellation) throw new EngineInstallError("Setup exceeded its time or response limit. Check connectivity and retry.");
    return { code, response };
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", stop);
  }
}

export async function nativeToolSetup(extension: string, roots: readonly string[], signal: AbortSignal,
    name: NativeToolName, operation: "status" | "install" | "repair", runtime?: string): Promise<SetupComponent> {
  const bundle = path.join(extension, "engine-setup");
  const script = path.join(bundle, "scanner-setup.py");
  if (!available(script, roots) || !available(path.join(bundle, "native_tools.py"), roots)) {
    throw new EngineInstallError("Scanner setup files are unavailable. Install the matching Code Sentinel VSIX.");
  }
  if (operation !== "status" && (process.platform !== "win32" || process.arch !== "x64")) {
    throw new EngineInstallError("Managed scanner setup supports 64-bit Windows on x64.");
  }
  const python = runtime && available(runtime, roots) ? { file: runtime, launcher: false } : await findPython(roots, signal);
  const wheelhouse = operation !== "status" ? process.env.SENTINEL_ENGINE_WHEELHOUSE : undefined;
  if (wheelhouse && !available(wheelhouse, roots, true)) {
    throw new EngineInstallError("The approved offline wheelhouse must be a directory outside the workspace.");
  }
  const result = await runSetupProcess(python.file,
    [...(python.launcher ? ["-3.14"] : []), "-I", script, operation, name, ...(wheelhouse ? ["--wheelhouse", wheelhouse] : [])],
    signal, { timeout: operation === "status" ? 15_000 : 165_000, roots, capture: true });
  try {
    const value = JSON.parse(result.response) as SetupComponent;
    if (result.code === 0 && value?.name === name && ["ready", "missing", "failed", "unavailable"].includes(value.state) &&
        (value.version === null || typeof value.version === "string" && /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(value.version)) &&
        (value.source === null || ["explicit", "managed", "system"].includes(value.source ?? "")) &&
        (value.detail === null || typeof value.detail === "string" && value.detail.length <= 240 && !/[\u0000-\u001f\u007f]/.test(value.detail))) {
      return { name, state: value.state, version: value.version, source: value.source, detail: value.detail };
    }
  } catch { /* Only display the fixed diagnostic below for an invalid response. */ }
  throw new EngineInstallError("Scanner setup did not return a valid result. Recheck the engine and retry.");
}

function regularManagedPath(candidate: string): boolean {
  try {
    return !fs.lstatSync(candidate).isSymbolicLink() && !path.relative(candidate, fs.realpathSync.native(candidate));
  } catch {
    return false;
  }
}

export async function installManagedEngine(extension: string, roots: readonly string[], signal: AbortSignal,
  report: (message: string) => void, verify: (python: string, workspace: string) => Promise<void>): Promise<void> {
  const home = managedEngineHome();
  const powershell = path.join(process.env.SystemRoot ?? "", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const bundle = path.join(extension, "engine-setup");
  const installer = path.join(bundle, "install-engine.ps1");
  const wheel = path.join(bundle, "sentinel_engine-" + ENGINE_RELEASE + "-py3-none-any.whl");
  if (!available(powershell, roots) || !available(installer, roots) || !available(wheel, roots)) {
    throw new EngineInstallError("The VSIX engine setup files are unavailable. Reinstall the matching Code Sentinel VSIX.");
  }
  if (!home) throw new EngineInstallError("A local per-user engine directory could not be found.");
  let parent = home;
  while (!fs.existsSync(parent) && path.dirname(parent) !== parent) parent = path.dirname(parent);
  if (!available(parent, roots, true) || !regularManagedPath(parent)) throw new EngineInstallError("The managed installation must be outside all open workspace folders.");
  report("Checking for 64-bit Python 3.14…");
  const python = await findPython(roots, signal);
  signal.throwIfAborted();
  await fs.promises.mkdir(home, { recursive: true });
  if (!available(home, roots, true) || !regularManagedPath(home)) throw new EngineInstallError("The managed installation must be a regular directory outside the workspace.");
  const wheelhouse = process.env.SENTINEL_ENGINE_WHEELHOUSE;
  if (wheelhouse && !available(wheelhouse, roots, true)) {
    throw new EngineInstallError("The configured local wheelhouse must be an existing directory outside the workspace.");
  }
  const slot = await fs.promises.mkdtemp(path.join(home, "runtime-"));
  const pending = path.join(home, ".engine-" + randomUUID());
  let active = false;
  try {
    report("Installing the engine and required dependencies in an isolated environment…");
    const setup = await runSetupProcess(powershell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
      "-File", installer, "-Python", python.file, ...(python.launcher ? ["-Launcher"] : []),
      "-Wheel", wheel, "-InstallDir", slot, ...(wheelhouse ? ["-Wheelhouse", wheelhouse] : [])], signal, { timeout: 180_000, roots });
    if (setup.code !== 0) throw new EngineInstallError(
      "Engine setup could not prepare Bandit and pip-audit. Check disk space and access to PyPI or the approved offline wheelhouse.");
    report("Verifying the installed engine and startup protocol…");
    await verify(path.join(slot, "Scripts", "python.exe"), slot);
    signal.throwIfAborted();
    await fs.promises.writeFile(pending, path.basename(slot), { encoding: "utf8", flag: "wx" });
    signal.throwIfAborted();
    const pointer = path.join(home, MANAGED_POINTER);
    if (!regularManagedPath(home) || (fs.existsSync(pointer) &&
        (!regularManagedPath(pointer) || !fs.lstatSync(pointer).isFile() || fs.lstatSync(pointer).nlink !== 1))) {
      throw new EngineInstallError("The managed engine selection path needs repair before setup can publish a runtime.");
    }
    await fs.promises.rename(pending, pointer);
    active = true;
  } finally {
    const cleanup = { recursive: true, force: true, maxRetries: 4, retryDelay: 100 } as const;
    if (!active) await fs.promises.rm(slot, cleanup).catch(() => undefined);
    // The marker is a file created exclusively by this installation.
    await fs.promises.rm(pending, { ...cleanup, recursive: false }).catch(() => undefined);
  }
}
