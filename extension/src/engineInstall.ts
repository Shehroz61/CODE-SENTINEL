import { execFile, spawn } from "child_process";
import { randomUUID } from "crypto";
import * as fs from "fs";
import * as path from "path";
import { ENGINE_RELEASE } from "./engineClient";
import { managedEngineHome, MANAGED_POINTER, outsideWorkspace } from "./interpreter";
import { terminateProcess } from "./processCleanup";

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

async function runInstaller(powershell: string, args: string[], signal: AbortSignal) {
  signal.throwIfAborted();
  const child = spawn(powershell, args, { cwd: path.dirname(process.execPath), windowsHide: true, stdio: "ignore" });
  let cancellation: Promise<void> | undefined;
  const stop = () => { cancellation ??= terminateProcess(child); };
  signal.addEventListener("abort", stop, { once: true });
  const timer = setTimeout(stop, 180_000);
  try {
    const code = await new Promise<number | null>((resolve, reject) => {
      child.on("exit", resolve);
      child.on("error", reject);
    });
    await cancellation;
    signal.throwIfAborted();
    if (cancellation) throw new EngineInstallError("Engine setup timed out. Check your package index connection, then retry.");
    if (code !== 0) throw new EngineInstallError(
      "Engine setup could not prepare the isolated dependencies. Check disk space and access to PyPI or the approved local wheelhouse, then retry.");
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", stop);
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
  if (!available(parent, roots, true)) throw new EngineInstallError("The managed installation must be outside all open workspace folders.");
  report("Checking for 64-bit Python 3.14…");
  const python = await findPython(roots, signal);
  signal.throwIfAborted();
  await fs.promises.mkdir(home, { recursive: true });
  if (!available(home, roots, true)) throw new EngineInstallError("The managed installation is not outside the workspace.");
  const wheelhouse = process.env.SENTINEL_ENGINE_WHEELHOUSE;
  if (wheelhouse && !available(wheelhouse, roots, true)) {
    throw new EngineInstallError("The configured local wheelhouse must be an existing directory outside the workspace.");
  }
  const slot = await fs.promises.mkdtemp(path.join(home, "runtime-"));
  const pending = path.join(home, ".engine-" + randomUUID());
  let active = false;
  try {
    report("Installing the engine and required dependencies in an isolated environment…");
    await runInstaller(powershell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
      "-File", installer, "-Python", python.file, ...(python.launcher ? ["-Launcher"] : []),
      "-Wheel", wheel, "-InstallDir", slot, ...(wheelhouse ? ["-Wheelhouse", wheelhouse] : [])], signal);
    report("Verifying the installed engine and startup protocol…");
    await verify(path.join(slot, "Scripts", "python.exe"), slot);
    signal.throwIfAborted();
    await fs.promises.writeFile(pending, path.basename(slot), { encoding: "utf8", flag: "wx" });
    signal.throwIfAborted();
    await fs.promises.rename(pending, path.join(home, MANAGED_POINTER));
    active = true;
  } finally {
    const cleanup = { recursive: true, force: true, maxRetries: 4, retryDelay: 100 } as const;
    if (!active) await fs.promises.rm(slot, cleanup).catch(() => undefined);
    // The marker is a file created exclusively by this installation.
    await fs.promises.rm(pending, { ...cleanup, recursive: false }).catch(() => undefined);
  }
}
