/** Resolve installed engines without automatically executing a project virtual environment. */
import * as fs from "fs";
import * as path from "path";

export interface InterpreterChoice {
  pythonPath: string;
  source: "setting" | "installed" | "path";
}

export function outsideWorkspace(candidate: string, roots: readonly string[]): boolean {
  // Check both the executable and its lexical location. Virtual environments
  // can link to an interpreter outside a checkout and still load local packages.
  const resolved = fs.realpathSync(candidate);
  return roots.every((root) => {
    const realRoot = fs.realpathSync(root);
    return [path.relative(root, candidate), path.relative(realRoot, resolved)].every((relative) =>
      relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative));
  });
}

export function managedEngineHome(env: Record<string, string | undefined> = process.env,
  windows = process.platform === "win32"): string | undefined {
  const userData = windows ? env.LOCALAPPDATA : env.XDG_DATA_HOME ||
    (env.HOME && path.join(env.HOME, ".local", "share"));
  const root = env.SENTINEL_ENGINE_HOME || (userData && path.join(userData, "CodeSentinel", "engine"));
  return root && path.isAbsolute(root) && !(windows && root.startsWith("\\")) ? path.normalize(root) : undefined;
}

export const MANAGED_POINTER = "active-runtime.txt";
export const MANAGED_SLOT = /^runtime-[A-Za-z0-9]{6}$/;

export function engineInterpreters(
  configured: string, roots: readonly string[], env: Record<string, string | undefined> = process.env,
  platform = process.platform,
): InterpreterChoice[] {
  const setting = configured.trim();
  const windows = platform === "win32";
  const install = managedEngineHome(env, windows);
  const names = windows ? ["python.exe"] : ["python3.14", "python3"];
  const choices: InterpreterChoice[] = [];
  const known = new Set<string>();
  const add = (candidate: string, source: InterpreterChoice["source"]) => {
    if (!path.isAbsolute(candidate) || (windows && candidate.startsWith("\\"))) return;
    try {
      const key = windows ? candidate.toLowerCase() : candidate;
      if (known.has(key) || !fs.statSync(candidate).isFile() || !outsideWorkspace(candidate, roots)) return;
      known.add(key);
      choices.push({ pythonPath: candidate, source });
    } catch {
      // A missing or unresolvable path cannot be executed automatically.
    }
  };
  if (setting && path.isAbsolute(setting) && !(windows && setting.startsWith("\\"))) {
    const candidate = path.normalize(setting);
    const key = windows ? candidate.toLowerCase() : candidate;
    // Preserve the explicit preference but never launch a project-local interpreter.
    try {
      if (!roots.length || outsideWorkspace(candidate, roots)) {
        known.add(key);
        choices.push({ pythonPath: candidate, source: "setting" });
      }
    } catch { /* An obsolete preference must not prevent managed discovery. */ }
  }
  if (install) {
    try {
      const marker = path.join(install, MANAGED_POINTER);
      const info = fs.lstatSync(marker);
      if (info.isFile() && info.nlink === 1 && info.size <= 32 &&
          !path.relative(marker, fs.realpathSync.native(marker))) {
        const slot = fs.readFileSync(marker, "utf8").trim();
        const location = path.join(install, slot);
        if (MANAGED_SLOT.test(slot) && fs.realpathSync(location) === path.join(fs.realpathSync(install), slot)) {
          add(path.join(location, "Scripts", "python.exe"), "installed");
        }
      }
    } catch {
      // An absent or invalid pointer leaves the previous single-directory layout usable.
    }
    add(path.join(install, windows ? "Scripts" : "bin", windows ? "python.exe" : "python"), "installed");
  }
  let pathChoices = 0;
  for (const raw of (env.PATH ?? env.Path ?? "").split(path.delimiter).slice(0, 80)) {
    const directory = raw.replace(/^"(.*)"$/, "$1");
    if (!path.isAbsolute(directory) || (windows && /[/\\]WindowsApps(?:[/\\]|$)/i.test(directory))) continue;
    for (const name of names) {
      if (pathChoices === 3) return choices;
      const before = choices.length;
      add(path.join(directory, name), "path");
      pathChoices += choices.length - before;
    }
  }
  return choices;
}

export function engineSetupMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : "";
  if (/startup timed out waiting for (?:initialize|ping)/i.test(detail)) {
    return "Python started, but the engine did not answer its startup check in time. Recheck the engine or select Repair Engine.";
  }
  if (/invalid protocol framing|unexpected payload/i.test(detail)) {
    return "The selected process returned an unexpected engine response. Select Repair Engine or recheck the interpreter.";
  }
  if (/Unable to write into user settings/i.test(detail)) {
    return "The interpreter passed verification, but VS Code could not save your user settings. Use Install / Repair Engine for automatic setup, or correct your user settings to keep a custom interpreter.";
  }
  if (/No module named ['"]?sentinel_engine(?:['"\s]|$)/i.test(detail)) {
    return "Python is available, but the Code Sentinel engine is missing. Select Install Engine to set it up.";
  }
  if (/ENOENT|could not run|does not exist/i.test(detail)) {
    return "Python could not be found. Select Install Engine to check for 64-bit Python 3.14 and set up the engine.";
  }
  if (/ImportError|ModuleNotFoundError|No module named|DLL load failed|SyntaxError|ABI/i.test(detail)) {
    return "The engine or one of its dependencies could not load. Select Repair Engine to create a clean managed environment.";
  }
  if (/unsupported engine (?:protocol|release)|does not advertise/i.test(detail)) {
    return "This engine is incompatible with the extension. Select Update Engine to install the matching companion.";
  }
  return "The engine did not finish starting. Check Code Sentinel Output, then recheck the engine or choose another interpreter.";
}
