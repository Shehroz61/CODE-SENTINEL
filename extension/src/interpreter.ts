/** Resolve installed engines without automatically executing a project virtual environment. */
import * as fs from "fs";
import * as path from "path";

export interface InterpreterChoice {
  pythonPath: string;
  source: "setting" | "installed" | "path";
}

function outsideWorkspace(candidate: string, roots: readonly string[]): boolean {
  // Check both the executable and its lexical location. Virtual environments
  // can link to an interpreter outside a checkout and still load local packages.
  const resolved = fs.realpathSync(candidate);
  return roots.every((root) => {
    const realRoot = fs.realpathSync(root);
    return [path.relative(root, candidate), path.relative(realRoot, resolved)].every((relative) =>
      relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative));
  });
}

export function engineInterpreters(
  configured: string, roots: readonly string[], env: Record<string, string | undefined> = process.env,
  platform = process.platform,
): InterpreterChoice[] {
  const setting = configured.trim();
  if (setting) return path.isAbsolute(setting) ? [{ pythonPath: path.normalize(setting), source: "setting" }] : [];

  const windows = platform === "win32";
  const userData = windows ? env.LOCALAPPDATA : env.XDG_DATA_HOME ||
    (env.HOME && path.join(env.HOME, ".local", "share"));
  const install = env.SENTINEL_ENGINE_HOME || (userData && path.join(userData, "CodeSentinel", "engine"));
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
  if (install && path.isAbsolute(install)) {
    add(path.join(install, windows ? "Scripts" : "bin", windows ? "python.exe" : "python"), "installed");
  }
  for (const raw of (env.PATH ?? env.Path ?? "").split(path.delimiter).slice(0, 80)) {
    const directory = raw.replace(/^"(.*)"$/, "$1");
    if (!path.isAbsolute(directory) || (windows && /[/\\]WindowsApps(?:[/\\]|$)/i.test(directory))) continue;
    for (const name of names) {
      if (choices.length === 3) return choices;
      add(path.join(directory, name), "path");
    }
  }
  return choices;
}

export function engineSetupMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : "";
  if (/No module named ['"]?sentinel_engine(?:['"\s]|$)/i.test(detail)) {
    return "Python is available, but the Code Sentinel engine is missing. Run the release installer or choose an interpreter with the engine installed.";
  }
  if (/ENOENT|could not run|does not exist/i.test(detail)) {
    return "Python could not be found. Install Python 3.14 and the companion engine, or choose an existing interpreter.";
  }
  if (/ImportError|ModuleNotFoundError|No module named|DLL load failed|SyntaxError|ABI/i.test(detail)) {
    return "The engine or one of its dependencies could not load. Repair the isolated Python 3.14 installation with the matching release installer.";
  }
  if (/unsupported engine (?:protocol|release)|does not advertise/i.test(detail)) {
    return "This engine is incompatible with the extension. Install the engine wheel supplied with this VSIX.";
  }
  return "The engine did not finish starting. Check Code Sentinel Output, then recheck the engine or choose another interpreter.";
}
