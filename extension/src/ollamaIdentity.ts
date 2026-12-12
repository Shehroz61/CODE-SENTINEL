import { execFile } from "child_process";
import { lstatSync } from "fs";
import * as path from "path";

function windowsSystem32(): string | undefined {
  const root = process.env.SystemRoot;
  return process.platform === "win32" && root && path.isAbsolute(root) && !root.startsWith("\\")
    ? path.join(root, "System32") : undefined;
}

export function verifyOllamaBinary(file: string): Promise<boolean> {
  const system = windowsSystem32();
  if (!system) return Promise.resolve(false);
  const stamp = () => {
    const stat = lstatSync(file);
    return stat.isFile() && stat.nlink === 1 ? [stat.dev, stat.ino, stat.size, stat.mtimeMs].join(":") : "";
  };
  const before = stamp();
  if (!before) return Promise.resolve(false);
  const powerShellHome = path.join(system, "WindowsPowerShell", "v1.0");
  const powerShell = path.join(powerShellHome, "powershell.exe");
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== "PSMODULEPATH"));
  const script = "$ErrorActionPreference='Stop'; $s=Get-AuthenticodeSignature -LiteralPath $env:SENTINEL_OLLAMA_VERIFY_FILE; " +
    "if ($s.Status -eq 'Valid' -and $s.SignerCertificate.GetNameInfo('SimpleName',$false) -ceq 'Ollama Inc.') { 'verified' }";
  return new Promise((done) => {
    execFile(powerShell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
      cwd: system, env: { ...env, PSModulePath: path.join(powerShellHome, "Modules"), SENTINEL_OLLAMA_VERIFY_FILE: file },
      timeout: 6_000, maxBuffer: 1024,
      windowsHide: true,
    }, (error, output) => {
      try { done(!error && output.trim() === "verified" && stamp() === before); }
      catch { done(false); }
    });
  });
}

function tcpOwner(output: string, serverPort: number, clientPort?: number, allowWildcard = false): number | undefined {
  const server = "127.0.0.1:" + serverPort;
  const client = clientPort === undefined ? "0.0.0.0:0" : "127.0.0.1:" + clientPort;
  const owners = output.split(/\r?\n/).flatMap((line) => {
    const [protocol, local, remote, , owner, extra] = line.trim().split(/\s+/);
    const matches = local === server || allowWildcard && clientPort === undefined && local === "0.0.0.0:" + serverPort;
    return protocol === "TCP" && matches && remote === client && extra === undefined &&
      /^[1-9]\d*$/.test(owner ?? "") ? [Number(owner)] : [];
  });
  return owners.length === 1 ? owners[0] : undefined;
}

export function windowsLoopbackOwner(serverPort: number, clientPort?: number, allowWildcard = false): Promise<number | undefined> {
  const system = windowsSystem32();
  if (!system) return Promise.resolve(undefined);
  return new Promise((done) => {
    execFile(path.join(system, "netstat.exe"), ["-ano", "-p", "tcp"], {
      cwd: system, timeout: 2_000, maxBuffer: 512 * 1024, windowsHide: true,
    }, (error, output) => done(error ? undefined : tcpOwner(output, serverPort, clientPort, allowWildcard)));
  });
}

export function windowsProcessStartTime(pid: number): Promise<string | undefined> {
  const system = windowsSystem32();
  if (!system || !Number.isSafeInteger(pid) || pid < 1) return Promise.resolve(undefined);
  const powerShellHome = path.join(system, "WindowsPowerShell", "v1.0");
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== "PSMODULEPATH"));
  const script = "(Microsoft.PowerShell.Management\\Get-Process -Id " + pid +
    " -ErrorAction Stop).StartTime.ToUniversalTime().Ticks";
  return new Promise((done) => {
    execFile(path.join(powerShellHome, "powershell.exe"), ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
      cwd: system, env: { ...env, PSModulePath: path.join(powerShellHome, "Modules") },
      timeout: 2_000, maxBuffer: 1024, windowsHide: true,
    }, (error, output) => {
      const ticks = output.trim();
      done(!error && /^[1-9]\d{14,18}$/.test(ticks) ? ticks : undefined);
    });
  });
}

export async function verifyOllamaPort(serverPort: number, clientPort: number | undefined, pid: number): Promise<boolean> {
  return await windowsLoopbackOwner(serverPort, clientPort) === pid;
}
