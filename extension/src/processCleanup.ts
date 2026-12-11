import { execFile, type ChildProcess } from "child_process";
import * as path from "path";

/** Target only the still-running process started by this extension. */
export async function terminateProcess(child: ChildProcess): Promise<void> {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  const windows = process.env.SystemRoot;
  if (process.platform === "win32" && windows && path.isAbsolute(windows) && !windows.startsWith("\\")) {
    await new Promise<void>((resolve) => {
      execFile(path.join(windows, "System32", "taskkill.exe"), ["/PID", String(child.pid), "/T", "/F"],
        { windowsHide: true, timeout: 5_000 }, (error) => {
          if (error && child.exitCode === null && child.signalCode === null) child.kill();
          resolve();
        });
    });
  } else {
    child.kill();
  }
}
