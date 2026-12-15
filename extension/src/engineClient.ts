/**
 * Sidecar client.
 *
 * Responses are correlated by `id` (concurrency rule CM5), never by order: a
 * scan response may legitimately arrive after responses to requests that were
 * sent later, because the engine answers `ping` on its reader thread while a
 * scan runs on its single worker.
 *
 * Error codes are surfaced unchanged (`EngineError.code`), because they are part
 * of the documented contract: for example `-32015` means a scan is already in
 * flight, which the extension reports as information rather than as a failure.
 *
 * Startup.  A process that fails to spawn or dies before completing
 * `initialize` raises `EngineStartupError`, whose message names the exact
 * command and includes the engine's tail of stderr.  The usual cause is an
 * interpreter without `sentinel_engine` installed, and hiding that behind
 * "engine exited" would make the failure impossible to act on.
 *
 * Cancellation.  The protocol has no per-scan cancel method; the documented way
 * to abandon a scan is `shutdown` (deferred until the scan response) followed by
 * `exit`, which cancels the scanner child and exits 0.  `stop()` does exactly
 * that, with a bounded wait and then a kill, so a cancelled scan and a
 * deactivated extension share one cleanup path.
 */

import { spawn } from "child_process";
import type { ChildProcess } from "child_process";
import { dirname, resolve } from "path";
import { encodeFrame, FrameDecoder } from "./framing";
import type { RpcResponse } from "./types";
import { terminateProcess } from "./processCleanup";

const REQUEST_TIMEOUT_MS = 60_000;
// At most three applicable scanners run serially, with a 30-second budget
// each. Give the engine time to report each failure and preserve any findings.
const MULTI_SCAN_TIMEOUT_MS = 120_000;
// The engine bounds its own shutdown at `EXIT_JOIN_S = 2 s` and then exits 0.
// If the client's grace were also 2 s it would kill the process at the same
// instant, recording a signal (`exitCode: null`) instead of the engine's
// deterministic success.  The grace is deliberately larger; the kill fallback
// still bounds a genuinely stuck process.
const EXIT_GRACE_MS = 4_000;
const STDERR_TAIL_LINES = 20;

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export interface InitializeResult {
  name?: unknown;
  engineVersion?: unknown;
  protocolVersion?: unknown;
  capabilities?: { scanFile?: unknown; multiScanner?: unknown; changeImpact?: unknown; dependencyInventory?: unknown;
    perFindingHistory?: unknown; historyEvidence?: unknown; patchSyntaxValidation?: unknown };
  scanners?: Array<{ name?: unknown; version?: unknown }>;
}

export const ENGINE_RELEASE = "0.8.5";
const STARTUP_TIMEOUT_MS = 8_000;
/** 0.2.0 predates the package version field and advertised semantic scanner 3. */
export function compatibleEngineVersion(result: InitializeResult): string | null {
  if (result.name !== "sentinel-engine" || result.protocolVersion !== 1 ||
      result.capabilities?.scanFile !== true || result.capabilities.multiScanner !== true) return null;
  const version = result.engineVersion;
  if (version === undefined) {
    return Array.isArray(result.scanners) && result.scanners.some((scanner) => scanner?.name === "semantic" && scanner.version === "3")
      ? "0.2.0" : null;
  }
  if (typeof version !== "string" || !/^0\.[2345678]\.(?:0|[1-9]\d{0,3})$/.test(version)) return null;
  if (/^0\.[45678]\./.test(version) && (result.capabilities.changeImpact !== true || result.capabilities.dependencyInventory !== true)) return null;
  if (/^0\.[5678]\./.test(version) && result.capabilities.perFindingHistory !== true) return null;
  if (/^0\.[78]\./.test(version) && result.capabilities.historyEvidence !== true) return null;
  if (version.startsWith("0.8.") && result.capabilities.patchSyntaxValidation !== true) return null;
  return version;
}

export function supportsAiRemediation(info: InitializeResult): boolean {
  return compatibleEngineVersion(info)?.startsWith("0.8.") === true;
}

export function engineCapabilityStatus(info: InitializeResult) {
  const version = compatibleEngineVersion(info);
  const capabilities = info.capabilities;
  const missing = [
    ...(capabilities?.changeImpact === true ? [] : ["change impact"]),
    ...(capabilities?.dependencyInventory === true ? [] : ["dependency inventory and SBOM export"]),
    ...(capabilities?.historyEvidence === true ? [] : ["current History comparisons and extras/hash-lock inventory support"]),
    ...(supportsAiRemediation(info) ? [] : ["AI patch syntax validation"]),
  ];
  const label = info.engineVersion === undefined ? version + " (inferred from legacy capabilities)" : version;
  const upgrade = !supportsAiRemediation(info);
  return { version, upgrade, message: "Code Sentinel engine " + label + " verified." +
    (missing.length ? " Unavailable: " + missing.join(", ") +
      "." : "") + (upgrade ? " Select Update Engine to use the bundled " + ENGINE_RELEASE + " companion." :
      version && version !== ENGINE_RELEASE ? " Compatible with " + ENGINE_RELEASE + ". Use Repair engine to install the matching version." : "") };
}

export class EngineError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.name = "EngineError";
    this.code = code;
  }
}

export class EngineStartupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EngineStartupError";
  }
}

export class EngineClient {
  readonly pythonPath: string;
  readonly workspace: string;

  private readonly child: ChildProcess;
  private readonly input: NodeJS.WritableStream;
  private readonly decoder = new FrameDecoder();
  private readonly pending = new Map<number, PendingRequest>();
  private readonly stderrTail: string[] = [];
  private readonly exitPromise: Promise<void>;
  private startPromise: Promise<InitializeResult> | undefined;
  private stopPromise: Promise<void> | undefined;
  private nextId = 1;
  private disposed = false;
  private spawnFailed = false;
  private handshakeDone = false;
  private exitInfo: { code: number | null; signal: string | null } | null = null;

  constructor(
    pythonPath: string,
    workspace: string,
    onStderr: (line: string) => void,
    historyDb?: string,
    scannerRoots: readonly string[] = [],
  ) {
    this.pythonPath = pythonPath;
    this.workspace = workspace;

    const executable = /[\\/]/.test(pythonPath) ? resolve(workspace, pythonPath) : pythonPath;
    const args = ["-I", "-m", "sentinel_engine", "--workspace", workspace];
    if (historyDb !== undefined) args.push("--history-db", historyDb);
    this.child = spawn(
      executable,
      args,
      { cwd: dirname(process.execPath), env: { ...process.env,
        SENTINEL_SCAN_ROOTS: JSON.stringify([workspace, ...scannerRoots]) } }
    );

    const input = this.child.stdin;
    if (input === null) {
      throw new Error("the engine process has no stdin");
    }
    this.input = input;
    // A write to a pipe whose reader is gone emits an error asynchronously;
    // without a listener that would be an unhandled 'error' event.
    this.input.on("error", () => undefined);

    if (this.child.stdout !== null) {
      this.child.stdout.setEncoding("utf8");
      this.child.stdout.on("data", (chunk: string) => this.onData(chunk));
    }
    if (this.child.stderr !== null) {
      this.child.stderr.setEncoding("utf8");
      this.child.stderr.on("data", (chunk: string) => {
        const lines = chunk.trimEnd().split(/\r?\n/);
        for (const line of lines) {
          if (line !== "") {
            this.rememberStderr(line);
            onStderr(line);
          }
        }
      });
    }

    this.exitPromise = new Promise<void>((resolve) => {
      this.child.on("exit", (code: number | null, signal: string | null) => {
        this.exitInfo = { code, signal };
        resolve();
        if (!this.disposed) {
          this.failAll(
            this.handshakeDone
              ? new Error(
                  "engine exited (code " + String(code) + ", signal " + String(signal) + ")"
                )
              : this.startupFailure(
                  "the engine exited during startup (code " +
                    String(code) +
                    ", signal " +
                    String(signal) +
                    ")"
                )
          );
        }
      });
    });

    this.child.on("error", (error: Error) => {
      this.spawnFailed = true;
      this.failAll(
        this.startupFailure("the engine could not be started: " + error.message)
      );
    });
  }

  get pid(): number | undefined {
    return this.child.pid;
  }

  /** `null` while the process is alive; the OS exit code afterwards. */
  get exitCode(): number | null {
    return this.exitInfo === null ? null : this.exitInfo.code;
  }

  get isRunning(): boolean {
    return this.exitInfo === null && !this.spawnFailed;
  }

  request<T>(method: string, params: Record<string, unknown>): Promise<T> {
    const session = this.startPromise ?? this.startSession();
    return session.then((info) => {
      if (method === "initialize") return info as T;
      if (method === "scan.file" && params.validateSyntax === true && !supportsAiRemediation(info)) {
        throw new EngineStartupError("Update to the bundled " + ENGINE_RELEASE + " companion for AI patch syntax validation.");
      }
      return this.send<T>(method, params);
    });
  }

  /**
   * Shut the engine down: `shutdown`, `exit`, a bounded wait for the process to
   * end, then a kill.  Safe to call more than once and safe without a handshake.
   */
  stop(): Promise<void> {
    this.stopPromise ??= this.stopInternal();
    return this.stopPromise;
  }

  // -- internals ---------------------------------------------------------

  private startSession(): Promise<InitializeResult> {
    this.startPromise = this.performHandshake().catch(async (error: unknown) => {
      await this.stop();
      throw error;
    });
    return this.startPromise;
  }

  private async performHandshake(): Promise<InitializeResult> {
    const deadline = Date.now() + STARTUP_TIMEOUT_MS;
    const result = await this.send<InitializeResult>("initialize", {}, STARTUP_TIMEOUT_MS);
    if (result === null || typeof result !== "object") {
      throw new EngineStartupError(
        "the engine answered initialize with an unexpected payload"
      );
    }
    if (result.protocolVersion !== 1) {
      throw new EngineStartupError(
        "unsupported engine protocol version: " + String(result.protocolVersion)
      );
    }
    if (result.capabilities?.scanFile !== true) {
      throw new EngineStartupError("the engine does not advertise scan.file");
    }
    if (compatibleEngineVersion(result) === null) {
      throw new EngineStartupError("unsupported engine release; install the matching companion engine");
    }
    await this.send("initialized", {}, Math.max(1, deadline - Date.now()));
    const pong = await this.send<{ ok?: unknown }>("ping", {}, Math.max(1, deadline - Date.now()));
    if (pong?.ok !== true) throw this.startupFailure("the engine answered its startup ping with an unexpected payload");
    this.handshakeDone = true;
    return result;
  }

  private async stopInternal(): Promise<void> {
    if (this.isRunning) {
      this.writeRaw("shutdown", {});
      this.writeRaw("exit", {});
    }
    this.disposed = true;
    this.failAll(new Error("the engine client was closed"));
    try {
      this.input.end();
    } catch {
      // The pipe is already gone; nothing to close.
    }

    if (this.exitInfo !== null || this.spawnFailed) {
      return;
    }
    if (!(await this.waitForExit(EXIT_GRACE_MS))) {
      await terminateProcess(this.child);
      await this.waitForExit(EXIT_GRACE_MS);
    }
  }

  private waitForExit(timeoutMs: number): Promise<boolean> {
    if (this.exitInfo !== null) {
      return Promise.resolve(true);
    }
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), timeoutMs);
      void this.exitPromise.then(() => {
        clearTimeout(timer);
        resolve(true);
      });
    });
  }

  private rememberStderr(line: string): void {
    this.stderrTail.push(line);
    if (this.stderrTail.length > STDERR_TAIL_LINES) {
      this.stderrTail.shift();
    }
  }

  private startupFailure(detail: string): EngineStartupError {
    const parts = [
      detail,
      'command: "' + this.pythonPath + '" -m sentinel_engine --workspace "' + this.workspace + '"',
    ];
    if (this.stderrTail.length > 0) {
      parts.push("engine output: " + this.stderrTail.join(" | "));
    }
    return new EngineStartupError(parts.join("\n"));
  }

  private writeRaw(method: string, params: Record<string, unknown>): void {
    if (this.exitInfo !== null || this.spawnFailed) {
      return;
    }
    const id = this.nextId;
    this.nextId += 1;
    try {
      this.input.write(encodeFrame({ jsonrpc: "2.0", id, method, params }));
    } catch {
      // A closed pipe is reported by the exit handler; nothing to add here.
    }
  }

  private send<T>(method: string, params: Record<string, unknown>, startupBudget?: number): Promise<T> {
    if (this.disposed) {
      return Promise.reject(new Error("the engine client is closed"));
    }

    const id = this.nextId;
    this.nextId += 1;

    const timeout = startupBudget ?? (method === "scan.file" && params.profile === "all" ? MULTI_SCAN_TIMEOUT_MS : REQUEST_TIMEOUT_MS);
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(startupBudget !== undefined
          ? this.startupFailure("engine startup timed out waiting for " + method + " (" + STARTUP_TIMEOUT_MS / 1000 + " s startup deadline)")
          : new Error("engine request '" + method + "' timed out"));
      }, timeout);

      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
        timer,
      });

      this.input.write(encodeFrame({ jsonrpc: "2.0", id, method, params }));
    });
  }

  private onData(chunk: string): void {
    try {
      for (const frame of this.decoder.push(chunk)) this.dispatch(frame as RpcResponse);
    } catch {
      this.failAll(this.startupFailure("the engine returned invalid protocol framing"));
      void this.stop();
    }
  }

  private dispatch(frame: RpcResponse): void {
    if (typeof frame.id !== "number") {
      return;
    }
    const pending = this.pending.get(frame.id);
    if (pending === undefined) {
      return;
    }

    this.pending.delete(frame.id);
    clearTimeout(pending.timer);

    if (frame.error !== undefined) {
      pending.reject(new EngineError(frame.error.code, frame.error.message));
    } else {
      pending.resolve(frame.result);
    }
  }

  private failAll(error: Error): void {
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(error);
    }
    this.pending.clear();
  }
}
