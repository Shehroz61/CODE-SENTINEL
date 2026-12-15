import { spawn, type ChildProcess } from "child_process";
import { createServer } from "node:net";
import { availableParallelism, freemem } from "os";
import { realpathSync, statSync } from "fs";
import * as path from "path";
import { outsideWorkspace } from "./interpreter";
import { terminateProcess } from "./processCleanup";
import { AiError, OLLAMA_MODELS, loopbackTransport, probeOllama, type AiEndpoint, type AiFetch, type OllamaProbe } from "./aiProvider";
import { verifyOllamaBinary, verifyOllamaPort } from "./ollamaIdentity";
import type { OllamaState } from "./types";

type Environment = typeof process.env;
type Release = () => void;
export interface OllamaSetup {
  executable: string;
  models: string;
  autoStart: boolean;
  roots: readonly string[];
}

export const OLLAMA_IDLE: OllamaState = {
  phase: "idle", detail: "", version: null, owned: false, installed: false, autoStart: false, manage: process.platform === "win32",
};

function envValue(env: Environment, key: string): string | undefined {
  return Object.entries(env).find(([name]) => name.toUpperCase() === key)?.[1];
}

function trustedPath(candidate: string, roots: readonly string[], directory: boolean): string | undefined {
  if (!path.isAbsolute(candidate) || candidate.startsWith("\\")) return undefined;
  try {
    const real = realpathSync(candidate);
    if (real.startsWith("\\") || !outsideWorkspace(candidate, roots)) return undefined;
    const stats = statSync(real);
    return (directory ? stats.isDirectory() : stats.isFile()) ? real : undefined;
  } catch {
    return undefined;
  }
}

export function discoverOllama(setup: OllamaSetup, env = process.env, platform = process.platform): string | undefined {
  if (platform !== "win32") return undefined;
  const executable = setup.executable.trim();
  if (executable) {
    if (path.basename(executable).toLowerCase() !== "ollama.exe") return undefined;
    const result = trustedPath(executable, setup.roots, false);
    return result && path.basename(result).toLowerCase() === "ollama.exe" ? result : undefined;
  }
  const localData = envValue(env, "LOCALAPPDATA");
  const programDirs = [envValue(env, "PROGRAMFILES"), envValue(env, "PROGRAMFILES(X86)")];
  const directories = [
    ...(localData && path.isAbsolute(localData) ? [path.join(localData, "Programs", "Ollama")] : []),
    ...programDirs.flatMap((root) => root && path.isAbsolute(root) ? [path.join(root, "Ollama")] : []),
  ];
  for (const directory of directories) {
    if (!path.isAbsolute(directory) || /[/\\]WindowsApps(?:[/\\]|$)/i.test(directory)) continue;
    const executable = trustedPath(path.join(directory, "ollama.exe"), setup.roots, false);
    if (executable && path.basename(executable).toLowerCase() === "ollama.exe") return executable;
  }
  return undefined;
}

function launchEnvironment(base: string, setup: OllamaSetup, env: Environment): Environment {
  const models = setup.models.trim() || envValue(env, "OLLAMA_MODELS");
  const store = models ? trustedPath(models, setup.roots, true) : undefined;
  if (models && !store) throw new AiError("The model path is missing or inside a workspace. Use Choose existing model folder to reuse a trusted store outside the workspace.");
  const sanitized: Environment = {};
  for (const [name, value] of Object.entries(env)) {
    if (name.toUpperCase() !== "PATH" && !name.toUpperCase().startsWith("OLLAMA_")) {
      sanitized[name] = value;
    }
  }
  if (store) sanitized.OLLAMA_MODELS = store;
  const windows = envValue(env, "SYSTEMROOT");
  sanitized.PATH = windows ? path.join(windows, "System32") : "";
  const url = new URL(base);
  sanitized.OLLAMA_HOST = "127.0.0.1:" + (url.port || "80");
  sanitized.OLLAMA_NO_CLOUD = "1";
  sanitized.OLLAMA_NOPRUNE = "1";
  sanitized.OLLAMA_CONTEXT_LENGTH = "2048";
  sanitized.OLLAMA_NUM_PARALLEL = "1";
  sanitized.OLLAMA_MAX_LOADED_MODELS = "1";
  return sanitized;
}

export function ollamaHardware(memory = freemem(), processors = availableParallelism()) {
  const gib = Math.floor(memory / 2 ** 30 * 10) / 10;
  return {
    summary: gib.toFixed(1) + " GiB available RAM · " + processors + " logical CPUs. Plan for CPU inference.",
    models: OLLAMA_MODELS.map((model) => ({
      name: model.name, size: model.size, description: model.description,
      memory: "Allow about " + model.memory + " GiB of free RAM. " +
        (gib < model.memory ? "Available memory is currently below that estimate." :
          processors < 4 ? "Inference may be slow on this CPU." : "Speed depends on your CPU and Ollama runtime."),
    })),
  };
}

/** Keep the lease for the owned process's lifetime, including while stopping it. */
export function acquireOllamaLease(base: string, purpose: "server" | "models"): Promise<Release | undefined> {
  if (process.platform !== "win32") return Promise.resolve(() => undefined);
  const { protocol, port, hostname } = new URL(base);
  const key = [protocol === "https:" ? "tls" : "http", hostname === "[::1]" ? "v6" : "v4",
    port || (protocol === "https:" ? "443" : "80")].join("-");
  return new Promise((resolve, reject) => {
    const server = createServer((socket) => socket.destroy());
    server.on("error", (error) => {
      if ((error as { code?: string }).code === "EADDRINUSE") resolve(undefined);
      else reject(new AiError("Ollama coordination is unavailable. Recheck before trying again."));
    });
    server.listen({ path: "\\\\.\\pipe\\CodeSentinel-Ollama-" + purpose + "-" + key, exclusive: true }, () => {
      server.unref();
      resolve(() => server.close());
    });
  });
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms);
    function done() {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    }
    signal.addEventListener("abort", done, { once: true });
  });
}

interface LifecycleDependencies {
  discover: typeof discoverOllama;
  probe: typeof probeOllama;
  acquire: typeof acquireOllamaLease;
  verifyBinary: typeof verifyOllamaBinary;
  verifyPort: typeof verifyOllamaPort;
  launch: (file: string, env: Environment) => ChildProcess;
  terminate: typeof terminateProcess;
  delay: typeof delay;
  now: () => number;
  startupMs: number;
}

const runtime: LifecycleDependencies = {
  discover: discoverOllama, probe: probeOllama, acquire: acquireOllamaLease, delay,
  verifyBinary: verifyOllamaBinary, verifyPort: verifyOllamaPort,
  launch: (file, env) => spawn(file, ["serve"], { cwd: path.dirname(file), env, windowsHide: true, stdio: "ignore" }),
  terminate: terminateProcess, now: Date.now, startupMs: 30_000,
};

// This tagged release enforces OLLAMA_NO_CLOUD for both direct cloud model
// references and remote-backed manifests in /api/chat. Review new tags individually.
const CLOUD_OFF_VERSION = "0.40.21";

type OwnedProcess = {
  target: string; child: ChildProcess; exited: AbortController; identity: symbol; cloudOffConfigured: boolean;
  revoked?: boolean; stopping?: Promise<void>;
};
export type ManagedOllama = { transport: AiFetch; identity: symbol; cloudOffVerified: boolean };
type ReadyOllama = Extract<OllamaProbe, { kind: "ready" }> & { managed?: ManagedOllama };

export class OllamaLifecycle {
  private owner: OwnedProcess | undefined;
  private starting: { target: string; mayStart: boolean; abort: AbortController; signal: AbortSignal; result: Promise<ReadyOllama> } | undefined;
  private lastFailure: { base: string; time: number } | undefined;
  private disposed = false;
  private setupKey = "";
  private allowStart = false;

  constructor(private readonly publish: (value: OllamaState) => void,
    private readonly deps: LifecycleDependencies = runtime) {}

  configure(target: AiEndpoint | null, setup: OllamaSetup): void {
    const key = target ? JSON.stringify([target.base, setup.executable, setup.models]) : "";
    const revoked = !setup.autoStart && this.allowStart;
    this.allowStart = setup.autoStart;
    if (key !== this.setupKey || revoked) {
      this.setupKey = key;
      this.lastFailure = undefined;
      void this.stop();
    }
  }

  async stop(): Promise<void> {
    const starting = this.starting;
    starting?.abort.abort();
    if (this.owner) await this.stopOwned(this.owner);
    await starting?.result.catch(() => undefined);
  }

  dispose(): Promise<void> {
    this.disposed = true;
    return this.stop();
  }

  async ready(target: AiEndpoint, setup: OllamaSetup, mayStart: boolean, signal: AbortSignal): Promise<ReadyOllama> {
    if (this.disposed || signal.aborted) throw new AiError("Ollama request cancelled.");
    if (!this.starting) {
      const abort = new AbortController();
      const combined = AbortSignal.any([signal, abort.signal]);
      const result = this.connect(target, setup, mayStart, combined).finally(() => {
        if (this.starting?.abort === abort) this.starting = undefined;
      });
      this.starting = { target: target.base, mayStart, abort, signal: combined, result };
      return result;
    }
    // A caller can cancel startup independently of stop(). Let that probe unwind before retrying.
    if (this.starting.target === target.base && !this.starting.signal.aborted) {
      if (!mayStart || this.starting.mayStart) return this.starting.result;
      try { return await this.starting.result; }
      catch { return this.ready(target, setup, mayStart, signal); }
    }
    await this.starting.result.catch(() => undefined);
    return this.ready(target, setup, mayStart, signal);
  }

  private async connect(target: AiEndpoint, setup: OllamaSetup, mayStart: boolean, signal: AbortSignal): Promise<ReadyOllama> {
    const binary = this.deps.discover(setup);
    const base = target.base;
    const show = (phase: OllamaState["phase"], detail: string, version: string | null = null) => {
      if (!this.disposed && !signal.aborted) {
        this.publish({ phase, detail, version, owned: this.owner?.target === base,
          installed: Boolean(binary), autoStart: setup.autoStart, manage: OLLAMA_IDLE.manage });
      }
    };
    const fail = (phase: OllamaState["phase"], message: string): never => {
      show(phase, message);
      throw new AiError(message);
    };
    const ready = async (probe: Extract<OllamaProbe, { kind: "ready" }>, checkSignal = signal): Promise<ReadyOllama> => {
      const owner = this.owner;
      let managed: ReadyOllama["managed"];
      if (owner?.target === base) {
        const url = new URL(base);
        const serverPort = Number(url.port || "80");
        const pid = owner.child.pid;
        const current = () => this.owner === owner && !owner.exited.signal.aborted &&
          owner.child.exitCode === null && !owner.revoked;
        const verified = async (clientPort?: number) => pid !== undefined && current() &&
          await this.deps.verifyPort(serverPort, clientPort, pid) && current();
        if (!await verified()) {
          return fail("conflict", "The port owner could not be verified as the managed Ollama process.");
        }
        checkSignal.throwIfAborted();
        const transport = loopbackTransport((url, clientPort) => url.origin === base ? verified(clientPort) : Promise.resolve(false));
        let cloudOffVerified = false;
        if (owner.cloudOffConfigured && probe.version === CLOUD_OFF_VERSION) {
          const authenticated = await this.deps.probe(target, checkSignal, transport);
          checkSignal.throwIfAborted();
          if (authenticated.kind === "ready") {
            probe = authenticated;
            cloudOffVerified = current() && authenticated.version === CLOUD_OFF_VERSION;
          }
        }
        managed = { transport, identity: owner.identity, cloudOffVerified };
      }
      this.lastFailure = undefined;
      const detail = managed?.cloudOffVerified ? "Managed by Code Sentinel with Ollama cloud features disabled." :
        managed ? "Managed by Code Sentinel. Project requests require consent because cloud-off operation could not be verified." :
          "Running outside this Code Sentinel window.";
      show("running", detail, probe.version);
      return { ...probe, managed };
    };
    const check = async (checkSignal = signal) => {
      const probe = await this.deps.probe(target, checkSignal);
      if (checkSignal.aborted) throw new AiError("Ollama request cancelled.");
      return probe;
    };
    const rejectOccupied = (probe: OllamaProbe) => {
      if (probe.kind === "conflict") fail("conflict", "The local port is occupied by an incompatible service. Check the Ollama endpoint.");
      if (probe.kind === "unreachable") fail("unreachable", "The local service did not answer as Ollama. Verify the endpoint or update Ollama.");
    };
    let initial = await check();
    for (let attempt = 0; initial.kind === "warming" && attempt < 2; attempt++) {
      await this.deps.delay(300, signal);
      initial = await check();
    }
    if (initial.kind === "ready") return ready(initial);
    if (initial.kind === "warming") return fail("unreachable", "Ollama answered, but its model list is unavailable. Recheck the local model store.");
    rejectOccupied(initial);
    if (!binary) return fail("missing", setup.executable ? "Ollama moved or is inside the workspace. Choose portable executable and existing model folder in AI settings." :
      process.platform === "win32" ? "Ollama was not found. Install Ollama or choose a portable executable." :
        "Connect to an existing loopback Ollama server. Managed startup is available on Windows.");
    if (!setup.autoStart || !mayStart) return fail("stopped", setup.autoStart ? "Ollama is installed and stopped. Select Start or request local assistance." :
      "Ollama is installed and stopped. Select Start to approve automatic startup.");
    if (!/^http:\/\/127\.0\.0\.1(?::\d+)?$/.test(base)) {
      return fail("unreachable", "Managed startup requires an HTTP endpoint on 127.0.0.1.");
    }
    if (this.lastFailure?.base === base && this.deps.now() - this.lastFailure.time < 5_000) {
      return fail("failed", "Ollama startup recently failed. Wait a few seconds, then recheck and retry.");
    }
    if (this.owner) return fail("failed", "The previous Ollama process is still active. Recheck once it has stopped.");
    show("starting", "Waiting for Ollama to answer on loopback…");
    const deadline = AbortSignal.timeout(this.deps.startupMs);
    const wait = AbortSignal.any([signal, deadline]);
    let release: Release | undefined;
    let launched: OwnedProcess | undefined;
    try {
      release = await this.deps.acquire(base, "server");
      if (!release) {
        while (!wait.aborted) {
          const probe = await check(wait);
          if (probe.kind === "ready") return ready(probe);
          rejectOccupied(probe);
          await this.deps.delay(300, wait);
        }
      } else {
        const probe = await check(wait);
        if (probe.kind === "ready") return ready(probe);
        if (probe.kind === "warming") return fail("unreachable", "Ollama started outside this window. Recheck when its model list is ready.");
        rejectOccupied(probe);
        if (!await this.deps.verifyBinary(binary) || this.deps.discover(setup) !== binary) {
          return fail("failed", "Could not verify the Ollama Inc. signature or executable path. Recheck and retry. If this persists, select the official Ollama build.");
        }
        wait.throwIfAborted();
        const env = launchEnvironment(base, setup, process.env);
        const child = this.deps.launch(binary, env);
        const owner: OwnedProcess = {
          target: base, child, exited: new AbortController(), identity: Symbol(), cloudOffConfigured: env.OLLAMA_NO_CLOUD === "1",
        };
        this.owner = launched = owner;
        const unlock = release;
        release = undefined;
        const exited = () => {
          if (owner.exited.signal.aborted) return;
          owner.exited.abort();
          if (this.owner === owner) this.owner = undefined;
          unlock();
          if (!owner.stopping && !this.disposed && !signal.aborted) {
            show("failed", "Ollama exited. Check the installation and select Start to retry.");
          }
        };
        child.on("exit", exited);
        child.on("error", exited);
        const startup = AbortSignal.any([wait, owner.exited.signal]);
        while (!startup.aborted) {
          const probe = await check(startup);
          if (probe.kind === "ready") return await ready(probe, startup);
          if (probe.kind === "conflict") rejectOccupied(probe);
          await this.deps.delay(250, startup);
        }
      }
      throw new AiError("Ollama did not become ready in time. Verify the installation and endpoint, then retry.");
    } catch (error) {
      const exitedDuringStartup = launched?.exited.signal.aborted && !launched.stopping;
      if (launched && this.owner === launched) await this.stopOwned(launched);
      if (signal.aborted) throw new AiError("Ollama startup cancelled.");
      this.lastFailure = { base, time: this.deps.now() };
      if (exitedDuringStartup && !deadline.aborted &&
          !(error instanceof AiError && /occupied/.test(error.message))) {
        return fail("failed", "Ollama exited during startup. Check the installation and model folder, then retry.");
      }
      if (deadline.aborted) return fail("failed", "Ollama did not become ready in time. Verify the installation and endpoint, then retry.");
      if (error instanceof AiError && /occupied|did not answer|signature|port owner/.test(error.message)) throw error;
      return fail("failed", error instanceof AiError ? error.message : "Ollama could not start. Verify the executable and model folder.");
    } finally {
      release?.();
    }
  }

  private stopOwned(owner: OwnedProcess): Promise<void> {
    owner.revoked = true;
    owner.stopping ??= Promise.resolve().then(async () => {
      try {
        await this.deps.terminate(owner.child);
        await delay(750, owner.exited.signal);
      } finally {
        owner.stopping = undefined;
      }
    });
    return owner.stopping;
  }
}
