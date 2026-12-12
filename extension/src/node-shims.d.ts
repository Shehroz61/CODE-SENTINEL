/**
 * A hand-written declaration of the narrow Node surface this extension uses.
 *
 * `@types/node` has deliberately NOT been added to devDependencies: no version
 * has been verified from the registry, and inventing one would break the
 * project's dependency policy (see `docs/dependencies.md`).  This file is the
 * interim, honest alternative.  Replacing it with a verified `@types/node` pin
 * is outstanding work for approval item 2+, and `docs/dependencies.md` says so.
 *
 * Only what the code below actually calls is declared.  Anything missing here is
 * an error at compile time, which is the point.
 */

declare const __dirname: string;

declare const process: {
  platform: string;
  arch: string;
  pid: number;
  env: { [key: string]: string | undefined };
  execPath: string;
};

declare class Buffer {
  static from(data: string, encoding?: string): Buffer;
  static from(data: Uint8Array): Buffer;
  static concat(list: readonly Buffer[], totalLength?: number): Buffer;
  static byteLength(data: string, encoding?: string): number;
  readonly length: number;
  toString(encoding?: string, start?: number, end?: number): string;
  subarray(start?: number, end?: number): Buffer;
  indexOf(value: string | Buffer, byteOffset?: number, encoding?: string): number;
  copy(target: Buffer): number;
}

declare function setTimeout(handler: () => void, timeout?: number): number;
declare function clearTimeout(handle: number): void;

declare module "child_process" {
  export interface WritableStream {
    write(chunk: string): boolean;
    end(): void;
    on(event: "error", listener: (error: Error) => void): void;
  }

  export interface ReadableStream {
    setEncoding(encoding: string): void;
    on(event: "data", listener: (chunk: string) => void): void;
  }

  export interface ChildProcess {
    pid: number | undefined;
    readonly exitCode: number | null;
    readonly signalCode: string | null;
    stdin: WritableStream | null;
    stdout: ReadableStream | null;
    stderr: ReadableStream | null;
    on(event: "error", listener: (error: Error) => void): void;
    on(
      event: "exit" | "close",
      listener: (code: number | null, signal: string | null) => void
    ): void;
    kill(signal?: string): boolean;
  }

  export interface SpawnOptions {
    cwd?: string;
    env?: { [key: string]: string | undefined };
    windowsHide?: boolean;
    stdio?: "ignore" | ["ignore", "pipe", "ignore"];
  }

  export function spawn(
    command: string,
    args?: readonly string[],
    options?: SpawnOptions
  ): ChildProcess;
  export function execFile(command: string, args: readonly string[],
    options: { cwd?: string; windowsHide?: boolean; timeout?: number; maxBuffer?: number; env?: typeof process.env },
    callback: (error: Error | null, stdout: string) => void): ChildProcess;
}

declare module "fs" {
  export interface Stats {
    readonly size: number;
    readonly nlink: number;
    readonly dev: number;
    readonly ino: number;
    isSymbolicLink(): boolean;
    readonly mtimeMs: number;
    isFile(): boolean;
    isDirectory(): boolean;
  }
  export function statSync(path: string): Stats;
  export function lstatSync(path: string): Stats;
  export function realpathSync(path: string): string;
  export namespace realpathSync { function native(path: string): string; }
  export function existsSync(path: string): boolean;
  export function readFileSync(path: string): Uint8Array;
  export function readFileSync(path: string, encoding: string): string;
  export function writeFileSync(path: string, data: string, encoding?: string): void;
  export function writeFileSync(path: string, data: Uint8Array): void;
  export function copyFileSync(source: string, destination: string, mode: number): void;
  export function renameSync(source: string, destination: string): void;
  export function unlinkSync(path: string): void;
  export function chmodSync(path: string, mode: number): void;
  export const promises: {
    open(path: string, flags: number): Promise<{
      stat(): Promise<Stats>;
      read(buffer: Uint8Array, offset: number, length: number, position: number): Promise<{ bytesRead: number }>;
      close(): Promise<void>;
    }>;
    writeFile(path: string, data: string, options: { encoding: "utf8"; flag: "wx" }): Promise<void>;
    writeFile(path: string, data: Uint8Array, options: { mode: number; flag: "w" | "wx" }): Promise<void>;
    mkdtemp(prefix: string): Promise<string>;
    mkdir(path: string, options: { recursive: true }): Promise<string | undefined>;
    rename(oldPath: string, newPath: string): Promise<void>;
    rm(path: string, options: { recursive: boolean; force: true; maxRetries: number; retryDelay: number }): Promise<void>;
  };
  export const constants: { O_RDONLY: number; O_NONBLOCK?: number; O_NOFOLLOW?: number; COPYFILE_EXCL: number };
}

declare module "os" {
  export function tmpdir(): string;
  export function freemem(): number;
  export function availableParallelism(): number;
}

declare module "crypto" {
  export interface Hash {
    update(data: Buffer | Uint8Array | string): Hash;
    digest(encoding: "hex"): string;
  }
  export function createHash(algorithm: string): Hash;
  export function randomBytes(size: number): Buffer;
  export function randomUUID(): string;
}

declare module "node:http" {
  export class Agent {
    constructor(options?: { keepAlive?: boolean });
  }
  export interface HttpOptions {
    method?: string;
    headers?: Record<string, string>;
    signal?: AbortSignal;
    agent: Agent;
  }
  export interface IncomingMessage {
    statusCode?: number;
    headers: Record<string, string | string[] | undefined>;
    on(event: "data", listener: (chunk: Uint8Array) => void): void;
    on(event: "end" | "aborted", listener: () => void): void;
    on(event: "error", listener: (error: Error) => void): void;
    pause(): void;
    resume(): void;
    destroy(): void;
  }
  export interface ClientRequest {
    on(event: "error", listener: (error: Error) => void): void;
    on(event: "socket", listener: (socket: import("node:net").Socket) => void): void;
    destroy(error?: Error): void;
    end(body?: string): void;
  }
  export function request(url: URL, options: HttpOptions, callback: (response: IncomingMessage) => void): ClientRequest;
}

declare module "node:net" {
  export interface Socket {
    connecting: boolean;
    destroyed: boolean;
    localPort?: number;
    once(event: "connect" | "secureConnect", listener: () => void): void;
    destroy(): void;
  }
  interface Server {
    on(event: "error", listener: (error: Error) => void): void;
    listen(options: { path: string; exclusive: boolean }, ready: () => void): void;
    close(): void;
    unref(): void;
  }
  export function createServer(listener: (socket: Socket) => void): Server;
}

declare module "node:https" {
  import type { ClientRequest, HttpOptions, IncomingMessage } from "node:http";
  export class Agent {
    constructor(options?: { keepAlive?: boolean });
  }
  export function request(url: URL, options: HttpOptions, callback: (response: IncomingMessage) => void): ClientRequest;
}

declare module "path" {
  export function basename(path: string): string;
  export function join(...parts: string[]): string;
  export function dirname(path: string): string;
  export function resolve(...parts: string[]): string;
  export function normalize(path: string): string;
  export function relative(from: string, to: string): string;
  export function isAbsolute(path: string): boolean;
  export const sep: string;
  export const delimiter: string;
}
