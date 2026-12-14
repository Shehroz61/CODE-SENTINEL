/** Small HTTP boundary shared by native Ollama and OpenAI-compatible providers. */

import * as http from "node:http";
import * as https from "node:https";
import type { AiMode } from "./types";

export const OLLAMA_DEFAULT = "http://127.0.0.1:11434";
const PROBE_MS = 2_500;
const RESPONSE_LIMIT = 96 * 1024;
const MODEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,149}$/;
const HTTP_LOOPBACK = new http.Agent({ keepAlive: false });
const HTTPS_LOOPBACK = new https.Agent({ keepAlive: false });
export type AiFetch = (url: string, options: RequestInit) => Promise<Response>;

export interface AiEndpoint {
  readonly mode: Exclude<AiMode, "off">;
  readonly protocol: "ollama" | "openai";
  readonly base: string;
  readonly origin: string;
}

export interface AiModel {
  readonly name: string;
  readonly bytes: number | null;
}

export interface AiProvider {
  readonly endpoint: AiEndpoint;
  listModels(signal: AbortSignal): Promise<AiModel[]>;
  complete(model: string, system: string, data: string, timeoutMs: number, signal: AbortSignal, schema?: object,
    budget?: { context: number; output: number }): Promise<string>;
}

export class AiError extends Error {}
export class AiResponseError extends AiError {}
class AiConnectionRefused extends AiError {}

export function validModel(value: unknown): value is string {
  return typeof value === "string" && MODEL_NAME.test(value);
}

export function resolveEndpoint(
  mode: AiMode, localProtocol: "ollama" | "openai", localBase: string, cloudBase: string
): AiEndpoint | null {
  if (mode === "off") return null;
  const protocol = mode === "auto" ? "ollama" : mode === "cloud" ? "openai" : localProtocol;
  const configured = mode === "auto" ? OLLAMA_DEFAULT : mode === "cloud" ? cloudBase : localBase;
  if (configured.length > 300 || /\s/.test(configured.trim())) throw new AiError("Enter a valid AI endpoint in Settings.");
  let url: URL;
  try {
    url = new URL(configured.trim());
  } catch {
    throw new AiError("Enter a valid AI endpoint in Settings.");
  }
  if (url.username || url.password || url.search || url.hash ||
      !/^[A-Za-z0-9._/-]*$/.test(url.pathname) || configured.includes("\\")) {
    throw new AiError("AI endpoints must contain only an origin and an optional API path. Use SecretStorage for keys.");
  }
  if (mode === "cloud") {
    if (url.protocol !== "https:") throw new AiError("Cloud endpoints require HTTPS.");
  } else {
    // A numeric loopback address avoids local hostname resolution.
    if (url.hostname === "localhost") url.hostname = "127.0.0.1";
    if (!["127.0.0.1", "[::1]"].includes(url.hostname) || !["http:", "https:"].includes(url.protocol)) {
      throw new AiError("Local AI endpoints must use loopback, such as 127.0.0.1.");
    }
  }
  const pathname = url.pathname.replace(/\/+$/, "");
  if (protocol === "ollama" && pathname) throw new AiError("Use the Ollama origin without an API path.");
  const base = url.origin + (protocol === "openai" ? pathname || "/v1" : "");
  return { mode, protocol, base, origin: url.origin };
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new AiError("The provider returned an unexpected response.");
  }
  return value as Record<string, unknown>;
}

/** Explicit agents keep numeric loopback requests off configured HTTP proxies. */
export function loopbackTransport(verify?: (url: URL, clientPort: number) => Promise<boolean>): AiFetch {
  return (url, options) => openLoopbackRequest(url, options, verify);
}

function openLoopbackRequest(url: string, options: RequestInit,
    verify?: (url: URL, clientPort: number) => Promise<boolean>): Promise<Response> {
  return new Promise((resolve, reject) => {
  const endpoint = new URL(url);
  if (!["127.0.0.1", "[::1]"].includes(endpoint.hostname)) {
    reject(new AiError("Local AI endpoints must use loopback."));
    return;
  }
  const secure = endpoint.protocol === "https:";
  const transport = secure ? https : http;
  const body = typeof options.body === "string" ? options.body : undefined;
  const headers = { ...options.headers as Record<string, string> | undefined };
  if (body !== undefined) headers["Content-Length"] = String(Buffer.byteLength(body, "utf8"));
  const request = transport.request(endpoint, {
    method: options.method, headers,
    signal: options.signal ?? undefined, agent: secure ? HTTPS_LOOPBACK : HTTP_LOOPBACK,
  }, (response) => {
    const status = response.statusCode ?? 500;
    const length = response.headers["content-length"];
    const headers = typeof length === "string" ? { "Content-Length": length } : undefined;
    if (status === 204 || status === 205 || status === 304) {
      response.resume();
      resolve(new Response(null, { status, headers }));
      return;
    }
    let closed = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        response.on("data", (chunk) => {
          if (closed) return;
          controller.enqueue(chunk);
          if ((controller.desiredSize ?? 0) <= 0) response.pause();
        });
        response.on("end", () => {
          if (!closed) controller.close();
          closed = true;
        });
        response.on("aborted", () => {
          if (!closed) controller.error(new AiError("The provider disconnected."));
          closed = true;
        });
        response.on("error", (error) => {
          if (!closed) controller.error(error);
          closed = true;
        });
      },
      pull() { response.resume(); },
      cancel() { closed = true; response.destroy(); },
    });
    resolve(new Response(stream, { status, headers }));
  });
  request.on("error", reject);
  if (!verify) {
    request.end(body);
    return;
  }
  request.on("socket", (socket) => {
    const authorize = async () => {
      const port = socket.localPort;
      const accepted = port !== undefined && await verify(endpoint, port).catch(() => false);
      if (!accepted || socket.destroyed || options.signal?.aborted) {
        request.destroy(new AiError("The local AI connection could not be verified. Recheck the server."));
        return;
      }
      request.end(body);
    };
    // Managed Ollama uses HTTP on IPv4. Queue no headers or body until the
    // connected socket belongs to the tracked process.
    if (socket.connecting) socket.once("connect", () => { void authorize(); });
    else void authorize();
  });
  });
}

const directLoopback = loopbackTransport();

async function requestJson(
  url: string, options: RequestInit, timeoutMs: number, parent: AbortSignal, request: AiFetch
): Promise<unknown> {
  const abort = new AbortController();
  const cancel = () => abort.abort();
  if (parent.aborted) throw new AiError("AI request cancelled.");
  parent.addEventListener("abort", cancel, { once: true });
  const timer = setTimeout(cancel, timeoutMs);
  try {
    const response = await request(url, { ...options, signal: abort.signal, redirect: "error", cache: "no-store" });
    if (!response.ok) {
      await response.body?.cancel();
      if (response.status === 401 || response.status === 403) throw new AiError("The provider rejected authentication. Check the stored API key.");
      if (response.status === 404) throw new AiError("The provider did not find the endpoint or selected model.");
      if (response.status === 429) throw new AiError("The provider rate-limited the request or has reached its quota.");
      throw new AiError("The provider returned HTTP " + response.status + ".");
    }
    const length = response.headers.get("content-length");
    if (length !== null && Number(length) > RESPONSE_LIMIT) {
      await response.body?.cancel();
      throw new AiError("The provider response exceeded the size limit.");
    }
    const reader = response.body?.getReader();
    if (!reader) throw new AiError("The provider returned an empty response.");
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let bytes = 0;
    let output = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > RESPONSE_LIMIT) {
        await reader.cancel();
        throw new AiError("The provider response exceeded the size limit.");
      }
      output += decoder.decode(value, { stream: true });
    }
    if (abort.signal.aborted) throw new AiError("AI request interrupted.");
    try {
      return JSON.parse(output + decoder.decode());
    } catch {
      throw new AiError("The provider response was not valid JSON.");
    }
  } catch (error) {
    if (parent.aborted) throw new AiError("AI request cancelled.");
    if (abort.signal.aborted) throw new AiError("The AI provider timed out.");
    if ((error as { code?: string } | null)?.code === "ECONNREFUSED") throw new AiConnectionRefused("The local port refused the connection.");
    if (error instanceof AiError) throw error;
    throw new AiError("Could not reach the configured AI endpoint. Check that the provider is running and accepts this URL.");
  } finally {
    clearTimeout(timer);
    parent.removeEventListener("abort", cancel);
  }
}

export function createProvider(endpoint: AiEndpoint, key?: string, transport?: AiFetch): AiProvider {
  const request = transport ?? (endpoint.mode === "cloud" ? fetch : directLoopback);
  const ollama = endpoint.protocol === "ollama";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (key && !ollama) headers.Authorization = "Bearer " + key;
  return {
    endpoint,
    async listModels(signal) {
      const payload = record(await requestJson(endpoint.base + (ollama ? "/api/tags" : "/models"),
        { method: "GET", headers }, PROBE_MS, signal, request));
      const entries = ollama ? payload.models : payload.data;
      if (!Array.isArray(entries)) throw new AiError("The provider did not return a model list.");
      const models = new Map<string, AiModel>();
      for (const item of entries.slice(0, 256)) {
        if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
        const model = item as Record<string, unknown>;
        const name = ollama ? model.name ?? model.model : model.id;
        if (!validModel(name)) continue;
        const bytes = typeof model.size === "number" && model.size > 0 ? model.size : null;
        if (ollama && (bytes === null || model.remote_model || model.remote_host ||
            /(?:^|[\/:._-])(?:cloud|embed(?:ding)?)(?:$|[\/:._-])/i.test(name))) continue;
        models.set(name, { name, bytes });
      }
      return [...models.values()].sort((a, b) =>
        (a.bytes ?? Infinity) - (b.bytes ?? Infinity) || (a.name < b.name ? -1 : 1));
    },
    async complete(model, system, data, timeoutMs, signal, schema, budget) {
      if (!validModel(model)) throw new AiError("Select a valid model in Settings.");
      const messages = [{ role: "system", content: system }, { role: "user", content: data }];
      const body = ollama
        ? { model, messages, stream: false, format: schema ?? "json", keep_alive: "2m",
            think: false, options: { temperature: 0, num_ctx: budget?.context ?? 2048, num_predict: budget?.output ?? 400 } }
        : { model, messages, stream: false, temperature: 0.1, max_tokens: budget?.output ?? 700 };
      const response = record(await requestJson(endpoint.base + (ollama ? "/api/chat" : "/chat/completions"), {
        method: "POST", headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }, timeoutMs, signal, request));
      const choices = response.choices;
      const message = ollama ? response.message : Array.isArray(choices) && choices.length
        ? record(choices[0]).message : null;
      const content = record(message).content;
      if (typeof content !== "string" || !content.trim()) throw new AiResponseError("The model returned no usable text.");
      return content;
    },
  };
}

export const OLLAMA_MODELS = [
  { name: "qwen2.5-coder:1.5b", size: "986 MB", memory: 2.5, description: "Small coding model" },
  { name: "qwen3:1.7b", size: "1.4 GB", memory: 3.5, description: "General assistance and code" },
  { name: "qwen3.5:2b-q4_K_M", size: "1.9 GB", memory: 4.5, description: "General assistance and code" },
] as const;

export type OllamaProbe =
  | { kind: "ready"; version: string; models: AiModel[] }
  | { kind: "absent" | "conflict" | "unreachable" | "warming" };

function ollamaOrigin(target: AiEndpoint): string {
  if (target.protocol !== "ollama" || target.mode === "cloud") throw new AiError("Select a local Ollama endpoint.");
  return resolveEndpoint("local", "ollama", target.base, "")!.base;
}

export async function probeOllama(target: AiEndpoint, signal: AbortSignal, transport = directLoopback): Promise<OllamaProbe> {
  const base = ollamaOrigin(target);
  try {
    const version = record(await requestJson(base + "/api/version", { method: "GET" }, PROBE_MS, signal, transport)).version;
    if (typeof version !== "string" || !/^\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-+][A-Za-z0-9.-]{1,32})?$/.test(version)) {
      return { kind: "conflict" };
    }
    try {
      return { kind: "ready", version, models: await createProvider(target, undefined, transport).listModels(signal) };
    } catch {
      return { kind: "warming" };
    }
  } catch (error) {
    if (error instanceof AiConnectionRefused) return { kind: "absent" };
    return { kind: error instanceof AiError && /HTTP|unexpected|valid JSON|did not find|empty response/.test(error.message)
      ? "conflict" : "unreachable" };
  }
}

export interface OllamaProgress {
  completed: number;
  total: number;
}

export async function pullOllamaModel(target: AiEndpoint, model: string, signal: AbortSignal,
  progress: (value: OllamaProgress) => void, request = directLoopback): Promise<void> {
  if (!OLLAMA_MODELS.some(({ name }) => name === model)) throw new AiError("Choose a recommended Ollama model.");
  const base = ollamaOrigin(target);
  const deadline = AbortSignal.timeout(60 * 60 * 1_000);
  const combined = AbortSignal.any([signal, deadline]);
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  try {
    combined.throwIfAborted();
    const response = await request(base + "/api/pull", {
      method: "POST", redirect: "error", signal: combined, headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model, stream: true }),
    });
    reader = response.body?.getReader();
    if (!response.ok || !reader) throw new AiError("Ollama could not start the model download.");
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let pending = "";
    let received = 0;
    let complete = false;
    const layers = new Map<string, OllamaProgress>();
    function receive(line: string): void {
      if (!line.trim()) return;
      if (line.length > 16_384 || complete) throw new AiError("Ollama returned invalid download progress.");
      const item = record(JSON.parse(line));
      if (item.error) throw new AiError("Ollama reported a model download or verification failure.");
      if (item.status === "success") complete = true;
      const { digest, completed, total } = item;
      if (typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/i.test(digest) ||
          typeof completed !== "number" || !Number.isSafeInteger(completed) || completed < 0 ||
          typeof total !== "number" || !Number.isSafeInteger(total) || total < completed || total > 10e9) return;
      if (!layers.has(digest) && layers.size >= 32) throw new AiError("Ollama returned invalid download progress.");
      const old = layers.get(digest);
      if (old?.completed === completed && old.total === total) return;
      layers.set(digest, { completed, total });
      progress([...layers.values()].reduce((sum, layer) => ({
        completed: sum.completed + layer.completed, total: sum.total + layer.total,
      }), { completed: 0, total: 0 }));
    }
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > 32 * 1024 * 1024) throw new AiError("Ollama download progress exceeded its size limit.");
      const lines = (pending + decoder.decode(value, { stream: true })).split("\n");
      pending = lines.pop()!;
      for (const line of lines) receive(line);
      if (pending.length > 16_384) throw new AiError("Ollama returned invalid download progress.");
    }
    receive(pending + decoder.decode());
    combined.throwIfAborted();
    if (!complete) throw new AiError("Ollama disconnected before verifying the downloaded model.");
  } catch (error) {
    if (signal.aborted) throw new AiError("Model download cancelled. Ollama may retain reusable partial data.");
    if (deadline.aborted) throw new AiError("The model download timed out. Recheck the model list before retrying.");
    if (error instanceof AiError) throw error;
    throw new AiError("The Ollama model download failed. Recheck connectivity and free disk space.");
  } finally {
    await reader?.cancel().catch(() => undefined);
  }
}

export async function removeOllamaModel(target: AiEndpoint, model: string, signal: AbortSignal,
  request = directLoopback): Promise<void> {
  if (!validModel(model)) throw new AiError("Choose an installed Ollama model.");
  try {
    const response = await request(ollamaOrigin(target) + "/api/delete", {
      method: "DELETE", redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ model }),
    });
    await response.body?.cancel();
    if (response.ok) return;
  } catch {
    if (signal.aborted) throw new AiError("Model removal cancelled. Recheck the model list.");
  }
  throw new AiError("Ollama could not remove the model. Recheck the model list.");
}
