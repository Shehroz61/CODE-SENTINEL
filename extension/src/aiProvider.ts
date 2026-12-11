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
type AiFetch = (url: string, options: RequestInit) => Promise<Response>;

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
  complete(model: string, system: string, data: string, timeoutMs: number, signal: AbortSignal, schema?: object): Promise<string>;
}

export class AiError extends Error {}
export class AiResponseError extends AiError {}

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
const directLoopback: AiFetch = (url, options) => new Promise((resolve, reject) => {
  const endpoint = new URL(url);
  if (!["127.0.0.1", "[::1]"].includes(endpoint.hostname)) {
    reject(new AiError("Local AI endpoints must use loopback."));
    return;
  }
  const secure = endpoint.protocol === "https:";
  const transport = secure ? https : http;
  const request = transport.request(endpoint, {
    method: options.method, headers: options.headers as Record<string, string>,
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
  request.end(typeof options.body === "string" ? options.body : undefined);
});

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
    async complete(model, system, data, timeoutMs, signal, schema) {
      if (!validModel(model)) throw new AiError("Select a valid model in Settings.");
      const messages = [{ role: "system", content: system }, { role: "user", content: data }];
      const body = ollama
        ? { model, messages, stream: false, format: schema ?? "json", keep_alive: "30s",
            think: false, options: { temperature: 0, num_ctx: 2048, num_predict: 400 } }
        : { model, messages, stream: false, temperature: 0.1, max_tokens: 700 };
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
