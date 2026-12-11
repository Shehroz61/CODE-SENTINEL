import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createProvider, OLLAMA_DEFAULT, resolveEndpoint } from "../extension/dist/aiProvider.mjs";
import { findingEvidence, makePrompt, requestAssistance, sourceShape } from "../extension/dist/aiEvidence.mjs";
import { EngineClient } from "../extension/dist/engineClient.mjs";
import { correlateFindings } from "../extension/dist/findingModel.mjs";

// Uses the installed engine and the same provider, evidence and validator as VS Code.
// Only the preinstalled 1.5B model and synthetic fixture metadata are used.
const root = fileURLToPath(new URL("../", import.meta.url));
const corpus = path.join(root, "benchmark", "intelligence");
const python = process.env.SENTINEL_TEST_PYTHON ?? path.join(root, ".sentinel", "venv",
  ...(process.platform === "win32" ? ["Scripts", "python.exe"] : ["bin", "python"]));
const modelName = "qwen2.5-coder:1.5b";
const signal = new AbortController().signal;
const automatic = resolveEndpoint("auto", "ollama", "", "");
const explicit = resolveEndpoint("local", "ollama", OLLAMA_DEFAULT, "");
const sorted = await createProvider(automatic).listModels(signal);
assert.equal(sorted[0]?.name, modelName, "The approved model must be first in the AUTO model list.");
const selected = sorted.find(({ name }) => name === modelName);
const versionResponse = await fetch(OLLAMA_DEFAULT + "/api/version", { signal: AbortSignal.timeout(1500) });
assert.ok(versionResponse.ok);
const { version } = await versionResponse.json();

const client = new EngineClient(python, corpus, () => {});
const cases = [
  { id: "automatic-explanation", entry: "sql_local.py", rule: "CS-SQL-TAINT", task: "explain", endpoint: automatic, model: "" },
  { id: "selected-cross-module-trace", entry: "sql_cross/entry.py", rule: "CS-SQL-TAINT", task: "trace", endpoint: explicit, model: modelName },
  { id: "selected-remediation", entry: "command_cross/entry.py", rule: "CS-COMMAND-TAINT", task: "remediation", endpoint: explicit, model: modelName },
  { id: "unavailable-model", entry: "sql_local.py", rule: "CS-SQL-TAINT", task: "explain", endpoint: explicit, model: "sentinel-test-not-installed" },
];
const results = [];
try {
  for (const { id, entry, rule, task, endpoint, model } of cases) {
    const scan = await client.request("scan.file", { path: entry, profile: "all" });
    const finding = correlateFindings(scan.findings, scan.evidence ?? []).find(({ ruleId }) => ruleId === rule);
    assert.ok(finding?.trace?.length, "The fixture should produce semantic evidence.");
    const lines = (await readFile(path.join(corpus, finding.path), "utf8")).split(/\r?\n/);
    const evidence = findingEvidence(finding, task, sourceShape(lines, finding.line));
    const { data, system } = makePrompt(evidence);
    const start = performance.now();
    const answer = await requestAssistance(evidence, finding.id, {
      endpoint, model, signal, timeoutMs: 90_000,
      authorize: () => assert.fail("Local inference must never ask for cloud authorization."),
      credential: () => assert.fail("Native Ollama must never request credentials."),
    });
    const durationMs = Math.round(performance.now() - start);
    const psResponse = await fetch(OLLAMA_DEFAULT + "/api/ps", { signal: AbortSignal.timeout(1500) });
    const loaded = psResponse.ok
      ? (await psResponse.json()).models.find(({ name }) => name === modelName) : undefined;
    results.push({
      id, mode: endpoint.mode, task, result: answer.source, model: answer.model,
      validModelResponse: answer.source === "local", providerMs: answer.latencyMs ?? null, durationMs,
      ...(answer.source === "deterministic" ? { reason: answer.message } : {}),
      traceSteps: finding.trace.length, traceFiles: new Set(finding.trace.map(({ path }) => path)).size,
      promptBytes: Buffer.byteLength(data) + Buffer.byteLength(system),
      sections: answer.sections.map(({ kind, references }) => ({ kind, references })),
      runtimeLoadedBytes: loaded?.size ?? null, runtimeVramBytes: loaded?.size_vram ?? null,
      runtimeContextTokens: loaded?.context_length ?? null,
    });
  }
} finally {
  await client.stop();
}
console.log(JSON.stringify({ runtime: "Ollama", version, selected, results }, null, 2));
assert.equal(client.exitCode, 0);
assert.ok(results.slice(0, -1).every(({ result }) => result === "local"), "At least one model response did not validate.");
assert.equal(results.at(-1).result, "deterministic");
assert.equal(results.at(-1).providerMs, null, "An unavailable model must never be invoked.");
