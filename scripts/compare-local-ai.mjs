import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createProvider, OLLAMA_DEFAULT, resolveEndpoint } from "../extension/dist/aiProvider.mjs";
import { findingEvidence, makePrompt, requestAssistance, sourceShape } from "../extension/dist/aiEvidence.mjs";
import { EngineClient } from "../extension/dist/engineClient.mjs";
import { correlateFindings } from "../extension/dist/findingModel.mjs";

// Benchmark one already-installed model. Output contains validated answers to
// synthetic fixtures for manual rating. Redirect it to ignored local storage.
const root = fileURLToPath(new URL("../", import.meta.url));
const corpus = path.join(root, "benchmark", "intelligence");
const python = process.env.SENTINEL_TEST_PYTHON ?? path.join(root, ".sentinel", "venv",
  ...(process.platform === "win32" ? ["Scripts", "python.exe"] : ["bin", "python"]));
const model = process.argv[2];
assert.ok(model, "Pass an exact installed Ollama tag.");
const endpoint = resolveEndpoint("local", "ollama", OLLAMA_DEFAULT, "");
const signal = new AbortController().signal;
const timeoutMs = 60_000;

async function api(route, body) {
  const response = await fetch(OLLAMA_DEFAULT + "/api/" + route, {
    signal: AbortSignal.timeout(5_000),
    redirect: "error",
    ...(body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
  });
  assert.ok(response.ok, "Ollama " + route + " returned HTTP " + response.status);
  return response.json();
}

const eligible = await createProvider(endpoint).listModels(signal);
assert.ok(eligible.some(({ name }) => name === model), "Use an installed local chat tag.");
const { version } = await api("version");
const installed = (await api("tags")).models.find(({ name }) => name === model);
const client = new EngineClient(python, corpus, () => {});
const inputs = [];
try {
  for (const [entry, rule, task] of [
    ["sql_local.py", "CS-SQL-TAINT", "explain"],
    ["sql_cross/entry.py", "CS-SQL-TAINT", "trace"],
    ["command_cross/entry.py", "CS-COMMAND-TAINT", "remediation"],
  ]) {
    const scan = await client.request("scan.file", { path: entry, profile: "all" });
    const finding = correlateFindings(scan.findings, scan.evidence ?? []).find(({ ruleId }) => ruleId === rule);
    assert.ok(finding?.trace?.length, "Expected a semantic trace from the fixed fixture.");
    const text = await readFile(path.join(corpus, finding.path), "utf8");
    const pkg = findingEvidence(finding, task, sourceShape(text.split(/\r?\n/), finding.line));
    const prompt = JSON.stringify(makePrompt(pkg));
    inputs.push({ finding, pkg, promptSha256: createHash("sha256").update(prompt).digest("hex") });
  }
} finally {
  await client.stop();
}
assert.equal(client.exitCode, 0);

const loadedModels = async () => (await api("ps")).models;
const unload = async () => {
  if ((await loadedModels()).some(({ name }) => name === model)) {
    await api("generate", { model, keep_alive: 0, stream: false });
  }
};
await unload();
assert.equal((await loadedModels()).length, 0, "Benchmark requires an idle server with no model loaded.");
const trials = [];
try {
  for (const [index, { finding, pkg, promptSha256 }] of [inputs[0], ...inputs].entries()) {
    const resident = (await loadedModels()).some(({ name }) => name === model);
    const start = performance.now();
    const answer = await requestAssistance(pkg, finding.id, {
      endpoint, model, signal, timeoutMs,
      credential: () => assert.fail("Unexpected credentials"),
      authorize: () => assert.fail("Unexpected cloud request"),
    });
    const durationMs = Math.round(performance.now() - start);
    const loaded = (await loadedModels()).find(({ name }) => name === model);
    const traceRefs = pkg.deterministic.find(({ kind }) => kind === "trace")?.references;
    const expectedEndpoints = traceRefs?.length > 1 ? [traceRefs[0], traceRefs.at(-1)] : [];
    const cited = answer.source === "local" ? answer.sections.find(({ kind }) => kind === "trace")?.references ?? [] : [];
    trials.push({
      case: pkg.task, run: index, residency: resident ? "warm" : "cold", promptSha256, durationMs,
      responseValidated: answer.source === "local",
      ...(answer.source === "local" ? { sections: answer.sections } : { fallback: answer.message }),
      traceEndpointsCited: expectedEndpoints.filter((id) => cited.includes(id)).length,
      traceEndpointsExpected: expectedEndpoints.length,
      evidence: answer.evidence,
      runtimeLoadedBytes: loaded?.size ?? null, runtimeVramBytes: loaded?.size_vram ?? null,
      runtimeContextTokens: loaded?.context_length ?? null,
    });
  }
} finally {
  await unload();
}
console.log(JSON.stringify({ version, model, digest: installed.digest, bytes: installed.size,
  quantization: installed.details.quantization_level, timeoutMs, trials }, null, 2));
