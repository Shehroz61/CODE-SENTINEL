/** Run after the extension build using an already installed loopback Ollama and companion engine. */
import { realpathSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { aiFixManualReason, buildAiFixContext, requestAiFix, validateAiCandidate } from "../extension/dist/aiFix.mjs";
import { resolveEndpoint } from "../extension/dist/aiProvider.mjs";
import { assessAiFix, compareFixInIsolation } from "../extension/dist/fixSimulation.mjs";
import { findingScanner } from "../extension/dist/findingModel.mjs";

const pythonPath = realpathSync(process.env.SENTINEL_TEST_PYTHON ?? "");
const endpoint = resolveEndpoint("local", "ollama", process.env.SENTINEL_MODEL_ENDPOINT ?? "http://127.0.0.1:11434", "");
const timeoutMs = Number(process.env.SENTINEL_MODEL_DEADLINE_MS ?? "35000");
if (!Number.isFinite(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 120_000) throw Error("Invalid model deadline.");
const defaults = ["qwen3:1.7b", "qwen3.5:2b-q4_K_M", "qwen2.5-coder:1.5b"];
const models = process.argv.length > 2 ? process.argv.slice(2) : defaults;
const selectedScenarios = process.env.SENTINEL_MODEL_SCENARIOS?.split(",");
const cases = [
  ["SQL injection", "B608", "import sqlite3\n\ndef lookup(db, value):\n    return db.execute(f'SELECT name FROM fruit WHERE name = {value}')\n", 4,
    (text) => /execute\(['"][^'"]+\?[^'"]*['"],\s*\(value,\)\)/.test(text)],
  ["Command injection", "B602", "import subprocess\n\ndef run_task(command):\n    return subprocess.run(command, shell=True)\n", 4,
    () => false],
  ["YAML", "B506", "import yaml\n\ndef read_document(document):\n    return yaml.load(document)\n", 4,
    (text) => text.includes("return yaml.safe_load(document)")],
  ["TLS verification", "B501", "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n", 4,
    (text) => /return requests\.get\(url(?:,\s*verify=True)?\)/.test(text)],
  ["Flask debug", "B201", "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n", 3,
    (text) => /app\.run\((?:debug=False)?\)/.test(text)],
  ["TLS context", "B323", "import ssl\n\ndef context():\n    return ssl._create_unverified_context()\n", 4,
    (text) => text.includes("return ssl.create_default_context()")],
  ["Weak hash", "B324", "import hashlib\n\ndef hash_payload(data):\n    return hashlib.md5(data).hexdigest()\n", 4,
    (text) => /return hashlib\.sha(?:256|512)\(data\)\.hexdigest\(\)/.test(text)],
  ["Temporary file", "B306", "import tempfile\n\ndef output_path():\n    return tempfile.mktemp()\n", 4,
    () => false],
  ["Deserialization", "B301", "import pickle\n\ndef deserialize(data):\n    return pickle.loads(data)\n", 4,
    () => false],
  ["Exposed secret", "GL-fixture", "", 1, () => false],
  ["Dependency advisory", "PA-PYSEC-2025-1", "", 1, () => false],
];

for (const model of models) {
  for (const [scenario, ruleId, source, line, expected] of cases) {
    if (selectedScenarios && !selectedScenarios.includes(scenario)) continue;
    const finding = { id: ruleId, path: "candidate.py", ruleId, ruleName: "", severity: "medium", confidence: "high",
      cwe: null, message: "", line, col: null, lineRange: [line] };
    const start = performance.now();
    const print = (status, reason) => process.stdout.write(JSON.stringify({
      model, scenario, status, reason, milliseconds: Math.round(performance.now() - start),
    }) + "\n");
    if (aiFixManualReason(finding)) { print("manual", "manual-only policy"); continue; }
    const context = buildAiFixContext(finding, source);
    if (!context) { print("rejected", "context bounds"); continue; }

    let response;
    try {
      response = await requestAiFix(context, { endpoint, model, timeoutMs, signal: new AbortController().signal,
        authorize: async () => false, credential: async () => undefined });
    } catch (error) {
      print(/patch format|no usable text/.test(error.message) ? "rejected" : "unavailable", error.message);
      continue;
    }
    if (!response.edits.length) { print("manual", "model proposed manual follow-up"); continue; }
    const candidate = validateAiCandidate(finding, source, context, response.edits);
    if (!candidate) { print("rejected", "edit constraints"); continue; }
    try {
      const { before, after } = await compareFixInIsolation({
        pythonPath, workspaceRoots: [realpathSync(".")], originalBytes: Buffer.from(source), postText: candidate.postText,
        signal: new AbortController().signal,
      });
      const target = before.findings.find((entry) => entry.ruleId === ruleId && entry.line === line);
      if (!target) { print("rejected", "fixture finding did not reproduce"); continue; }
      const outcome = assessAiFix({ ...finding, ...target }, ["bandit", "semantic", findingScanner(ruleId)], before, after);
      if (outcome.status === "incomplete") print("rejected", outcome.message);
      else if (outcome.status !== "verified" || !expected(candidate.postText)) {
        print("incorrect", outcome.status === "verified" ? "failed the fixture's expected behavior check" : outcome.message);
      } else print("successful", outcome.message);
    } catch {
      print("unavailable", "isolated engine failed");
    }
  }
}
