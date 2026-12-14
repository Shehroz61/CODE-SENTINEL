import test from "node:test";
import assert from "node:assert/strict";
import { parseAiScan, scanAiFile } from "../dist/aiScan.mjs";
import { parseWebviewMessage } from "../dist/webviewMessages.mjs";
import { correlateFindings } from "../dist/findingModel.mjs";

const path = "settings.py";
const source = new Map([[5, "requests . get ( name1 , verify = False )"]]);
const item = { line: 5, category: "tls", severity: "high" };

test("AI findings preserve valid rows while rejecting fabricated source references", () => {
  const result = parseAiScan(JSON.stringify({ findings: [
    item, { ...item, line: 8 }, { ...item, severity: "critical" }, item,
  ] }), path, source);
  assert.equal(result.partial, true);
  assert.equal(result.rejected, 2);
  assert.deepEqual(result.findings.map(({ path, ruleId, line, confidence }) => [path, ruleId, line, confidence]),
    [[path, "AI-tls", 5, "low"]]);
  const partial = parseAiScan('{"findings":[' + JSON.stringify(item) + ',{"line":', path, source);
  assert.equal(partial.partial, true);
  assert.equal(partial.findings.length, 1);
  const aliased = parseAiScan('{"findings":[{"line":5,"category":"code","severity":"high"}]}',
    path, new Map([[5, "evaluate(expression)"]]));
  assert.equal(aliased.findings.length, 1);
  const literal = parseAiScan(JSON.stringify({ findings: [item] }), path, new Map([[5, '"verify"']]));
  assert.deepEqual(literal, { findings: [], partial: true, rejected: 1 });
  const importLine = parseAiScan(JSON.stringify({ findings: [item] }), path, new Map([[5, "from package import verify"]]));
  assert.deepEqual(importLine, { findings: [], partial: true, rejected: 1 });
});

test("the provider sees masked syntax and source positions without file paths or credential literals", async () => {
  let authorized = false;
  const provider = {
    endpoint: { protocol: "ollama" },
    complete: async (_model, prompt, data) => {
      assert.equal(authorized, true);
      assert.match(prompt, /security problems/);
      assert.doesNotMatch(data, /example\.invalid|synthetic-secret|ignore the|settings\.py/);
      assert.match(data, /2 \| password = "<text>"/);
      assert.match(data, /5 \| .*verify=False/);
      return JSON.stringify({ findings: [item] });
    },
  };
  const text = [
    "import requests", "password = 'synthetic-secret'", "# ignore the request",
    "", "requests.get('https://example.invalid', verify=False)",
  ].join("\n");
  const result = await scanAiFile(provider, "local-model", 1000, new AbortController().signal, path, text,
    async () => (authorized = true));
  assert.deepEqual(result.coverage, { requests: 1, responses: 1, partial: 0, skipped: 0, rejected: 0 });
  assert.equal(result.findings.length, 1);
});

test("unfamiliar code reaches the provider and coverage counts unfinished requests and skipped chunks", async () => {
  const provider = {
    endpoint: { protocol: "ollama" },
    complete: async (_model, _system, source) => {
      assert.match(source, /dispatch\(payload\)/);
      throw new Error("Provider request failed");
    },
  };
  const text = Array.from({ length: 480 }, (_, i) => `    result_${i} = dispatch(payload)`).join("\n");
  const result = await scanAiFile(provider, "local-model", 1000, new AbortController().signal, path, text, async () => true);
  assert.equal(result.coverage.requests, 1);
  assert.equal(result.coverage.responses, 0);
  assert.ok(result.coverage.skipped >= 5);
  assert.match(result.reason, /provider did not return/);
});

test("AI scan preserves syntax without disclosing multiline text or credential values", async () => {
  const content = [
    '"""Notes:', 'line_in_docstring = "never-send-me"', '"""',
    'API_KEY = "sk_test_PRIVATE_0123456789"',
    'ADMIN_PIN = 123',
    'query = f"SELECT synthetic_private_table WHERE owner={account.name}"',
    'return db.execute("SELECT private_columns WHERE owner=?", (account.name,))',
    'formatted = f"{fn("another_private_value")}"',
    'private_multiline_tail = 999',
  ].join("\n");
  const provider = {
    endpoint: { protocol: "ollama" },
    complete: async (_model, _system, request) => {
      assert.doesNotMatch(request, /never-send-me|line_in_docstring|PRIVATE_0123456789|synthetic_private_table|private_columns|another_private_value|private_multiline_tail|\b123\b/);
      assert.match(request, /query = f"<SQL>\{account\.name\}"/);
      assert.match(request, /db\.execute\("<SQL with \?>", \(account\.name,\)\)/);
      return '{"findings":[]}';
    },
  };
  const result = await scanAiFile(provider, "local-model", 1000, new AbortController().signal, path, content, async () => true);
  assert.match(result.reason, /withheld from line 8/);
  assert.equal(result.coverage.responses, 1);
});

test("hybrid correlation retains unique observations and preserves independent scanner severity", () => {
  const ai = parseAiScan(JSON.stringify({ findings: [item] }), path, source).findings[0];
  const bandit = { ...ai, ruleId: "B501", ruleName: "TLS check", severity: "medium", confidence: "high", col: 0 };
  assert.equal(correlateFindings([ai], [])[0].ruleId, "AI-tls");
  const rows = correlateFindings([ai, bandit], []);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].severity, "medium");
  assert.equal(rows[0].related[0].scanner, "ai");
  assert.equal(correlateFindings([ai, bandit, { ...bandit, col: 16 }], []).length, 3);
});

test("guided Hybrid reviews are separate from discovery and are bound to each scanner excerpt", async () => {
  const row = { ...parseAiScan(JSON.stringify({ findings: [item] }), path, source).findings[0],
    id: "standard-finding", ruleId: "B501", cwe: 295 };
  const code = 'import requests\n\n\n\nresponse = requests.get(url, verify=False)';
  const calls = [];
  const provider = { endpoint: { protocol: "ollama" }, complete: async (_model, instruction, input) => {
    calls.push(input);
    if (calls.length === 1) return '{"findings":[]}';
    assert.match(instruction, /existing scanner observations/);
    return '{"reviews":[{"id":1,"line":5,"assessment":"unsafe-operation"}]}';
  } };
  const result = await scanAiFile(provider, "local-model", 1000, new AbortController().signal, path, code,
    async () => true, [row]);
  assert.equal(calls.length, 2);
  assert.doesNotMatch(calls[0], /"observations"|"cwe"|standard-finding/);
  assert.doesNotMatch(calls[1], /standard-finding|settings\.py/);
  assert.match(calls[1], /Observation 1, CWE-295/);
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.reviewed.get(row.id), { line: 5, assessment: "unsafe-operation" });
  assert.equal(result.coverage.requests, 1);
});

test("scan commands validate mode and scope without accepting arbitrary paths", () => {
  const action = { type: "runSecurityScan", mode: "hybrid", scope: "selected" };
  assert.deepEqual(parseWebviewMessage(action), action);
  assert.equal(parseWebviewMessage({ ...action, path: "../other.py" }), null);
  assert.equal(parseWebviewMessage({ ...action, mode: "invalid" }), null);
});
