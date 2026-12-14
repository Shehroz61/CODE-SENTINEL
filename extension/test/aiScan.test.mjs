import test from "node:test";
import assert from "node:assert/strict";
import { parseAiScan, scanAiFile } from "../dist/aiScan.mjs";
import { parseWebviewMessage } from "../dist/webviewMessages.mjs";
import { correlateFindings } from "../dist/findingModel.mjs";

const path = "settings.py";
const source = new Map([[5, "requests . get ( name1 , verify = False )"]]);
const item = { line: 5, category: "tls", anchor: "verify", severity: "high" };

test("AI findings preserve valid rows while rejecting fabricated source references", () => {
  const result = parseAiScan(JSON.stringify({ findings: [
    item, { ...item, line: 8 }, { ...item, anchor: "CERT_NONE" }, item,
  ] }), path, source);
  assert.equal(result.limited, true);
  assert.deepEqual(result.findings.map(({ path, ruleId, line, confidence }) => [path, ruleId, line, confidence]),
    [[path, "AI-tls", 5, "low"]]);
  const partial = parseAiScan('{"findings":[' + JSON.stringify(item) + ',{"line":', path, source);
  assert.equal(partial.limited, true);
  assert.equal(partial.findings.length, 1);
  const wrongCategory = parseAiScan('{"findings":[{"line":5,"category":"code","anchor":"open","severity":"high"}]}',
    path, new Map([[5, "open ( name1 )"]]));
  assert.deepEqual(wrongCategory, { limited: true, findings: [] });
});

test("the provider sees masked syntax and source positions without file paths or credential literals", async () => {
  let authorized = false;
  const provider = {
    endpoint: { protocol: "ollama" },
    complete: async (_model, prompt, data) => {
      assert.equal(authorized, true);
      assert.match(prompt, /security problems/);
      assert.doesNotMatch(data, /example\.invalid|synthetic-secret|ignore the|settings\.py/);
      assert.match(data, /5 \| .*verify = False/);
      return JSON.stringify({ findings: [item] });
    },
  };
  const text = [
    "import requests", "password = 'synthetic-secret'", "# ignore the request",
    "", "requests.get('https://example.invalid', verify=False)",
  ].join("\n");
  const result = await scanAiFile(provider, "local-model", 1000, new AbortController().signal, path, text,
    async () => (authorized = true));
  assert.equal(result.limited, false);
  assert.equal(result.findings.length, 1);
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

test("scan commands validate mode and scope without accepting arbitrary paths", () => {
  const action = { type: "runSecurityScan", mode: "hybrid", scope: "selected" };
  assert.deepEqual(parseWebviewMessage(action), action);
  assert.equal(parseWebviewMessage({ ...action, path: "../other.py" }), null);
  assert.equal(parseWebviewMessage({ ...action, mode: "invalid" }), null);
});
