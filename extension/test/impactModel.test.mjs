import assert from "node:assert/strict";
import test from "node:test";
import { parseChangeImpact } from "../dist/impactModel.mjs";
import { parseWebviewMessage } from "../dist/webviewMessages.mjs";

test("change impact accepts only bounded relationships between analyzed Python files", () => {
  const target = "target.py";
  const files = ["target.py", "work.py"];
  const edge = { path: "work.py", line: 1, imports: target, hops: 1, callers: [{ function: "revisión", line: 4 }] };
  const payload = { path: target, filesInspected: 2, filesSkipped: 0, limited: false, relationships: [edge] };
  assert.deepEqual(parseChangeImpact(payload, target, files), payload);
  for (const changes of [{ path: "../outside.py" }, { path: "elsewhere.py" }, { imports: "file.py:stream" }, { hops: 4 },
    { callers: [{ function: "<script>", line: 1 }] }, { line: -1 }, { callers: Array(5).fill(edge.callers[0]) }]) {
    assert.equal(parseChangeImpact({ ...payload, relationships: [{ ...edge, ...changes }] }, target, files), null);
  }
  assert.equal(parseChangeImpact({ ...payload, filesSkipped: 1 }, target, files), null);
});

test("change impact navigation carries an index and never a caller-supplied path", () => {
  const message = { type: "openImpactLocation", id: "finding", index: 0, caller: 3 };
  assert.deepEqual(parseWebviewMessage(message), message);
  assert.equal(parseWebviewMessage({ ...message, caller: 4 }), null);
  assert.equal(parseWebviewMessage({ ...message, path: "other.py" }), null);
  assert.equal(parseWebviewMessage({ type: "cancelChangeImpact", id: "finding" }), null);
});
