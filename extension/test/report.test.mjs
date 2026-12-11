import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { buildProjectReport, buildSarif, remediationEvidence, renderProjectMarkdown } from "../dist/report.mjs";
import { inspectReceipt, MAX_RECEIPT_BYTES, MAX_RECEIPT_SOURCE_BYTES, readBoundedReceiptFile, receiptChecksum, receiptDiskMatch } from "../dist/receipt.mjs";

test("remediation evidence distinguishes a proven write from scan verification", () => {
  const snapshot = {
    path: "settings.py", lineIndex: 4, ruleId: "B506", planDigest: "c".repeat(64),
    pre: { sha256: "a".repeat(64) }, post: { sha256: "b".repeat(64) },
  };
  const at = "2026-12-10T06:00:00.000Z";
  assert.equal(remediationEvidence(snapshot, { category: "rollback-failed" }, at), null);

  const applied = remediationEvidence(snapshot, { category: "applied" }, at);
  assert.equal(applied.diskWriteVerified, true);
  assert.equal(applied.line, 5);
  assert.equal(applied.scanVerification, "unavailable");
  assert.equal(applied.targetFindingsAfter, null);

  const restored = remediationEvidence(snapshot, { category: "undo-restored", verified: true }, at);
  assert.equal(restored.scanVerification, "finding-observed-after-undo");
  assert.equal(restored.targetFindingsAfter, null);
  assert.equal(restored.beforeSha256, applied.afterSha256);
  assert.equal(restored.afterSha256, applied.beforeSha256);
  assert.deepEqual(inspectReceipt(applied), { ok: true, fields: applied, checksum: "matches" });
  assert.deepEqual(inspectReceipt(restored), { ok: true, fields: restored, checksum: "matches" });
  assert.equal(receiptDiskMatch(applied, applied.afterSha256), "after");
  assert.equal(receiptDiskMatch(applied, restored.afterSha256), "before");
  assert.equal(receiptDiskMatch(applied, "d".repeat(64)), "different");
  assert.equal(receiptDiskMatch(applied, undefined), "unavailable");

  const reordered = Object.fromEntries(Object.entries(applied).reverse());
  assert.equal(inspectReceipt(reordered).checksum, "matches");
  assert.match(inspectReceipt({ ...applied, line: 6 }).reason, /checksum differs/);
  const forged = { ...applied, path: "../other.py" };
  assert.equal(inspectReceipt({ ...forged, receiptSha256: receiptChecksum(forged) }).ok, false);
  assert.equal(inspectReceipt({ ...applied, scanVerification: "fixed", targetFindingsAfter: 1 }).ok, false);
  assert.equal(inspectReceipt({ ...restored, operation: "apply" }).ok, false);
  const { receiptSha256, ...legacy } = applied;
  assert.equal(inspectReceipt({ ...legacy, schemaVersion: 1 }).checksum, "not-recorded");
  for (const path of ["/other.py", "C:/other.py", "tree/../other.py", "tree\\file.py", "tree/part:meta.py",
    "NUL.py", "tree/COM¹.py", "tree. /app.py", "tree/space /app.py", "tree/\u0000app.py", "x".repeat(256) + ".py"]) {
    const changed = { ...applied, path };
    assert.equal(inspectReceipt({ ...changed, receiptSha256: receiptChecksum(changed) }).ok, false, path);
  }
  const portable = { ...applied, path: "examples/Configuración flask.py" };
  assert.equal(inspectReceipt({ ...portable, receiptSha256: receiptChecksum(portable) }).ok, true);
});

test("receipt and source reads reject oversized and nonregular inputs", async () => {
  const directory = mkdtempSync(join(tmpdir(), "sentinel-receipt-"));
  try {
    assert.equal(await readBoundedReceiptFile(directory, MAX_RECEIPT_BYTES), undefined);
    const receipt = join(directory, "receipt.json");
    writeFileSync(receipt, Buffer.alloc(MAX_RECEIPT_BYTES, 32));
    assert.equal((await readBoundedReceiptFile(receipt, MAX_RECEIPT_BYTES)).byteLength, MAX_RECEIPT_BYTES);
    writeFileSync(receipt, Buffer.alloc(MAX_RECEIPT_BYTES + 1));
    assert.equal(await readBoundedReceiptFile(receipt, MAX_RECEIPT_BYTES), undefined);
    const source = join(directory, "source.py");
    writeFileSync(source, Buffer.alloc(MAX_RECEIPT_SOURCE_BYTES + 1));
    assert.equal(await readBoundedReceiptFile(source, MAX_RECEIPT_SOURCE_BYTES), undefined);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("SARIF retains coverage and inferred locations without copying source text", () => {
  const path = "folder/my #file.py";
  const report = buildSarif({
    phase: "partial",
    coverage: { incomplete: true, scanned: 1 },
    scanners: [{ name: "gitleaks", counts: { unavailable: 1 } }],
    findings: [{
      path, line: 9, ruleId: "CS-SQL-TAINT", cwe: 89, severity: "high", confidence: "medium",
      fingerprint: "hash", priority: 80, related: [],
      trace: [{ path: "entry.py", line: 2, kind: "source" }, { path, line: 9, kind: "sink" }],
      message: "raw text omitted",
      suppression: { reason: "Static fixture accepted for the review" },
    }],
  });
  const [run] = report.runs;
  const [result] = run.results;
  assert.equal(report.version, "2.1.0");
  assert.equal(run.invocations[0].executionSuccessful, false);
  assert.equal(run.properties.scanners[0].counts.unavailable, 1);
  assert.equal(result.level, "error");
  assert.equal(result.ruleIndex, 0);
  assert.equal(result.fingerprints["codeSentinel/v1"], "hash");
  assert.deepEqual(result.suppressions, [{
    kind: "external", status: "accepted", justification: "Static fixture accepted for the review",
  }]);
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, "folder/my%20%23file.py");
  assert.equal(result.codeFlows[0].threadFlows[0].locations[0].location.physicalLocation.region.startLine, 2);
  assert.ok(!JSON.stringify(report).includes("raw text omitted"));
});

test("changed trace sources mark exported findings for a re-scan without changing fingerprints", () => {
  const finding = { id: "stable", ruleId: "CS-SQL-TAINT", path: "sink.py", line: 5, col: null,
    severity: "high", confidence: "high", trace: [{ path: "entry.py", line: 1, kind: "source" }] };
  const scan = { findings: [finding], counts: { scanned: 2, discovered: 2 }, phase: "completed",
    scanners: [], skipped: [], failures: [] };
  const original = buildProjectReport(scan);
  const stale = buildProjectReport(scan, undefined, 0, new Set(["entry.py"]));
  assert.equal(stale.findings[0].fingerprint, original.findings[0].fingerprint);
  assert.equal(original.findings[0].stale, undefined);
  assert.equal(stale.findings[0].stale, true);
  assert.equal(buildSarif(stale).runs[0].results[0].properties.stale, true);
  assert.match(renderProjectMarkdown(stale), /Needs a re-scan/);
});
