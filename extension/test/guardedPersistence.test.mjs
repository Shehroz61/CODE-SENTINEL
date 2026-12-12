import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { replaceReviewedSource, sourceIdentity } from "../dist/guardedPersistence.mjs";
import { decodeSource } from "../dist/recovery.mjs";

test("guarded replacement and inverse preserve the approved bytes and detect a changed identity", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-guarded-"));
  const file = join(dir, "source.py");
  const before = Buffer.from("\uFEFFvalue = False\r\n");
  const after = Buffer.from("\uFEFFvalue = True\r\n");
  const original = decodeSource(before);
  const replacement = decodeSource(after);
  try {
    writeFileSync(file, before);
    const identity = sourceIdentity(file);
    let checks = 0;
    assert.equal(replaceReviewedSource(file, identity, original, replacement, () => ++checks === 1), null);
    assert.deepEqual(readFileSync(file), before);
    assert.deepEqual(readdirSync(dir), ["source.py"]);
    const persisted = replaceReviewedSource(file, identity, original, replacement, () => true);
    assert.ok(persisted);
    assert.equal(persisted, sourceIdentity(file));
    assert.deepEqual(readFileSync(file), after);
    assert.equal(replaceReviewedSource(file, identity, replacement, original, () => true), null);
    assert.ok(replaceReviewedSource(file, persisted, replacement, original, () => true));
    assert.deepEqual(readFileSync(file), before);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a failed Windows stage leaves the original file and its identity intact", { skip: process.platform !== "win32" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-readonly-"));
  const file = join(dir, "source.py");
  const before = Buffer.from("value = False\n");
  try {
    writeFileSync(file, before);
    chmodSync(file, 0o444);
    const identity = sourceIdentity(file);
    assert.throws(() => replaceReviewedSource(file, identity, decodeSource(before),
      decodeSource(Buffer.from("value = True\n")), () => true), /EACCES|EPERM/);
    assert.deepEqual(readFileSync(file), before);
    assert.equal(sourceIdentity(file), identity);
    assert.deepEqual(readdirSync(dir), ["source.py"]);
  } finally {
    for (const entry of readdirSync(dir)) chmodSync(join(dir, entry), 0o666);
    rmSync(dir, { recursive: true, force: true });
  }
});
