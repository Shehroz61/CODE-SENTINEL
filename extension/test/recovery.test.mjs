// M8-R1 recovery contract: byte-level snapshot binding, U1..U4, TTL boundaries,
// single use and retry, encoding/BOM/EOL, inverse identity, failure injection
// (applyEdit, save, rollback), revert-to-disk, event-fold determinism and
// document-lifecycle invalidation.  No VS Code is needed: the runner takes the
// same `RecoveryHost` interface the controller adapts.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "recovery.mjs");
const missing = existsSync(bundlePath)
  ? false
  : "dist/recovery.mjs is missing: run `npm run build` first";

let model;

async function load() {
  if (model === undefined) {
    model = await import(pathToFileURL(bundlePath).href);
  }
  return model;
}

const PRE = "import yaml\n\ndef load(p):\n    return yaml.load(p)\n";
const POST = PRE.replace("yaml.load", "yaml.safe_load");
const encoder = new TextEncoder();

function snapshotInput(overrides = {}) {
  return {
    id: "s1",
    sessionId: "sess",
    path: "a.py",
    uri: "file:///a.py",
    ruleId: "B506",
    lineIndex: 3,
    startCharacter: 16,
    endCharacter: 20,
    before: "load",
    after: "safe_load",
    documentVersion: 4,
    preBytes: encoder.encode(PRE),
    postText: POST,
    nowMs: 1_000,
    ...overrides,
  };
}

function makeSnapshot(overrides = {}) {
  return snapshotInput(overrides);
}

async function snapshotOrThrow(overrides = {}) {
  const m = await load();
  const result = m.createRecoverySnapshot(makeSnapshot(overrides));
  assert.equal(result.ok, true, JSON.stringify(result));
  return { m, snapshot: result.snapshot };
}

function fakeHost(snapshot, options = {}) {
  const state = {
    disk:
      options.disk ??
      (awaitEncode(snapshot.pre.text, snapshot.pre.encoding)),
    buffer: options.buffer ?? snapshot.pre.text,
    version: options.version ?? snapshot.documentVersion,
    dirty: options.dirty ?? false,
    applyOk: options.applyOk ?? true,
    saveOk: options.saveOk ?? true,
    failInverse: options.failInverse ?? false,
    wrongDiskOnce: options.wrongDiskOnce ?? false,
    // On the undo save (buffer is the pre-image) write this text instead, so the
    // restored disk can be proven to mismatch the recorded pre-image.
    wrongUndoDisk: options.wrongUndoDisk ?? undefined,
    rescan:
      options.rescan ?? {
        scanSucceeded: true,
        cancelled: false,
        schemaRejected: 0,
        findings: [],
      },
    dynamicRescan: options.rescan === undefined,
  };
  const calls = {
    edits: [],
    saves: 0,
    reverts: 0,
    rescans: 0,
    diskWrites: 0,
  };
  return {
    state,
    calls,
    async readDisk() {
      return state.disk;
    },
    bufferText() {
      return state.buffer;
    },
    documentVersion() {
      return state.version;
    },
    isDirty() {
      return state.dirty;
    },
    isCurrentDocument(uri) {
      return uri === snapshot.uri;
    },
    async applyEdit(edit) {
      calls.edits.push(edit);
      if (!state.applyOk) {
        return false;
      }
      if (state.failInverse && edit.before === "safe_load") {
        return false;
      }
      const next = applyEditText(state.buffer, edit);
      if (next === null) {
        return false;
      }
      state.buffer = next;
      state.dirty = true;
      state.version += 1;
      return true;
    },
    async save() {
      calls.saves += 1;
      if (!state.saveOk) {
        return false;
      }
      const bytes = encodeSync(state.buffer, snapshot.pre.encoding);
      calls.diskWrites += 1;
      if (state.wrongUndoDisk !== undefined && state.buffer === PRE) {
        state.disk = encodeSync(state.wrongUndoDisk, snapshot.pre.encoding);
      } else {
        state.disk = state.wrongDiskOnce ? encodeSync(PRE, snapshot.pre.encoding) : bytes;
      }
      state.dirty = false;
      return true;
    },
    async revertToDisk(_expected, _disk, inverse) {
      calls.reverts += 1;
      if (state.failInverse && inverse?.before === "safe_load") {
        return false;
      }
      const image = decodeBytes(state.disk);
      if (image === null) {
        return false;
      }
      state.buffer = image.text;
      state.dirty = false;
      state.version += 1;
      return true;
    },
    async rescan() {
      calls.rescans += 1;
      if (!state.dynamicRescan) {
        return state.rescan;
      }
      return {
        scanSucceeded: true,
        cancelled: false,
        schemaRejected: 0,
        findings: state.buffer.includes("yaml.load(")
          ? [{ ruleId: "B506", line: 4, path: "a.py", col: 16 }]
          : [],
      };
    },
  };
}

let helpers = null;

async function h() {
  if (helpers === null) {
    const m = await load();
    helpers = {
      applyEditText: m.applyValidatedEdit,
      encodeText: m.encodeSource,
      decodeBytes: m.decodeSource,
    };
  }
  return helpers;
}

function awaitEncode(text, encoding) {
  // The fake host is built from a snapshot, so the encoding is already known.
  return encodeSync(text, encoding);
}

function encodeSync(text, encoding) {
  const body = new TextEncoder().encode(text);
  if (encoding === "utf-8-bom") {
    const out = new Uint8Array(body.length + 3);
    out.set([0xef, 0xbb, 0xbf], 0);
    out.set(body, 3);
    return out;
  }
  return body;
}

function applyEditText(text, edit) {
  const parts = text.split(/(\r\n|\r|\n)/);
  const index = edit.lineIndex * 2;
  if (index >= parts.length) {
    return null;
  }
  const line = parts[index];
  if (line !== edit.lineText) {
    return null;
  }
  if (line.slice(edit.startCharacter, edit.endCharacter) !== edit.before) {
    return null;
  }
  parts[index] =
    line.slice(0, edit.startCharacter) + edit.after + line.slice(edit.endCharacter);
  return parts.join("");
}

function decodeBytes(bytes) {
  let body = bytes;
  let encoding = "utf-8";
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    body = bytes.subarray(3);
    encoding = "utf-8-bom";
  }
  try {
    return {
      text: new TextDecoder("utf-8", { fatal: true }).decode(body),
      encoding,
    };
  } catch {
    return null;
  }
}

test("a snapshot binds the plan, both images and the inverse edit", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  assert.equal(snapshot.pre.text, PRE);
  assert.equal(snapshot.post.text, POST);
  assert.equal(snapshot.inverseEdit.before, "safe_load");
  assert.equal(snapshot.inverseEdit.after, "load");
  assert.equal(snapshot.pre.sha256.length, 64);
  assert.equal(snapshot.post.sha256.length, 64);
  assert.notEqual(snapshot.pre.sha256, snapshot.post.sha256);
  assert.equal(snapshot.expiresAtMs - snapshot.createdAtMs, m.RECOVERY_TTL_MS);
  assert.equal(m.applyValidatedEdit(snapshot.post.text, snapshot.inverseEdit), PRE);
  assert.equal(m.applyValidatedEdit(PRE, snapshot.forwardEdit), POST);
});

test("a post-image that does not follow from the forward edit is refused", { skip: missing }, async () => {
  const m = await load();
  const bad = m.createRecoverySnapshot(makeSnapshot({ postText: PRE + "# other\n" }));
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "edit-mismatch");

  const wrongRange = m.createRecoverySnapshot(makeSnapshot({ startCharacter: 17 }));
  assert.equal(wrongRange.ok, false);
  assert.equal(wrongRange.code, "plan-mismatch");

  const nonUtf8 = m.createRecoverySnapshot(
    makeSnapshot({ preBytes: new Uint8Array([0xff, 0xfe, 0x00]) })
  );
  assert.equal(nonUtf8.ok, false);
  assert.equal(nonUtf8.code, "unsupported-encoding");
});

test("U1, U2, U3 and U4 are evaluated independently", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const applied = { ...snapshot, postDocumentVersion: 9 };

  const clean = m.evaluateUndoGuards(applied, {
    diskBytes: encodeSync(POST, "utf-8"),
    bufferText: POST,
    isDirty: false,
    documentVersion: 9,
  });
  assert.deepEqual(
    clean.guards.map((guard) => [guard.id, guard.ok]),
    [["U1", true], ["U2", true], ["U3", true], ["U4", true]]
  );

  const dirty = m.evaluateUndoGuards(applied, {
    diskBytes: encodeSync(POST, "utf-8"),
    bufferText: POST,
    isDirty: true,
    documentVersion: 9,
  });
  assert.equal(dirty.guards[0].id, "U1");
  assert.equal(dirty.guards[0].ok, false);
  assert.equal(dirty.guards[1].ok, true);

  const version = m.evaluateUndoGuards(applied, {
    diskBytes: encodeSync(POST, "utf-8"),
    bufferText: POST,
    isDirty: false,
    documentVersion: 10,
  });
  assert.equal(version.guards[0].ok, false);

  const wrongDisk = encodeSync(POST.replace("load", "load"), "utf-8");
  wrongDisk[wrongDisk.length - 1] = 0x20;
  const disk = m.evaluateUndoGuards(applied, {
    diskBytes: wrongDisk,
    bufferText: POST,
    isDirty: false,
    documentVersion: 9,
  });
  assert.equal(disk.guards[0].ok, true, "U1 must not absorb a disk failure");
  assert.equal(disk.guards[1].ok, false, "U2 disk hash");
  assert.equal(disk.guards[2].ok, false, "U3 decoded text");

  const buffer = m.evaluateUndoGuards(applied, {
    diskBytes: encodeSync(POST, "utf-8"),
    bufferText: POST + " ",
    isDirty: false,
    documentVersion: 9,
  });
  assert.equal(buffer.guards[3].id, "U4");
  assert.equal(buffer.guards[3].ok, false);
  assert.equal(buffer.guards[1].ok, true, "U4 failure must not hide U2");
});

test("the 30-minute TTL is enforced at the boundary and the snapshot is unusable after it", { skip: missing }, async () => {
  const start = 10_000;
  const { m, snapshot } = await snapshotOrThrow({ nowMs: start });
  const expiry = start + m.RECOVERY_TTL_MS;
  assert.equal(m.snapshotActive(snapshot, start), true);
  assert.equal(m.snapshotActive(snapshot, expiry - 1), true);
  assert.equal(m.snapshotActive(snapshot, expiry), false, "expiry instant is not active");

  let now = start;
  const ledger = new m.RecoveryLedger("sess", () => now);
  ledger.stage(snapshot);
  assert.equal(ledger.begin(snapshot.id).ok, true);
  ledger.release(snapshot.id, "apply-retryable", "retry");
  now = expiry;
  const begin = ledger.begin(snapshot.id);
  assert.equal(begin.ok, false);
  assert.equal(begin.code, "expired");
  assert.equal(ledger.fold().snapshots[snapshot.id].state, "expired");
});

test("a snapshot supports one successful undo; a second use is refused", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const applied = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(applied.category, "applied", JSON.stringify(applied));
  const stored = ledger.mostRecentApplied();
  assert.ok(stored !== undefined);
  assert.equal(stored.postDocumentVersion, host.state.version);

  const undo = await m.undoSnapshot(stored, host, ledger);
  assert.equal(undo.category, "undo-restored", JSON.stringify(undo));
  assert.equal(undo.verified, true);
  assert.equal(host.state.buffer, PRE);
  assert.equal(ledger.mostRecentApplied(), undefined);

  const again = await m.undoSnapshot(stored, host, ledger);
  assert.equal(again.category, "terminal-refusal");
  assert.match(again.message, /no longer available/);
});

test("an apply that cannot be saved is retryable, discards the buffer and never writes disk", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, { saveOk: false });
  const before = host.state.disk;

  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "save-failure", JSON.stringify(outcome));
  assert.equal(host.calls.diskWrites, 0, "no disk write on a failed save");
  assert.equal(host.calls.reverts, 1, "buffer is reloaded from disk");
  assert.deepEqual(host.state.disk, before);
  assert.equal(host.state.buffer, PRE);
  assert.equal(ledger.list().length, 1, "the snapshot stays retryable");
  assert.equal(ledger.get(snapshot.id).documentVersion, host.state.version);

  // Retry with a working save succeeds.
  host.state.saveOk = true;
  const retry = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(retry.category, "applied", JSON.stringify(retry));
});

test("a refused WorkspaceEdit is retryable and changes nothing", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, { applyOk: false });
  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "retryable");
  assert.equal(host.calls.saves, 0);
  assert.equal(host.state.buffer, PRE);
  assert.equal(ledger.list().length, 1);

  const retry = await m.undoSnapshot(snapshot, host, ledger);
  assert.equal(retry.category, "terminal-refusal", "nothing was applied, so nothing is undoable");
});

test("a failed save and failed restoration require manual recovery for apply and undo", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  for (const action of ["apply", "undo"]) {
    const ledger = new m.RecoveryLedger("sess", () => 2_000);
    ledger.stage(snapshot);
    const host = fakeHost(snapshot);
    if (action === "undo") {
      assert.equal((await m.applySnapshot(snapshot, host, ledger)).category, "applied");
    }
    host.state.saveOk = false;
    host.revertToDisk = async () => false;
    const outcome = await (action === "apply"
      ? m.applySnapshot(snapshot, host, ledger)
      : m.undoSnapshot(ledger.mostRecentApplied(), host, ledger));
    assert.equal(outcome.category, "rollback-failed");
    assert.equal(host.state.buffer, action === "apply" ? POST : PRE);
    assert.equal(decodeBytes(host.state.disk).text, action === "apply" ? PRE : POST);
    assert.equal(ledger.fold().snapshots[snapshot.id].state, "invalidated");
    assert.deepEqual(ledger.list(), []);
  }
});

test("a verified restoration after an undo save failure adopts the version and allows retry", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  await m.applySnapshot(snapshot, host, ledger);
  host.state.saveOk = false;
  const failure = await m.undoSnapshot(ledger.mostRecentApplied(), host, ledger);
  assert.equal(failure.category, "save-failure");
  assert.equal(ledger.mostRecentApplied().postDocumentVersion, host.state.version);
  assert.equal(ledger.fold().snapshots[snapshot.id].state, "applied");
  host.state.saveOk = true;
  assert.equal((await m.undoSnapshot(ledger.mostRecentApplied(), host, ledger)).category, "undo-restored");
});

test("an intervening edit before saving is neither saved nor restored over", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const applyEdit = host.applyEdit;
  host.applyEdit = async (edit) => {
    assert.equal(await applyEdit(edit), true);
    host.state.buffer += "# user's edit\n";
    host.state.version += 1;
    return true;
  };
  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "terminal-refusal");
  assert.equal(host.state.buffer, POST + "# user's edit\n");
  assert.equal(decodeBytes(host.state.disk).text, PRE);
  assert.equal(host.calls.saves, 0);
  assert.equal(host.calls.reverts, 0);
});

test("a disk that no longer matches the pre-image is a terminal refusal with no write", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, { disk: encodeSync(PRE + "# disk edit\n", "utf-8") });
  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "terminal-refusal");
  assert.equal(host.calls.edits.length, 0);
  assert.match(outcome.message, /disk/);
});

test("a written file that differs from the post-image is rolled back; a failed rollback is reported", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, { wrongDiskOnce: true });
  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "terminal-refusal");
  assert.equal(host.state.disk.length, encoder.encode(PRE).length, "original restored");
  assert.equal(decodeBytes(host.state.disk).text, PRE);

  const ledger2 = new m.RecoveryLedger("sess", () => 2_000);
  ledger2.stage(snapshot);
  const failing = fakeHost(snapshot, { wrongDiskOnce: true, failInverse: true });
  const failed = await m.applySnapshot(snapshot, failing, ledger2);
  assert.equal(failed.category, "rollback-failed", JSON.stringify(failed));
  assert.match(failed.message, /could not verify/);
  for (const current of [ledger, ledger2]) {
    assert.equal(current.fold().snapshots[snapshot.id].state, "invalidated");
    assert.equal(current.list().length, 0);
  }
});

test("UTF-8 BOM and CRLF survive the write byte for byte", { skip: missing }, async () => {
  const crlfPre = "import yaml\r\n\r\ndef load(p):\r\n    return yaml.load(p)\r\n";
  const crlfPost = crlfPre.replace("yaml.load", "yaml.safe_load");
  const body = encoder.encode(crlfPre);
  const bom = new Uint8Array(body.length + 3);
  bom.set([0xef, 0xbb, 0xbf], 0);
  bom.set(body, 3);

  const { m, snapshot } = await snapshotOrThrow({ preBytes: bom, postText: crlfPost });
  assert.equal(snapshot.pre.encoding, "utf-8-bom");
  assert.equal(snapshot.pre.eol, "crlf");

  const host = fakeHost(snapshot);
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const applied = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(applied.category, "applied");
  assert.equal(host.state.disk[0], 0xef);
  assert.equal(host.state.disk[1], 0xbb);
  assert.equal(host.state.disk[2], 0xbf);
  const decoded = m.decodeSource(host.state.disk);
  assert.equal(decoded.text, crlfPost);
  assert.equal(decoded.eol, "crlf");
});

test("the inverse edit changes one token and preserves unrelated content", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  assert.equal(m.applyValidatedEdit(POST, snapshot.inverseEdit), PRE);
  assert.equal(
    m.applyValidatedEdit(POST + "# tail\n", snapshot.inverseEdit),
    PRE + "# tail\n"
  );
  const tampered = POST.replace("import yaml", "import yaml  # keep me");
  assert.equal(
    m.applyValidatedEdit(tampered, snapshot.inverseEdit),
    PRE.replace("import yaml", "import yaml  # keep me")
  );
});

test("undo never discards unsaved user edits: a dirty buffer is refused and left intact", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const applied = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(applied.category, "applied");
  const stored = ledger.mostRecentApplied();
  assert.ok(stored !== undefined);
  const writesBefore = host.calls.diskWrites;
  const unsaved = POST + "\n# unsaved editor change\n";
  host.state.buffer = unsaved;
  host.state.dirty = true;
  host.state.version += 1;

  const outcome = await m.undoSnapshot(stored, host, ledger);
  assert.equal(outcome.category, "terminal-refusal", JSON.stringify(outcome));
  assert.match(outcome.message, /unsaved changes/);
  assert.equal(host.calls.reverts, 0, "a dirty buffer is never reloaded");
  assert.equal(host.state.buffer, unsaved, "the unsaved edit is preserved");
  assert.equal(host.calls.diskWrites, writesBefore, "the disk is not written");
  assert.ok(ledger.mostRecentApplied() !== undefined, "the snapshot survives for a later attempt");
  const u1 = outcome.guards.find((guard) => guard.id === "U1");
  assert.equal(u1.ok, false, "U1 rejects a dirty buffer");
  assert.equal(ledger.fold().snapshots[snapshot.id].state, "applied");
});

test("a clean buffer that differs from disk is reloaded and undo succeeds on retry", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const applied = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(applied.category, "applied");

  // A clean but stale buffer (an extension-owned reload, no user edits).
  host.state.buffer = PRE;
  host.state.dirty = false;
  host.state.version += 1;
  const writesBefore = host.calls.diskWrites;

  const stored = ledger.mostRecentApplied();
  assert.ok(stored !== undefined);
  const first = await m.undoSnapshot(stored, host, ledger);
  assert.equal(first.category, "reverted-to-disk", JSON.stringify(first));
  assert.equal(host.calls.reverts, 1);
  assert.equal(host.calls.diskWrites, writesBefore, "the disk is not rewritten");
  assert.equal(host.state.buffer, POST);

  // Most recent applied (not merely ledger.list) must still return it, with the
  // version adopted from our own reload, so the retry can genuinely happen.
  const retryable = ledger.mostRecentApplied();
  assert.ok(retryable !== undefined, "mostRecentApplied must still return the snapshot");
  assert.equal(retryable.postDocumentVersion, host.state.version);

  const second = await m.undoSnapshot(retryable, host, ledger);
  assert.equal(second.category, "undo-restored", JSON.stringify(second));
  assert.equal(host.state.buffer, PRE);
  assert.equal(ledger.mostRecentApplied(), undefined, "consumed after a verified restore");
});

test("a clean post-image with an unrecognised version change is refused (U1)", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  await m.applySnapshot(snapshot, host, ledger);
  const stored = ledger.mostRecentApplied();
  assert.ok(stored !== undefined);

  // The buffer still equals our post-image and is clean, but its version was
  // changed by something other than our own reload.  Safe retry cannot be
  // proven, so U1 must refuse rather than adopt the new version.
  host.state.version += 5;
  const outcome = await m.undoSnapshot(stored, host, ledger);
  assert.equal(outcome.category, "terminal-refusal", JSON.stringify(outcome));
  assert.match(outcome.message, /reloaded or changed/);
  const u1 = outcome.guards.find((guard) => guard.id === "U1");
  assert.equal(u1.ok, false);
  assert.equal(host.calls.edits.length, 1, "only the forward edit ran");
});

test("F1 refuses apparent restoration when content, disk, identity or version cannot be proven", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  for (const divergence of ["no-op", "disk", "document", "version"]) {
    const ledger = new m.RecoveryLedger("sess", () => 2_000);
    ledger.stage(snapshot);
    const host = fakeHost(snapshot);
    await m.applySnapshot(snapshot, host, ledger);
    const stored = ledger.mostRecentApplied();
    host.state.buffer = PRE;
    host.state.version += 1;
    const restore = host.revertToDisk;
    host.revertToDisk = async (...args) => {
      if (divergence === "no-op") return true;
      assert.equal(await restore(...args), true);
      if (divergence === "disk") host.state.disk = encoder.encode(PRE);
      if (divergence === "document") host.isCurrentDocument = () => false;
      if (divergence === "version") host.state.version += 1;
      return true;
    };
    const outcome = await m.undoSnapshot(stored, host, ledger);
    assert.equal(outcome.category, "terminal-refusal", divergence);
    assert.equal(ledger.get(snapshot.id).postDocumentVersion, stored.postDocumentVersion);
    assert.equal(ledger.mostRecentApplied(), undefined);
    assert.equal(host.calls.diskWrites, 1);
  }
});

test("undo preserves unrecognised disk bytes after a mismatching save", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, { wrongUndoDisk: PRE + "# corrupted restore\n" });
  const applied = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(applied.category, "applied");
  const stored = ledger.mostRecentApplied();
  const outcome = await m.undoSnapshot(stored, host, ledger);
  assert.equal(outcome.category, "rollback-failed", JSON.stringify(outcome));
  assert.equal(decodeBytes(host.state.disk).text, PRE + "# corrupted restore\n");
  assert.equal(host.state.buffer, PRE);
  assert.equal(host.calls.reverts, 0);
  assert.equal(host.calls.diskWrites, 2, "the extension never overwrites unknown bytes");
  assert.equal(ledger.mostRecentApplied(), undefined, "the snapshot is invalidated");
});

test("apply and undo verify clean intended bytes even when save reports failure", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const save = host.save;
  host.save = async () => {
    await save();
    if (host.calls.saves === 2) throw new Error("editor reported save failure");
    return false;
  };
  assert.equal((await m.applySnapshot(snapshot, host, ledger)).category, "applied");
  assert.ok(ledger.mostRecentApplied());
  assert.equal((await m.undoSnapshot(ledger.mostRecentApplied(), host, ledger)).category, "undo-restored");
  assert.equal(ledger.mostRecentApplied(), undefined);
  assert.equal(host.calls.diskWrites, 2);
});

test("disk-only apply preserves guarded recovery and disk-only undo cannot be repeated", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const save = host.save;
  host.save = async () => {
    await save();
    host.state.dirty = true;
    return false;
  };
  assert.equal((await m.applySnapshot(snapshot, host, ledger)).category, "disk-written");
  assert.equal((await m.undoSnapshot(ledger.mostRecentApplied(), host, ledger)).category, "terminal-refusal");
  assert.equal(host.calls.diskWrites, 1);
  host.state.dirty = false;
  assert.equal((await m.undoSnapshot(ledger.mostRecentApplied(), host, ledger)).category, "disk-written");
  assert.equal(ledger.mostRecentApplied(), undefined);
  assert.equal(host.calls.rescans, 0);
  assert.equal(host.calls.diskWrites, 2);
});

test("a diverged editor after the intended disk write is left untouched", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  const save = host.save;
  host.save = async () => {
    await save();
    host.state.buffer += "# later user edit\n";
    host.state.version++;
    host.state.dirty = true;
    return false;
  };
  assert.equal((await m.applySnapshot(snapshot, host, ledger)).category, "disk-written");
  assert.equal(ledger.mostRecentApplied(), undefined);
  assert.match(host.state.buffer, /later user edit/);
  assert.equal(host.calls.reverts, 0);
});

test("a refused undo edit is retryable and does not lose the snapshot", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  await m.applySnapshot(snapshot, host, ledger);
  const stored = ledger.mostRecentApplied();

  host.state.applyOk = false;
  const refused = await m.undoSnapshot(stored, host, ledger);
  assert.equal(refused.category, "retryable", JSON.stringify(refused));
  assert.ok(ledger.mostRecentApplied() !== undefined, "snapshot survives a refused edit");
  assert.equal(ledger.fold().snapshots[snapshot.id].state, "applied");

  host.state.applyOk = true;
  const retry = await m.undoSnapshot(ledger.mostRecentApplied(), host, ledger);
  assert.equal(retry.category, "undo-restored", JSON.stringify(retry));
});

test("an in-flight snapshot is not exposed as applied and single use stays exclusive", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  assert.equal(ledger.mostRecentApplied(), undefined, "staged is not applied");
  assert.equal(ledger.begin(snapshot.id).ok, true);
  assert.equal(ledger.mostRecentApplied(), undefined, "in-use is not exposed");
  const second = ledger.begin(snapshot.id);
  assert.equal(second.ok, false);
  assert.equal(second.code, "in-use");
});

test("a disk changed after the fix makes undo a terminal refusal", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot);
  await m.applySnapshot(snapshot, host, ledger);
  const stored = ledger.mostRecentApplied();

  host.state.disk = encodeSync(POST + "# external\n", "utf-8");
  const outcome = await m.undoSnapshot(stored, host, ledger);
  assert.equal(outcome.category, "terminal-refusal");
  assert.equal(host.calls.edits.length, 1, "only the forward edit was applied");
  assert.match(outcome.message, /changed/);
  assert.equal(ledger.list().length, 0, "the snapshot is invalidated");
});

test("single use is exclusive while one attempt is in flight", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  assert.equal(ledger.begin(snapshot.id).ok, true);
  const second = ledger.begin(snapshot.id);
  assert.equal(second.ok, false);
  assert.equal(second.code, "in-use");
});

test("document close, revert/change and rename invalidate snapshots", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  assert.equal(ledger.invalidateUri(snapshot.uri, "document closed"), 1);
  assert.equal(ledger.begin(snapshot.id).ok, false);

  const ledger2 = new m.RecoveryLedger("sess", () => 2_000);
  ledger2.stage(snapshot);
  assert.equal(ledger2.invalidateAll("revert"), 1);
  assert.equal(ledger2.list().length, 0);
});

test("the event history folds deterministically regardless of input order", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, {
    rescan: {
      scanSucceeded: true,
      cancelled: false,
      schemaRejected: 0,
      findings: [{ ruleId: "B506", line: 4, path: "a.py", col: 16 }],
    },
  });
  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "applied");
  assert.equal(outcome.verification.outcome, "not-fixed");

  const history = ledger.history();
  const forward = m.foldRecoveryHistory(history);
  const reversed = m.foldRecoveryHistory([...history].reverse());
  assert.deepEqual(reversed, forward);
  const entry = forward.snapshots[snapshot.id];
  assert.equal(entry.lastKind, "apply-verified");
  assert.equal(entry.state, "applied");
  assert.equal(forward.counts.staged, 1);
  assert.ok(forward.counts["apply-started"] >= 1);

  // A duplicate sequence number cannot change the fold.
  const duplicated = m.foldRecoveryHistory([...history, { ...history[0] }]);
  assert.deepEqual(duplicated, forward);
});

test("undo selection uses apply order and expired in-flight snapshots stay expired", { skip: missing }, async () => {
  const { m, snapshot: first } = await snapshotOrThrow();
  const { snapshot: second } = await snapshotOrThrow({ id: "s2", uri: "file:///b.py", path: "b.py" });
  let now = 2_000;
  const ledger = new m.RecoveryLedger("sess", () => now);
  ledger.stage(first);
  ledger.stage(second);
  await m.applySnapshot(second, fakeHost(second), ledger);
  await m.applySnapshot(first, fakeHost(first), ledger);
  assert.equal(ledger.mostRecentApplied().id, first.id);
  assert.equal(ledger.begin(first.id, "undo").ok, true);
  assert.equal(ledger.invalidateUri(second.uri, "unrelated document changed"), 1);
  now = first.expiresAtMs;
  assert.equal(ledger.isInUse(first.id), false);
  ledger.finishApply(first.id, 5, "apply-verified");
  ledger.release(first.id, "undo-refused", "late refusal");
  assert.equal(ledger.mostRecentApplied(), undefined);
  assert.deepEqual(ledger.list(), []);
  const states = ledger.fold().snapshots;
  assert.equal(states[first.id].state, "expired");
  assert.equal(states[second.id].state, "invalidated");
});

test("verification outcomes are not conflated when the scan cannot run", { skip: missing }, async () => {
  const { m, snapshot } = await snapshotOrThrow();
  const ledger = new m.RecoveryLedger("sess", () => 2_000);
  ledger.stage(snapshot);
  const host = fakeHost(snapshot, {
    rescan: { scanSucceeded: false, cancelled: true, schemaRejected: 0, findings: [] },
  });
  const outcome = await m.applySnapshot(snapshot, host, ledger);
  assert.equal(outcome.category, "applied", "the write itself succeeded");
  assert.equal(outcome.verification.outcome, "verification-unavailable");
});
