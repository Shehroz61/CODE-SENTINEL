/**
 * Recovery contract (M8-R1).
 *
 * A fix is a *transaction*: the original bytes, the expected bytes after the
 * write, the exact forward and inverse edits, the file and plan identity, and a
 * verification record are bound together in one process-memory-only snapshot.
 * A snapshot never stores source text outside this process, is scoped to one
 * session, expires after 30 minutes and can be used for exactly one successful
 * undo.
 *
 * Nothing in this module imports `vscode` or Node's filesystem.  The controller
 * adapts the editor/disk API to `RecoveryHost`, and `node --test` injects the
 * same interface, so every failure path below is exercised without a host.
 *
 * U1..U4 are evaluated independently and never collapse into one boolean:
 *   U1  the document is clean and its version is unchanged since the save
 *   U2  the raw disk SHA-256 equals the expected post-image hash
 *   U3  the decoded disk text exactly equals the expected post-image text
 *   U4  the editor buffer text exactly equals the expected post-image text
 */

import { createHash } from "crypto";

import { classifyVerification, type VerificationResult } from "./fixModel";
import type { Finding } from "./types";

/** Frozen TTL for a recovery snapshot: 30 minutes. */
export const RECOVERY_TTL_MS = 30 * 60 * 1000;

export type SourceEncoding = "utf-8" | "utf-8-bom";

export type EolPolicy = "lf" | "crlf" | "cr" | "mixed" | "none";

export interface TextImage {
  readonly text: string;
  readonly sha256: string;
  readonly byteLength: number;
  readonly encoding: SourceEncoding;
  readonly eol: EolPolicy;
}

/** One exact, validated character-range edit in one line of one file. */
export interface ValidatedEdit {
  readonly endLineIndex?: number;
  readonly lineIndex: number;
  readonly startCharacter: number;
  readonly endCharacter: number;
  readonly before: string;
  readonly after: string;
  /** The full line the edit expects to find, before the edit is applied. */
  readonly lineText: string;
}

export interface RecoverySnapshot {
  readonly targetLine?: number;
  readonly id: string;
  readonly sessionId: string;
  /** Workspace-relative path (file identity). */
  readonly path: string;
  /** Normalised URI text (file identity, independent of the path spelling). */
  readonly uri: string;
  readonly ruleId: string;
  readonly lineIndex: number;
  readonly startCharacter: number;
  readonly endCharacter: number;
  /** Byte-level binding of the pre-image and the expected post-image. */
  readonly pre: TextImage;
  readonly post: TextImage;
  /** Pre -> post. */
  readonly forwardEdit: ValidatedEdit;
  /** Post -> pre.  The only edit undo is allowed to apply. */
  readonly inverseEdit: ValidatedEdit;
  /** Stable digest of the file, line, token and both image hashes. */
  readonly planDigest: string;
  /** Document version captured at preview time. */
  readonly documentVersion: number;
  /** Document version immediately after the verified save, or null. */
  readonly postDocumentVersion: number | null;
  readonly preFileIdentity?: string;
  readonly postFileIdentity?: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export type SnapshotRefusalCode =
  | "unsupported-encoding"
  | "uneven-bytes"
  | "image-mismatch"
  | "edit-mismatch"
  | "inverse-mismatch"
  | "identity-mismatch"
  | "plan-mismatch";

export type SnapshotResult =
  | { readonly ok: true; readonly snapshot: RecoverySnapshot }
  | { readonly ok: false; readonly code: SnapshotRefusalCode; readonly reason: string };

export interface SnapshotInput {
  readonly targetLine?: number;
  readonly preFileIdentity?: string;
  readonly endLineIndex?: number;
  readonly id: string;
  readonly sessionId: string;
  readonly path: string;
  readonly uri: string;
  readonly ruleId: string;
  readonly lineIndex: number;
  readonly startCharacter: number;
  readonly endCharacter: number;
  readonly before: string;
  readonly after: string;
  readonly documentVersion: number;
  /** Raw bytes of the file at preview time. */
  readonly preBytes: Uint8Array;
  /** Exact expected text after the forward edit. */
  readonly postText: string;
  readonly nowMs: number;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

export function sha256Text(text: string): string {
  return sha256Hex(new TextEncoder().encode(text));
}

const UTF8_BOM = [0xef, 0xbb, 0xbf];

export function hasUtf8Bom(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 3 &&
    bytes[0] === UTF8_BOM[0] &&
    bytes[1] === UTF8_BOM[1] &&
    bytes[2] === UTF8_BOM[2]
  );
}

export function decodeSource(bytes: Uint8Array): TextImage | null {
  let encoding: SourceEncoding = "utf-8";
  let body = bytes;
  if (hasUtf8Bom(bytes)) {
    encoding = "utf-8-bom";
    body = bytes.subarray(3);
  }
  if (body.length >= 2 && ((body[0] === 0xff && body[1] === 0xfe) || (body[0] === 0xfe && body[1] === 0xff))) {
    return null;
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return null;
  }
  // Round-trip proof: the bytes must be exactly what this encoding produces.
  const encoded = encodeSource(text, encoding);
  if (encoded === null || !bytesEqual(encoded, bytes)) {
    return null;
  }
  return {
    text,
    sha256: sha256Hex(bytes),
    byteLength: bytes.length,
    encoding,
    eol: detectEol(text),
  };
}

export function encodeSource(text: string, encoding: SourceEncoding): Uint8Array | null {
  const body = new TextEncoder().encode(text);
  if (encoding === "utf-8") {
    return body;
  }
  if (encoding === "utf-8-bom") {
    const out = new Uint8Array(body.length + 3);
    out.set(UTF8_BOM, 0);
    out.set(body, 3);
    return out;
  }
  return null;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) {
      return false;
    }
  }
  return true;
}

export function detectEol(text: string): EolPolicy {
  let crlf = 0;
  let lf = 0;
  let cr = 0;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (character === "\r") {
      if (text[index + 1] === "\n") {
        crlf += 1;
        index += 1;
      } else {
        cr += 1;
      }
    } else if (character === "\n") {
      lf += 1;
    }
  }
  const kinds = [crlf > 0, lf > 0, cr > 0].filter(Boolean).length;
  if (kinds === 0) {
    return "none";
  }
  if (kinds > 1) {
    return "mixed";
  }
  return crlf > 0 ? "crlf" : lf > 0 ? "lf" : "cr";
}

/** Split text keeping the separators as their own elements (lossless). */
function splitLines(text: string): string[] {
  return text.split(/(\r\n|\r|\n)/);
}

/** Apply an exact match for one validated range. */
export function applyValidatedEdit(text: string, edit: ValidatedEdit): string | null {
  const parts = splitLines(text);
  const first = edit.lineIndex * 2;
  const last = (edit.endLineIndex ?? edit.lineIndex) * 2;
  const { startCharacter, endCharacter } = edit;
  if (![first, last, startCharacter, endCharacter].every(Number.isSafeInteger) || first < 0 || last < first ||
      last >= parts.length || startCharacter < 0 || endCharacter < 0 || parts[first] !== edit.lineText ||
      startCharacter > parts[first].length || endCharacter > parts[last].length ||
      (first === last && startCharacter > endCharacter)) return null;
  const span = first === last ? parts[first].slice(startCharacter, endCharacter) :
    parts[first].slice(startCharacter) + parts.slice(first + 1, last).join("") + parts[last].slice(0, endCharacter);
  if (span !== edit.before) return null;
  return parts.slice(0, first).join("") + parts[first].slice(0, startCharacter) + edit.after +
    parts[last].slice(endCharacter) + parts.slice(last + 1).join("");
}

function lineAt(text: string, lineIndex: number): string | null {
  const parts = splitLines(text);
  const index = lineIndex * 2;
  return index < parts.length ? parts[index] : null;
}

function imageFor(text: string, encoding: SourceEncoding): TextImage | null {
  const bytes = encodeSource(text, encoding);
  if (bytes === null) {
    return null;
  }
  return {
    text,
    sha256: sha256Hex(bytes),
    byteLength: bytes.length,
    encoding,
    eol: detectEol(text),
  };
}

function planDigest(input: SnapshotInput, pre: TextImage, post: TextImage): string {
  const identity = [
    input.path,
    input.uri,
    input.ruleId,
    String(input.lineIndex),
    ...(input.targetLine === undefined ? [] : [String(input.targetLine), String(input.endLineIndex)]),
    String(input.startCharacter),
    String(input.endCharacter),
    input.before,
    input.after,
    pre.sha256,
    post.sha256,
  ].join("\u0000");
  return sha256Text(identity);
}

/**
 * Build a snapshot only from a fully proven transaction.  Every refusal here is
 * terminal: no snapshot means no apply and no undo.
 */
export function createRecoverySnapshot(input: SnapshotInput): SnapshotResult {
  const pre = decodeSource(input.preBytes);
  if (pre === null) {
    return {
      ok: false,
      code: "unsupported-encoding",
      reason: "The file is not valid UTF-8 (with or without a BOM); a byte-safe fix cannot be proven.",
    };
  }
  if (input.after.length === 0 || input.before.length === 0 || input.before === input.after) {
    return {
      ok: false,
      code: "plan-mismatch",
      reason: "The plan does not describe a single non-empty token replacement.",
    };
  }

  const preLine = lineAt(pre.text, input.lineIndex);
  if (preLine === null) {
    return { ok: false, code: "identity-mismatch", reason: "The plan line is not in the pre-image." };
  }
  if (input.endLineIndex === undefined && preLine.slice(input.startCharacter, input.endCharacter) !== input.before) {
    return {
      ok: false,
      code: "plan-mismatch",
      reason: "The forward edit does not match the pre-image at the reported range.",
    };
  }

  const forward: ValidatedEdit = {
    lineIndex: input.lineIndex,
    ...(input.endLineIndex === undefined ? {} : { endLineIndex: input.endLineIndex }),
    startCharacter: input.startCharacter,
    endCharacter: input.endCharacter,
    before: input.before,
    after: input.after,
    lineText: preLine,
  };
  const forwardText = applyValidatedEdit(pre.text, forward);
  if (forwardText === null || forwardText !== input.postText) {
    return {
      ok: false,
      code: "edit-mismatch",
      reason: "The forward edit does not produce the supplied post-image text.",
    };
  }

  const post = imageFor(input.postText, pre.encoding);
  if (post === null) {
    return {
      ok: false,
      code: "uneven-bytes",
      reason: "The expected post-image cannot be encoded with the pre-image's encoding.",
    };
  }
  if (post.eol !== pre.eol) {
    return {
      ok: false,
      code: "plan-mismatch",
      reason: "The plan would change the file's line-ending policy.",
    };
  }

  const postLine = lineAt(post.text, input.lineIndex);
  if (postLine === null) {
    return { ok: false, code: "identity-mismatch", reason: "The plan line is not in the post-image." };
  }
  const replacement = input.after.split(/\r\n|\r|\n/);
  const inverse: ValidatedEdit = {
    lineIndex: input.lineIndex,
    startCharacter: input.startCharacter,
    ...(input.endLineIndex === undefined ? {} : { endLineIndex: input.lineIndex + replacement.length - 1 }),
    endCharacter: replacement.length === 1 ? input.startCharacter + input.after.length : replacement.at(-1)!.length,
    before: input.after,
    after: input.before,
    lineText: postLine,
  };
  const inverseText = applyValidatedEdit(post.text, inverse);
  if (inverseText === null || inverseText !== pre.text) {
    return {
      ok: false,
      code: "inverse-mismatch",
      reason: "The inverse edit does not restore the pre-image exactly.",
    };
  }

  return {
    ok: true,
    snapshot: {
      targetLine: input.targetLine,
      id: input.id,
      sessionId: input.sessionId,
      path: input.path,
      uri: input.uri,
      ruleId: input.ruleId,
      lineIndex: input.lineIndex,
      startCharacter: input.startCharacter,
      endCharacter: input.endCharacter,
      pre,
      post,
      forwardEdit: forward,
      inverseEdit: inverse,
      planDigest: planDigest(input, pre, post),
      documentVersion: input.documentVersion,
      postDocumentVersion: null,
      preFileIdentity: input.preFileIdentity,
      createdAtMs: input.nowMs,
      expiresAtMs: input.nowMs + RECOVERY_TTL_MS,
    },
  };
}

/** TTL boundary: a snapshot is active strictly before `expiresAtMs`. */
export function snapshotActive(snapshot: RecoverySnapshot, nowMs: number): boolean {
  return nowMs < snapshot.expiresAtMs;
}

// -- U1..U4 -----------------------------------------------------------------

export type UndoGuardId = "U1" | "U2" | "U3" | "U4";

export interface UndoGuard {
  readonly id: UndoGuardId;
  readonly ok: boolean;
  readonly detail: string;
}

export interface UndoGuardInput {
  readonly diskBytes: Uint8Array | null;
  readonly bufferText: string;
  readonly isDirty: boolean;
  readonly documentVersion: number;
}

export interface UndoGuardReport {
  readonly guards: readonly UndoGuard[];
  readonly ok: boolean;
}

/** Evaluate the four guards independently; never merge them prematurely. */
export function evaluateUndoGuards(
  snapshot: RecoverySnapshot,
  input: UndoGuardInput
): UndoGuardReport {
  const diskImage = input.diskBytes === null ? null : decodeSource(input.diskBytes);
  const expectedVersion = snapshot.postDocumentVersion;
  const versionUnchanged =
    expectedVersion === null || input.documentVersion === expectedVersion;

  const u1: UndoGuard = {
    id: "U1",
    ok: !input.isDirty && versionUnchanged,
    detail: input.isDirty
      ? "The editor buffer has unsaved changes."
      : versionUnchanged
        ? "The document is clean and its version is unchanged since the save."
        : "The document version changed after the save.",
  };
  const u2: UndoGuard = {
    id: "U2",
    ok:
      input.diskBytes !== null &&
      input.diskBytes.length === snapshot.post.byteLength &&
      sha256Hex(input.diskBytes) === snapshot.post.sha256,
    detail:
      input.diskBytes === null
        ? "The file could not be read from disk."
        : sha256Hex(input.diskBytes) === snapshot.post.sha256
          ? "The raw disk SHA-256 equals the expected post-image hash."
          : "The raw disk SHA-256 does not equal the expected post-image hash.",
  };
  const u3: UndoGuard = {
    id: "U3",
    ok: diskImage !== null && diskImage.text === snapshot.post.text,
    detail:
      diskImage === null
        ? "The disk bytes could not be decoded as the recorded encoding."
        : diskImage.text === snapshot.post.text
          ? "The decoded disk text equals the expected post-image text."
          : "The decoded disk text does not equal the expected post-image text.",
  };
  const u4: UndoGuard = {
    id: "U4",
    ok: input.bufferText === snapshot.post.text,
    detail:
      input.bufferText === snapshot.post.text
        ? "The editor buffer equals the expected post-image text."
        : "The editor buffer does not equal the expected post-image text.",
  };
  const guards = [u1, u2, u3, u4] as const;
  return { guards, ok: guards.every((guard) => guard.ok) };
}

// -- deterministic event history -------------------------------------------

export type RecoveryEventKind =
  | "staged"
  | "apply-started"
  | "apply-retryable"
  | "apply-terminal"
  | "apply-verified"
  | "apply-disk-written"
  | "undo-started"
  | "undo-refused"
  | "undo-verified"
  | "reverted-to-disk"
  | "rolled-back"
  | "rollback-failed"
  | "invalidated"
  | "expired"
  | "consumed";

export interface RecoveryEvent {
  readonly seq: number;
  readonly atMs: number;
  readonly kind: RecoveryEventKind;
  readonly snapshotId: string;
  readonly path: string;
  readonly detail: string;
}

export type SnapshotState =
  | "active"
  | "in-use"
  | "applied"
  | "consumed"
  | "expired"
  | "invalidated";

export interface SnapshotFold {
  /** Insertion order is by first event sequence, never by object key order. */
  readonly order: readonly string[];
  readonly snapshots: Readonly<
    Record<string, { state: SnapshotState; events: number; lastKind: RecoveryEventKind }>
  >;
  readonly counts: Readonly<Record<RecoveryEventKind, number>>;
  readonly lastSeq: number;
}

/**
 * Fold an event log into state deterministically: events are ordered by `seq`
 * (ties by input order), duplicate sequences are rejected, and the result does
 * not depend on map iteration order.
 */
export function foldRecoveryHistory(
  events: readonly RecoveryEvent[]
): SnapshotFold {
  const ordered = events
    .map((event, index) => ({ event, index }))
    .sort((a, b) => a.event.seq - b.event.seq || a.index - b.index)
    .map((entry) => entry.event);

  const seen = new Set<number>();
  const order: string[] = [];
  const snapshots: Record<
    string,
    { state: SnapshotState; events: number; lastKind: RecoveryEventKind }
  > = Object.create(null);
  const counts = {} as Record<RecoveryEventKind, number>;
  const priorStates = new Map<string, SnapshotState>();
  let lastSeq = 0;

  for (const event of ordered) {
    if (seen.has(event.seq)) {
      continue;
    }
    seen.add(event.seq);
    lastSeq = Math.max(lastSeq, event.seq);
    counts[event.kind] = (counts[event.kind] ?? 0) + 1;
    if (snapshots[event.snapshotId] === undefined) {
      order.push(event.snapshotId);
      snapshots[event.snapshotId] = {
        state: "active",
        events: 0,
        lastKind: event.kind,
      };
    }
    const entry = snapshots[event.snapshotId];
    entry.events += 1;
    entry.lastKind = event.kind;
    const next = nextState(entry.state, event.kind, priorStates.get(event.snapshotId));
    if (next === "in-use" && entry.state !== "in-use") {
      priorStates.set(event.snapshotId, entry.state);
    } else if (next !== "in-use") {
      priorStates.delete(event.snapshotId);
    }
    entry.state = next;
  }
  return { order, snapshots, counts, lastSeq };
}

function nextState(current: SnapshotState, kind: RecoveryEventKind, prior?: SnapshotState): SnapshotState {
  if (current === "consumed" || current === "expired" || current === "invalidated") {
    return current;
  }
  if (kind === "consumed" || kind === "expired" || kind === "invalidated") {
    return kind;
  }
  if (kind === "staged") {
    return "active";
  }
  if (kind === "apply-started" || kind === "undo-started") {
    return "in-use";
  }
  if (kind === "reverted-to-disk" || kind === "apply-verified" || kind === "apply-disk-written") {
    return "applied";
  }
  if (kind === "apply-terminal" || kind === "rolled-back" || kind === "rollback-failed") {
    return "invalidated";
  }
  if ((kind === "apply-retryable" || kind === "undo-refused") && current === "in-use") {
    return prior ?? "active";
  }
  return current;
}

// -- ledger -----------------------------------------------------------------

export type BeginResult =
  | { readonly ok: true; readonly snapshot: RecoverySnapshot }
  | { readonly ok: false; readonly code: "unknown" | "expired" | "in-use"; readonly reason: string };

/**
 * In-memory, session-scoped snapshot store.  It never writes source text to
 * disk, never survives a reload and enforces the TTL and single-use rules.
 */
export class RecoveryLedger {
  private readonly snapshots = new Map<
    string,
    { snapshot: RecoverySnapshot; state: SnapshotState; priorState?: SnapshotState; appliedSeq?: number }
  >();
  private readonly events: RecoveryEvent[] = [];
  private seq = 0;

  constructor(
    readonly sessionId: string,
    private readonly now: () => number = () => Date.now()
  ) {}

  stage(snapshot: RecoverySnapshot): void {
    if (snapshot.sessionId !== this.sessionId) {
      throw new Error("a recovery snapshot from another session cannot be staged");
    }
    if (this.snapshots.has(snapshot.id)) {
      throw new Error("a recovery snapshot with this ID already exists");
    }
    this.snapshots.set(snapshot.id, { snapshot, state: "active" });
    this.record("staged", snapshot, "snapshot staged");
  }

  get(id: string): RecoverySnapshot | undefined {
    this.sweep();
    return this.snapshots.get(id)?.snapshot;
  }

  list(): RecoverySnapshot[] {
    this.sweep();
    return [...this.snapshots.values()]
      .filter((entry) => ["active", "applied", "in-use"].includes(entry.state))
      .map((entry) => entry.snapshot);
  }

  /** The most recently applied snapshot that has not expired or been consumed. */
  mostRecentApplied(): RecoverySnapshot | undefined {
    this.sweep();
    return [...this.snapshots.values()]
      .filter((entry) => entry.state === "applied")
      .sort((a, b) => (b.appliedSeq ?? 0) - (a.appliedSeq ?? 0))[0]?.snapshot;
  }

  /** Start a single use.  An expired or in-use snapshot is refused. */
  begin(id: string, action: "apply" | "undo" = "apply"): BeginResult {
    this.sweep();
    const entry = this.snapshots.get(id);
    if (entry === undefined) {
      return { ok: false, code: "unknown", reason: "The recovery snapshot is no longer available. Re-scan before trying again." };
    }
    if (entry.state === "expired") {
      return { ok: false, code: "expired", reason: "The recovery snapshot expired after 30 minutes. Re-scan before trying again." };
    }
    if (entry.state === "in-use") {
      return { ok: false, code: "in-use", reason: "This recovery snapshot is already being used." };
    }
    if (entry.state === "consumed" || entry.state === "invalidated") {
      return { ok: false, code: "unknown", reason: "The recovery snapshot is no longer available. Re-scan before trying again." };
    }
    if (entry.state !== (action === "apply" ? "active" : "applied")) {
      return { ok: false, code: "unknown", reason: "The recovery snapshot is unavailable for this operation." };
    }
    this.record(action === "apply" ? "apply-started" : "undo-started", entry.snapshot, "single use started");
    return { ok: true, snapshot: entry.snapshot };
  }

  isInUse(id: string): boolean {
    this.sweep();
    return this.snapshots.get(id)?.state === "in-use";
  }

  /** Finish a successful apply: the snapshot stays usable for one undo. */
  finishApply(id: string, postDocumentVersion: number, kind: "apply-verified" | "apply-disk-written", postFileIdentity?: string): void {
    const entry = this.snapshots.get(id);
    if (entry?.state !== "in-use") {
      return;
    }
    entry.snapshot = { ...entry.snapshot, postDocumentVersion, postFileIdentity };
    entry.appliedSeq = this.record(kind, entry.snapshot, kind === "apply-verified"
      ? "expected editor and disk images verified" : "expected disk image verified; editor still dirty").seq;
  }

  /** Release an attempt after a retryable failure (nothing is consumed). */
  release(id: string, kind: "apply-retryable" | "undo-refused" | "reverted-to-disk" | "rolled-back" | "rollback-failed", detail: string): void {
    const entry = this.snapshots.get(id);
    if (entry === undefined) {
      return;
    }
    this.record(kind, entry.snapshot, detail);
  }

  /**
   * Record our own successful read-only reload from disk.  The reload changes
   * the document version, so adopt the new version as the expected post-save
   * version for this one snapshot.  U1 stays meaningful for later user edits: a
   * subsequent edit either makes the buffer dirty or changes the version again.
   * The snapshot remains "applied" so it stays available for the documented
   * retry and can still be undone.
   */
  noteRevert(id: string, version: number, detail: string): void {
    const entry = this.snapshots.get(id);
    if (entry === undefined) {
      return;
    }
    if (entry.state !== "in-use") {
      return;
    }
    if (entry.priorState === "applied") {
      entry.snapshot = { ...entry.snapshot, postDocumentVersion: version };
      this.record("reverted-to-disk", entry.snapshot, detail);
    } else {
      entry.snapshot = { ...entry.snapshot, documentVersion: version };
      this.record("apply-retryable", entry.snapshot, detail);
    }
  }

  /** A terminal refusal removes the snapshot: its assumptions no longer hold. */
  invalidate(id: string, detail: string): void {
    const entry = this.snapshots.get(id);
    if (entry === undefined || ["consumed", "expired", "invalidated"].includes(entry.state)) {
      return;
    }
    this.record("invalidated", entry.snapshot, detail);
  }

  invalidateUri(uri: string, detail: string, exceptId?: string): number {
    let count = 0;
    for (const entry of this.snapshots.values()) {
      if (entry.snapshot.uri !== uri || entry.snapshot.id === exceptId) {
        continue;
      }
      if (entry.state === "consumed" || entry.state === "invalidated" || entry.state === "expired") {
        continue;
      }
      this.invalidate(entry.snapshot.id, detail);
      count += 1;
    }
    return count;
  }

  invalidateAll(detail: string): number {
    let count = 0;
    for (const entry of this.snapshots.values()) {
      if (entry.state === "consumed" || entry.state === "invalidated" || entry.state === "expired") {
        continue;
      }
      this.invalidate(entry.snapshot.id, detail);
      count += 1;
    }
    return count;
  }

  consume(id: string, detail: string): void {
    const entry = this.snapshots.get(id);
    if (entry === undefined) {
      return;
    }
    this.record("consumed", entry.snapshot, detail);
  }

  /** Append an event and apply the same transition used by history replay. */
  record(kind: RecoveryEventKind, snapshot: RecoverySnapshot, detail: string): RecoveryEvent {
    const event: RecoveryEvent = {
      seq: ++this.seq,
      atMs: this.now(),
      kind,
      snapshotId: snapshot.id,
      path: snapshot.path,
      detail,
    };
    this.events.push(event);
    const entry = this.snapshots.get(snapshot.id);
    if (entry !== undefined) {
      const next = nextState(entry.state, kind, entry.priorState);
      if (next === "in-use" && entry.state !== "in-use") {
        entry.priorState = entry.state;
      } else if (next !== "in-use") {
        entry.priorState = undefined;
      }
      entry.state = next;
    }
    return event;
  }

  history(): readonly RecoveryEvent[] {
    return [...this.events];
  }

  fold(): SnapshotFold {
    return foldRecoveryHistory(this.events);
  }

  /** Expire snapshots at the TTL boundary and record the transition once. */
  sweep(): void {
    const now = this.now();
    for (const entry of this.snapshots.values()) {
      if (
        (entry.state === "active" || entry.state === "applied" || entry.state === "in-use") &&
        !snapshotActive(entry.snapshot, now)
      ) {
        this.record("expired", entry.snapshot, "the 30-minute recovery window closed");
      }
    }
  }
}

// -- apply / undo runner -----------------------------------------------------

export interface RescanOutcome {
  readonly verification?: VerificationResult;
  readonly scanSucceeded: boolean;
  readonly cancelled: boolean;
  readonly schemaRejected: number;
  readonly findings: readonly Finding[];
}

/**
 * The two side effects the runner needs.  The VS Code controller adapts
 * `WorkspaceEdit`/`save`/document APIs to this; tests inject failures.
 */
export interface RecoveryDocument {
  readonly text: string;
  readonly version: number;
  readonly dirty: boolean;
}

interface RecoveryReadHost {
  /** Raw bytes currently on disk, or null when unreadable. */
  readDisk(): Promise<Uint8Array | null>;
  bufferText(): string;
  documentVersion(): number;
  isDirty(): boolean;
  isCurrentDocument(uri: string): boolean;
  rescan(): Promise<RescanOutcome>;
}

interface EditRecoveryHost extends RecoveryReadHost {
  /** Apply one exact edit to the document buffer.  False means it was refused. */
  applyEdit(edit: ValidatedEdit, expected: RecoveryDocument): Promise<boolean>;
  /** Save only if the expected buffer and original disk image still match. */
  save(expected: RecoveryDocument, disk: TextImage): Promise<boolean>;
  /** Restore from the expected disk image without saving or discarding unrelated edits. */
  revertToDisk(expected: RecoveryDocument, disk: TextImage, inverse?: ValidatedEdit): Promise<boolean>;
}

export interface GuardedRecoveryHost extends RecoveryReadHost {
  fileIdentity(): string | null;
  persistExact(expected: RecoveryDocument, from: TextImage, to: TextImage, identity: string): Promise<string | null>;
}

export type RecoveryHost = EditRecoveryHost | GuardedRecoveryHost;

export type RecoveryOutcomeCategory =
  | "applied"
  | "undo-restored"
  | "terminal-refusal"
  | "retryable"
  | "save-failure"
  | "disk-written"
  | "reverted-to-disk"
  | "rollback-failed";

export interface RecoveryOutcome {
  readonly category: RecoveryOutcomeCategory;
  readonly message: string;
  readonly snapshotId: string;
  readonly guards?: readonly UndoGuard[];
  readonly verification?: VerificationResult;
  /** Set when the inverse edit was proven and the original was restored. */
  readonly restored?: boolean;
  /** For an undo: the scanner reported the original finding again. */
  readonly verified?: boolean;
}

async function readImage(host: RecoveryHost): Promise<TextImage | null> {
  try {
    const bytes = await host.readDisk();
    return bytes === null ? null : decodeSource(bytes);
  } catch {
    return null;
  }
}

export function matchesImage(actual: TextImage | null, expected: TextImage): boolean {
  return actual !== null && actual.sha256 === expected.sha256 && actual.text === expected.text;
}

function currentDocument(host: RecoveryHost): RecoveryDocument {
  return { text: host.bufferText(), version: host.documentVersion(), dirty: host.isDirty() };
}

function matchesDocument(host: RecoveryHost, uri: string, expected: RecoveryDocument): boolean {
  const actual = currentDocument(host);
  return host.isCurrentDocument(uri) && actual.version === expected.version &&
    actual.text === expected.text && actual.dirty === expected.dirty;
}

async function restoreBuffer(
  snapshot: RecoverySnapshot,
  host: RecoveryHost,
  ledger: RecoveryLedger,
  before: RecoveryDocument,
  image: TextImage,
  inverse?: ValidatedEdit
): Promise<number | null> {
  if (!("revertToDisk" in host) || !matchesImage(await readImage(host), image) ||
      !ledger.isInUse(snapshot.id) || !matchesDocument(host, snapshot.uri, before)) {
    return null;
  }
  try {
    if (!(await host.revertToDisk(before, image, inverse))) {
      return null;
    }
  } catch {
    return null;
  }
  const version = before.version + 1;
  return matchesImage(await readImage(host), image) &&
    ledger.isInUse(snapshot.id) &&
    matchesDocument(host, snapshot.uri, { text: image.text, dirty: false, version })
    ? version : null;
}

async function writeSnapshot(
  snapshot: RecoverySnapshot,
  host: RecoveryHost,
  ledger: RecoveryLedger,
  action: "apply" | "undo",
  before: RecoveryDocument
): Promise<RecoveryOutcome | null> {
  const applying = action === "apply";
  const original = applying ? snapshot.pre : snapshot.post;
  const intended = applying ? snapshot.post : snapshot.pre;
  const edit = applying ? snapshot.forwardEdit : snapshot.inverseEdit;
  const inverse = applying ? snapshot.inverseEdit : snapshot.forwardEdit;
  const snapshotId = snapshot.id;

  if ("persistExact" in host) {
    const identity = applying ? snapshot.preFileIdentity : snapshot.postFileIdentity;
    if (!identity || host.fileIdentity() !== identity) {
      ledger.invalidate(snapshotId, "the filesystem identity changed");
      return { category: "terminal-refusal", snapshotId, message: "The source file identity changed. Reopen the file and scan again." };
    }
    let committed: string | null = null;
    try {
      if (ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, before)) {
        committed = await host.persistExact(before, original, intended, identity);
      }
    } catch { /* Check actual disk and editor state before deciding recovery. */ }
    const resultingDisk = await readImage(host);
    const resultingIdentity = host.fileIdentity();
    if (committed && resultingIdentity === committed && matchesImage(resultingDisk, intended)) {
      const after = currentDocument(host);
      if (ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, {
        text: intended.text, version: before.version + 1, dirty: false,
      })) {
        if (applying) ledger.finishApply(snapshotId, after.version, "apply-verified", committed);
        return null;
      }
      ledger.invalidate(snapshotId, "the editor did not confirm the written image");
      return { category: "disk-written", snapshotId,
        message: "The intended bytes reached disk, but the editor could not confirm the change. Compare the editor and disk before continuing." };
    }
    if (!committed && resultingIdentity === identity && matchesImage(resultingDisk, original) &&
        ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, before)) {
      ledger.release(snapshotId, "apply-retryable", "the original source remained intact after persistence failed");
      return { category: "save-failure", snapshotId, message: "The file could not be replaced. The original editor and disk bytes are intact." };
    }
    ledger.invalidate(snapshotId, "the persistence result could not be verified");
    return { category: "terminal-refusal", snapshotId,
      message: "The source changed or the write could not be verified. Review the editor and disk before continuing." };
  }

  let applied = false;
  try {
    applied = ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, before) &&
      await host.applyEdit(edit, before);
  } catch {
    // A refused or interrupted edit is retryable only if its inputs still hold.
  }
  if (!applied) {
    if (matchesImage(await readImage(host), original) &&
        ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, before)) {
      ledger.release(snapshotId, "apply-retryable", "the editor refused the edit; the original state was verified");
      return { category: "retryable", snapshotId, message: "The editor refused the edit. You can try the operation again." };
    }
    ledger.invalidate(snapshotId, "the original document state could not be confirmed after an edit refusal");
    return { category: "terminal-refusal", snapshotId, message: "The document changed during the edit attempt. Review the editor and the saved file before continuing." };
  }

  const edited = { text: intended.text, version: before.version + 1, dirty: true };
  if (!matchesImage(await readImage(host), original) ||
      !ledger.isInUse(snapshotId) || !matchesDocument(host, snapshot.uri, edited)) {
    ledger.invalidate(snapshotId, "the editor or disk diverged before save");
    return { category: "terminal-refusal", snapshotId, message: "The document changed before Code Sentinel could save. Review the editor and the saved file before continuing." };
  }

  let saved = false;
  try {
    saved = await host.save(edited, original);
  } catch {
    // A failed save may still have changed the disk or the buffer.
  }
  const written = await readImage(host);
  if (matchesImage(written, intended)) {
    if (ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, { ...edited, dirty: false })) return null;
    if (ledger.isInUse(snapshotId) && matchesDocument(host, snapshot.uri, edited)) {
      if (applying) ledger.finishApply(snapshotId, edited.version, "apply-disk-written");
      else ledger.consume(snapshotId, "the original bytes are on disk; the editor is still dirty");
      return { category: "disk-written", snapshotId, message: applying
        ? "The reviewed bytes reached disk, but the editor still reports unsaved content. Recovery remains available once the editor matches disk and is clean."
        : "The original bytes reached disk, but the editor still reports unsaved content. Compare the editor with disk before continuing." };
    }
    ledger.invalidate(snapshotId, "the intended bytes reached disk but the editor changed");
    return { category: "disk-written", snapshotId,
      message: "The intended bytes reached disk, but the editor changed during save. Review both states before continuing." };
  }

  // Unknown disk bytes could belong to an external edit. Only restore when
  // the disk still holds the original and the buffer contains our exact edit.
  const current = currentDocument(host);
  const restoredVersion = matchesImage(written, original) &&
    current.version === edited.version && current.text === edited.text
    ? await restoreBuffer(snapshot, host, ledger, current, original, inverse)
    : null;

  if (restoredVersion !== null) {
    if (!saved) {
      ledger.noteRevert(snapshotId, restoredVersion, "the original editor and disk state was verified after save failed");
      return { category: "save-failure", snapshotId, message: "The original content was verified in the editor and on disk. You can try the operation again." };
    }
    ledger.release(snapshotId, "rolled-back", "the original content was verified in the editor and on disk");
    return { category: "terminal-refusal", snapshotId, message: "The saved file differed from the reviewed change. The original content was verified in the editor and on disk." };
  }

  ledger.release(snapshotId, "rollback-failed", "the original editor and disk state could not be proven");
  return {
    category: "rollback-failed",
    snapshotId,
    message: "Code Sentinel could not verify the save or restore the original state. Compare the editor with the saved file and keep any changes you want before continuing.",
  };
}

/** Apply one staged snapshot and verify the saved post-image before re-scanning. */
export async function applySnapshot(
  snapshot: RecoverySnapshot,
  host: RecoveryHost,
  ledger: RecoveryLedger
): Promise<RecoveryOutcome> {
  const begin = ledger.begin(snapshot.id, "apply");
  if (!begin.ok) {
    return { category: "terminal-refusal", message: begin.reason, snapshotId: snapshot.id };
  }
  snapshot = begin.snapshot;

  const disk = await readImage(host);
  const expected = { text: snapshot.pre.text, version: snapshot.documentVersion, dirty: false };
  if (!matchesImage(disk, snapshot.pre) || !matchesDocument(host, snapshot.uri, expected)) {
    ledger.invalidate(snapshot.id, "the original document, version or disk image changed");
    return {
      category: "terminal-refusal",
      message: "The editor or file on disk changed after preview. Review your changes, then re-scan before applying a fix.",
      snapshotId: snapshot.id,
    };
  }
  const failure = await writeSnapshot(snapshot, host, ledger, "apply", expected);
  if (failure !== null) {
    return failure;
  }

  if (ledger.isInUse(snapshot.id)) {
    ledger.finishApply(snapshot.id, expected.version + 1, "apply-verified");
  }

  let scan: RescanOutcome;
  try {
    scan = await host.rescan();
  } catch {
    scan = { scanSucceeded: false, cancelled: false, schemaRejected: 0, findings: [] };
  }
  if ("persistExact" in host && (host.fileIdentity() !== ledger.get(snapshot.id)?.postFileIdentity ||
      !matchesImage(await readImage(host), snapshot.post))) {
    ledger.invalidate(snapshot.id, "the saved image changed during verification");
    return { category: "terminal-refusal", snapshotId: snapshot.id,
      message: "The disk changed during verification. Review the saved file before continuing." };
  }
  const verification = scan.verification ?? classifyVerification({
    targetRuleId: snapshot.ruleId,
    targetLine: snapshot.targetLine ?? snapshot.lineIndex + 1,
    scanSucceeded: scan.scanSucceeded,
    cancelled: scan.cancelled,
    schemaRejected: scan.schemaRejected,
    findings: scan.findings,
  });
  return {
    category: "applied",
    message: verification.message,
    snapshotId: snapshot.id,
    verification,
  };
}

/**
 * Undo one applied snapshot.  U1..U4 are evaluated independently.  When the
 * disk is still our post-image but the buffer is not, the read-only
 * revert-to-disk path reloads the buffer and never writes the disk; the
 * snapshot remains available for a later undo attempt.
 */
export async function undoSnapshot(
  snapshot: RecoverySnapshot,
  host: RecoveryHost,
  ledger: RecoveryLedger
): Promise<RecoveryOutcome> {
  const begin = ledger.begin(snapshot.id, "undo");
  if (!begin.ok) {
    return {
      category: "terminal-refusal",
      message: begin.reason,
      snapshotId: snapshot.id,
    };
  }
  // The ledger's copy carries the version adopted after our own read-only
  // reload, so a retry uses the current expected version, not a stale object.
  snapshot = begin.snapshot;

  let diskBytes: Uint8Array | null;
  try {
    diskBytes = await host.readDisk();
  } catch {
    diskBytes = null;
  }
  const report = evaluateUndoGuards(snapshot, {
    diskBytes,
    bufferText: host.bufferText(),
    isDirty: host.isDirty(),
    documentVersion: host.documentVersion(),
  });

  const u1 = report.guards.find((guard) => guard.id === "U1")!;
  const u2 = report.guards.find((guard) => guard.id === "U2")!;
  const u3 = report.guards.find((guard) => guard.id === "U3")!;
  const u4 = report.guards.find((guard) => guard.id === "U4")!;

  // Disk identity failed: the file is not what this tool wrote.
  if (!u2.ok || !u3.ok) {
    ledger.invalidate(snapshot.id, "the disk no longer matches the post-image");
    return {
      category: "terminal-refusal",
      guards: report.guards,
      message:
        "The file on disk changed after the fix, so undo was refused. Your current file was not touched.",
      snapshotId: snapshot.id,
    };
  }

  // A dirty buffer may contain user edits. A stale clean buffer requires a
  // guarded, verified restoration before the runner can adopt a new version.
  const before = currentDocument(host);
  if (!host.isCurrentDocument(snapshot.uri)) {
    ledger.invalidate(snapshot.id, "the original document was closed or replaced");
    return {
      category: "terminal-refusal", guards: report.guards, snapshotId: snapshot.id,
      message: "The original editor document is unavailable. Review the file before making further changes.",
    };
  }
  if (before.dirty) {
    ledger.release(snapshot.id, "undo-refused", "the buffer has unsaved changes");
    return {
      category: "terminal-refusal", guards: report.guards, snapshotId: snapshot.id,
      message: "The editor has unsaved changes. Undo was refused. Review and preserve your edits before continuing.",
    };
  }

  if (!u4.ok) {
    const version = await restoreBuffer(snapshot, host, ledger, before, snapshot.post);
    if (version !== null) {
      ledger.noteRevert(snapshot.id, version, "the restored editor version and disk image were verified");
      return {
        category: "reverted-to-disk", guards: report.guards, snapshotId: snapshot.id,
        message: "The editor buffer was restored and verified against the saved fix. Try undo again.",
      };
    }
    ledger.invalidate(snapshot.id, "the stale buffer could not be safely restored");
    return {
      category: "terminal-refusal", guards: report.guards, snapshotId: snapshot.id,
      message: "The editor differs from the saved fix and could not be safely restored. Compare the editor with the saved file before continuing.",
    };
  }

  if (!u1.ok) {
    ledger.release(snapshot.id, "undo-refused", "the document version changed outside recovery");
    return {
      category: "terminal-refusal", guards: report.guards, snapshotId: snapshot.id,
      message: "The document was reloaded or changed after the save. Review the file before restoring it manually.",
    };
  }

  const failure = await writeSnapshot(snapshot, host, ledger, "undo", before);
  if (failure !== null) {
    return { ...failure, guards: report.guards };
  }

  // Single use is consumed only after the disk was proven to hold the original.
  ledger.consume(snapshot.id, "the original was restored and verified on disk");

  let scan: RescanOutcome;
  try {
    scan = await host.rescan();
  } catch {
    scan = { scanSucceeded: false, cancelled: false, schemaRejected: 0, findings: [] };
  }
  if ("persistExact" in host && !matchesImage(await readImage(host), snapshot.pre)) {
    return { category: "terminal-refusal", snapshotId: snapshot.id, guards: report.guards,
      message: "The disk changed during undo verification. Review the saved file before continuing." };
  }
  const scanCompleted = scan.scanSucceeded && !scan.cancelled && scan.schemaRejected === 0;
  const present =
    scanCompleted &&
    scan.findings.some(
      (finding) =>
        finding.ruleId === snapshot.ruleId && finding.line === (snapshot.targetLine ?? snapshot.lineIndex + 1)
    );
  ledger.record(
    "undo-verified",
    snapshot,
    !scanCompleted
      ? "restored; the engine could not re-scan the file"
      : present
        ? "the scanner reports the original finding again"
        : "restored; the scanner did not report the finding again"
  );
  return {
    category: "undo-restored",
    guards: report.guards,
    restored: true,
    verified: present,
    message: !scanCompleted
      ? "The original text was restored, but the engine could not re-scan the file. Undo is not verified."
      : present
        ? "The original text was restored and the scanner reports the finding again."
        : "The original text was restored, but the scanner did not report the finding again. Undo is not verified.",
    snapshotId: snapshot.id,
  };
}
