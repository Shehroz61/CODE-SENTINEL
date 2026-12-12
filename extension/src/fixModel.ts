/**
 * Deterministic remediation model (M8).
 *
 * The scanner is the only detection authority.  This module turns one *already
 * reported* finding into a patch candidate only when the rule is on an explicit
 * allow-list and the source has exactly the shape that rule's fix was proven
 * against.  Every other case is a refusal with a reason: a safe refusal is
 * better than a speculative fix.
 *
 * No `vscode` and no Node imports, so `node --test` exercises exactly the code
 * the extension runs, and no network/model/AI is involved.
 *
 * Scope: one token, one line, one file.
 *   B506  `yaml.load(...)` -> `yaml.safe_load(...)`
 *   B501  `verify=False` -> `verify=True` in a simple Requests wrapper
 *   B323  Use the default verifying context in a simple TLS client factory
 *   B201  `debug=True` -> `debug=False` in a simple Flask launcher
 *
 * The replacement is the attribute name only.  Nothing else in the call, the
 * line or the file is rewritten, so unrelated source is preserved byte for byte
 * outside the replaced token.
 */

import type { Finding, FindingFixInfo } from "./types";

/** Rules with a verified deterministic fix in this build. */
export const SUPPORTED_FIX_RULES: readonly string[] = ["B506", "B501", "B201", "B323"];

export const FIX_LABEL_B506 = "Replace yaml.load with yaml.safe_load";

export type FixRefusalCode =
  | "unsupported-rule"
  | "no-line-text"
  | "line-out-of-range"
  | "already-safe"
  | "no-match"
  | "ambiguous-match"
  | "stale-document"
  | "unsupported-wrapper"
  | "multi-line-call"
  | "unsupported-arguments";

export interface FixPlan {
  /** Rule the patch addresses. */
  readonly ruleId: string;
  /** Human-readable action shown in the Quick Fix and preview. */
  readonly label: string;
  /** One-sentence explanation of the change and its limitation. */
  readonly summary: string;
  /** Workspace-relative path the plan was built for. */
  readonly path: string;
  /** 0-based line index of the edit. */
  readonly lineIndex: number;
  /** Character offsets inside that line (UTF-16 code units, VS Code columns). */
  readonly startCharacter: number;
  readonly endCharacter: number;
  /** Exact text being replaced and its replacement. */
  readonly before: string;
  readonly after: string;
  /** The full line the plan was validated against; apply re-checks it. */
  readonly lineText: string;
  /** Document version the plan was built against, or null when unknown. */
  readonly documentVersion: number | null;
}

export type FixPlanResult =
  | { readonly available: true; readonly plan: FixPlan }
  | {
      readonly available: false;
      readonly code: FixRefusalCode;
      readonly reason: string;
    };

/** Verification outcome (D-36).  Never derived from "the text changed". */
export type VerificationOutcome =
  | "fixed"
  | "not-fixed"
  | "verification-failed"
  | "verification-unavailable";

export interface VerificationResult {
  readonly outcome: VerificationOutcome;
  readonly message: string;
  /** Findings of the target rule still reported at the target line. */
  readonly remaining: number;
  /** Findings of any other rule in the re-scan, reported but not claimed as safe. */
  readonly otherFindings: number;
}

/**
 * Legacy fingerprint record kept for callers and tests of the pure model.  It is
 * NOT the U1…U4 recovery contract: those guards live in `recovery.ts` and are
 * evaluated against the byte-bound `RecoverySnapshot`.
 */
export interface UndoRecord {
  readonly path: string;
  readonly originalText: string;
  readonly appliedText: string;
  readonly originalHash: string;
  readonly appliedHash: string;
  readonly ruleId: string;
  /** 1-based line of the target finding. */
  readonly line: number;
  readonly appliedAt: string;
}

export type UndoCheck =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

const B506_SUMMARY =
  "Replaces the unsafe loader with yaml.safe_load, which only constructs basic Python types. Review the result: a document that relied on custom constructors will no longer load those objects.";

function reasonFor(code: FixRefusalCode, ruleId: string): string {
  switch (code) {
    case "unsupported-rule":
      return (
        "No verified automatic fix is available for rule " +
        ruleId +
        ". Use the guidance instead of an automatic change."
      );
    case "no-line-text":
      return "The source file could not be read, so no fix can be verified.";
    case "line-out-of-range":
      return "The reported line is not in the current file; the document is stale.";
    case "already-safe":
      return "The call already uses the safe loader; no change is needed.";
    case "no-match":
      return "The expected unsafe call was not found on the reported line; the source may have changed.";
    case "ambiguous-match":
      return "More than one matching call is on the reported line, so the target cannot be proven.";
    case "stale-document":
      return "The reported location no longer matches the source on disk; re-scan before applying a fix.";
    case "multi-line-call":
      return "The call spans more than one line; this fixer only handles a single-line call.";
    case "unsupported-arguments":
      return "The call has options, extra arguments or unpacking, so a loader swap would not be equivalent.";
    case "unsupported-wrapper":
      if (ruleId === "B323") return "The automatic TLS context edit requires a direct, argument-free standard-library factory.";
      if (ruleId === "B201") return "The automatic debug edit requires one directly constructed Flask app and an unambiguous launcher.";
      return "The automatic TLS edit is limited to a single direct Requests wrapper with a fixed timeout.";
    default:
      return "The fix conditions were not met.";
  }
}

function refuse(code: FixRefusalCode, ruleId: string): FixPlanResult {
  return { available: false, code, reason: reasonFor(code, ruleId) };
}

function utf8Width(codePoint: number): number {
  if (codePoint <= 0x7f) {
    return 1;
  }
  if (codePoint <= 0x7ff) {
    return 2;
  }
  if (codePoint <= 0xffff) {
    return 3;
  }
  return 4;
}

/** UTF-8 byte length of the first `end` UTF-16 code units of `line`. */
function utf8LengthBefore(line: string, end: number): number {
  let bytes = 0;
  let index = 0;
  for (const character of line) {
    if (index >= end) {
      break;
    }
    bytes += utf8Width(character.codePointAt(0) ?? 0);
    index += character.length;
  }
  return bytes;
}

/**
 * True where a character is executable code: outside a comment, a string
 * literal or an f-string.  An unterminated literal masks the rest of the line,
 * which makes the fixer refuse rather than guess.
 */
export function codeMask(line: string): boolean[] {
  const mask = new Array<boolean>(line.length).fill(true);
  let index = 0;
  while (index < line.length) {
    const character = line[index];
    if (character === "#") {
      for (let rest = index; rest < line.length; rest += 1) {
        mask[rest] = false;
      }
      break;
    }
    if (character === "'" || character === '"') {
      const triple = line.startsWith(character.repeat(3), index);
      const quote = triple ? character.repeat(3) : character;
      let cursor = index + quote.length;
      let closed = false;
      while (cursor < line.length) {
        if (line[cursor] === "\\") {
          cursor += 2;
          continue;
        }
        if (line.startsWith(quote, cursor)) {
          cursor += quote.length;
          closed = true;
          break;
        }
        cursor += 1;
      }
      const end = closed ? cursor : line.length;
      for (let hidden = index; hidden < end; hidden += 1) {
        mask[hidden] = false;
      }
      if (!closed) {
        break;
      }
      index = cursor;
      continue;
    }
    index += 1;
  }
  return mask;
}

/**
 * Code masks for a whole document.  Triple-quoted strings can span lines, so a
 * per-line scan would treat the middle of a docstring as executable code.
 * The state carries across lines and resets only on a real closing quote.
 */
export function codeMasksForLines(lines: readonly string[]): boolean[][] {
  const masks: boolean[][] = [];
  let triple: string | null = null;

  for (const line of lines) {
    const mask = new Array<boolean>(line.length).fill(true);
    let index = 0;
    while (index < line.length) {
      if (triple !== null) {
        const close = line.indexOf(triple, index);
        if (close < 0) {
          mask.fill(false, index);
          index = line.length;
          break;
        }
        mask.fill(false, index, close + triple.length);
        index = close + triple.length;
        triple = null;
        continue;
      }

      const character = line[index];
      if (character === "#") {
        mask.fill(false, index);
        break;
      }
      if (character === "'" || character === '"') {
        const isTriple = line.startsWith(character.repeat(3), index);
        const quote = isTriple ? character.repeat(3) : character;
        let cursor = index + quote.length;
        let closed = false;
        while (cursor < line.length) {
          if (line[cursor] === "\\") {
            cursor += 2;
            continue;
          }
          if (line.startsWith(quote, cursor)) {
            cursor += quote.length;
            closed = true;
            break;
          }
          cursor += 1;
        }
        const end = closed ? cursor : line.length;
        mask.fill(false, index, end);
        if (!closed) {
          if (isTriple) {
            triple = quote;
          }
          index = line.length;
          break;
        }
        index = cursor;
        continue;
      }
      index += 1;
    }
    masks.push(mask);
  }
  return masks;
}

function executableAt(mask: readonly boolean[], start: number, length: number): boolean {
  for (let index = start; index < start + length; index += 1) {
    if (mask[index] !== true) {
      return false;
    }
  }
  return true;
}

function hasExecutableSafeLoad(line: string, mask: readonly boolean[]): boolean {
  const pattern = /yaml\.safe_load\s*\(/g;
  for (let match = pattern.exec(line); match !== null; match = pattern.exec(line)) {
    if (executableAt(mask, match.index, match[0].length)) {
      return true;
    }
  }
  return false;
}

interface Candidate {
  readonly attributeStart: number;
  readonly loadStart: number;
  readonly openParen: number;
}

function findCandidates(line: string, mask: readonly boolean[]): Candidate[] {
  const candidates: Candidate[] = [];
  const pattern = /yaml\.load\s*\(/g;
  for (let match = pattern.exec(line); match !== null; match = pattern.exec(line)) {
    const start = match.index;
    if (start > 0 && /[A-Za-z0-9_.]/.test(line[start - 1])) {
      // `other.yaml.load(...)` is not the module call this fixer was proven on.
      continue;
    }
    let executable = true;
    for (let index = start; index < start + match[0].length; index += 1) {
      if (mask[index] !== true) {
        executable = false;
        break;
      }
    }
    if (!executable) {
      continue;
    }
    candidates.push({
      attributeStart: start,
      loadStart: start + "yaml.".length,
      openParen: start + match[0].length - 1,
    });
  }
  return candidates;
}

type ArgumentShape =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: "multi-line-call" | "unsupported-arguments" };

/** Validate that the call has exactly one positional argument and no options. */
function checkArguments(
  line: string,
  mask: readonly boolean[],
  openParen: number
): ArgumentShape {
  let depth = 1;
  let comma = false;
  let keyword = false;
  let unpack = false;
  let content = false;

  for (let index = openParen + 1; index < line.length; index += 1) {
    if (mask[index] !== true) {
      content = true;
      continue;
    }
    const character = line[index];
    if (character === "(" || character === "[" || character === "{") {
      depth += 1;
      content = true;
      continue;
    }
    if (character === ")" || character === "]" || character === "}") {
      depth -= 1;
      if (depth === 0) {
        if (keyword || comma || unpack) {
          return { ok: false, code: "unsupported-arguments" };
        }
        if (!content) {
          return { ok: false, code: "unsupported-arguments" };
        }
        return { ok: true };
      }
      content = true;
      continue;
    }
    if (depth === 1 && character === ",") {
      comma = true;
      content = true;
      continue;
    }
    if (depth === 1 && character === "=") {
      const previous = line[index - 1];
      const next = line[index + 1];
      if (previous !== "=" && previous !== "!" && previous !== "<" && previous !== ">" && next !== "=") {
        keyword = true;
      }
      content = true;
      continue;
    }
    if (depth === 1 && character === "*" && !content) {
      unpack = true;
      content = true;
      continue;
    }
    if (!/\s/.test(character)) {
      content = true;
    }
  }
  return { ok: false, code: "multi-line-call" };
}

/**
 * Build a fix plan for one finding.
 *
 * `lines` are the document lines (`document.lineAt(i).text`).  `documentVersion`
 * is captured so apply can reject a document that changed after the preview.
 */
export function planFix(
  finding: Finding,
  lines: readonly string[] | null,
  documentVersion: number | null,
  masks?: boolean[][],
): FixPlanResult {
  if (SUPPORTED_FIX_RULES.indexOf(finding.ruleId) < 0) {
    return refuse("unsupported-rule", finding.ruleId);
  }
  if (lines === null || lines.length === 0) {
    return refuse("no-line-text", finding.ruleId);
  }
  const lineIndex = finding.line - 1;
  if (!Number.isInteger(lineIndex) || lineIndex < 0 || lineIndex >= lines.length) {
    return refuse("line-out-of-range", finding.ruleId);
  }
  const line = lines[lineIndex] ?? "";
  if (finding.ruleId === "B323") {
    const statements = lines.map((text, index) => ({ text: text.trimEnd(), index }))
      .filter(({ text }) => !/^\s*(?:#.*)?$/.test(text));
    const [importLine, signature, result] = statements;
    const call = /^( +)return ssl\.(_create_unverified_context)\(\)\s*$/.exec(line);
    if (statements.length !== 3 || importLine.text !== "import ssl" || result.index !== lineIndex ||
        !/^def (?!ssl\()[A-Za-z_][A-Za-z0-9_]*\(\):$/.test(signature.text) || !call) {
      return refuse("unsupported-wrapper", finding.ruleId);
    }
    const column = call[1].length + "return ".length;
    if (finding.col !== column) return refuse("stale-document", finding.ruleId);
    const startCharacter = column + "ssl.".length;
    return { available: true, plan: {
      ruleId: finding.ruleId, path: finding.path, lineIndex, lineText: line, documentVersion,
      label: "Use a verifying TLS client context",
      summary: "Uses the default TLS client context with certificate and hostname verification. Review private certificate authority requirements.",
      startCharacter, endCharacter: startCharacter + call[2].length, before: call[2], after: "create_default_context",
    } };
  }
  if (finding.ruleId === "B201") {
    const statements = lines.map((text, index) => ({ text: text.trimEnd(), index }))
      .filter(({ text }) => !/^\s*(?:#.*)?$/.test(text));
    const [importLine, assignment, guard, run] = statements;
    if (statements.length !== 4 || run.index !== lineIndex || !/^if __name__ == (["'])__main__\1:$/.test(guard.text)) {
      return refuse("unsupported-wrapper", finding.ruleId);
    }
    const constructor = importLine.text === "import flask" ? "flask.Flask" :
      importLine.text === "from flask import Flask" ? "Flask" : null;
    const binding = /^([A-Za-z_][A-Za-z0-9_]*) = ((?:flask\.)?Flask)\(__name__\)$/.exec(assignment.text);
    const call = /^( +)([A-Za-z_][A-Za-z0-9_]*)\.run\(debug=True\)$/.exec(run.text);
    if (!binding || binding[2] !== constructor || !call || call[2] !== binding[1] || /^(?:flask|Flask)$/.test(binding[1])) {
      return refuse("unsupported-wrapper", finding.ruleId);
    }
    if (finding.col !== call[1].length) return refuse("stale-document", finding.ruleId);
    const startCharacter = run.text.lastIndexOf("True");
    return { available: true, plan: {
      ruleId: finding.ruleId, path: finding.path, lineIndex, lineText: line, documentVersion,
      label: "Disable Flask debug mode", summary: "Changes debug=True to debug=False in the reviewed Flask launcher.",
      startCharacter, endCharacter: startCharacter + 4, before: "True", after: "False",
    } };
  }
  if (finding.ruleId === "B501") {
    const statements = lines.map((text, index) => ({ text, index }))
      .filter(({ text }) => !/^\s*(?:#.*)?$/.test(text));
    const signature = /^def (?!requests\()[A-Za-z_][A-Za-z0-9_]*\(url\):\s*$/;
    const call = /^( +)return requests\.(?:get|post)\(url, verify=False, timeout=[1-9][0-9]?\)\s*$/.exec(line);
    if (statements.length !== 3 || statements[0].text.trimEnd() !== "import requests" ||
        !signature.test(statements[1].text) || statements[2].index !== lineIndex || !call) {
      return refuse("unsupported-wrapper", finding.ruleId);
    }
    const column = call[1].length + "return ".length;
    if (finding.col !== column) return refuse("stale-document", finding.ruleId);
    const startCharacter = line.indexOf("False", column);
    return {
      available: true,
      plan: {
        ruleId: finding.ruleId, path: finding.path, lineIndex, lineText: line, documentVersion,
        label: "Enable TLS certificate verification",
        summary: "Changes verify=False to verify=True. Requests will reject untrusted certificates. Review any private certificate authority requirements.",
        startCharacter, endCharacter: startCharacter + "False".length, before: "False", after: "True",
      },
    };
  }
  const mask = (masks ?? codeMasksForLines(lines))[lineIndex];

  const candidates = findCandidates(line, mask);
  if (candidates.length === 0) {
    // Only classify "already safe" when there is no unsafe call left on the
    // line.  A line with both calls is a real finding at the unsafe column.
    if (hasExecutableSafeLoad(line, mask)) {
      return refuse("already-safe", finding.ruleId);
    }
    return refuse("no-match", finding.ruleId);
  }

  let chosen: Candidate | undefined;
  if (finding.col === null) {
    if (candidates.length !== 1) {
      return refuse("ambiguous-match", finding.ruleId);
    }
    chosen = candidates[0];
  } else {
    const matching = candidates.filter(
      (candidate) =>
        utf8LengthBefore(line, candidate.attributeStart) === finding.col
    );
    if (matching.length === 0) {
      return refuse("stale-document", finding.ruleId);
    }
    if (matching.length > 1) {
      return refuse("ambiguous-match", finding.ruleId);
    }
    chosen = matching[0];
  }

  const shape = checkArguments(line, mask, chosen.openParen);
  if (!shape.ok) {
    return refuse(shape.code, finding.ruleId);
  }

  const before = line.slice(chosen.loadStart, chosen.loadStart + "load".length);
  if (before !== "load") {
    return refuse("no-match", finding.ruleId);
  }

  return {
    available: true,
    plan: {
      ruleId: finding.ruleId,
      label: FIX_LABEL_B506,
      summary: B506_SUMMARY,
      path: finding.path,
      lineIndex,
      startCharacter: chosen.loadStart,
      endCharacter: chosen.loadStart + "load".length,
      before,
      after: "safe_load",
      lineText: line,
      documentVersion,
    },
  };
}

/** Share lexical state only within one immutable document snapshot. */
export function fixInfoForDocument(lines: readonly string[] | null) {
  let masks: boolean[][] | undefined;
  return (finding: Finding) => {
    if (lines && finding.ruleId === "B506") masks ??= codeMasksForLines(lines);
    return fixInfoFor(finding, lines, masks);
  };
}

export function fixInfoFor(finding: Finding, lines: readonly string[] | null, masks?: boolean[][]): FindingFixInfo {
  const result = planFix(finding, lines, null, masks);
  if (result.available) {
    return {
      status: "available",
      label: result.plan.label,
      reason:
        "Verified deterministic fix: one token in this file will change. Preview and approve it before anything is written.",
    };
  }
  return {
    status: "unavailable",
    label: "No verified automatic fix",
    reason: result.reason,
  };
}

/**
 * Apply a plan to full document text.  Returns `null` when the plan no longer
 * matches the text, so a caller can never write a stale patch.  Line endings are
 * preserved exactly (the split keeps the separators as their own elements).
 */
export function applyPlanToText(text: string, plan: FixPlan): string | null {
  const parts = text.split(/(\r\n|\r|\n)/);
  const contentIndex = plan.lineIndex * 2;
  if (contentIndex >= parts.length) {
    return null;
  }
  const line = parts[contentIndex];
  if (line !== plan.lineText) {
    return null;
  }
  if (line.slice(plan.startCharacter, plan.endCharacter) !== plan.before) {
    return null;
  }
  parts[contentIndex] =
    line.slice(0, plan.startCharacter) +
    plan.after +
    line.slice(plan.endCharacter);
  return parts.join("");
}

/** True when the current document still matches the plan exactly. */
export function planIsCurrent(plan: FixPlan, lineText: string, version: number | null): boolean {
  if (lineText !== plan.lineText) {
    return false;
  }
  if (plan.documentVersion !== null && version !== null && plan.documentVersion !== version) {
    return false;
  }
  return true;
}

/**
 * Stable, non-cryptographic fingerprint used only to compare texts for equality
 * (stale/undo checks).  It is never used as a security primitive.
 */
export function documentFingerprint(text: string): string {
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0");
}

/**
 * Undo guard U1/U2: the file must still be exactly what this tool wrote, and the
 * stored original must match its own hash.  Any user edit refuses the undo so it
 * cannot overwrite work that is not ours.
 */
export function canUndo(record: UndoRecord, currentText: string): UndoCheck {
  if (documentFingerprint(record.originalText) !== record.originalHash) {
    return { ok: false, reason: "The saved undo record is inconsistent; undo was not attempted." };
  }
  if (documentFingerprint(record.appliedText) !== record.appliedHash) {
    return { ok: false, reason: "The saved undo record is inconsistent; undo was not attempted." };
  }
  if (documentFingerprint(currentText) !== record.appliedHash) {
    return {
      ok: false,
      reason: "The file changed after the fix was applied. Undo was refused so your edits are preserved.",
    };
  }
  return { ok: true };
}

export function makeUndoRecord(
  plan: FixPlan,
  originalText: string,
  appliedText: string,
  appliedAt: string
): UndoRecord {
  return {
    path: plan.path,
    originalText,
    appliedText,
    originalHash: documentFingerprint(originalText),
    appliedHash: documentFingerprint(appliedText),
    ruleId: plan.ruleId,
    line: plan.lineIndex + 1,
    appliedAt,
  };
}

export interface VerificationInput {
  readonly targetRuleId: string;
  /** 1-based line the target finding was reported on. */
  readonly targetLine: number;
  readonly scanSucceeded: boolean;
  readonly cancelled: boolean;
  /** Findings the schema guard rejected; any means the result is incomplete. */
  readonly schemaRejected: number;
  readonly findings: readonly Finding[];
}

/**
 * Classify a re-scan (D-36).
 *
 * `fixed` requires the target rule to be gone from a complete, successful scan.
 * A changed file is never enough on its own.
 */
export function classifyVerification(input: VerificationInput): VerificationResult {
  const others = input.findings.filter((finding) => finding.ruleId !== input.targetRuleId).length;
  if (input.cancelled) {
    return {
      outcome: "verification-unavailable",
      message: "The re-scan was stopped before it completed; the fix is unverified.",
      remaining: 0,
      otherFindings: others,
    };
  }
  if (!input.scanSucceeded) {
    return {
      outcome: "verification-unavailable",
      message:
        "The file changed, but the engine could not re-scan it. Verify the change manually.",
      remaining: 0,
      otherFindings: others,
    };
  }
  if (input.schemaRejected > 0) {
    return {
      outcome: "verification-failed",
      message:
        "The re-scan returned findings that did not match the canonical schema, so the result cannot be trusted.",
      remaining: 0,
      otherFindings: others,
    };
  }

  const remaining = input.findings.filter(
    (finding) =>
      finding.ruleId === input.targetRuleId && finding.line === input.targetLine
  ).length;

  if (remaining > 0) {
    return {
      outcome: "not-fixed",
      message:
        "The change was written, but the scanner still reports the same finding. The fix is not verified.",
      remaining,
      otherFindings: others,
    };
  }
  if (others > 0) {
    return {
      outcome: "fixed",
      message:
        "The target finding is no longer reported, but the re-scan reports " +
        String(others) +
        " other finding(s). Review them; they are not covered by this fix.",
      remaining: 0,
      otherFindings: others,
    };
  }
  return {
    outcome: "fixed",
    message: "The re-scan no longer reports the target finding.",
    remaining: 0,
    otherFindings: 0,
  };
}
