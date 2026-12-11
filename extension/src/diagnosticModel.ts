/**
 * Pure diagnostic range and severity model (M7 refinement).
 *
 * No `vscode` import, so `node --test` can exercise the exact range conversion
 * the extension hands to `vscode.Diagnostic`.
 *
 * Evidence rules:
 *  - the engine publishes `line` (1-based), `col` (0-based) and `lineRange`;
 *  - it does **not** publish an end column, and the frozen schema (REC-04) must
 *    not be extended to invent one;
 *  - `col` is CPython's `col_offset`, a **UTF-8 byte** offset, while VS Code
 *    positions count UTF-16 code units, so it is converted against the real
 *    line text when the document is available;
 *  - without end evidence a finding underlines from the reported start to the
 *    end of the reported line(s).  That extent is honest: it never claims to be
 *    the exact end of the vulnerable expression.
 */

import type { Finding, Severity } from "./types";

/** VS Code's four diagnostic classes, as plain strings. */
export type DiagnosticKind = "error" | "warning" | "information" | "hint";

/**
 * Frozen M0 mapping (`docs/03-ui-spec.md` §3): high → Error, medium → Warning,
 * low and undefined → Information.  `undefined` keeps Information because the
 * M0 contract already chose it over Hint.
 */
export function diagnosticKindOf(severity: Severity): DiagnosticKind {
  switch (severity) {
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
      return "information";
    default:
      return "information";
  }
}

export interface PositionLike {
  line: number;
  character: number;
}

export interface TextRange {
  start: PositionLike;
  end: PositionLike;
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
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

/**
 * Convert a UTF-8 byte offset into a UTF-16 code-unit index for one line.
 * An offset inside a multi-byte character snaps to that character's start; an
 * offset past the line end returns the line length.
 */
export function columnFromByteOffset(line: string, byteOffset: number): number {
  if (!isNonNegativeInteger(byteOffset) || byteOffset <= 0) {
    return 0;
  }
  let bytes = 0;
  let characters = 0;
  for (const character of line) {
    const width = utf8Width(character.codePointAt(0) ?? 0);
    if (bytes + width > byteOffset) {
      // The offset falls inside this character: start of the character.
      return characters;
    }
    bytes += width;
    characters += character.length;
    if (bytes >= byteOffset) {
      return characters;
    }
  }
  return line.length;
}

function lastReportedLine(finding: Finding): number {
  let last = isNonNegativeInteger(finding.line) ? finding.line : 1;
  if (last < 1) {
    last = 1;
  }
  if (Array.isArray(finding.lineRange)) {
    for (const entry of finding.lineRange) {
      if (Number.isInteger(entry) && entry > last) {
        last = entry;
      }
    }
  }
  return last;
}

/**
 * Build the display range for a finding.
 *
 * `lines` is the document text split into lines (`document.lineAt(i).text`), or
 * `null` when the document could not be read.  With `null`, only non-negative
 * integer bounds can be guaranteed; the caller still gets a renderable range.
 */
export function computeDiagnosticRange(
  finding: Finding,
  lines: readonly string[] | null
): TextRange {
  const knownLines = lines !== null && lines.length > 0 ? lines : null;
  const lastIndex = knownLines === null ? null : knownLines.length - 1;

  const requestedLine = isNonNegativeInteger(finding.line)
    ? Math.max(0, finding.line - 1)
    : 0;
  let startLine = requestedLine;
  if (lastIndex !== null) {
    startLine = Math.min(startLine, lastIndex);
  }

  let endLine = lastReportedLine(finding) - 1;
  if (endLine < startLine) {
    endLine = startLine;
  }
  if (lastIndex !== null) {
    endLine = Math.min(endLine, lastIndex);
  }

  const lineAt = (index: number): string | null =>
    knownLines === null ? null : (knownLines[index] ?? "");

  const rawColumn = isNonNegativeInteger(finding.col) ? finding.col : null;
  let startCharacter = 0;
  if (rawColumn !== null) {
    const text = lineAt(startLine);
    if (text === null) {
      // No document text: `col` is used as a code-unit index.  Bandit columns
      // for ASCII source are identical in UTF-8 and UTF-16, which is stated
      // here instead of silently pretending the conventions always agree.
      startCharacter = rawColumn;
    } else {
      startCharacter = columnFromByteOffset(text, rawColumn);
      startCharacter = Math.min(startCharacter, text.length);
    }
  }

  let endCharacter: number;
  if (rawColumn === null) {
    // Honest line-level range: the whole reported line or line span.
    if (knownLines === null) {
      endLine = endLine === startLine ? endLine + 1 : endLine;
      endCharacter = 0;
    } else {
      const text = lineAt(endLine) ?? "";
      endCharacter = text.length;
      if (endLine === startLine && endCharacter < startCharacter) {
        endCharacter = startCharacter;
      }
    }
  } else if (knownLines === null) {
    // No end evidence and no text: a one-character anchor at the reported start.
    endCharacter = startCharacter + 1;
  } else {
    const text = lineAt(endLine) ?? "";
    const contentLength = text.replace(/\s+$/, "").length;
    endCharacter = contentLength > startCharacter ? contentLength : text.length;
    if (endLine === startLine && endCharacter <= startCharacter) {
      endCharacter = Math.min(text.length, startCharacter + 1);
    }
  }

  if (endLine < startLine) {
    endLine = startLine;
  }
  if (endLine === startLine && endCharacter < startCharacter) {
    endCharacter = startCharacter;
  }

  return {
    start: { line: startLine, character: startCharacter },
    end: { line: endLine, character: endCharacter },
  };
}

/**
 * Theme-aware selected-finding emphasis.
 *
 * Both colours are VS Code theme ids (`ThemeColor`), never hex values, so light,
 * dark and high-contrast themes keep their own contrast.  The values are plain
 * data so a unit test can assert that no hardcoded colour leaks in.
 */
export interface ThemeColorRef {
  readonly themeColor: string;
}

export interface SelectedFindingDecoration {
  readonly backgroundColor: ThemeColorRef;
  readonly overviewRulerColor: ThemeColorRef;
  readonly borderRadius: string;
}

export const SELECTED_FINDING_DECORATION: SelectedFindingDecoration = {
  backgroundColor: { themeColor: "editor.findMatchHighlightBackground" },
  overviewRulerColor: { themeColor: "editorOverviewRuler.findMatchForeground" },
  borderRadius: "3px",
};
