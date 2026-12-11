/**
 * Finding -> VS Code Diagnostic (M7 refinement).
 *
 * The range is *presentation only*.  The engine publishes a 1-based line, an
 * optional 0-based `col_offset` and `lineRange`; it never publishes an end
 * column (REC-04).  `diagnosticModel.ts` converts those positions and clamps
 * them to the real document, and this module only adapts the result to the
 * `vscode` API.  Nothing here is written back into a finding.
 */

import * as vscode from "vscode";

import {
  computeDiagnosticRange,
  diagnosticKindOf,
  SELECTED_FINDING_DECORATION,
  type DiagnosticKind,
  type TextRange,
} from "./diagnosticModel";
import { formatLocation, SEVERITY_LABELS } from "./findingModel";
import { guidanceFor } from "./remediation";
import type { Finding } from "./types";

export const DIAGNOSTIC_SOURCE = "code-sentinel";

const VSCODE_SEVERITY: Record<DiagnosticKind, vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
  hint: vscode.DiagnosticSeverity.Hint,
};

/** The text of every line in a document, in order. */
export function lineTextsOf(document: vscode.TextDocument): string[] {
  const lines: string[] = [];
  for (let index = 0; index < document.lineCount; index += 1) {
    lines.push(document.lineAt(index).text);
  }
  return lines;
}

function toVscodeRange(range: TextRange): vscode.Range {
  return new vscode.Range(
    new vscode.Position(range.start.line, range.start.character),
    new vscode.Position(range.end.line, range.end.character)
  );
}

export function rangeFor(
  finding: Finding,
  lines: readonly string[] | null = null
): vscode.Range {
  return toVscodeRange(computeDiagnosticRange(finding, lines));
}

export function toDiagnostic(
  finding: Finding,
  lines: readonly string[] | null = null
): vscode.Diagnostic {
  const label = `${finding.message} (${finding.ruleId} · ${finding.confidence})`;
  const diagnostic = new vscode.Diagnostic(
    rangeFor(finding, lines),
    label,
    VSCODE_SEVERITY[diagnosticKindOf(finding.severity)]
  );
  diagnostic.code = finding.ruleId;
  diagnostic.source = DIAGNOSTIC_SOURCE;
  return diagnostic;
}

/**
 * Selected-finding emphasis: one theme-aware background plus overview-ruler
 * marker.  Native diagnostics supply the underline and gutter icon; this only
 * makes the selected finding unmistakable.
 */
export function createSelectedFindingDecoration(): vscode.TextEditorDecorationType {
  return vscode.window.createTextEditorDecorationType({
    backgroundColor: new vscode.ThemeColor(
      SELECTED_FINDING_DECORATION.backgroundColor.themeColor
    ),
    overviewRulerColor: new vscode.ThemeColor(
      SELECTED_FINDING_DECORATION.overviewRulerColor.themeColor
    ),
    borderRadius: SELECTED_FINDING_DECORATION.borderRadius,
  });
}

/**
 * Editor hover for a finding.  Every dynamic value is appended with
 * `appendText`, which escapes markdown, and `isTrusted`/`supportHtml` stay false
 * so repository text can never become markup or a command link.
 */
export function hoverFor(finding: Finding): vscode.MarkdownString {
  const guidance = guidanceFor(finding);
  const markdown = new vscode.MarkdownString();
  markdown.isTrusted = false;
  markdown.supportHtml = false;

  markdown.appendMarkdown("**CODE SENTINEL** · ");
  markdown.appendText(finding.ruleId);
  markdown.appendMarkdown(" · ");
  markdown.appendText(SEVERITY_LABELS[finding.severity] + " severity");
  markdown.appendMarkdown("\n\n");
  markdown.appendText(finding.message);
  markdown.appendMarkdown("\n\n");
  markdown.appendText(formatLocation(finding));
  markdown.appendMarkdown("\n\n");
  markdown.appendMarkdown("**General guidance, not a verified fix:** ");
  markdown.appendText(guidance.summary);
  for (const step of guidance.steps) {
    markdown.appendMarkdown("\n- ");
    markdown.appendText(step);
  }
  return markdown;
}
