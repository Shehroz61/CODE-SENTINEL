/**
 * Native VS Code Quick Fix integration (M8).
 *
 * Only verified, deterministic fixes are offered.  An unsupported rule gets no
 * action at all -- the general guidance in the workspace view is the honest
 * surface for those findings.
 *
 * The action is a command, not an immediate `WorkspaceEdit`: selecting it opens
 * the patch preview and asks for explicit approval, so a Quick Fix can never
 * write to a file on its own.
 */

import * as vscode from "vscode";

import { columnFromByteOffset } from "./diagnosticModel";
import type { WorkspaceController } from "./workspaceController";

export const PREVIEW_FIX_COMMAND = "codeSentinel.previewFix";
export const SIMULATE_FIX_COMMAND = "codeSentinel.simulateFix";

export class SentinelFixActions implements vscode.CodeActionProvider {
  static readonly metadata: vscode.CodeActionProviderMetadata = {
    providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
  };

  constructor(private readonly controller: WorkspaceController) {}

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];
    const candidates = this.controller.fixCandidates(document);

    for (const diagnostic of context.diagnostics) {
      if (diagnostic.source !== "code-sentinel") {
        continue;
      }
      const lineIndex = diagnostic.range.start.line;
      const line = lineIndex + 1;
      const rule = typeof diagnostic.code === "string" ? diagnostic.code : String(diagnostic.code ?? "");
      // `finding.col` is a UTF-8 byte column, while the diagnostic start is a
      // UTF-16 editor column.  Reuse the same byte-to-character conversion the
      // diagnostic range uses, so non-ASCII prefixes cannot misalign the match.
      const lineText =
        lineIndex < document.lineCount ? document.lineAt(lineIndex).text : null;

      const candidate = candidates.find(
        (entry) =>
          entry.finding.line === line &&
          entry.finding.ruleId === rule &&
          (entry.finding.col === null ||
            (lineText !== null &&
              columnFromByteOffset(lineText, entry.finding.col) ===
                diagnostic.range.start.character))
      );
      if (candidate === undefined || candidate.info.status !== "available") {
        continue;
      }

      const action = new vscode.CodeAction(
        "CODE SENTINEL: " + candidate.info.label,
        vscode.CodeActionKind.QuickFix
      );
      action.diagnostics = [diagnostic];
      action.isPreferred = false;
      action.command = {
        command: PREVIEW_FIX_COMMAND,
        title: candidate.info.label,
        arguments: [candidate.finding.id],
      };
      actions.push(action);
      const simulation = new vscode.CodeAction("CODE SENTINEL: Simulate " + candidate.finding.ruleId + " fix", vscode.CodeActionKind.QuickFix);
      simulation.diagnostics = [diagnostic];
      simulation.command = { command: SIMULATE_FIX_COMMAND, title: "Simulate deterministic fix", arguments: [candidate.finding.id] };
      actions.push(simulation);
    }

    return actions;
  }
}
