/**
 * Activation and command registration (M0 commands preserved, M7 workspace added).
 *
 * The workspace view is one webview; everything else stays native VS Code:
 * diagnostics in the Problems panel, notifications for long operations, the
 * settings UI for configuration.
 *
 * All working state lives in `WorkspaceController`; this file only registers the
 * provider and command entry points, so a command invoked from the palette and
 * the same action from the webview share one implementation.
 */

import * as vscode from "vscode";

import { PREVIEW_FIX_COMMAND, SIMULATE_FIX_COMMAND, SentinelFixActions } from "./fixActions";
import { WorkspaceController } from "./workspaceController";
import { WorkspaceView } from "./workspaceView";

let controller: WorkspaceController | undefined;

export function activate(context: vscode.ExtensionContext): void {
  const active = new WorkspaceController(context.storageUri?.fsPath, context.secrets, context.extensionPath, context.globalStorageUri.fsPath);
  controller = active;

  const view = new WorkspaceView(
    context.extensionUri,
    active,
    active.outputChannel
  );
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider(WorkspaceView.viewType, view, {
      webviewOptions: { retainContextWhenHidden: false },
    })
  );

  // Native Quick Fix for Python documents.  The provider only builds actions
  // for findings whose source shape a deterministic fix was proven on.
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      { language: "python" },
      new SentinelFixActions(active),
      SentinelFixActions.metadata
    )
  );

  const commands: Array<[string, (...args: unknown[]) => unknown]> = [
    ["codeSentinel.openWorkspace", () => view.reveal()],
    ["codeSentinel.scanActiveFile", () => active.scanActiveFile()],
    ["codeSentinel.scanProject", () => active.scanProject()],
    ["codeSentinel.exportProjectReport", () => active.exportProjectReport()],
    ["codeSentinel.exportDependencySbom", () => active.exportDependencySbom()],
    ["codeSentinel.exportRemediationEvidence", () => active.exportRemediationEvidence()],
    ["codeSentinel.verifyRemediationReceipt", () => active.verifyRemediationReceipt()],
    ["codeSentinel.showScanHistory", () => active.showScanHistory()],
    ["codeSentinel.manageSuppressions", () => active.manageSuppressions()],
    ["codeSentinel.toggleActiveSuppression", () => active.toggleActiveSuppression()],
    ["codeSentinel.cancelScan", () => active.cancelScan()],
    ["codeSentinel.runDiagnostics", () => active.runDiagnostics(true)],
    ["codeSentinel.chooseEngine", () => active.chooseEngine()],
    ["codeSentinel.setupEngine", () => active.setupEngine()],
    ["codeSentinel.useAutomaticEngine", () => active.useAutomaticEngine()],
    ["codeSentinel.openAssistant", () => view.openAssistant()],
    ["codeSentinel.useAssistantSelection", async () => {
      if (active.useAssistantSelection()) await view.openAssistant();
    }],
    ["codeSentinel.reviewSelectedCode", async () => {
      if (active.useAssistantSelection()) {
        await view.openAssistant();
        await active.askSecondOpinion();
      }
    }],
    ["codeSentinel.openSettings", () => active.openSettings()],
    ["codeSentinel.testAi", () => active.testAi()],
    ["codeSentinel.chooseAiModel", () => active.chooseAiModel()],
    ["codeSentinel.manageAiKey", () => active.manageAiKey()],
    ["codeSentinel.summarizeAi", async () => { await view.reveal(); await active.summarizeAi(); }],
    ["codeSentinel.explainActiveAi", async () => { await active.explainActiveFinding(); await view.reveal(); }],
    ["codeSentinel.cancelAi", () => active.cancelAi()],
    [
      PREVIEW_FIX_COMMAND,
      (id?: unknown) =>
        typeof id === "string" ? active.previewFix(id) : Promise.resolve(),
    ],
    ["codeSentinel.undoLastFix", () => active.undoLastFix()],
    [SIMULATE_FIX_COMMAND, (id?: unknown) => typeof id === "string" ? active.simulateFix(id, false) : undefined],
  ];
  for (const [id, handler] of commands) {
    context.subscriptions.push(vscode.commands.registerCommand(id, handler));
  }

  context.subscriptions.push({
    dispose: () => {
      const current = controller;
      controller = undefined;
      if (current !== undefined) {
        void current.dispose();
      }
    },
  });
}

export async function deactivate(): Promise<void> {
  const current = controller;
  controller = undefined;
  if (current !== undefined) {
    await current.dispose();
  }
}
