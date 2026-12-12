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
import { OLLAMA_ACTIONS, SETUP_COMPONENTS, type OllamaAction, type SetupComponentName } from "./types";

import { PREVIEW_FIX_COMMAND, SIMULATE_FIX_COMMAND, SUGGEST_FIX_COMMAND, SentinelFixActions } from "./fixActions";
import { WorkspaceController } from "./workspaceController";
import { WorkspaceView } from "./workspaceView";

let controller: WorkspaceController | undefined;
let shutdown: Promise<void> | undefined;

export function activate(context: vscode.ExtensionContext): void {
  const active = new WorkspaceController(context.storageUri?.fsPath, context.secrets, context.extensionPath, context.globalStorageUri.fsPath);
  controller = active;
  shutdown = undefined;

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

  // Native remediation actions for Code Sentinel diagnostics.
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      { scheme: "file" },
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
    ["codeSentinel.repairComponent", (name) => SETUP_COMPONENTS.includes(name as SetupComponentName)
      ? active.setupEngine(name as SetupComponentName) : false],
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
    ["codeSentinel.ollamaAction", (action) => OLLAMA_ACTIONS.includes(action as OllamaAction)
      ? active.ollamaAction(action as OllamaAction) : undefined],
    ["codeSentinel.chooseAiModel", () => active.chooseAiModel()],
    ["codeSentinel.manageAiKey", () => active.manageAiKey()],
    ["codeSentinel.summarizeAi", async () => { await view.reveal(); await active.summarizeAi(); }],
    ["codeSentinel.explainActiveAi", async () => { await active.explainActiveFinding(); await view.reveal(); }],
    ["codeSentinel.cancelAi", () => active.cancelAi()],
    [SUGGEST_FIX_COMMAND, (id) => typeof id === "string" && active.suggestFixFromEditor(id)],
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
    dispose: () => { void deactivate(); },
  });
}

export async function deactivate(): Promise<void> {
  if (controller) {
    shutdown = controller.dispose();
    controller = undefined;
  }
  await shutdown;
}
