/**
 * The single CODE SENTINEL webview (activity-bar view).
 *
 * The provider is a thin boundary: it renders HTML, forwards validated messages
 * to `WorkspaceController`, and never holds security-relevant state itself.  A
 * malformed or unknown message is logged and ignored.
 */

import * as vscode from "vscode";

import { parseWebviewMessage } from "./webviewMessages";
import type { WorkspaceController } from "./workspaceController";
import type { FindingView, WebviewMessage, WorkspaceSnapshot, WorkspaceState } from "./types";
import { renderWorkspaceHtml } from "./webview/html";

export class WorkspaceView implements vscode.WebviewViewProvider {
  static readonly viewType = "codeSentinel.workspace";

  private view: vscode.WebviewView | undefined;
  private ready = false;
  private revealAssistant = false;
  private latest: WorkspaceState;
  private sentFindings: FindingView[] | undefined;

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly controller: WorkspaceController,
    private readonly channel: vscode.OutputChannel
  ) {
    this.latest = controller.state();
    controller.onState((state) => {
      this.latest = state;
      this.push();
    });
  }

  resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;
    this.ready = false;
    this.sentFindings = undefined;

    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [
        vscode.Uri.joinPath(this.extensionUri, "dist"),
        vscode.Uri.joinPath(this.extensionUri, "media"),
      ],
    };
    webviewView.webview.html = renderWorkspaceHtml(
      webviewView.webview,
      this.extensionUri
    );

    const subscription = webviewView.webview.onDidReceiveMessage((raw: unknown) => {
      void this.handle(raw);
    });
    webviewView.onDidDispose(() => {
      subscription.dispose();
      this.view = undefined;
      this.ready = false;
    });
    webviewView.onDidChangeVisibility(() => {
      if (webviewView.visible) {
        this.sentFindings = undefined;
        this.push();
      }
    });
  }

  /** Show the view and move focus to it. */
  async reveal(): Promise<void> {
    await vscode.commands.executeCommand("codeSentinel.workspace.focus");
  }

  async openAssistant(): Promise<void> {
    this.revealAssistant = true;
    await this.reveal();
    this.push();
  }

  private push(): void {
    const view = this.view;
    if (view === undefined || !this.ready || !view.visible) {
      return;
    }
    const { findings, skipped: _skipped, failures: _failures, ...scan } = this.latest.scan;
    const state: WorkspaceSnapshot = {
      ...this.latest,
      scan: this.sentFindings === findings ? scan : { ...scan, findings },
    };
    this.sentFindings = findings;
    void Promise.resolve(view.webview.postMessage({ type: "state", state })).then((sent) => {
      if (!sent && this.view === view) this.sentFindings = undefined;
    }).catch(() => {
      if (this.view === view) this.sentFindings = undefined;
      this.channel.appendLine("[webview] could not deliver workspace state.");
    });
    if (this.revealAssistant) {
      this.revealAssistant = false;
      void Promise.resolve(view.webview.postMessage({ type: "showAssistant" })).catch(() => undefined);
    }
  }

  private async handle(raw: unknown): Promise<void> {
    const message = parseWebviewMessage(raw);
    if (message === null) {
      this.channel.appendLine(
        "[webview] ignored a message that is not part of the view protocol."
      );
      return;
    }

    try {
      await this.dispatch(message);
    } catch {
      this.channel.appendLine("[webview] action failed: " + message.type);
      const choice = await vscode.window.showErrorMessage(
        "Code Sentinel could not complete this action. Try again or check the output for details.",
        "Show Output",
      );
      if (choice === "Show Output") this.controller.showOutput();
      this.push();
    }
  }

  private async dispatch(message: WebviewMessage): Promise<void> {
    switch (message.type) {
      case "ready":
        this.ready = true;
        this.sentFindings = undefined;
        this.push();
        if (!this.controller.hasCheckedHealth() && !this.controller.isScanRunning()) {
          await this.controller.runDiagnostics();
        }
        return;
      case "scanProject":
        await this.controller.scanProject();
        return;
      case "runSecurityScan":
        if (message.mode === "standard" && message.scope === "active") await this.controller.scanActiveFile();
        else await this.controller.scanProject(message.mode, message.scope);
        return;
      case "scanActiveFile":
        await this.controller.scanActiveFile();
        return;
      case "exportReport":
        await this.controller.exportProjectReport();
        return;
      case "exportSbom":
        await this.controller.exportDependencySbom();
        return;
      case "showHistory":
        await this.controller.showScanHistory();
        return;
      case "manageSuppressions":
        await this.controller.manageSuppressions();
        return;
      case "toggleSuppression":
        await this.controller.toggleSuppression(message.id, true);
        return;
      case "cancelScan":
        this.controller.cancelScan();
        return;
      case "runDiagnostics":
        await this.controller.runDiagnostics(true);
        return;
      case "chooseEngine":
        await this.controller.chooseEngine();
        return;
      case "setupEngine":
        await this.controller.setupEngine();
        return;
      case "repairComponent":
        await this.controller.setupEngine(message.name);
        return;
      case "useAutomaticEngine":
        await this.controller.useAutomaticEngine();
        return;
      case "openFinding":
        await this.controller.openFinding(message.id);
        return;
      case "openTraceStep":
      case "openRelatedObservation":
        await this.controller.openFinding(message.id, {
          kind: message.type === "openTraceStep" ? "trace" : "related", index: message.index,
        });
        return;
      case "generateAiFix":
        await this.controller.generateAiFix(message.id);
        break;
      case "reviewAiFix":
        if (this.controller.reviewAiFix(message.token)) await this.openAssistant();
        return;
      case "openAiFix":
      case "copyAiFix":
      case "editAiFix":
      case "simulateAiFix":
      case "applyAiFix":
      case "discardAiFix":
        await this.controller.handleAiFix(message.type, message.token);
        break;
      case "previewFix":
        await this.controller.previewFix(message.id, true);
        return;
      case "simulateFix":
        await this.controller.simulateFix(message.id);
        return;
      case "cancelFixSimulation":
        this.controller.cancelFixSimulation();
        return;
      case "inspectChangeImpact":
        await this.controller.inspectChangeImpact(message.id);
        return;
      case "cancelChangeImpact":
        this.controller.cancelChangeImpact();
        return;
      case "openImpactLocation":
        await this.controller.openFinding(message.id, { kind: "impact", index: message.index, caller: message.caller });
        return;
      case "undoLastFix":
        await this.controller.undoLastFix();
        return;
      case "ollamaAction":
        await this.controller.ollamaAction(message.action);
        return;
      case "setOllamaAutoStart":
        await this.controller.setOllamaAutoStart(message.enabled);
        return;
      case "testAi":
        await this.controller.testAi();
        return;
      case "chooseAiModel":
        await this.controller.chooseAiModel();
        return;
      case "refreshAiModels":
        await this.controller.refreshAiModels();
        return;
      case "selectAiModel":
        await this.controller.selectAiModel(message.model);
        return;
      case "setAiMode":
        await this.controller.setAiMode(message.mode);
        return;
      case "setAiProvider":
        await this.controller.setAiProvider(message.provider);
        return;
      case "setFixCodeContext":
        await this.controller.setFixCodeContext(message.enabled);
        break;
      case "setAiSourceContext":
        await this.controller.setAiSourceContext(message.enabled);
        return;
      case "editAiEndpoint":
        await this.controller.editAiEndpoint();
        return;
      case "manageAiKey":
        await this.controller.manageAiKey();
        return;
      case "askAi":
        await this.controller.askAi(message.id, message.task, true);
        return;
      case "assistantAsk":
        await this.controller.askAssistant(message.question);
        return;
      case "assistantRetry":
        await this.controller.askAssistant(null);
        return;
      case "assistantContext":
        this.controller.setAssistantContext(message.context);
        return;
      case "assistantFinding":
        this.controller.useAssistantFinding(message.id);
        return;
      case "assistantSelection":
        this.controller.useAssistantSelection();
        return;
      case "assistantSecondOpinion":
        await this.controller.askSecondOpinion();
        return;
      case "assistantNew":
      case "assistantClear":
        this.controller.newAssistant(message.type === "assistantClear");
        return;
      case "summarizeAi":
        await this.controller.summarizeAi();
        return;
      case "cancelAi":
        this.controller.cancelAi();
        return;
      case "selectWorkspace":
        await this.controller.selectWorkspace(message.id);
        return;
      case "openSettings":
        await this.controller.openSettings();
        return;
      case "showOutput":
        this.controller.showOutput();
        return;
      default:
        return;
    }
  }
}
