/**
 * CODE SENTINEL workspace controller (M7).
 *
 * One place owns the engine client, the diagnostics collection, the project scan
 * state and the health report.  The webview provider only renders the state this
 * class exposes and forwards validated user actions back to it.
 *
 * Guarantees preserved from M0:
 *  - the Python engine is the only detection authority; no finding is invented,
 *    reordered or edited here;
 *  - a scan is never concurrent: both the file command and the project command
 *    refuse while another scan is running;
 *  - cancellation is a real stop of the engine, which terminates the scanner
 *    child, not just a UI state change;
 *  - a startup failure never leaves a process behind and never poisons the next
 *    scan.
 *
 * Project scanning deliberately composes the existing `scan.file` method in a
 * deterministic order instead of adding a protocol method, so the frozen engine
 * contract is untouched.
 */

import * as fs from "fs";
import { randomUUID } from "crypto";
import * as path from "path";
import * as vscode from "vscode";
import { AiController } from "./aiController";
import { AI_SCAN_MAX_FILES } from "./aiScan";
import { guidanceFor } from "./remediation";
import { buildProjectReport, buildSarif, remediationEvidence, renderProjectMarkdown, type RemediationEvidence } from "./report";
import { inspectReceipt, MAX_RECEIPT_BYTES, MAX_RECEIPT_SOURCE_BYTES, readBoundedReceiptFile, receiptChecksum, receiptDiskMatch } from "./receipt";
import { impactPath, IMPACT_FILE_LIMIT, parseChangeImpact } from "./impactModel";
import { buildDependencySbom, collectDependencies, isDependencyManifest, parseDependencyManifest } from "./dependencyInventory";
import { findingEvidence, projectEvidence, sourceSelectionShape, sourceShape } from "./aiEvidence";

import {
  createSelectedFindingDecoration,
  hoverFor,
  lineTextsOf,
  rangeFor,
  toDiagnostic,
} from "./diagnostics";
import { ENGINE_RELEASE, EngineClient, EngineError, EngineStartupError, engineCapabilityStatus, supportsAiRemediation, type InitializeResult } from "./engineClient";
import { replaceReviewedSource, sourceIdentity } from "./guardedPersistence";
import { EngineInstallError, installManagedEngine, nativeToolSetup } from "./engineInstall";
import {
  compareFindings,
  correlateFindings,
  findingScanner,
  isWorkspaceRelativePath,
  priorityScore,
  toFindingView,
} from "./findingModel";
import { parseScanFindings } from "./findings";
import { buildHealthReport, emptyHealthReport } from "./health";
import { engineInterpreters, engineSetupMessage, outsideWorkspace } from "./interpreter";
import type { InterpreterChoice } from "./interpreter";
import {
  DEFAULT_PROJECT_FILE_LIMIT,
  EXCLUDED_PROJECT_SEGMENTS,
  isExcludedProjectPath,
  isScannablePath,
  runProjectScan,
  selectProjectFiles,
  type ProjectScanBatch,
  type ProjectScanOutcome,
} from "./projectScan";
import { SelectionHighlights } from "./selectionHighlight";
import {
  applyPlanToText,
  fixInfoForDocument,
  planFix,
  planIsCurrent,
  type VerificationResult,
} from "./fixModel";
import { assessAiFix, compareFixInIsolation, MAX_SIMULATION_BYTES, type FixScanEvidence } from "./fixSimulation";
import { AiError } from "./aiProvider";
import { aiFixFile, aiFixManualReason, buildAiFixContext, manualContext, checkAiCandidate, type AiCandidate, type AiFixContext } from "./aiFix";
import {
  applySnapshot,
  createRecoverySnapshot,
  decodeSource,
  RecoveryLedger,
  sha256Hex,
  sha256Text,
  type RecoverySnapshot,
  undoSnapshot,
  type RecoveryDocument,
  type GuardedRecoveryHost,
  type RecoveryOutcome,
  type RescanOutcome,
} from "./recovery";
import type {
  AiFindingTask,
  AiFixState,
  AiMode,
  ChangeImpactState,
  DependencyManifestInventory,
  Finding,
  FindingFixInfo,
  FindingSuppression,
  FindingView,
  FixSimulationState,
  HealthReport,
  ProjectScanState,
  ScanResult,
  ScanHistory,
  ScannerDescription,
  ScannerAvailability,
  NativeToolName,
  SetupComponent,
  SetupComponentName,
  ScannerOutcome,
  ScanMode,
  ScanScope,
  WorkspaceFolderInfo,
  WorkspaceState,
} from "./types";
import { PROJECT_AI_SUBJECT } from "./types";

/** Documented project discovery cap; the UI states when it is reached. */
export const MAX_PROJECT_FILES = DEFAULT_PROJECT_FILE_LIMIT;

/** Hard ceiling on candidates read from the search provider. */
const DISCOVERY_LIMIT = 20_000;

const PROGRESS_NOTIFY_MS = 120;

type SuppressionChange = { action: "restore"; fingerprint: string } |
  ({ action: "suppress" } & Omit<FindingSuppression, "createdAt">);

function emptyProjectScan(): ProjectScanState {
  return {
    phase: "idle",
    rootName: null,
    counts: { discovered: 0, processed: 0, scanned: 0, skipped: 0, failed: 0 },
    findings: [],
    scanner: null,
    scanners: [],
    startedAt: null,
    finishedAt: null,
    durationMs: null,
    message: null,
    skipped: [],
    failures: [],
    invalidFindings: 0,
    fileLimitReached: false,
  };
}

interface InitializeInfo extends InitializeResult {
  scanner?: unknown;
  scanners?: ScannerAvailability[];
}

function readScanner(value: unknown): ScannerDescription | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const name = (value as { name?: unknown }).name;
  const version = (value as { version?: unknown }).version;
  if (typeof name !== "string" || name === "") {
    return null;
  }
  return { name, version: typeof version === "string" ? version : null };
}

function scannerCoverage(result: ScanResult): ScannerOutcome[] {
  return result.scanners ?? [
    { ...result.scanner, available: result.scanner.version !== null, status: "complete", detail: null },
    { name: "multi-scanner", version: null, available: false, status: "unavailable",
      detail: "This engine does not report multi-scanner coverage. Install the updated engine wheel." },
  ];
}

function firstLine(error: unknown): string {
  if (error instanceof Error) {
    return error.message.split("\n")[0].trim();
  }
  return String(error);
}

interface AiFixProposal {
  token: string;
  folder: vscode.WorkspaceFolder;
  finding: FindingView;
  fromView: boolean;
  document: vscode.TextDocument;
  version: number;
  beforeHash: string;
  fileIdentity: string;
  original: string;
  context: AiFixContext;
  candidate: AiCandidate;
  suggestion: string;
  reviewed: boolean;
  scanned?: { baseline: FixScanEvidence; required: string[]; verified: boolean };
  blocked?: boolean;
}

export class WorkspaceController {
  private readonly collection: vscode.DiagnosticCollection;
  private readonly channel: vscode.OutputChannel;
  private readonly selectedDecoration: vscode.TextEditorDecorationType;
  private readonly selectionHighlights: SelectionHighlights<
    vscode.TextEditor,
    vscode.Range
  >;
  private readonly disposables: vscode.Disposable[] = [];
  /** Findings per document, for the editor hover.  Never edited. */
  private readonly findingsByUri = new Map<string, Finding[]>();

  private client: EngineClient | undefined;
  private engineStart: Promise<EngineClient> | undefined;
  private engineProbe: EngineClient | undefined;
  private verifiedEngine: { setting: string; choice: InterpreterChoice; info: InitializeInfo } | undefined;
  private engineFailure: { setting: string; message: string } | undefined;
  private engineSetup: WorkspaceState["engineSetup"] = { phase: "unchecked", message: "Engine verification is pending." };
  private readonly nativeSetup = new Map<NativeToolName, SetupComponent>();
  private readonly setupFailures = new Map<SetupComponentName, string>();
  private diagnosticsAbort: AbortController | undefined;
  private engineInstall: { abort: AbortController; done?: Promise<void> } | undefined;
  private automaticForSetting = "";
  private scanRunning = false;
  private scanToken: vscode.CancellationTokenSource | undefined;
  private scanCancelled = false;

  private scan: ProjectScanState = emptyProjectScan();
  private readonly emptyScan = emptyProjectScan();
  private fileScan: WorkspaceState["fileScan"] = null;
  private readonly stalePaths = new Set<string>();
  private findingSnapshot: {
    source: FindingView[];
    suppressions: ReadonlyMap<string, FindingSuppression> | undefined;
    findings: FindingView[];
  } | undefined;
  private scanRootId: string | undefined;
  private lastRemediation: { folder: string | undefined; evidence: RemediationEvidence } | undefined;
  private aiFixState: { folder: string; view: AiFixState } | undefined;
  private aiProposal: AiFixProposal | undefined;
  private aiProposalSerial = 0;
  private builtInPreview?: { uri: vscode.Uri; text: string };
  private fixSimulation: { folder: string; state: FixSimulationState } | undefined;
  private simulationTask: { abort: AbortController; done: Promise<void> } | undefined;
  private changeImpact: { folder: string; state: ChangeImpactState } | undefined;
  private impactTask: { source: vscode.CancellationTokenSource; done: Promise<void> } | undefined;
  private impactRevision = 0;
  private dependencySnapshot: { folder: string; manifests: DependencyManifestInventory[];
    data: ReturnType<typeof collectDependencies> } | undefined;
  private health: HealthReport = emptyHealthReport();
  private healthChecking = false;

  private selectedFolderId: string | undefined;
  /** True while a simulation, fix preview, apply, verification or undo is in progress. */
  private fixBusy = false;
  private suppressionBusy = false;
  private readonly suppressions = new Map<string, Map<string, FindingSuppression>>();
  private readonly savedHistory = new Map<string, ScanHistory>();
  private saveScanTimer: ReturnType<typeof setTimeout> | undefined;
  private readonly fixEdits = new Map<
    vscode.TextDocument,
    { snapshotId: string; version: number; text: string }
  >();
  /** Process-memory, session-scoped recovery snapshots (M8-R1). */
  private readonly sessionId =
    "session-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
  private readonly recovery = new RecoveryLedger(this.sessionId);
  private snapshotCounter = 0;
  private revision = 0;
  private notifyTimer: ReturnType<typeof setTimeout> | undefined;
  private readonly listeners: Array<(state: WorkspaceState) => void> = [];
  private disposed = false;
  private readonly ai: AiController;
  private assistantWorkspace: string | undefined;
  private assistantFindingId: string | undefined;
  private assistantSourceUri: string | undefined;

  constructor(private readonly storageDirectory: string | undefined, secrets: vscode.SecretStorage,
    private readonly extensionPath: string, private readonly enginePreferencesDirectory: string) {
    try {
      const marker = path.join(enginePreferencesDirectory, "automatic-engine.txt");
      const stat = fs.lstatSync(marker);
      if (stat.isFile() && stat.size === 64) {
        const key = fs.readFileSync(marker, "utf8");
        if (/^[a-f0-9]{64}$/.test(key)) this.automaticForSetting = key;
      }
    } catch { /* The default is to honor a compatible custom setting. */ }
    this.ai = new AiController(secrets, () => this.notify(true), () => this.scannerRoots());
    this.collection = vscode.languages.createDiagnosticCollection("code-sentinel");
    this.channel = vscode.window.createOutputChannel("CODE SENTINEL");
    this.selectedDecoration = createSelectedFindingDecoration();
    this.selectionHighlights = new SelectionHighlights<vscode.TextEditor, vscode.Range>({
      uriOf: (editor) => editor.document.uri.toString(),
      paint: (editor, range) => {
        editor.setDecorations(this.selectedDecoration, range === null ? [] : [range]);
      },
    });
    this.disposables.push(
      vscode.workspace.registerTextDocumentContentProvider("sentinel-fix", {
        provideTextDocumentContent: (uri) => {
          if (this.builtInPreview?.uri.toString() === uri.toString()) return this.builtInPreview.text;
          const proposal = this.aiProposal;
          if (!proposal || proposal.token !== uri.authority) return "";
          return uri.path === "/before.py" ? proposal.original : proposal.candidate.postText;
        },
      }),
      vscode.window.onDidChangeActiveTextEditor((editor) => {
        this.selectionHighlights.handleActiveEditorChange(editor ?? null);
        this.syncAssistantWorkspace();
        if (!this.scanRunning && this.scanRootId !== this.targetFolder()?.uri.toString()) this.ai.clear();
        this.notify();
      }),
      vscode.workspace.onDidChangeWorkspaceFolders(() => {
        this.invalidateChangeImpact();
        this.syncAssistantWorkspace();
        this.notify(true);
      }),
      vscode.workspace.onDidSaveTextDocument((document) => this.scheduleSaveScan(document)),
      vscode.workspace.onDidChangeTextDocument((event) => {
        this.selectionHighlights.handleDocumentChange(event.document.uri.toString());
        if (event.contentChanges.length === 0) {
          return;
        }
        const own = this.fixEdits.get(event.document);
        const isOwnEdit = own !== undefined && !event.document.isDirty &&
          event.document.version === own.version && event.document.getText() === own.text;
        this.recovery.invalidateUri(
          event.document.uri.toString(),
          "the document changed after the recovery snapshot was taken",
          isOwnEdit ? own.snapshotId : undefined
        );
        this.markScanPathChanged(event.document.uri);
        if (event.document.languageId === "python") this.invalidateChangeImpact();
        if (this.assistantSourceUri === event.document.uri.toString()) this.newAssistant(true);
      }),
      vscode.workspace.onDidCloseTextDocument((document) => {
        if (this.assistantSourceUri === document.uri.toString()) this.newAssistant(true);
        this.recovery.invalidateUri(
          document.uri.toString(),
          "the document was closed"
        );
      }),
      vscode.workspace.onDidRenameFiles((event) => {
        this.invalidateChangeImpact();
        for (const file of event.files) {
          this.markScanPathChanged(file.oldUri);
          this.recovery.invalidateUri(
            file.oldUri.toString(),
            "the file was renamed"
          );
        }
      }),
      vscode.workspace.onDidDeleteFiles((event) => {
        this.invalidateChangeImpact();
        for (const uri of event.files) this.markScanPathChanged(uri);
      }),
      vscode.workspace.onDidCreateFiles(() => this.invalidateChangeImpact()),
      vscode.workspace.onDidChangeConfiguration((event) => {
        if (event.affectsConfiguration("codeSentinel.policy")) this.notify(true);
        if (event.affectsConfiguration("codeSentinel.ai")) {
          this.assistantFindingId = undefined;
          this.assistantSourceUri = undefined;
          this.ai.resetSettings();
        }
        if (event.affectsConfiguration("codeSentinel.pythonPath")) {
          this.cancelFixSimulation();
          this.aiProposal = undefined;
          this.aiFixState = undefined;
          this.invalidateChangeImpact();
          this.cancelChangeImpact();
          if (!this.simulationTask) this.fixSimulation = undefined;
          this.engineFailure = undefined;
          if (this.verifiedEngine?.setting !== this.effectivePython() && !this.engineInstall) {
            this.clearEngineReadiness();
            this.engineSetup = { phase: "unchecked", message: "Check the updated engine configuration before scanning." };
            this.notify(true);
          }
        }
      }),
      vscode.workspace.onDidGrantWorkspaceTrust(() => { this.ai.resetSettings(); void this.runDiagnostics(true); }),
      vscode.languages.registerHoverProvider(
        { language: "python" },
        { provideHover: (document, position) => this.hoverAt(document, position) }
      )
    );
    this.ai.resetSettings();
  }

  // -- state -----------------------------------------------------------------

  get outputChannel(): vscode.OutputChannel {
    return this.channel;
  }

  onState(listener: (state: WorkspaceState) => void): vscode.Disposable {
    this.listeners.push(listener);
    return {
      dispose: () => {
        const index = this.listeners.indexOf(listener);
        if (index >= 0) {
          this.listeners.splice(index, 1);
        }
      },
    };
  }

  state(): WorkspaceState {
    const folders = this.folderInfos();
    const selected = this.targetFolder();
    const selection = selected?.uri.toString() ?? null;
    const threshold = vscode.workspace.getConfiguration("codeSentinel", selected?.uri).get("policy.severityThreshold");
    const scan = this.scanRootId === undefined || this.scanRootId === selection ? this.scan : this.emptyScan;
    const editor = vscode.window.activeTextEditor;
    const activeFile = editor?.document.uri;
    const scannable = activeFile?.scheme === "file" && isScannablePath(activeFile.path) &&
      vscode.workspace.getWorkspaceFolder(activeFile) !== undefined;
    const update = this.lastRemediation?.folder === selection ? this.lastRemediation?.evidence : undefined;
    const undo = update?.operation === "apply" ? this.recovery.mostRecentApplied() : undefined;
    return {
      revision: this.revision,
      workspace: {
        folders,
        selectedId: selection,
        trusted: vscode.workspace.isTrusted,
      },
      engineSetup: { ...this.engineSetup, canInstall: this.canInstallEngine(),
        customConfigured: this.effectivePython() !== "", installing: this.engineInstall !== undefined,
        components: this.setupComponents(), semantic: this.verifiedEngine?.info.scanners?.find(({ name }) => name === "semantic") },
      activeFile: scannable && activeFile ? path.basename(activeFile.fsPath) : null,
      fileScan: this.fileScan,
      stalePaths: scan === this.scan ? [...this.stalePaths] : [],
      scan: {
        ...scan,
        history: scan.history ?? (selected ? this.savedHistory.get(selected.uri.fsPath) : undefined),
        counts: { ...scan.counts },
        findings: scan === this.scan ? this.findingsWithSuppressions() : scan.findings,
        skipped: [...scan.skipped],
        failures: [...scan.failures],
      },
      health: this.health,
      healthChecking: this.healthChecking,
      fixSimulation: this.fixSimulation?.folder === selection ? this.fixSimulation.state : undefined,
      aiFix: this.aiFixState?.folder === selection ? this.aiFixState.view : undefined,
      fixBusy: this.fixBusy,
      latestFix: update && { path: update.path, ruleId: update.ruleId, operation: update.operation,
        verification: update.scanVerification, canUndo: vscode.workspace.isTrusted && !this.scanRunning && !this.fixBusy &&
          !!undo && undo.planDigest === update.planDigest },
      changeImpactAvailable: this.engineSetup.phase === "ready" && this.verifiedEngine?.info.capabilities?.changeImpact === true,
      changeImpact: this.changeImpact?.folder === selection ? this.changeImpact.state : undefined,
      dependencyInventory: this.dependencySnapshot?.folder === selection ? this.dependencySnapshot.data.summary : undefined,
      ...(selected && (threshold === "low" || threshold === "medium" || threshold === "high") ? { policyThreshold: threshold } : {}),
      ai: this.ai.state(),
    };
  }

  private findingsWithSuppressions(): FindingView[] {
    const source = this.scan.findings;
    const folder = this.folderById(this.scanRootId);
    const suppressions = folder && this.suppressions.get(folder.uri.fsPath);
    if (!suppressions?.size) return source;
    if (this.findingSnapshot?.source === source && this.findingSnapshot.suppressions === suppressions) {
      return this.findingSnapshot.findings;
    }
    const findings = source.map((finding) => {
      const suppression = suppressions.get(sha256Text(finding.id));
      return suppression ? { ...finding, suppression } : finding;
    });
    this.findingSnapshot = { source, suppressions, findings };
    return findings;
  }

  private suppressionFor(folder: vscode.WorkspaceFolder, finding: FindingView): FindingSuppression | undefined {
    return this.suppressions.get(folder.uri.fsPath)?.get(sha256Text(finding.id));
  }

  hasCheckedHealth(): boolean {
    return this.health.checkedAt !== null || this.health.items.length > 0;
  }

  isScanRunning(): boolean {
    return this.scanRunning;
  }

  // -- commands --------------------------------------------------------------

  testAi(): Promise<void> { return this.ai.testConnection(); }
  ollamaAction(action: import("./types").OllamaAction): Promise<void> { return this.ai.ollamaAction(action); }
  setOllamaAutoStart(enabled: boolean): Promise<void> { return this.ai.setOllamaAutoStart(enabled); }
  refreshAiModels(): Promise<void> { return this.ai.refreshModels(); }
  selectAiModel(model: string): Promise<void> { return this.ai.selectModel(model); }
  setAiMode(mode: AiMode): Promise<void> { return this.ai.setMode(mode); }
  setAiProvider(provider: "ollama" | "openai"): Promise<void> { return this.ai.setProvider(provider); }
  setFixCodeContext(enabled: boolean): Promise<void> { return this.ai.setFixCodeContext(enabled); }
  setAiSourceContext(enabled: boolean): Promise<void> { return this.ai.setSourceContext(enabled); }
  editAiEndpoint(): Promise<void> { return this.ai.editEndpoint(); }
  chooseAiModel(): Promise<void> { return this.ai.chooseModel(); }
  manageAiKey(): Promise<void> { return this.ai.manageKey(); }
  cancelAi(): void { this.ai.cancel(); }

  private syncAssistantWorkspace(): void {
    const id = this.targetFolder()?.uri.toString();
    if (id === this.assistantWorkspace) return;
    this.assistantWorkspace = id;
    this.newAssistant(true);
  }

  newAssistant(clear = false): void {
    if (clear) {
      this.assistantFindingId = undefined;
      this.assistantSourceUri = undefined;
    }
    this.ai.newConversation(clear);
  }

  setAssistantContext(context: "general" | "project"): void {
    this.syncAssistantWorkspace();
    if (context === "project" && !this.assistantProjectAvailable()) {
      void vscode.window.showInformationMessage("Code Sentinel: Run a project scan to attach project evidence.");
      return;
    }
    this.assistantFindingId = undefined;
    this.assistantSourceUri = undefined;
    this.ai.setAssistantContext(context, context === "project" ? "Project scan · " + this.scan.rootName : "General question");
  }

  useAssistantFinding(id: string): void {
    this.syncAssistantWorkspace();
    const finding = this.locateFinding(id, true)?.finding;
    if (!finding || this.isStale(finding)) {
      void vscode.window.showInformationMessage("Code Sentinel: Re-scan to attach current finding evidence.");
      return;
    }
    this.assistantFindingId = id;
    this.assistantSourceUri = undefined;
    this.ai.setAssistantContext("finding", "Finding · " + finding.ruleId + " · " + finding.path + ":" + finding.line);
  }

  useAssistantSelection(): boolean {
    this.syncAssistantWorkspace();
    const editor = vscode.window.activeTextEditor;
    const folder = this.targetFolder();
    const relative = editor && this.relativePathIn(folder, editor.document.uri);
    const valid = vscode.workspace.isTrusted && editor && folder && relative &&
      editor.document.uri.scheme === "file" && editor.document.languageId === "python" &&
      !editor.selection.isEmpty && editor.document.lineCount <= 4_000;
    if (valid) {
      const { document, selection } = editor;
      const { start, end } = selection;
      const text = end.line - start.line < 6 ? document.getText() : "";
      const shape = text && text.length <= 96 * 1024 &&
        sourceSelectionShape(text.split(/\r\n|\n|\r/), start.line + 1, end.line + 1, start.character, end.character);
      if (shape) {
        const matches = !document.isDirty && this.scanRootId === folder.uri.toString() ?
          this.scan.findings.filter((finding) => finding.path === relative && finding.line >= start.line + 1 &&
            (finding.line <= end.line || finding.line === end.line + 1 && end.character > 0) && !this.isStale(finding)) : [];
        this.assistantFindingId = matches.length === 1 ? matches[0].id : undefined;
        this.assistantSourceUri = document.uri.toString();
        const location = relative + ":" + (start.line + 1) + (end.line === start.line ? "" : "–" + (end.line + 1));
        this.ai.setAssistantContext("selection", "Editor selection · " + location, shape);
        return true;
      }
    }
    void vscode.window.showInformationMessage(
      "Code Sentinel: Select up to six lines in a Python file in the current trusted folder. Literal values and comments are masked.");
    return false;
  }

  async askSecondOpinion(): Promise<void> {
    this.syncAssistantWorkspace();
    const { assistant, busy, mode } = this.ai.state();
    if (busy || mode === "off" || !vscode.workspace.isTrusted || !this.assistantSourceUri ||
        !assistant.shape || (assistant.context !== "selection" && assistant.context !== "review")) return;
    this.ai.setAssistantContext("review", "Code review · " + assistant.label.replace(/^Code review · /, ""), assistant.shape);
    await this.askAssistant("Review the selected Python. Explain the relevant security risk, assess the scanner evidence and show a safer implementation.");
  }

  askAssistant(question: string | null): Promise<void> {
    this.syncAssistantWorkspace();
    return this.ai.askConversation(question, () => {
      const { context } = this.ai.state().assistant;
      if (context === "project" && this.assistantProjectAvailable()) {
        return projectEvidence({ ...this.scan, findings: this.findingsWithSuppressions()
          .filter((finding) => !finding.suppression && !this.isStale(finding)) });
      }
      if ((context === "finding" || context === "review") && this.assistantFindingId) {
        const finding = this.locateFinding(this.assistantFindingId, true)?.finding;
        if (finding && !this.isStale(finding)) return findingEvidence(finding, "explain");
      }
      return undefined;
    });
  }

  private assistantProjectAvailable(): boolean {
    return this.scan.finishedAt !== null && (this.scan.phase === "completed" || this.scan.phase === "partial") &&
      this.scanRootId === this.targetFolder()?.uri.toString() && !this.stalePaths.size;
  }

  private invalidateAssistantScan(): void {
    const { context } = this.ai.state().assistant;
    if (context === "finding" || context === "project" || (context === "review" && this.assistantFindingId)) this.newAssistant(true);
  }

  async askAi(id: string, task: AiFindingTask, fromView = false): Promise<void> {
    const located = this.locateFinding(id, fromView);
    if (!located) {
      void vscode.window.showInformationMessage("Code Sentinel: This finding is no longer available. Refresh the scan to review it again.");
      return;
    }
    if (this.scan.findings.some((finding) => finding.id === id && this.isStale(finding))) {
      void vscode.window.showInformationMessage("Code Sentinel: Scan the changed files again before requesting assistance for this finding.");
      return;
    }
    await this.ai.ask(id, (includeSource) => findingEvidence(located.finding, task,
      includeSource ? this.aiSourceShape(located.finding, located.uri) : null));
  }

  async explainActiveFinding(): Promise<void> {
    const selected = await this.chooseActiveFinding("Choose a Code Sentinel finding to explain");
    if (selected) await this.askAi(toFindingView(selected).id, "explain");
  }

  async toggleActiveSuppression(): Promise<void> {
    const selected = await this.chooseActiveFinding("Choose a Code Sentinel finding to suppress or restore");
    if (selected) await this.toggleSuppression(toFindingView(selected).id);
  }

  private async chooseActiveFinding(title: string): Promise<Finding | undefined> {
    const editor = vscode.window.activeTextEditor;
    const entries = editor === undefined ? [] : this.findingsByUri.get(editor.document.uri.toString()) ?? [];
    if (editor === undefined || entries.length === 0) {
      void vscode.window.showInformationMessage("CODE SENTINEL: Scan the active file first to select a finding.");
      return;
    }
    const lines = lineTextsOf(editor.document);
    return entries.find((finding) => rangeFor(finding, lines).contains(editor.selection.active)) ??
      (entries.length === 1 ? entries[0] : (await vscode.window.showQuickPick(entries.map((finding) => ({
        label: finding.ruleId, description: "Line " + finding.line, finding,
      })), { title }))?.finding);
  }

  async summarizeAi(): Promise<void> {
    if (this.scan.finishedAt === null || this.scan.phase === "running" || this.scan.phase === "failed" ||
        this.scanRootId !== this.targetFolder()?.uri.toString()) {
      void vscode.window.showInformationMessage("CODE SENTINEL: Run a project scan for the selected folder first.");
      return;
    }
    if (this.stalePaths.size) {
      void vscode.window.showInformationMessage("Code Sentinel: Run a project scan again before summarizing changed files.");
      return;
    }
    const scan = this.scan;
    await this.ai.ask(PROJECT_AI_SUBJECT, () => projectEvidence(scan));
  }

  private aiSourceShape(finding: FindingView, uri: vscode.Uri): string | null {
    if (uri.scheme !== "file" || !finding.path.toLowerCase().endsWith(".py") ||
        !vscode.workspace.getWorkspaceFolder(uri)) return null;
    // Reuse clean documents already opened for diagnostics. AI does not open
    // files, follow new paths, or read a dirty editor buffer.
    const document = vscode.workspace.textDocuments.find((candidate) => candidate.uri.toString() === uri.toString());
    if (!document || document.isDirty || document.lineCount > 4_000) return null;
    const text = document.getText();
    return text.length <= 96 * 1024 ? sourceShape(text.split(/\r\n|\n|\r/), finding.line) : null;
  }

  async scanActiveFile(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (editor === undefined || editor.document.uri.scheme !== "file" ||
        !isScannablePath(editor.document.uri.path)) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: open a supported Python, dependency or configuration file to scan."
      );
      return;
    }

    if (this.scan.mode && this.scan.mode !== "standard") return this.scanProject("standard", "active");
    if (await this.saveBeforeScan([editor.document])) await this.scanDocument(editor.document, false);
  }

  private async saveBeforeScan(documents: readonly vscode.TextDocument[]): Promise<boolean> {
    const dirty = documents.filter((doc) => doc.isDirty);
    if (!dirty.length) return true;
    const names = dirty.map((doc) => vscode.workspace.asRelativePath(doc.uri));
    const choice = await vscode.window.showWarningMessage("Save changes before scanning?", {
      modal: true, detail: "Scanners read saved files. Cancel to keep editing.\n\n" + names.join("\n"),
    }, "Save and scan");
    if (choice !== "Save and scan") return false;
    for (const doc of dirty) {
      if (doc.isClosed || (doc.isDirty && !await doc.save())) {
        void vscode.window.showWarningMessage("Code Sentinel: Could not save " + path.basename(doc.uri.fsPath) + ". Save it and scan again.");
        return false;
      }
    }
    clearTimeout(this.saveScanTimer);
    return true;
  }

  private scheduleSaveScan(document: vscode.TextDocument): void {
    if (this.fixBusy || !vscode.workspace.isTrusted || document.uri.scheme !== "file" ||
        !document.uri.path.toLowerCase().endsWith(".py") ||
        !vscode.workspace.getConfiguration("codeSentinel").get("scanOnSave", false)) return;
    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (!folder || isExcludedProjectPath(path.relative(folder.uri.fsPath, document.uri.fsPath).split(path.sep).join("/"))) return;
    clearTimeout(this.saveScanTimer);
    this.saveScanTimer = setTimeout(() => {
      this.saveScanTimer = undefined;
      if (!this.disposed && !document.isClosed && !document.isDirty && vscode.workspace.isTrusted &&
          vscode.workspace.getConfiguration("codeSentinel").get("scanOnSave", false)) {
        void this.scanDocument(document, true);
      }
    }, 250);
  }

  private async scanDocument(document: vscode.TextDocument, fromSave: boolean): Promise<void> {
    if (fromSave && (this.scanRunning || this.fixBusy || this.suppressionBusy)) return;
    if (document.isDirty || document.isClosed) {
      if (!fromSave) void vscode.window.showWarningMessage("The file changed. Save and scan again.");
      return;
    }
    const version = document.version;
    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (folder === undefined) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: scanning requires an open workspace folder."
      );
      return;
    }

    if (this.scanRunning) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: a scan is already running."
      );
      return;
    }
    if (this.fixBusy || this.suppressionBusy) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: finish the current fix or suppression change before scanning."
      );
      return;
    }

    const relative = path
      .relative(folder.uri.fsPath, document.uri.fsPath)
      .split(path.sep)
      .join("/");
    if (!fromSave) this.ai.clear();

    this.aiFixState = undefined;
    this.aiProposal = undefined;
    this.scanRunning = true;
    this.fixSimulation = undefined;
    this.invalidateChangeImpact();
    this.scanCancelled = false;
    this.selectionHighlights.clear();
    let cancelled = false;
    if (!fromSave) {
      this.fileScan = { phase: "running", detail: "Scanning " + relative + "…" };
      this.notify(true);
    }

    try {
      const engine = await this.ensureClient(folder.uri.fsPath);

      const result = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: "CODE SENTINEL: scanning " + relative,
          cancellable: true,
        },
        async (_progress, token): Promise<ScanResult> => {
          token.onCancellationRequested(() => {
            cancelled = true;
            if (this.client === engine) {
              this.client = undefined;
            }
            void engine.stop();
          });
          return engine.request<ScanResult>("scan.file", this.scanParams(relative));
        }
      );

      const current = () => {
        const valid = !document.isDirty && document.version === version && (!fromSave || !document.isClosed);
        if (!valid && !fromSave) this.fileScan = { phase: "cancelled", detail: "The file changed during the scan. Save and scan again." };
        return valid;
      };
      if (!current()) return;
      const parsed = parseScanFindings(result);
      if (parsed.rejected > 0) {
        this.channel.appendLine(
          parsed.rejected +
            " finding(s) in " +
            relative +
            " did not match the canonical schema and were skipped."
        );
      }

      this.selectionHighlights.clear();
      const decorated = await this.applyProjectDiagnostics(
        folder, correlateFindings(parsed.findings, result.evidence ?? []), document.uri, current
      );
      if (!current()) return;
      const coverage = scannerCoverage(result);
      if (!fromSave || this.scan.mode !== "ai") {
        this.refreshScanFindings(folder, relative, decorated, parsed.rejected ? [] : coverage);
      }
      const incomplete = coverage.filter(({ status }) => status !== "complete" && status !== "not-applicable");
      if (!fromSave) {
        this.fileScan = {
          phase: incomplete.length || parsed.rejected ? "partial" : "completed",
          detail: relative + " · " + decorated.length + " observed. Review VS Code Problems." +
            (incomplete.length || parsed.rejected ? " Some checks were incomplete. See Code Sentinel Output." : ""),
        };
      }
      if (incomplete.length > 0 || parsed.rejected > 0) {
        const summary = incomplete.map(({ name, status }) => name + " " + status).join(", ");
        this.channel.appendLine("[coverage] " + incomplete.map(({ name, detail }) => name + ": " + detail).join(" "));
        if (!fromSave) void vscode.window.showWarningMessage(
          "CODE SENTINEL: file scan incomplete. " + (summary || "Some findings were rejected.")
        );
      } else if (!fromSave && parsed.findings.length === 0) {
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: no findings for this file."
        );
      }
    } catch (error) {
      if (cancelled || this.scanCancelled) {
        if (!fromSave) this.fileScan = { phase: "cancelled", detail: "File scan cancelled. Previous results were retained." };
        this.channel.appendLine("scan cancelled; the engine was shut down.");
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: scan cancelled."
        );
        return;
      }
      if (!fromSave) this.fileScan = { phase: "failed", detail: "Could not scan the file. Check engine diagnostics and try again." };
      if (this.client !== undefined && !this.client.isRunning) {
        this.client = undefined;
      }
      this.reportError(error);
    } finally {
      this.scanRunning = false;
      if (!fromSave) this.notify(true);
    }
  }

  async scanProject(mode: ScanMode = "standard", scope: ScanScope = "project"): Promise<void> {
    if (this.scanRunning) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: a scan is already running."
      );
      return;
    }
    if (this.fixBusy || this.suppressionBusy) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: finish the current fix or suppression change before scanning."
      );
      return;
    }

    const folder = this.targetFolder();
    if (folder === undefined) {
      this.scan = {
        ...emptyProjectScan(),
        phase: "failed",
        message: "Open a workspace folder to scan a project.",
      };
      this.notify(true);
      void vscode.window.showErrorMessage(
        "CODE SENTINEL: open a workspace folder to scan a project."
      );
      return;
    }

    if (!vscode.workspace.isTrusted) return;
    const active = vscode.window.activeTextEditor?.document.uri;
    const activePath = active && this.relativePathIn(folder, active);
    if (scope === "active" && (!activePath || isExcludedProjectPath(activePath) || !isScannablePath(activePath) ||
        (mode === "ai" && !activePath.toLowerCase().endsWith(".py")))) {
      void vscode.window.showInformationMessage("Open an eligible file in this workspace before starting the scan.");
      return;
    }
    const inputs = () => vscode.workspace.textDocuments.filter((doc) => {
      if (doc.uri.scheme !== "file") return false;
      const relative = this.relativePathIn(folder, doc.uri);
      return relative && isScannablePath(relative) && !isExcludedProjectPath(relative) &&
        (scope !== "active" || relative === activePath);
    });
    if (!await this.saveBeforeScan(inputs())) return;
    if (this.scanRunning || this.fixBusy || this.suppressionBusy || this.disposed) return;
    if (inputs().some((doc) => doc.isDirty) || folder.uri.toString() !== this.targetFolder()?.uri.toString()) {
      void vscode.window.showWarningMessage("The workspace changed. Save your work and scan again.");
      return;
    }
    this.scanRunning = true;
    this.fixSimulation = undefined;
    this.dependencySnapshot = undefined;
    this.invalidateChangeImpact();
    this.scanCancelled = false;
    this.fileScan = null;
    const source = new vscode.CancellationTokenSource();
    this.scanToken = source;
    source.token.onCancellationRequested(() => {
      if (!this.scanCancelled) {
        this.scanCancelled = true;
        // Real cancellation: the engine's shutdown cancels the scanner child.
        void this.stopClient();
      }
    });

    this.ai.clear();
    this.invalidateAssistantScan();
    this.aiFixState = undefined;
    this.aiProposal = undefined;
    this.scanRootId = folder.uri.toString();
    this.stalePaths.clear();
    const startedAt = new Date();
    const startedMs = Date.now();
    this.scan = {
      ...emptyProjectScan(),
      phase: "running",
      rootName: folder.name,
      startedAt: startedAt.toISOString(),
      mode,
    };
    // A rescan must not leave diagnostics, hovers or a selected highlight from
    // the previous result set behind.
    this.selectionHighlights.clear();
    this.findingsByUri.clear();
    this.collection.clear();
    this.channel.appendLine("[project] " + folder.name);
    this.notify(true);

    try {
      const discovered = scope === "active" ? { files: [activePath!], truncated: false }
        : await this.discoverScanFiles(folder, source.token);
      if (scope === "selected" && !source.token.isCancellationRequested) {
        const choice = await vscode.window.showQuickPick(discovered.files
          .filter((file) => mode !== "ai" || file.toLowerCase().endsWith(".py")),
          { canPickMany: true, placeHolder: "Select workspace files to scan" }, source.token);
        if (!choice?.length) source.cancel();
        else discovered.files = choice;
      }

      if (source.token.isCancellationRequested) {
        await this.finishProjectScan(folder, startedAt, startedMs, {
          phase: "cancelled",
          findings: [],
          evidence: [],
          counts: { scanned: 0, skipped: 0, failed: 0 },
          skipped: [],
          failures: [],
          scanner: null,
          scanners: [],
          durationMs: Math.max(0, Date.now() - startedMs),
          message: "Cancelled before any file was scanned.",
          invalidFindings: 0,
        }, discovered.files, discovered.truncated, mode);
        return;
      }

      this.scan.counts.discovered = discovered.files.length;
      this.scan.fileLimitReached = discovered.truncated;
      this.notify(true);

      let lastNotify = 0;
      const outcome = mode === "ai" ? undefined : await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: "CODE SENTINEL: scanning " + folder.name,
          cancellable: true,
        },
        async (progress, token): Promise<ProjectScanOutcome> => {
          token.onCancellationRequested(() => {
            if (!source.token.isCancellationRequested) {
              source.cancel();
            }
          });

          let engine: EngineClient | undefined;
          if (discovered.files.length && !source.token.isCancellationRequested) {
            try {
              engine = await this.ensureClient(folder.uri.fsPath);
            } catch (error) {
              if (!source.token.isCancellationRequested) throw error;
            }
          }
          return runProjectScan(discovered.files, {
            scanFile: (relative) => {
              if (!engine) throw new EngineStartupError("The project engine did not start.");
              return this.scanOneFile(engine, relative);
            },
            isCancelled: () => source.token.isCancellationRequested,
            onProgress: (processed, total) => {
              this.scan.counts.processed = processed;
              this.scan.counts.discovered = total;
              progress.report({
                message: String(processed) + " of " + String(total) + " files",
                increment: total > 0 ? 100 / total : 0,
              });
              const now = Date.now();
              if (now - lastNotify >= PROGRESS_NOTIFY_MS) {
                lastNotify = now;
                this.notify();
              }
            },
          });
        }
      );

      if (outcome) await this.finishProjectScan(folder, startedAt, startedMs, outcome, discovered.files, discovered.truncated, mode);
      if (mode !== "standard" && !source.token.isCancellationRequested) {
        await this.runAiSecurityScan(folder, startedAt, startedMs, discovered, source.token, mode, outcome);
      }
    } catch (error) {
      const message = firstLine(error);
      this.scan = {
        ...emptyProjectScan(),
        phase: "failed",
        rootName: folder.name,
        startedAt: startedAt.toISOString(),
        finishedAt: new Date().toISOString(),
        durationMs: Math.max(0, Date.now() - startedMs),
        message,
      };
      this.channel.appendLine("[project] failed: " + message);
      this.notify(true);
      this.reportProjectFailure(message);
    } finally {
      this.scanRunning = false;
      this.scanToken = undefined;
      source.dispose();
    }
  }

  private async runAiSecurityScan(folder: vscode.WorkspaceFolder, startedAt: Date, startedMs: number,
    discovered: { files: string[]; truncated: boolean }, token: vscode.CancellationToken, mode: ScanMode,
    conventional?: ProjectScanOutcome): Promise<void> {
    const eligible = discovered.files.filter((name) => name.toLowerCase().endsWith(".py"));
    const evidenceByFile = new Map<string, FindingView[]>();
    for (const finding of conventional ? this.findingsWithSuppressions() : []) {
      if (finding.suppression || finding.cwe === null || this.isStale(finding)) continue;
      const seen = evidenceByFile.get(finding.path) ?? [];
      seen.push(finding);
      evidenceByFile.set(finding.path, seen);
    }
    const reviews = new Map<string, NonNullable<FindingView["aiReview"]>>();
    const ai = { phase: "running" as NonNullable<ProjectScanState["aiScan"]>["phase"],
      total: eligible.length, processed: 0, complete: 0, empty: 0, findings: 0, detail: "",
      review: conventional ? { requested: 0, reviewed: 0, failed: 0 } : undefined,
      coverage: { requests: 0, responses: 0, partial: 0, skipped: 0, rejected: 0 } };
    const controller = new AbortController();
    const cancellation = token.onCancellationRequested(() => controller.abort());
    if (token.isCancellationRequested) controller.abort();
    const findings: Finding[] = [];
    const skipped: ProjectScanOutcome["skipped"] = [];
    const publishProgress = () => {
      this.scan.aiScan = { ...ai, review: ai.review && { ...ai.review }, coverage: { ...ai.coverage } };
      this.notify(true);
    };
    publishProgress();
    try {
      if (eligible.length) {
        await this.ai.scanSource(controller.signal, async (analyze, signal) => {
          for (const relative of eligible.slice(0, AI_SCAN_MAX_FILES)) {
            if (signal.aborted) break;
            ai.processed++;
            const file = aiFixFile(folder.uri.fsPath, path.join(folder.uri.fsPath, relative));
            const data = file && await readBoundedReceiptFile(file, 96 * 1024);
            const text = data && decodeSource(data);
            if (!file || !data || !text || this.stalePaths.has(relative)) {
              skipped.push({ path: relative, reason: "AI needs current, contained UTF-8 Python up to 96 KiB." });
              continue;
            }
            const result = await analyze(relative, text.text, evidenceByFile.get(relative));
            for (const key of Object.keys(ai.coverage) as Array<keyof typeof ai.coverage>) {
              ai.coverage[key] += result.coverage[key];
            }
            const current = !this.stalePaths.has(relative) && file === aiFixFile(folder.uri.fsPath, file)
              ? await readBoundedReceiptFile(file, 96 * 1024) : undefined;
            const fresh = current && sha256Hex(current) === sha256Hex(data);
            if (ai.review && result.reviewRequested) {
              const accepted = fresh ? result.reviewed?.size ?? 0 : 0;
              ai.review.requested += result.reviewRequested;
              ai.review.reviewed += accepted;
              ai.review.failed += result.reviewRequested - accepted;
            }
            if (fresh) {
              findings.push(...result.findings);
              for (const [id, review] of result.reviewed ?? []) reviews.set(id, review);
              ai.findings = findings.length;
              if (result.reason) skipped.push({ path: relative, reason: result.reason });
              else if (result.coverage.requests) ai.complete++;
              else ai.empty++;
            } else {
              skipped.push({ path: relative, reason: "Source changed during AI analysis. Scan the saved file again." });
            }
            publishProgress();
          }
          if (signal.aborted && !controller.signal.aborted) ai.detail = "AI time budget expired or the provider request was cancelled.";
        });
      }
      ai.phase = token.isCancellationRequested ? "cancelled" :
        ai.complete + ai.empty === eligible.length && !discovered.truncated ? "completed" :
        ai.coverage.requests && !ai.coverage.responses ? "unavailable" : "partial";
    } catch (error) {
      ai.phase = token.isCancellationRequested ? "cancelled" : ai.processed ? "partial" : "unavailable";
      ai.detail = error instanceof AiError ? error.message : "The AI provider or source could not be accessed.";
    } finally {
      cancellation.dispose();
    }
    if (!ai.detail && ai.complete + ai.empty < ai.total) ai.detail = skipped[0]?.reason ??
      "AI checks up to " + AI_SCAN_MAX_FILES + " Python files with bounded source and requests.";
    if (!ai.detail && ai.empty) ai.detail = ai.empty + " Python file(s) contained no analyzable code.";
    if (ai.review?.failed) {
      if (ai.phase === "completed") ai.phase = "partial";
      if (!ai.detail) ai.detail = "Some guided evidence reviews could not be validated.";
    }
    if (!eligible.length) ai.detail = "AI analyzes Python source. No eligible files were selected.";
    const coverage: ProjectScanOutcome["scanners"][number] = { name: "ai", version: null, available: ai.phase !== "unavailable",
      counts: { complete: ai.complete, "not-applicable": ai.empty, partial: ai.processed - ai.complete - ai.empty,
        unavailable: ai.total - ai.processed },
      details: ai.detail ? [ai.detail] : [], locations: { partial: skipped.slice(0, 5).map(({ path }) => path) } };
    if (conventional) {
      const state = this.scan;
      const views = correlateFindings([...conventional.findings, ...findings], conventional.evidence);
      for (const view of views) {
        const review = reviews.get(view.id);
        if (review && !this.isStale(view)) view.aiReview = review;
      }
      state.findings = await this.applyProjectDiagnostics(folder, views);
      state.aiScan = ai;
      state.scanners = [...state.scanners, coverage];
      state.coverageOmissions = [...(state.coverageOmissions ?? []), ...skipped].slice(0, 5);
      if (ai.phase === "cancelled") state.phase = "cancelled";
      else if (ai.phase !== "completed" && state.phase === "completed") state.phase = "partial";
      state.durationMs = Date.now() - startedMs;
      state.finishedAt = new Date().toISOString();
      this.notify(true);
    } else {
      const phase = ai.phase === "unavailable" ? "failed" : ai.phase;
      await this.finishProjectScan(folder, startedAt, startedMs, {
        phase, findings, evidence: [], counts: { scanned: ai.complete, skipped: ai.total - ai.complete, failed: 0 },
        skipped, failures: [], scanner: null, scanners: [coverage], durationMs: Date.now() - startedMs,
        message: ai.detail || null, invalidFindings: 0,
      }, eligible, discovered.truncated, mode);
      this.scan.aiScan = ai;
      this.notify(true);
    }
  }

  /** Export the current project results, including any incomplete coverage. */
  async exportProjectReport(): Promise<void> {
    const scan = this.scan;
    if (scan.finishedAt === null || scan.phase === "running" || this.scanRootId !== this.targetFolder()?.uri.toString()) {
      void vscode.window.showInformationMessage("CODE SENTINEL: run a project scan before exporting a report.");
      return;
    }
    const folder = this.folderById(this.scanRootId);
    const filename = "code-sentinel-" + scan.finishedAt.replace(/[:.]/g, "-") + ".md";
    const evidence = this.lastRemediation?.folder === this.scanRootId ? this.lastRemediation?.evidence : undefined;
    const saved = folder ? this.suppressions.get(folder.uri.fsPath)?.size ?? 0 : 0;
    const report = buildProjectReport({ ...scan, findings: this.findingsWithSuppressions() }, evidence, saved, this.stalePaths);
    await this.saveLocalEvidence("project report", folder, filename, report, {
      markdown: () => renderProjectMarkdown(report),
      sarif: () => buildSarif(report),
    });
  }

  async exportDependencySbom(): Promise<void> {
    const folder = this.targetFolder();
    const snapshot = this.dependencySnapshot;
    if (!snapshot || !folder || !vscode.workspace.isTrusted || this.scanRunning || folder.uri.toString() !== snapshot.folder) {
      void vscode.window.showInformationMessage("Code Sentinel: Run a project scan with the matching companion engine to build a dependency inventory.");
      return;
    }
    try {
      for (const { path: relative, sha256 } of snapshot.manifests) {
        if (sha256 === null) continue;
        const uri = vscode.Uri.joinPath(folder.uri, ...relative.split("/"));
        const dirty = vscode.workspace.textDocuments.some((document) => document.uri.toString() === uri.toString() && document.isDirty);
        const resolved = !dirty && this.containedFile(folder, uri, true);
        const bytes = resolved && await readBoundedReceiptFile(resolved, 512 * 1024);
        if (!bytes || sha256Hex(bytes) !== sha256) throw new Error();
      }
    } catch {
      void vscode.window.showWarningMessage("Code Sentinel: A dependency manifest changed or cannot be read. Save and re-scan before exporting.");
      return;
    }
    if (!vscode.workspace.isTrusted || snapshot !== this.dependencySnapshot || this.targetFolder()?.uri.toString() !== snapshot.folder) return;
    const timestamp = new Date().toISOString();
    const bom = buildDependencySbom(snapshot.data, folder.name, randomUUID(), timestamp);
    await this.saveLocalEvidence("CycloneDX dependency SBOM", folder,
      "code-sentinel-" + timestamp.replace(/[:.]/g, "-") + ".cdx.json", bom);
  }

  async exportRemediationEvidence(): Promise<void> {
    const receipt = this.lastRemediation;
    if (!receipt) {
      void vscode.window.showInformationMessage("CODE SENTINEL: Apply or undo a fix to collect a remediation record.");
      return;
    }
    const filename = "code-sentinel-remediation-" + receipt.evidence.recordedAt.replace(/[:.]/g, "-") + ".json";
    await this.saveLocalEvidence("remediation evidence", this.folderById(receipt.folder), filename, receipt.evidence);
  }

  async verifyRemediationReceipt(): Promise<void> {
    const folder = this.targetFolder();
    const latest = folder && this.lastRemediation?.folder === folder.uri.toString() ? this.lastRemediation.evidence : undefined;
    const useLatest = "Last receipt in this window";
    let value: unknown;
    if (latest) {
      const choice = await vscode.window.showQuickPick([useLatest, "Choose receipt JSON file"], { title: "Verify remediation receipt" });
      if (!choice) return;
      if (choice === useLatest) value = latest;
    }
    if (!value) {
      const selection = await vscode.window.showOpenDialog({
        title: "Choose a local Code Sentinel receipt", filters: { JSON: ["json"] }, canSelectMany: false, openLabel: "Verify receipt",
      });
      const uri = selection?.[0];
      if (!uri) return;
      try {
        if (uri.scheme !== "file" || uri.authority || !uri.fsPath.toLowerCase().endsWith(".json")) throw new Error();
        const bytes = await readBoundedReceiptFile(uri.fsPath, MAX_RECEIPT_BYTES);
        if (!bytes) throw new Error();
        value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      } catch {
        void vscode.window.showWarningMessage("Code Sentinel: Choose a readable local JSON receipt no larger than 16 KiB.");
        return;
      }
    }

    const receipt = inspectReceipt(value);
    if (!receipt.ok) {
      void vscode.window.showWarningMessage("Code Sentinel: " + receipt.reason);
      return;
    }
    const { fields, checksum } = receipt;
    const sameWindow = latest && latest.recordedAt === fields.recordedAt && latest.operation === fields.operation;
    const matchesWindow = sameWindow && receiptChecksum({ ...latest, schemaVersion: fields.schemaVersion }) === receiptChecksum(fields);
    let currentHash: string | undefined;
    if (folder && !folder.uri.authority && vscode.workspace.isTrusted && this.targetFolder()?.uri.toString() === folder.uri.toString()) {
      try {
        const source = this.containedFile(folder, vscode.Uri.joinPath(folder.uri, ...fields.path.split("/")), true);
        const bytes = source && await readBoundedReceiptFile(source, MAX_RECEIPT_SOURCE_BYTES);
        if (bytes) currentHash = sha256Hex(bytes);
      } catch {
        // The receipt can still be inspected when the source file is unavailable.
      }
    }
    const disk = receiptDiskMatch(fields, currentHash);
    const diskMessage = {
      after: "The saved file matches the recorded after hash.", before: "The saved file matches the recorded before hash.",
      different: "The saved file differs from both recorded hashes.",
      unavailable: "The saved file could not be checked in the selected trusted folder.",
    }[disk];
    const detail = [
      checksum === "matches" ? "Receipt contents match the recorded checksum." : "This older receipt has no recorded checksum.",
      sameWindow ? (matchesWindow ? "The recorded evidence agrees with the receipt captured in this window." :
        "The recorded evidence differs from the receipt captured in this window.") : "No matching in-window receipt is available.",
      diskMessage,
      "Recorded scan result · " + fields.scanVerification.replaceAll("-", " "),
      "These integrity checks provide no proof of authorship or authenticity.",
    ].join("\n\n");
    const headline = "Code Sentinel receipt · " + fields.operation + " · " + fields.ruleId;
    const options = { modal: true, detail };
    if ((sameWindow && !matchesWindow) || disk === "different") void vscode.window.showWarningMessage(headline, options);
    else void vscode.window.showInformationMessage(headline, options);
  }

  private async saveLocalEvidence(label: string, folder: vscode.WorkspaceFolder | undefined,
      filename: string, json: object, project?: { markdown(): string; sarif(): object }): Promise<void> {
    try {
      const target = await vscode.window.showSaveDialog({
        title: "Export Code Sentinel " + label,
        defaultUri: folder === undefined ? undefined : vscode.Uri.joinPath(folder.uri, filename),
        filters: project ? { Markdown: ["md"], JSON: ["json"], SARIF: ["sarif"] } : { JSON: ["json"] },
        saveLabel: "Export",
      });
      if (target === undefined) {
        return;
      }
      const format = target.fsPath.toLowerCase().match(/\.(?:md|json|sarif)$/)?.[0] ?? "";
      if (target.scheme !== "file" || (format !== ".json" && !(project && [".md", ".sarif"].includes(format)))) {
        void vscode.window.showWarningMessage(project
          ? "CODE SENTINEL: choose a local .md, .json or .sarif file." : "CODE SENTINEL: choose a local .json file.");
        return;
      }
      const contents = project && format === ".md" ? project.markdown() :
        JSON.stringify(project && format === ".sarif" ? project.sarif() : json, null, 2) + "\n";
      await fs.promises.writeFile(target.fsPath, contents, {
        encoding: "utf8", flag: "wx",
      });
      void vscode.window.showInformationMessage("CODE SENTINEL: " + label + " exported.");
    } catch (error) {
      if ((error as { code?: string } | null)?.code === "EEXIST") {
        void vscode.window.showWarningMessage("CODE SENTINEL: this report file already exists. Choose a new filename.");
      } else {
        this.reportError(error);
      }
    }
  }

  /** Cancel either the active project scan or the active file scan. */
  cancelScan(): void {
    if (!this.scanRunning) {
      return;
    }
    this.scanCancelled = true;
    this.selectionHighlights.clear();
    const source = this.scanToken;
    if (source !== undefined) {
      if (!source.token.isCancellationRequested) {
        source.cancel();
      }
      return;
    }
    // A file scan has no project token; stopping the engine aborts it through
    // the same documented path the command's progress token uses.
    void this.stopClient();
  }

  async chooseEngine(): Promise<void> {
    if (this.installIsBusy() || !vscode.workspace.isTrusted) return;
    const selection = await vscode.window.showOpenDialog({
      title: "Choose Python from a trusted Code Sentinel engine installation",
      openLabel: "Verify interpreter", canSelectFiles: true, canSelectFolders: false, canSelectMany: false,
      ...(process.platform === "win32" ? { filters: { "Python executable": ["exe"] } } : {}),
    });
    const uri = selection?.[0];
    if (!uri || uri.scheme !== "file" || !vscode.workspace.isTrusted || this.installIsBusy()) return;
    if (!/^python(?:3(?:\.14)?)?(?:\.exe)?$/i.test(path.basename(uri.fsPath))) {
      void vscode.window.showWarningMessage("Code Sentinel: Choose the Python console executable, such as python.exe.");
      return;
    }
    this.healthChecking = true;
    const previous = this.engineSetup;
    this.engineSetup = { phase: "checking", message: "Verifying the selected Python interpreter…" };
    this.notify(true);
    const workspace = this.targetFolder()?.uri.fsPath ?? path.dirname(process.execPath);
    let probe: EngineClient | undefined;
    let saved = false;
    let verified = false;
    try {
      if (!outsideWorkspace(uri.fsPath, this.scannerRoots())) {
        void vscode.window.showWarningMessage("Choose Python outside the workspace or use Automatic Discovery for the managed engine.");
        this.engineSetup = previous;
        return;
      }
      probe = new EngineClient(uri.fsPath, workspace, () => undefined, undefined, this.scannerRoots());
      this.engineProbe = probe;
      await probe.request("initialize", {});
      verified = true;
      if (this.disposed || !vscode.workspace.isTrusted) return;
      await vscode.workspace.getConfiguration("codeSentinel").update("pythonPath", uri.fsPath, vscode.ConfigurationTarget.Global);
      await this.saveAutomaticEngine("");
      saved = true;
    } catch (error) {
      this.channel.appendLine("[engine setup] " + firstLine(error));
      const reason = verified ? engineSetupMessage(new Error("Unable to write into user settings")) : engineSetupMessage(error);
      this.engineSetup = previous.phase === "ready" ? previous : { phase: "unavailable", message: reason };
      void vscode.window.showWarningMessage("Code Sentinel: " + reason);
    } finally {
      try {
        await probe?.stop();
      } finally {
        if (this.engineProbe === probe) this.engineProbe = undefined;
        this.healthChecking = false;
        this.notify(true);
      }
    }
    if (saved) await this.runDiagnostics(true);
  }

  private canInstallEngine(): boolean {
    return process.platform === "win32" && process.arch === "x64" && !vscode.env.remoteName;
  }

  private scannerRoots(): string[] {
    return (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === "file").map(({ uri }) => uri.fsPath);
  }

  private clearEngineReadiness(): void {
    this.verifiedEngine = undefined;
    this.nativeSetup.clear();
  }

  private setupComponents(): SetupComponent[] {
    const info = this.verifiedEngine?.info;
    const engine: SetupComponent = { name: "engine", version: typeof info?.engineVersion === "string" ? info.engineVersion : null,
      source: this.verifiedEngine?.choice.source === "installed" ? "managed" : undefined,
      state: info ? supportsAiRemediation(info) ? "ready" : "failed" :
        this.engineSetup.phase === "unavailable" ? "missing" : "unchecked",
      detail: info && !supportsAiRemediation(info) ? "Core scanning is available. Update the companion for AI patch validation." : undefined };
    const tools = (["bandit", "pip-audit", "opengrep", "gitleaks"] as const).map((name): SetupComponent => {
      if (name === "opengrep" || name === "gitleaks") {
        const native = this.nativeSetup.get(name);
        if (native) return native;
      }
      const source = info?.scanners?.find((entry) => entry.name === name) ?? (name === "bandit" ? readScanner(info?.scanner) : null);
      const available = source && ("available" in source ? source.available : !!source.version);
      const outdatedAudit = name === "pip-audit" && available && source.version !== "2.10.1";
      return { name, version: source?.version ?? null,
        state: outdatedAudit ? "failed" : available ? "ready" : info ? "missing" : "unchecked",
        detail: outdatedAudit ? "Install or repair the managed runtime to obtain pip-audit 2.10.1." :
          name === "pip-audit" && available && !this.scanParams("").dependencyAudit ? "Advisory lookups are off." : undefined };
    });
    return [engine, ...tools].map((component) => {
      const failure = this.setupFailures.get(component.name);
      return failure ? { ...component, state: component.state === "ready" ? "ready" : "failed", detail: failure } : component;
    });
  }

  private installIsBusy(): boolean {
    return !!this.engineInstall || this.healthChecking || this.scanRunning || this.fixBusy || this.suppressionBusy || this.disposed;
  }

  private engineSettingKey(value: string): string {
    return sha256Text(process.platform === "win32" ? path.normalize(value).toLowerCase() : value);
  }

  private async saveAutomaticEngine(key: string): Promise<void> {
    await fs.promises.mkdir(this.enginePreferencesDirectory, { recursive: true });
    const pending = path.join(this.enginePreferencesDirectory, ".automatic-" + randomUUID());
    try {
      await fs.promises.writeFile(pending, key, { encoding: "utf8", flag: "wx" });
      await fs.promises.rename(pending, path.join(this.enginePreferencesDirectory, "automatic-engine.txt"));
      this.automaticForSetting = key;
    } finally {
      await fs.promises.rm(pending, { recursive: false, force: true, maxRetries: 2, retryDelay: 100 }).catch(() => undefined);
    }
  }

  async useAutomaticEngine(): Promise<void> {
    if (this.installIsBusy() || !vscode.workspace.isTrusted || !this.effectivePython()) return;
    await this.saveAutomaticEngine(this.engineSettingKey(this.configuredPython()));
    this.clearEngineReadiness();
    await this.runDiagnostics(true);
  }

  async setupEngine(target?: SetupComponentName): Promise<boolean> {
    if (!this.canInstallEngine() || !vscode.workspace.isTrusted || this.installIsBusy()) return false;
    if (!target && this.engineSetup.phase === "ready" && this.verifiedEngine && supportsAiRemediation(this.verifiedEngine.info) &&
        this.setupComponents().every(({ state }) => state === "ready")) {
      void vscode.window.showInformationMessage("Code Sentinel security tools are ready.");
      return true;
    }
    const task: { abort: AbortController; done?: Promise<void> } = { abort: new AbortController() };
    this.engineInstall = task;
    const previous = this.engineSetup;
    const roots = this.scannerRoots();
    const nativeNames: readonly NativeToolName[] = target === "opengrep" || target === "gitleaks" ? [target] :
      target ? [] : ["opengrep", "gitleaks"];
    let core = !!target && !nativeNames.length;
    let approved = false;
    let changed = false;
    let completed = false;
    try {
      const action = target ? "Repair component" : "Install missing components";
      const selection = await vscode.window.showWarningMessage(
        target ? "Repair Code Sentinel " + target + "?" : "Set up Code Sentinel security tools?", {
          modal: true,
          detail: "Setup may fetch Python packages from PyPI and version-pinned scanner archives from the official GitHub releases. " +
            "If an offline wheelhouse is configured, setup uses that folder. A replacement Python runtime is isolated per user and " +
            "can become the automatic companion after verification. An explicitly selected interpreter keeps its priority. " +
            "Dependency advisory lookups require their own consent.",
        }, action);
      if (selection !== action || task.abort.signal.aborted || this.disposed || !vscode.workspace.isTrusted) return false;
      approved = true;
      this.notify(true);
      task.done = Promise.resolve(vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification, title: "Code Sentinel tool setup", cancellable: true,
      }, async (progress, token) => {
        const cancel = token.onCancellationRequested(() => task.abort.abort());
        const signal = task.abort.signal;
        try {
          if (token.isCancellationRequested) task.abort.abort();
          signal.throwIfAborted();
          let runtime = this.verifiedEngine?.choice.pythonPath;
          if (!target && !runtime) {
            try {
              const current = await this.ensureClient(this.targetFolder()?.uri.fsPath ?? path.dirname(process.execPath));
              runtime = current.pythonPath;
            } catch { /* The bundled wheel can repair a missing or incompatible engine. */ }
          }
          const scanner = (name: string) => this.verifiedEngine?.info.scanners?.find((entry) => entry.name === name);
          core ||= !target && (!runtime || !this.verifiedEngine || !supportsAiRemediation(this.verifiedEngine.info) ||
            !scanner("bandit")?.available || !scanner("pip-audit")?.available || scanner("pip-audit")?.version !== "2.10.1");
          if (core) {
            this.setupFailures.delete("engine");
            await installManagedEngine(this.extensionPath, roots, signal, (message) => {
              progress.report({ message });
              this.engineSetup = { phase: "checking", message };
              this.notify(true);
            }, async (python, workspace) => {
              if (this.disposed || !vscode.workspace.isTrusted) throw new EngineInstallError("Trust the workspace before verifying the engine.");
              const probe = new EngineClient(python, workspace, () => undefined, undefined, roots);
              const onAbort = () => { void probe.stop(); };
              signal.addEventListener("abort", onAbort, { once: true });
              try {
                signal.throwIfAborted();
                const info = await probe.request<InitializeInfo>("initialize", {});
                if (info.engineVersion !== ENGINE_RELEASE || !supportsAiRemediation(info) ||
                    !info.scanners?.some(({ name, available }) => name === "bandit" && available) ||
                    !info.scanners?.some(({ name, available, version }) => name === "pip-audit" && available && version === "2.10.1")) {
                  throw new EngineInstallError("The replacement runtime did not verify the engine, Bandit, and pip-audit 2.10.1.");
                }
                runtime = python;
              } finally {
                signal.removeEventListener("abort", onAbort);
                await probe.stop();
              }
            });
            changed = true;
            this.setupFailures.delete("bandit");
            this.setupFailures.delete("pip-audit");
          }
          for (const name of nativeNames) {
            signal.throwIfAborted();
            if (this.disposed || !vscode.workspace.isTrusted) throw new EngineInstallError("Scanner setup requires a trusted workspace.");
            progress.report({ message: "Checking " + name + " and installing it if needed…" });
            try {
              const state = await nativeToolSetup(this.extensionPath, roots, signal, name, target ? "repair" : "install", runtime);
              this.nativeSetup.set(name, state);
              if (state.state !== "ready") {
                this.setupFailures.set(name, state.detail ?? "Recheck the scanner or repair it to retry.");
              } else {
                this.setupFailures.delete(name);
                changed = true;
              }
            } catch (error) {
              signal.throwIfAborted();
              this.setupFailures.set(name, error instanceof EngineInstallError ? error.message : "Scanner setup could not finish. Retry from Settings.");
            }
            this.notify(true);
          }
          completed = !nativeNames.some((name) => this.setupFailures.has(name));
        } finally {
          cancel.dispose();
        }
      }));
      await task.done;
    } catch (error) {
      const cancelled = task.abort.signal.aborted;
      const message = cancelled ? "Tool setup cancelled. Completed components remain available." :
        error instanceof EngineInstallError ? error.message : engineSetupMessage(error);
      if (core && !changed && !cancelled) this.setupFailures.set(target ?? "engine", message);
      this.engineSetup = previous.phase === "ready" ? { ...previous, message } : { phase: "unavailable", message };
      if (!cancelled && !this.disposed) {
        const choice = await vscode.window.showWarningMessage("Code Sentinel: " + message,
          ...(error instanceof EngineInstallError && error.needsPython ? ["Get Python"] : []));
        if (choice === "Get Python") void vscode.env.openExternal(vscode.Uri.parse("https://www.python.org/downloads/windows/"));
      }
    } finally {
      if (changed) {
        this.engineFailure = undefined;
        this.verifiedEngine = undefined;
        await this.stopClient();
      }
      this.engineInstall = undefined;
      this.notify(true);
    }
    if (approved && !this.disposed) await this.runDiagnostics(changed);
    if (approved && !completed && !task.abort.signal.aborted && this.engineSetup.phase === "ready") {
      void vscode.window.showWarningMessage("Code Sentinel: Setup is partial. Review individual components in Settings.");
    }
    return completed && (this.engineSetup.phase === "ready" || !!target && nativeNames.length > 0);
  }

  async runDiagnostics(retry = false): Promise<void> {
    if (this.healthChecking || this.scanRunning || this.engineInstall || this.fixBusy || this.suppressionBusy || this.disposed) return;
    this.healthChecking = true;
    const abort = new AbortController();
    this.diagnosticsAbort = abort;
    if (retry) this.engineFailure = undefined;
    this.notify(true);
    const folder = this.targetFolder();
    const configured = this.configuredPython();
    const trusted = vscode.workspace.isTrusted;
    let interpreter: InterpreterChoice | undefined;
    let engineMessage: string | null = null;
    let info: InitializeInfo | undefined;
    let handshakeMs: number | null = null;
    if (trusted && (folder === undefined || folder.uri.scheme === "file")) {
      const started = Date.now();
      try {
        if (retry) await this.stopClient();
        const runtime = await this.ensureClient(folder?.uri.fsPath ?? path.dirname(process.execPath));
        interpreter = this.verifiedEngine?.choice;
        info = this.verifiedEngine?.info;
        handshakeMs = Date.now() - started;
        if (this.canInstallEngine() && fs.existsSync(path.join(this.extensionPath, "engine-setup", "scanner-setup.py"))) {
          const roots = this.scannerRoots();
          const names: readonly NativeToolName[] = ["opengrep", "gitleaks"];
          await Promise.all(names.map(async (name) => {
            try {
              const state = await nativeToolSetup(this.extensionPath, roots, abort.signal, name, "status", runtime.pythonPath);
              if (!abort.signal.aborted) this.nativeSetup.set(name, state);
            } catch {
              if (!abort.signal.aborted) this.nativeSetup.set(name, { name, state: "failed", version: null,
                detail: "Scanner status could not be checked. Use Recheck or Repair." });
            }
          }));
        }
      } catch (error) {
        engineMessage = firstLine(error);
      }
    }
    this.health = buildHealthReport({
      workspace: { folderNames: this.folderInfos().map(({ name }) => name), trusted },
      configuredPythonPath: configured,
      interpreter: interpreter ? { ...interpreter, fileExists: true } : null,
      engine: {
        checked: info !== undefined || engineMessage !== null, ok: info !== undefined,
        handshakeMs, scanner: readScanner(info?.scanner),
        scanners: Array.isArray(info?.scanners) ? info.scanners : undefined,
        dependencyAuditEnabled: this.scanParams("").dependencyAudit, message: engineMessage,
      },
    });
    this.healthChecking = false;
    if (this.diagnosticsAbort === abort) this.diagnosticsAbort = undefined;
    this.notify(true);
  }

  async openFinding(id: string, node?: { kind: "trace" | "related"; index: number } |
    { kind: "impact"; index: number; caller?: number }): Promise<void> {
    const finding = this.scan.findings.find((entry) => entry.id === id);
    const folder = this.folderById(this.scanRootId);
    const location = node?.kind === "impact" ? this.impactLocation(id, node.index, node.caller) :
      node === undefined ? finding : finding?.[node.kind]?.[node.index];
    if (!finding || !location || !folder || folder.uri.toString() !== this.targetFolder()?.uri.toString() ||
        !isWorkspaceRelativePath(location.path)) {
      void vscode.window.showInformationMessage("Code Sentinel: This source location is no longer available. Scan the selected folder again.");
      return;
    }

    try {
      const requested = vscode.Uri.joinPath(folder.uri, ...location.path.split("/"));
      const resolved = this.containedFile(folder, requested);
      if (resolved === null) throw new Error("Path is outside the scanned folder.");
      const document = await vscode.workspace.openTextDocument(vscode.Uri.file(resolved));
      if (location.line > document.lineCount) {
        void vscode.window.showWarningMessage("Code Sentinel: The file has changed. Scan it again to update the evidence.");
        return;
      }
      const editor = await vscode.window.showTextDocument(document);
      const range = node === undefined ? rangeFor(finding, lineTextsOf(document)) :
        document.lineAt(location.line - 1).range;
      editor.selection = new vscode.Selection(range.start, range.start);
      editor.revealRange(range, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
      this.selectionHighlights.show(editor, range);
    } catch {
      this.channel.appendLine("[navigate] could not read a validated source file inside the scanned folder.");
      void vscode.window.showErrorMessage("Code Sentinel: Could not open this source location. Check that the file is still in the selected folder, then scan again.");
    }
  }

  private impactLocation(id: string, index: number, caller?: number): { path: string; line: number } | undefined {
    const entry = this.changeImpact;
    if (entry?.folder !== this.targetFolder()?.uri.toString() || entry?.state.id !== id || entry.state.phase !== "completed") return undefined;
    const relationship = entry.state.result.relationships[index];
    if (caller === undefined) return relationship;
    const site = relationship?.callers[caller];
    return site && { path: relationship.path, line: site.line };
  }

  async inspectChangeImpact(id: string): Promise<void> {
    const located = this.locateFinding(id, true);
    const folder = this.targetFolder();
    if (this.fixBusy || this.scanRunning || this.suppressionBusy || this.healthChecking || this.disposed ||
        !vscode.workspace.isTrusted || !located || !folder || folder.uri.scheme !== "file" ||
        !impactPath(located.finding.path) || this.isStale(located.finding) ||
        this.verifiedEngine?.info.capabilities?.changeImpact !== true) return;

    const root = folder.uri.toString();
    const source = new vscode.CancellationTokenSource();
    this.fixBusy = true;
    this.changeImpact = { folder: root, state: { id, phase: "running", message: "Checking supported imports on disk…" } };
    const done = this.runChangeImpact(id, located.finding.path, folder, source.token);
    this.impactTask = { source, done };
    this.notify(true);
    try {
      await done;
    } finally {
      source.dispose();
      this.impactTask = undefined;
      this.fixBusy = false;
      this.notify(true);
    }
  }

  cancelChangeImpact(): void {
    this.impactTask?.source.cancel();
  }

  private invalidateChangeImpact(): void {
    this.impactRevision++;
    if (this.changeImpact?.state.phase === "completed") {
      this.changeImpact = undefined;
      this.notify();
    }
  }

  private async runChangeImpact(id: string, relative: string, folder: vscode.WorkspaceFolder,
    token: vscode.CancellationToken): Promise<void> {
    const revision = this.impactRevision;
    const root = folder.uri.toString();
    const publish = (state: ChangeImpactState) => { this.changeImpact = { folder: root, state }; };
    let active: EngineClient | undefined;
    const cancellation = token.onCancellationRequested(() => { if (active && this.client === active) void this.stopClient(); });
    try {
      const exclude = "**/{" + EXCLUDED_PROJECT_SEGMENTS.join(",") + "}/**";
      const uris = await vscode.workspace.findFiles(new vscode.RelativePattern(folder, "**/*.py"), exclude, IMPACT_FILE_LIMIT + 1, token);
      const paths = [...new Set(uris.map((uri) => this.relativePathIn(folder, uri)).filter(impactPath))].sort();
      const files = paths.slice(0, IMPACT_FILE_LIMIT);
      if (token.isCancellationRequested) throw new Error();
      const engine = await this.ensureClient(folder.uri.fsPath);
      if (token.isCancellationRequested || this.disposed || !vscode.workspace.isTrusted) throw new Error();
      active = engine;
      const response = await engine.request<unknown>("impact.file", {
        path: relative, files, truncated: uris.length > IMPACT_FILE_LIMIT || paths.length !== uris.length,
      });
      if (token.isCancellationRequested) throw new Error();
      if (revision !== this.impactRevision || this.targetFolder()?.uri.toString() !== root) {
        publish({ id, phase: "failed", message: "The workspace changed during this check. Run it again for current relationships." });
        return;
      }
      const result = parseChangeImpact(response, relative, files);
      if (!result) throw new Error();
      publish({ id, phase: "completed", result });
    } catch {
      publish(token.isCancellationRequested ? { id, phase: "cancelled", message: "Change impact check cancelled." } :
        { id, phase: "failed", message: "The engine could not check local imports. Check the companion engine in Settings and retry." });
    } finally {
      cancellation.dispose();
    }
  }

  private containedFile(folder: vscode.WorkspaceFolder, uri: vscode.Uri, forWrite = false): string | null {
    if (folder.uri.scheme !== "file" || uri.scheme !== "file") return null;
    const root = fs.realpathSync(folder.uri.fsPath);
    const resolved = fs.realpathSync(uri.fsPath);
    const relative = path.relative(root, resolved);
    if (!relative || relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) {
      return null;
    }
    // A fix must target the same path under the root, even for in-folder links.
    if (forWrite && path.relative(resolved, path.join(root, path.relative(folder.uri.fsPath, uri.fsPath)))) return null;
    return fs.statSync(resolved).isFile() ? resolved : null;
  }

  // -- remediation (M8) ------------------------------------------------------

  /**
   * Findings for one open document with fix eligibility from its *current*
   * text.  The Code Action provider uses this so an action is never offered for
   * source that changed since the scan.
   */
  fixCandidates(
    document: vscode.TextDocument
  ): Array<{ finding: FindingView; info: FindingFixInfo }> {
    const entries = this.findingsByUri.get(document.uri.toString());
    // Unsaved edits make every reported range stale; offer nothing until the
    // user saves or reverts, because the re-scan reads the file from disk.
    if (entries === undefined || document.isDirty) {
      return [];
    }
    const info = fixInfoForDocument(lineTextsOf(document));
    return entries.map((entry) => {
      const finding = toFindingView(entry);
      return { finding, info: info(finding) };
    });
  }

  private manualFixContext(finding: FindingView, folder: vscode.WorkspaceFolder) {
    const { sourceContext, fixCodeContext } = this.ai.state();
    const sources = new Map<string, AiFixContext>();
    const links = [...(finding.trace ?? []).slice(-8), ...(finding.related ?? [])];
    const paths = [...new Set([finding.path, ...links.map(({ path }) => path)])];
    if (sourceContext) {
      for (const relative of paths.slice(0, 3)) {
        const line = relative === finding.path ? finding.line : links.find((step) => step.path === relative)?.line;
        if (!line || !/\.py$/i.test(relative)) continue;
        const file = aiFixFile(folder.uri.fsPath, path.join(folder.uri.fsPath, relative));
        if (!file || fs.statSync(file).size > MAX_SIMULATION_BYTES ||
            vscode.workspace.textDocuments.some((doc) => doc.uri.fsPath === file && doc.isDirty)) continue;
        const image = decodeSource(fs.readFileSync(file));
        const context = image && buildAiFixContext({ ...finding, line }, image.text, fixCodeContext);
        if (context) sources.set(relative, context);
      }
    }
    return { request: manualContext(finding, sources), paths };
  }

  async generateAiFix(id: string, fromView = true): Promise<void> {
    if (!this.aiFixAvailable()) {
      void vscode.window.showInformationMessage("Code Sentinel: Wait for the current operation to finish before generating a fix.");
      return;
    }
    const located = this.locateFinding(id, fromView);
    const folder = located && vscode.workspace.getWorkspaceFolder(located.uri);
    if (!located || !folder) {
      void vscode.window.showWarningMessage("Code Sentinel: The finding is no longer available. Scan the workspace again.");
      return;
    }
    const { finding, uri } = located;
    const root = folder.uri.toString();
    const publish = (view: Omit<AiFixState, "id">) => this.publishAiFix(root, { ...view, id });
    const reason = aiFixManualReason(finding);
    this.aiProposal = undefined;
    if (!this.currentAiFinding(finding, uri, folder, fromView)) {
      publish({ phase: "manual", message: "Restore the finding and scan the trusted workspace again before generating a fix." });
      return;
    }
    const { mode, sourceContext, fixCodeContext } = this.ai.state();
    if (mode === "off") {
      publish({ phase: "manual", message: "AI is disabled. Use the built-in steps or select a model in Settings." });
      return;
    }

    this.fixBusy = true;
    publish({ phase: "generating", message: "Generating fix…" });
    await this.runAiFixTask("Generating a fix", async (signal) => {
      try {
        const manual = async (why: string) => {
          const { request, paths } = this.manualFixContext(finding, folder);
          const { edits, manualReason, ...notes } = await this.ai.generateFix(request, signal);
          signal.throwIfAborted();
          if (!this.currentAiFinding(finding, uri, folder, fromView)) why = "Evidence changed during generation. Scan again.";
          const aliases = paths.length > 1 ? " " + paths.map((path, i) => "F" + (i + 1) + " = " + path).join(" · ") : "";
          publish({ ...notes, phase: "manual", message: "AI guidance for manual review. " + why + (manualReason ? " " + manualReason : "") + aliases,
            manualCode: notes.manualCode || edits.map((edit) => edit.replacement).join("\n") || notes.followUp.join("\n") || notes.rationale });
        };
        if (reason || !sourceContext) {
          await manual(reason ?? "Enable source context in Settings for editable patches.");
          return;
        }
        const resolved = aiFixFile(folder.uri.fsPath, uri.fsPath);
        if (!resolved || fs.statSync(resolved).size > MAX_SIMULATION_BYTES) {
          await manual("Only regular workspace Python files up to 512 KiB can be edited.");
          return;
        }
        const document = await vscode.workspace.openTextDocument(uri);
        const original = document.getText();
        const version = document.version;
        const bytes = this.aiFixBytes(document, folder, original, version);
        const fileIdentity = sourceIdentity(resolved);
        if (!bytes || !fileIdentity) {
          await manual("The editor and saved bytes could not be matched. Save and rescan before applying.");
          return;
        }
        const context = buildAiFixContext(finding, original, fixCodeContext);
        if (!context) {
          await manual("This location could not be shared within the source context limits.");
          return;
        }
        signal.throwIfAborted();
        const response = await this.ai.generateFix(context, signal);
        const latest = this.aiFixBytes(document, folder, original, version);
        const { edits, manualReason, ...notes } = response;
        const candidate = !latest || sourceIdentity(resolved) !== fileIdentity || sha256Hex(latest) !== sha256Hex(bytes) ||
          !this.currentAiFinding(finding, uri, folder, fromView)
          ? "The source or finding changed during generation. Scan again."
          : checkAiCandidate(finding, original, context, edits);
        const suggestion = notes.manualCode || edits.map(({ line, replacement }) =>
          "# Line " + line + "\n" + replacement).join("\n\n") || notes.followUp.join("\n") || notes.rationale;
        if (typeof candidate === "string") {
          publish({ ...notes, phase: "manual",
            manualCode: suggestion,
            message: "Manual review. " + (manualReason ?? candidate) });
          return;
        }
        const proposal: AiFixProposal = {
          token: this.aiFixToken(candidate), folder, finding, fromView, document, version,
          beforeHash: sha256Hex(bytes), fileIdentity, original, context, candidate, suggestion, reviewed: false,
        };
        this.aiProposal = proposal;
        publish({ ...notes, phase: "candidate", token: proposal.token,
          message: "Suggested fix ready. Preview changes and run security checks before applying." +
            (/^GL-|^B10[567]$/.test(finding.ruleId) ? " Revoke and rotate the exposed credential separately." : "") });

      } catch (error) {
        publish({ phase: "manual", message: (signal.aborted ? "Generation cancelled." : error instanceof AiError
          ? error.message : "Could not generate a fix.") + " Check Settings or use the built-in steps." });
      }
    });
  }

  async suggestFixFromEditor(id: string): Promise<void> {
    const located = this.locateFinding(id);
    if (!located) return;
    if (this.aiProposal?.finding.id !== id || !this.currentAiProposal(this.aiProposal)) await this.generateAiFix(id, false);
    for (let proposal = this.aiProposal; proposal?.finding.id === id; proposal = this.aiProposal) {
      const choices: Array<{ label: string; action: Parameters<WorkspaceController["handleAiFix"]>[0] | "regenerate" }> = [
        { label: "Preview changes", action: "openAiFix" },
        { label: "Copy code", action: "copyAiFix" },
        { label: "Edit fix", action: "editAiFix" },
        { label: "Simulate fix", action: "simulateAiFix" },
        { label: "Regenerate", action: "regenerate" },
        { label: "Discard", action: "discardAiFix" },
      ];
      if (proposal.reviewed && !proposal.blocked) choices.unshift({
        label: "Apply changes", action: "applyAiFix",
      });
      const details = this.aiFixState?.view;
      const picked = await vscode.window.showQuickPick(choices, {
        title: "Code Sentinel · Review suggested fix",
        placeHolder: [details?.message, details?.rationale].filter(Boolean).join(" "),
      });
      if (!picked || this.aiProposal !== proposal) return;
      if (picked.action === "regenerate") await this.generateAiFix(id, false);
      else await this.handleAiFix(picked.action, proposal.token);
      if ((picked.action === "applyAiFix" && !this.aiProposal) || picked.action === "discardAiFix") return;
    }
    const guidance = guidanceFor(located.finding);
    const view = this.aiFixState?.view;
    const status = view?.id === id ? view : undefined;
    const choice = await vscode.window.showInformationMessage("Code Sentinel: " + guidance.title, { modal: true,
      detail: [status?.message, status?.rationale, status?.manualCode, guidance.summary, ...guidance.steps, ...(status?.followUp ?? [])].filter(Boolean).join("\n\n") },
      ...(status?.manualCode ? ["Open editable suggestion"] : []));
    if (choice && status?.manualCode) await vscode.window.showTextDocument(
      await vscode.workspace.openTextDocument({ content: status.manualCode, language: "plaintext" }));
  }

  reviewAiFix(token: string): boolean {
    const proposal = this.aiProposal;
    if (!proposal || proposal.token !== token || !this.ai.state().sourceContext || !this.currentAiProposal(proposal)) return false;
    const { finding, candidate } = proposal;
    const source = proposal.original.split(/\r\n|\r|\n/);
    const shape = (lines: string[]) => sourceSelectionShape(lines, 1, Math.min(lines.length, 6)) ?? "Context unavailable";
    const before = candidate.edits.map(({ line }) => source[line - 1]);
    const after = candidate.edits.flatMap(({ replacement }) => replacement.split("\n"));
    this.assistantFindingId = finding.id;
    this.assistantSourceUri = proposal.document.uri.toString();
    this.ai.setAssistantContext("finding", "Patch review · " + finding.ruleId + " · up to six changed lines",
      "Before\n" + shape(before) + "\nProposed (not applied)\n" + shape(after) +
      (proposal.scanned ? "\nSimulation: " + (this.aiFixState?.view.message ?? "") : ""));
    return true;
  }

  async handleAiFix(action: "openAiFix" | "copyAiFix" | "editAiFix" | "simulateAiFix" | "applyAiFix" | "discardAiFix",
      token: string): Promise<void> {
    const proposal = this.aiProposal;
    const state = this.aiFixState?.view;
    if (!proposal || !state || proposal.token !== token || state.token !== token) {
      void vscode.window.showWarningMessage("Code Sentinel: This suggestion is no longer current. Review the latest fix or generate a new one.");
      return;
    }
    if (!this.aiFixAvailable()) {
      void vscode.window.showInformationMessage("Code Sentinel: Wait for the current operation to finish before reviewing or applying a fix.");
      return;
    }
    if (action === "discardAiFix") {
      this.aiProposal = undefined;
      this.aiFixState = undefined;
      this.notify(true);
      return;
    }
    if (!this.currentAiProposal(proposal)) {
      this.aiProposal = undefined;
      this.publishAiFix(proposal.folder.uri.toString(), { id: proposal.finding.id, phase: "manual",
        manualCode: proposal.suggestion, message: "The source or evidence changed. Run a fresh scan before generating a new fix." });
      return;
    }
    this.fixBusy = true;
    this.notify(true);
    try {
      switch (action) {
        case "openAiFix": await this.openAiFix(proposal); break;
        case "copyAiFix": await vscode.env.clipboard.writeText(proposal.candidate.after); break;
        case "editAiFix": await this.editAiFix(proposal, state); break;
        case "simulateAiFix": await this.simulateAiFix(proposal, state); break;
        case "applyAiFix": await this.applyAiFix(proposal, state); break;
      }
    } catch (error) {
      const message = error instanceof AiError ? error.message : "The operation could not finish. Check the source and run simulation before trying again.";
      void vscode.window.showWarningMessage("Code Sentinel: " + message);
      if (this.aiProposal !== proposal) return;
      this.publishAiFix(proposal.folder.uri.toString(), { ...state, phase: "candidate", verified: false, unverified: !proposal.blocked,
        coverage: undefined, message });
      proposal.scanned = undefined;
    } finally {
      this.fixBusy = false;
      this.notify(true);
    }
  }

  private aiFixAvailable(): boolean {
    return !this.disposed && !this.fixBusy && !this.scanRunning && !this.suppressionBusy &&
      !this.healthChecking && !this.engineInstall;
  }

  private publishAiFix(folder: string, view: AiFixState): void {
    if (!this.disposed) {
      this.aiFixState = { folder, view };
      this.notify(true);
    }
  }

  private aiFixToken(candidate: AiCandidate): string {
    return sha256Text(JSON.stringify([this.sessionId, ++this.aiProposalSerial, candidate.digest]));
  }

  private async runAiFixTask(title: string, run: (signal: AbortSignal) => Promise<void>): Promise<void> {
    const abort = new AbortController();
    const done = Promise.resolve(vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification, title: "Code Sentinel: " + title, cancellable: true,
    }, async (_progress, token) => {
      const cancellation = token.onCancellationRequested(() => abort.abort());
      if (token.isCancellationRequested) abort.abort();
      try { await run(abort.signal); } finally { cancellation.dispose(); }
    }));
    this.simulationTask = { abort, done };
    try { await done; } finally {
      this.simulationTask = undefined;
      this.fixBusy = false;
      this.notify(true);
    }
  }

  private currentAiFinding(finding: FindingView, uri: vscode.Uri, folder: vscode.WorkspaceFolder, fromView: boolean): boolean {
    const current = this.locateFinding(finding.id, fromView);
    return !this.disposed && vscode.workspace.isTrusted && !this.isStale(finding) &&
      this.targetFolder()?.uri.toString() === folder.uri.toString() &&
      current?.uri.toString() === uri.toString() && !this.suppressionFor(folder, finding) &&
      this.relativePathIn(folder, uri) === finding.path;
  }

  private aiFixBytes(document: vscode.TextDocument, folder: vscode.WorkspaceFolder, original: string,
      version: number): Uint8Array | null {
    if (document.isClosed || document.isDirty || document.version !== version ||
        !aiFixFile(folder.uri.fsPath, document.uri.fsPath)) return null;
    return this.fixDiskImage(document.uri, original, MAX_SIMULATION_BYTES);
  }

  private currentAiProposal(proposal: AiFixProposal): Uint8Array | null {
    if (this.aiProposal !== proposal ||
        !this.currentAiFinding(proposal.finding, proposal.document.uri, proposal.folder, proposal.fromView)) return null;
    const bytes = this.aiFixBytes(proposal.document, proposal.folder, proposal.original, proposal.version);
    return bytes && sourceIdentity(proposal.document.uri.fsPath) === proposal.fileIdentity &&
      sha256Hex(bytes) === proposal.beforeHash ? bytes : null;
  }

  private async openAiFix(proposal: AiFixProposal): Promise<void> {
    const { token, document, folder } = proposal;
    const before = vscode.Uri.from({ scheme: "sentinel-fix", authority: token, path: "/before.py" });
    const after = before.with({ path: "/after.py" });
    await vscode.commands.executeCommand("vscode.diff", before, after,
      "Suggested fix · " + path.basename(document.uri.fsPath), { preview: false });
    const bytes = this.currentAiProposal(proposal);
    if (!bytes || !this.aiFixState) {
      throw new AiError("Source or evidence changed while opening the diff. Scan again.");
    }
    // Validate the exact reviewed candidate before offering approval. An edit
    // replaces the proposal token and requires a fresh review.
    if (!proposal.scanned && !proposal.reviewed) {
      const engine = await this.ensureClient(folder.uri.fsPath);
      const problem = await compareFixInIsolation({ pythonPath: engine.pythonPath, originalBytes: bytes,
        workspaceRoots: this.scannerRoots(), signal: AbortSignal.timeout(15_000), postText: proposal.candidate.postText, syntaxOnly: true });
      if (!this.currentAiProposal(proposal)) throw new AiError("Source changed during review. Save the file and scan again.");
      if (problem) {
        proposal.blocked = true;
        proposal.reviewed = true;
        this.publishAiFix(folder.uri.toString(), { ...this.aiFixState.view, reviewed: true, verified: false, unverified: false,
          message: problem });
        void vscode.window.showWarningMessage("Code Sentinel: Apply blocked. " + problem);
        return;
      }
    }
    proposal.reviewed = true;
    this.publishAiFix(folder.uri.toString(), { ...this.aiFixState.view, reviewed: true, unverified: !proposal.blocked && !proposal.scanned?.verified });
  }

  private async editAiFix(proposal: AiFixProposal, state: AiFixState): Promise<void> {
    const { original, candidate, folder } = proposal;
    const edits = candidate.edits.map((edit) => ({ ...edit }));
    const picked = await vscode.window.showQuickPick(edits.map((edit) => ({ label: "Line " + edit.line, edit })),
      { title: "Edit a proposed line" });
    if (!picked) return;
    const lines = picked.edit.replacement.split("\n");
    const index = lines.length === 1 ? 0 : (await vscode.window.showQuickPick(
      lines.map((label, index) => ({ label, index })), { title: "Choose a replacement line" }))?.index;
    if (index === undefined) return;
    const value = await vscode.window.showInputBox({
      title: "Edit proposed Python line " + picked.edit.line, value: lines[index], ignoreFocusOut: true,
    });
    if (value === undefined) return;
    if (!this.currentAiProposal(proposal)) throw new AiError("Source changed while editing. Save the file and scan again.");
    if (value === lines[index]) {
      void vscode.window.showInformationMessage("Code Sentinel: The replacement is unchanged. The previous suggestion is still available.");
      return;
    }
    lines[index] = value;
    picked.edit.replacement = lines.join("\n");
    const changed = checkAiCandidate(proposal.finding, original, proposal.context, edits, true);
    if (typeof changed === "string") {
      proposal.scanned = undefined;
      proposal.reviewed = false;
      this.publishAiFix(folder.uri.toString(), { ...state, verified: false, unverified: false, reviewed: false, coverage: undefined,
        message: changed + " The previous suggestion is still available." });
      return;
    }
    if (this.assistantSourceUri === proposal.document.uri.toString()) this.newAssistant(true);
    const next = { ...proposal, token: this.aiFixToken(changed), candidate: changed,
      suggestion: changed.edits.map((edit) => edit.replacement).join("\n\n"), scanned: undefined, blocked: false, reviewed: false };
    this.aiProposal = next;
    this.publishAiFix(folder.uri.toString(), { ...state, token: next.token, verified: false, unverified: false, reviewed: false, coverage: undefined,
      message: "Fix edited. Preview the updated changes and run checks again." });
  }

  private async simulateAiFix(proposal: AiFixProposal, state: AiFixState): Promise<void> {
    const bytes = this.currentAiProposal(proposal);
    if (!bytes) return;
    proposal.scanned = undefined;
    const root = proposal.folder.uri.toString();
    this.publishAiFix(root, { ...state, phase: "simulating", verified: false, coverage: undefined,
      message: "Running security checks…" });
    await this.runAiFixTask("Simulating an AI fix in isolation", async (signal) => {
      try {
        const engine = await this.ensureClient(proposal.folder.uri.fsPath);
        signal.throwIfAborted();
        const comparison = await compareFixInIsolation({
          pythonPath: engine.pythonPath, originalBytes: bytes, postText: proposal.candidate.postText, signal,
          workspaceRoots: (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === "file").map(({ uri }) => uri.fsPath),
        });
        signal.throwIfAborted();
        if (!this.currentAiProposal(proposal)) throw new AiError("The source or evidence changed during simulation.");
        const required = [...new Set(["bandit", "semantic", findingScanner(proposal.finding.ruleId),
          ...(proposal.finding.related ?? []).filter(({ ruleId }) => !ruleId.startsWith("AI-")).map(({ ruleId }) => findingScanner(ruleId)),
          ...this.scan.scanners.filter(({ name, counts }) => name !== "pip-audit" && name !== "ai" && counts.complete)
            .map(({ name }) => name)])];
        const outcome = assessAiFix(proposal.finding, required, comparison.before, comparison.after, proposal.candidate.edits, proposal.original);
        const verified = outcome.status === "verified";
        proposal.blocked = comparison.after.syntaxValid !== true || outcome.status === "regression" || outcome.status === "unresolved";
        proposal.scanned = { baseline: comparison.before, required, verified };
        this.publishAiFix(root, { ...state, phase: "candidate", message: outcome.message,
          verified, unverified: !verified && !proposal.blocked, coverage: outcome.scanners });
      } catch (error) {
        this.publishAiFix(root, { ...state, phase: "candidate", verified: false, unverified: !proposal.blocked, coverage: undefined,
          message: signal.aborted ? "Simulation cancelled." : error instanceof AiError ? error.message :
            error instanceof EngineStartupError ? "The isolated engine did not start. Recheck tools, then retry the simulation." :
              "The scanner comparison could not finish. Check tool diagnostics or follow the manual steps." });
      }
    });
  }

  private async applyAiFix(proposal: AiFixProposal, state: AiFixState): Promise<void> {
    const { candidate, document, finding, scanned, folder } = proposal;
    if (!proposal.reviewed) throw new AiError("Open the exact diff before applying.");
    if (proposal.blocked) throw new AiError(state.message);
    if (!this.currentAiProposal(proposal)) throw new AiError("Source or evidence changed. Rescan before applying.");
    const verified = scanned?.verified === true;
    const approve = "Apply changes";
    const choice = await vscode.window.showWarningMessage("Apply the reviewed changes to " + finding.path + "?",
      { modal: true, detail: (verified ? "Security checks passed in simulation. " : scanned ?
        "Scanner comparison incomplete. " + state.message + " " :
        "Python syntax passed. There is no completed scanner comparison. ") +
        "The saved file will be rescanned. Use Undo Last Applied Fix to restore the original.\n\nDiff SHA-256 " + candidate.digest },
      approve);
    if (choice !== approve) return;
    const engine = await this.ensureClient(folder.uri.fsPath);
    if (!supportsAiRemediation(await engine.request<InitializeResult>("initialize", {}))) {
      throw new AiError("Update to the bundled " + ENGINE_RELEASE + " companion before applying an AI patch.");
    }
    const bytes = this.currentAiProposal(proposal);
    if (!bytes || proposal.scanned !== scanned || !proposal.reviewed) {
      throw new AiError("The approved diff or source changed.");
    }
    const created = createRecoverySnapshot({
      id: this.sessionId + "-snapshot-" + String(++this.snapshotCounter), sessionId: this.sessionId,
      path: finding.path, uri: document.uri.toString(), ruleId: finding.ruleId, targetLine: finding.line,
      lineIndex: candidate.lineIndex, endLineIndex: candidate.endLineIndex, startCharacter: 0,
      endCharacter: candidate.endCharacter, before: candidate.before, after: candidate.after,
      documentVersion: proposal.version, preFileIdentity: proposal.fileIdentity,
      preBytes: bytes, postText: candidate.postText, nowMs: Date.now(),
    });
    if (!created.ok) throw new AiError(created.reason);
    const { snapshot } = created;
    this.publishAiFix(folder.uri.toString(), { ...state, phase: "applying", verified: false, message: "Applying and rescanning the reviewed diff." });
    this.recovery.stage(snapshot);
    const outcome = await applySnapshot(snapshot, this.recoveryHost(document, snapshot.id, true, (scan) => {
      const saved = this.aiFixBytes(document, folder, snapshot.post.text, proposal.version + 1);
      if (!saved || sha256Hex(saved) !== snapshot.post.sha256 || !scan.evidence || scan.rejected || scan.cancelled) {
        return { outcome: "verification-unavailable", remaining: 0, otherFindings: 0,
          message: "The final source image or scanner evidence could not be confirmed." };
      }
      const remaining = scan.findings.filter(({ ruleId }) => ruleId === finding.ruleId).length;
      if (!scanned) return { outcome: "verification-unavailable", remaining,
        otherFindings: scan.findings.length - remaining,
        message: "Changes saved. The rescan has no baseline for comparison." +
          (remaining ? " Review " + remaining + " remaining " + finding.ruleId + " observations." : "") };
      const check = assessAiFix(finding, scanned.required, scanned.baseline, scan.evidence, candidate.edits, proposal.original);
      return { outcome: check.status === "verified" ? "fixed" : check.status === "unresolved" ? "not-fixed" :
        check.status === "regression" ? "verification-failed" : "verification-unavailable",
        message: check.status === "incomplete" ? "Changes saved. " + check.message : check.message,
        remaining, otherFindings: scan.findings.length - remaining };
    }), this.recovery);
    this.aiProposal = undefined;
    this.captureRemediation(snapshot, outcome, document.uri);
    const phase = outcome.category === "applied" ? "applied" :
      outcome.category === "disk-written" ? "write-unconfirmed" : "apply-failed";
    this.publishAiFix(folder.uri.toString(), { id: finding.id, phase, message: outcome.message,
      ...(phase !== "applied" && { manualCode: proposal.suggestion }) });
    this.handleRecoveryOutcome(outcome);
  }


  async previewFix(id: string, fromView = false): Promise<void> {
    if (this.fixBusy) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: a fix is already being processed."
      );
      return;
    }
    if (this.scanRunning) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: wait for the scan to finish before applying a fix."
      );
      return;
    }

    const located = this.locateFinding(id, fromView);
    if (located === undefined) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: that finding is no longer in the current results. Re-scan first."
      );
      return;
    }
    if (fromView && this.isStale(located.finding)) {
      void vscode.window.showInformationMessage("Code Sentinel: Scan the changed files again before previewing this fix.");
      return;
    }
    const folder = vscode.workspace.getWorkspaceFolder(located.uri);
    if (folder && this.suppressionFor(folder, located.finding)) {
      void vscode.window.showInformationMessage("CODE SENTINEL: Restore this finding before applying a fix.");
      return;
    }

    this.fixBusy = true;
    this.notify(true);
    try {
      if (!vscode.workspace.isTrusted || !folder || !this.containedFile(folder, located.uri, true)) {
        void vscode.window.showWarningMessage("Code Sentinel: A fix requires a trusted workspace and a regular source path inside it.");
        return;
      }
      const document = await vscode.workspace.openTextDocument(located.uri);
      if (document.isDirty) {
        this.channel.appendLine(
          "[fix] refused: " + located.finding.path + " has unsaved changes."
        );
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: save or revert the file before applying a fix. Findings are verified against the file on disk."
        );
        return;
      }
      const lines = lineTextsOf(document);
      const evaluated = planFix(located.finding, lines, document.version);
      if (!evaluated.available) {
        this.channel.appendLine(
          "[fix] refused " +
            located.finding.path +
            ":" +
            String(located.finding.line) +
            ": " +
            evaluated.reason
        );
        void vscode.window.showInformationMessage(
          "Code Sentinel: No built-in fix. " + evaluated.reason
        );
        return;
      }

      const plan = evaluated.plan;
      const originalText = document.getText();
      const appliedText = applyPlanToText(originalText, plan);
      if (appliedText === null) {
        this.channel.appendLine("[fix] refused: the source no longer matches the plan.");
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: the source changed since the scan. Re-scan before applying a fix."
        );
        return;
      }

      // Show a preview only when the clean editor reflects the file on disk.
      // The same check after approval catches changes while the dialog is open.
      const sourceFile = aiFixFile(folder.uri.fsPath, document.uri.fsPath);
      const preFileIdentity = sourceFile && sourceIdentity(sourceFile);
      const previewBytes = sourceFile && this.fixDiskImage(document.uri, originalText, MAX_SIMULATION_BYTES);
      if (!previewBytes || !preFileIdentity) {
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: the file cannot be verified against disk. Reopen it and re-scan before previewing.");
        return;
      }

      // A rejected diff must never leave an unsaved, editable copy behind.
      const preview = vscode.Uri.from({
        scheme: "sentinel-fix",
        authority: sha256Text(JSON.stringify([this.sessionId, ++this.aiProposalSerial, appliedText])),
        path: "/built-in.py",
      });
      this.builtInPreview = { uri: preview, text: appliedText };
      await vscode.commands.executeCommand(
        "vscode.diff",
        document.uri,
        preview,
        "CODE SENTINEL fix preview: " + path.basename(document.uri.fsPath)
      );

      const lineNumber = plan.lineIndex + 1;
      const choice = await vscode.window.showWarningMessage(
        "Apply this built-in fix to " +
          located.finding.path +
          "?\n\n" +
          plan.label +
          "\nLine " +
          String(lineNumber) +
          " · " + plan.before + " → " + plan.after +
          "\n\nThe editor matches the file on disk. The scanner will re-check the target rule after saving. Use Code Sentinel: Undo Last Applied Fix to restore the original.",
        { modal: true },
        "Apply changes"
      );
      if (choice !== "Apply changes") {
        this.channel.appendLine("[fix] the user rejected the patch; nothing was written.");
        return;
      }
      if (this.disposed) {
        this.channel.appendLine("[fix] the extension is stopping; nothing was written.");
        return;
      }

      // Re-check the document after the modal: it may have changed while open.
      const currentLine =
        plan.lineIndex < document.lineCount
          ? document.lineAt(plan.lineIndex).text
          : null;
      if (
        currentLine === null ||
        document.isDirty ||
        !planIsCurrent(plan, currentLine, document.version) ||
        document.getText() !== originalText
      ) {
        this.channel.appendLine("[fix] refused: the document changed during the preview.");
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: the file changed during the preview. Re-scan before applying a fix."
        );
        return;
      }

      // Bind the reviewed patch to the exact bytes on disk before staging it.
      const preBytes = this.fixDiskImage(document.uri, originalText, MAX_SIMULATION_BYTES);
      if (preBytes === null || sourceIdentity(document.uri.fsPath) !== preFileIdentity ||
          sha256Hex(preBytes) !== sha256Hex(previewBytes)) {
        this.channel.appendLine(
          "[fix] refused: the disk bytes do not match the clean editor buffer."
        );
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: the file on disk changed since preview. Reopen it and re-scan before applying a fix."
        );
        return;
      }

      this.snapshotCounter += 1;
      const created = createRecoverySnapshot({
        id: this.sessionId + "-snapshot-" + String(this.snapshotCounter),
        sessionId: this.sessionId,
        path: located.finding.path,
        uri: document.uri.toString(),
        ruleId: plan.ruleId,
        lineIndex: plan.lineIndex,
        startCharacter: plan.startCharacter,
        endCharacter: plan.endCharacter,
        before: plan.before,
        after: plan.after,
        documentVersion: document.version,
        preFileIdentity,
        preBytes,
        postText: appliedText,
        nowMs: Date.now(),
      });
      if (!created.ok) {
        this.channel.appendLine("[fix] refused: " + created.reason);
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: this fix cannot be applied safely. " + created.reason
        );
        return;
      }

      this.recovery.stage(created.snapshot);
      const outcome = await applySnapshot(
        created.snapshot,
        this.recoveryHost(document, created.snapshot.id),
        this.recovery
      );
      this.captureRemediation(created.snapshot, outcome, document.uri);
      this.handleRecoveryOutcome(outcome);
    } catch (error) {
      this.reportError(error);
    } finally {
      this.builtInPreview = undefined;
      this.fixBusy = false;
      this.notify(true);
    }
  }

  async simulateFix(id: string, fromView = true): Promise<FixSimulationState | undefined> {
    const located = this.locateFinding(id, fromView);
    const folder = this.targetFolder();
    if (this.fixBusy || this.scanRunning || this.suppressionBusy || this.healthChecking || this.disposed ||
        !vscode.workspace.isTrusted || !located || !folder || (fromView && located.finding.fix?.status !== "available") ||
        this.isStale(located.finding) || this.suppressionFor(folder, located.finding)) return;

    const root = folder.uri.toString();
    const abort = new AbortController();
    this.fixBusy = true;
    this.fixSimulation = { folder: root, state: { id, phase: "running", message: "Running security checks…" } };
    const run = () => this.runFixSimulation(located, folder, abort.signal);
    const done = fromView ? run() : Promise.resolve(vscode.window.withProgress({
      location: vscode.ProgressLocation.Notification, title: "Code Sentinel: Checking the built-in fix", cancellable: true,
    }, async (_progress, token) => {
      const cancel = token.onCancellationRequested(() => abort.abort());
      try {
        if (token.isCancellationRequested) abort.abort();
        await run();
      } finally {
        cancel.dispose();
      }
    }));
    this.simulationTask = { abort, done };
    this.notify(true);
    try {
      await done;
      const result = this.fixSimulation?.state;
      if (!fromView && result?.phase === "completed" && !this.disposed) {
        const { before, after, checks } = result.comparison;
        const target = before.target === 0 ? "The original scan did not reproduce the target." : after.target === 0
          ? "The finding cleared in simulation." : "The finding remains after the proposed change.";
        void vscode.window.showInformationMessage("Code Sentinel: " + before.findings + " before and " + after.findings +
          " after across comparable single-file checks (" + checks.filter(({ comparable }) => comparable).map(({ name }) => name).join(", ") +
          "). " + target + " Project-wide analysis was outside the simulation.");
      } else if (!fromView && result?.phase === "failed" && !this.disposed) {
        void vscode.window.showWarningMessage("Code Sentinel: " + result.message);
      }
      return result;
    } finally {
      this.simulationTask = undefined;
      this.fixBusy = false;
      this.notify(true);
    }
  }

  cancelFixSimulation(): void {
    this.simulationTask?.abort.abort();
  }

  private async runFixSimulation(located: { finding: FindingView; uri: vscode.Uri },
    folder: vscode.WorkspaceFolder, signal: AbortSignal): Promise<void> {
    const { id } = located.finding;
    const root = folder.uri.toString();
    const publish = (state: FixSimulationState) => { this.fixSimulation = { folder: root, state }; };
    const current = () => !this.disposed && vscode.workspace.isTrusted && this.targetFolder()?.uri.toString() === root &&
      !this.isStale(located.finding);
    let failure = "The isolated comparison could not finish with comparable Bandit coverage. Check the engine in Settings and try again.";
    try {
      const resolved = this.containedFile(folder, located.uri, true);
      if (!resolved || !located.uri.fsPath.toLowerCase().endsWith(".py") || fs.statSync(resolved).size > MAX_SIMULATION_BYTES) {
        publish({ id, phase: "failed", message: "Simulation requires a regular Python file inside the selected folder up to 512 KiB." });
        return;
      }
      const document = await vscode.workspace.openTextDocument(located.uri);
      signal.throwIfAborted();
      const version = document.version;
      const text = document.getText();
      const plan = planFix(located.finding, lineTextsOf(document), version);
      const bytes = current() && !document.isDirty && this.fixDiskImage(document.uri, text, MAX_SIMULATION_BYTES);
      if (!plan.available || !bytes) {
        publish({ id, phase: "failed", message: "Save your changes and re-scan to refresh this fix before simulating it." });
        return;
      }
      const beforeHash = sha256Hex(bytes);
      const engine = await this.ensureClient(folder.uri.fsPath);
      signal.throwIfAborted();
      if (!current() || document.isClosed || document.isDirty || document.version !== version) {
        publish({ id, phase: "failed", message: "The source or selected folder changed before simulation. Re-scan and try again." });
        return;
      }
      const comparison = await compareFixInIsolation({
        pythonPath: engine.pythonPath, originalBytes: bytes, plan: plan.plan, signal,
        workspaceRoots: (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === "file")
          .map(({ uri }) => uri.fsPath),
      });
      signal.throwIfAborted();
      failure = "The source or selected folder changed during simulation. Re-scan before trying again.";
      const after = current() && !document.isClosed && !document.isDirty && document.version === version &&
        this.fixDiskImage(document.uri, text, MAX_SIMULATION_BYTES);
      if (!after || sha256Hex(after) !== beforeHash) throw new Error(failure);
      publish({ id, phase: "completed", comparison });
    } catch {
      publish(signal.aborted ? { id, phase: "cancelled", message: "Simulation cancelled." } : { id, phase: "failed", message: failure });
    }
  }

  private fixDiskImage(uri: vscode.Uri, expectedText: string, maxBytes?: number): Uint8Array | null {
    try {
      const folder = vscode.workspace.getWorkspaceFolder(uri);
      const resolved = folder && this.containedFile(folder, uri, true);
      if (!resolved || (maxBytes !== undefined && fs.statSync(resolved).size > maxBytes)) return null;
      const bytes = fs.readFileSync(resolved);
      if (maxBytes !== undefined && bytes.byteLength > maxBytes) return null;
      return decodeSource(bytes)?.text === expectedText ? bytes : null;
    } catch (error) {
      this.channel.appendLine("[fix] could not read the file from disk: " + firstLine(error));
      return null;
    }
  }

  /** Restore the original text of the most recent fix, only if it is still ours. */
  async undoLastFix(): Promise<void> {
    if (this.fixBusy) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: a fix is already being processed."
      );
      return;
    }
    if (this.scanRunning) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: wait for the scan to finish before undoing a fix."
      );
      return;
    }
    const snapshot = this.recovery.mostRecentApplied();
    if (snapshot === undefined) {
      void vscode.window.showWarningMessage(
        "CODE SENTINEL: undo refused. There is no applied fix available to undo. A recovery snapshot is kept in memory only for this session, expires after 30 minutes, and is discarded when the file changes or closes."
      );
      return;
    }

    this.fixBusy = true;
    this.notify(true);
    try {
      const document = await vscode.workspace.openTextDocument(
        vscode.Uri.parse(snapshot.uri)
      );
      const outcome = await undoSnapshot(
        snapshot,
        this.recoveryHost(document, snapshot.id, snapshot.targetLine !== undefined),
        this.recovery
      );
      this.captureRemediation(snapshot, outcome, document.uri);
      this.channel.appendLine("[undo] " + outcome.category + ": " + outcome.message);
      this.handleRecoveryOutcome(outcome);
    } catch (error) {
      this.reportError(error);
    } finally {
      this.fixBusy = false;
      this.notify(true);
    }
  }

  private locateFinding(
    id: string, fromView = false,
  ): { finding: FindingView; uri: vscode.Uri } | undefined {
    if (fromView && this.scanRootId !== this.targetFolder()?.uri.toString()) return undefined;
    if (!fromView) {
      for (const [key, entries] of this.findingsByUri) {
        const found = entries.find((entry) => toFindingView(entry).id === id);
        if (found !== undefined) {
          const finding = toFindingView(found);
          try {
            return { finding, uri: vscode.Uri.parse(key) };
          } catch {
            return undefined;
          }
        }
      }
    }
    const inScan = this.scan.findings.find((entry) => entry.id === id);
    const folder = this.folderById(this.scanRootId);
    if (inScan !== undefined && folder !== undefined && isWorkspaceRelativePath(inScan.path)) {
      return {
        finding: inScan,
        uri: vscode.Uri.joinPath(folder.uri, ...inScan.path.split("/")),
      };
    }
    return undefined;
  }

  /**
   * Adapt the editor to the pure recovery runner.  Every side effect the runner
   * can fail on goes through this one object, so the same state machine is
   * tested with injected failures in `extension/test/recovery.test.mjs`.
   */
  private recoveryHost(document: vscode.TextDocument, snapshotId: string, strict = false,
      verify?: (scan: Awaited<ReturnType<WorkspaceController["rescanForRemediation"]>>) => VerificationResult): GuardedRecoveryHost {
    const isCurrentDocument = (uri: string): boolean => !this.disposed && !document.isClosed &&
      document.uri.toString() === uri && vscode.workspace.textDocuments.includes(document);
    const isExpected = (expected: RecoveryDocument): boolean =>
      isCurrentDocument(document.uri.toString()) && document.version === expected.version &&
      document.isDirty === expected.dirty && document.getText() === expected.text;
    const resolveSource = () => {
      const folder = vscode.workspace.getWorkspaceFolder(document.uri);
      return vscode.workspace.isTrusted && folder && aiFixFile(folder.uri.fsPath, document.uri.fsPath);
    };
    const readDisk = (): Uint8Array | null => {
      try {
        const resolved = resolveSource();
        if (!resolved || fs.statSync(resolved).size > MAX_SIMULATION_BYTES) return null;
        const bytes = fs.readFileSync(resolved);
        return bytes.byteLength > MAX_SIMULATION_BYTES ? null : bytes;
      } catch {
        return null;
      }
    };
    return {
      readDisk: async () => readDisk(),
      bufferText: () => document.getText(),
      documentVersion: () => document.version,
      isDirty: () => document.isDirty,
      isCurrentDocument,
      fileIdentity: () => {
        const resolved = resolveSource();
        return resolved ? sourceIdentity(resolved) : null;
      },
      persistExact: async (expected, from, to, identity) => {
        const current = () => isExpected(expected) && this.recovery.isInUse(snapshotId);
        if (!current() || expected.dirty) return null;
        // Reveal a clean editor so VS Code's filesystem watcher can reload it.
        await vscode.window.showTextDocument(document, { preview: false, preserveFocus: true });
        const file = resolveSource();
        if (!file || !current()) return null;
        this.fixEdits.set(document, { snapshotId, version: expected.version + 1, text: to.text });
        try {
          const committed = replaceReviewedSource(file, identity, from, to, () => current() && resolveSource() === file);
          if (!committed) return null;
          const deadline = Date.now() + 4_000;
          while (current() && Date.now() < deadline) await new Promise<void>((done) => setTimeout(done, 50));
          return committed;
        } finally {
          this.fixEdits.delete(document);
        }
      },
      rescan: async (): Promise<RescanOutcome> => {
        const folder = vscode.workspace.getWorkspaceFolder(document.uri);
        const relative = this.relativePathIn(folder, document.uri);
        if (folder === undefined || relative === null) {
          this.channel.appendLine(
            "[verify] verification unavailable: the file is not inside an open workspace folder."
          );
          return {
            scanSucceeded: false,
            cancelled: false,
            schemaRejected: 0,
            findings: [],
          };
        }
        const scan = await this.rescanForRemediation(folder, relative, document, strict);
        return {
          scanSucceeded: scan.ok,
          cancelled: scan.cancelled,
          schemaRejected: scan.rejected,
          findings: scan.findings,
          verification: verify?.(scan),
        };
      },
    };
  }

  private captureRemediation(snapshot: RecoverySnapshot, outcome: RecoveryOutcome, uri: vscode.Uri): void {
    const evidence = remediationEvidence(snapshot, outcome, new Date().toISOString());
    if (evidence) this.lastRemediation = { folder: vscode.workspace.getWorkspaceFolder(uri)?.uri.toString(), evidence };
  }

  private handleRecoveryOutcome(outcome: RecoveryOutcome): void {
    switch (outcome.category) {
      case "applied":
        this.channel.appendLine("[verify] " + outcome.message);
        if (outcome.verification !== undefined) {
          this.showVerification(outcome.verification);
        }
        return;
      case "undo-restored":
        if (outcome.verified === true) {
          void vscode.window.showInformationMessage(
            "Code Sentinel: " + outcome.message
          );
        } else {
          void vscode.window.showWarningMessage(
            "Code Sentinel: " + outcome.message
          );
        }
        return;
      case "save-failure":
        void vscode.window.showErrorMessage(
          "CODE SENTINEL: save failed. " + outcome.message
        );
        return;
      case "disk-written":
        void vscode.window.showWarningMessage("CODE SENTINEL: " + outcome.message);
        return;
      case "rollback-failed":
        void vscode.window.showErrorMessage(
          "CODE SENTINEL: recovery failed. " + outcome.message
        );
        return;
      case "reverted-to-disk":
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: " + outcome.message
        );
        return;
      case "retryable":
        void vscode.window.showWarningMessage(
          "CODE SENTINEL: nothing was written. " + outcome.message
        );
        return;
      default:
        void vscode.window.showWarningMessage(
          "CODE SENTINEL: " + outcome.message
        );
    }
  }

  private showVerification(result: VerificationResult): void {
    switch (result.outcome) {
      case "fixed":
        void vscode.window.showInformationMessage(
          "Code Sentinel: " + result.message
        );
        return;
      case "not-fixed":
        void vscode.window.showWarningMessage(
          "Code Sentinel: " + result.message
        );
        return;
      case "verification-failed":
        void vscode.window.showErrorMessage(
          "CODE SENTINEL: verification failed. " + result.message
        );
        return;
      default:
        void vscode.window.showWarningMessage(
          "CODE SENTINEL: verification unavailable. " + result.message
        );
    }
  }

  private relativePathIn(
    folder: vscode.WorkspaceFolder | undefined,
    uri: vscode.Uri
  ): string | null {
    if (folder === undefined) {
      return null;
    }
    const relative = path
      .relative(folder.uri.fsPath, uri.fsPath)
      .split(path.sep)
      .join("/");
    if (!isWorkspaceRelativePath(relative)) {
      return null;
    }
    return relative;
  }

  /** One re-scan of the changed file; updates diagnostics and the scan state. */
  private async rescanForRemediation(
    folder: vscode.WorkspaceFolder,
    relative: string,
    document: vscode.TextDocument,
    syntax = false,
  ): Promise<{
    evidence?: FixScanEvidence;
    ok: boolean;
    cancelled: boolean;
    rejected: number;
    findings: Finding[];
  }> {
    try {
      const engine = await this.ensureClient(folder.uri.fsPath);
      const result = await engine.request<ScanResult>("scan.file", syntax
        ? { path: relative, profile: "all", dependencyAudit: false, validateSyntax: true }
        : this.scanParams(relative));
      if (this.disposed) {
        return { ok: false, cancelled: true, rejected: 0, findings: [] };
      }
      if (syntax && (result.path !== relative || !Array.isArray(result.scanners))) {
        return { ok: false, cancelled: false, rejected: 1, findings: [] };
      }
      const parsed = parseScanFindings(result);
      if (parsed.rejected > 0) {
        this.channel.appendLine(
          "[verify] " +
            relative +
            ": " +
            String(parsed.rejected) +
            " finding(s) did not match the canonical schema."
        );
      }
      const local = parsed.findings.filter((finding) => finding.path === relative);
      const lines = lineTextsOf(document);
      const info = fixInfoForDocument(lines);
      const decorated = correlateFindings(local, result.evidence ?? []).map((finding) => ({
        ...finding, fix: info(finding),
      }));
      this.findingsByUri.set(document.uri.toString(), decorated);
      this.collection.set(
        document.uri,
        decorated.filter((entry) => !this.suppressionFor(folder, entry))
          .map((entry) => this.findingDiagnostic(folder, entry, lines))
      );
      const coverage = scannerCoverage(result);
      this.refreshScanFindings(folder, relative, decorated, parsed.rejected ? [] : coverage);
      this.notify(true);
      return {
        ok: (!syntax || result.syntaxValid === true) &&
          coverage.some(({ name, status }) => name === "bandit" && status === "complete"),
        cancelled: false,
        rejected: parsed.rejected + (syntax ? parsed.findings.length - local.length : 0),
        findings: local,
        evidence: { findings: local, coverage, syntaxValid: result.syntaxValid },
      };
    } catch (error) {
      this.channel.appendLine("[verify] re-scan failed: " + firstLine(error));
      return { ok: false, cancelled: false, rejected: 0, findings: [] };
    }
  }

  async selectWorkspace(id: string): Promise<void> {
    const folder = this.folderById(id);
    if (folder === undefined) {
      return;
    }
    if (this.scanRunning) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: finish or cancel the current scan before changing folders."
      );
      return;
    }
    this.selectedFolderId = id;
    this.aiProposal = undefined;
    this.aiFixState = undefined;
    this.cancelFixSimulation();
    this.cancelChangeImpact();
    this.syncAssistantWorkspace();
    this.fileScan = null;
    this.ai.clear();
    this.health = emptyHealthReport();
    this.notify(true);
    void this.runDiagnostics();
  }

  async openSettings(): Promise<void> {
    await vscode.commands.executeCommand(
      "workbench.action.openSettings",
      "codeSentinel"
    );
  }

  showOutput(): void {
    this.channel.show(true);
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    clearTimeout(this.saveScanTimer);
    const stoppingAi = this.ai.dispose();
    this.engineInstall?.abort.abort();
    this.diagnosticsAbort?.abort();
    await this.engineInstall?.done?.catch(() => undefined);
    this.cancelFixSimulation();
    this.cancelChangeImpact();
    await this.simulationTask?.done;
    await this.impactTask?.done;
    await this.engineProbe?.stop();
    if (this.notifyTimer !== undefined) {
      clearTimeout(this.notifyTimer);
      this.notifyTimer = undefined;
    }
    const token = this.scanToken;
    this.scanToken = undefined;
    if (token !== undefined && !token.token.isCancellationRequested) {
      token.cancel();
    }
    // Stop the process first: a cleanup diagnostic must still be writable.
    await Promise.all([this.stopClient(), stoppingAi]);
    this.selectionHighlights.clear();
    for (const disposable of this.disposables) {
      disposable.dispose();
    }
    this.disposables.length = 0;
    this.selectedDecoration.dispose();
    this.collection.dispose();
    this.channel.dispose();
  }

  // -- internals -------------------------------------------------------------

  private hoverAt(
    document: vscode.TextDocument,
    position: vscode.Position
  ): vscode.Hover | undefined {
    const findings = this.findingsByUri.get(document.uri.toString());
    if (findings === undefined) {
      return undefined;
    }
    const lines = lineTextsOf(document);
    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    for (const finding of findings) {
      if (folder && this.suppressionFor(folder, toFindingView(finding))) continue;
      const range = rangeFor(finding, lines);
      if (range.contains(position)) {
        return new vscode.Hover(hoverFor(finding), range);
      }
    }
    return undefined;
  }

  private async stopClient(): Promise<void> {
    const current = this.client;
    this.client = undefined;
    if (current === undefined) {
      return;
    }
    try {
      await current.stop();
    } catch (error) {
      this.channel.appendLine("[cleanup] " + firstLine(error));
    }
  }

  private scanParams(relative: string): { path: string; profile: string; dependencyAudit: boolean } {
    return {
      path: relative,
      profile: "all",
      dependencyAudit: vscode.workspace.isTrusted &&
        vscode.workspace.getConfiguration("codeSentinel").get("dependencyAudit", false),
    };
  }

  private async discoverScanFiles(
    folder: vscode.WorkspaceFolder,
    token: vscode.CancellationToken
  ): Promise<{ files: string[]; truncated: boolean }> {
    const relative: string[] = [];
    const directories = [""];
    let visited = 0;
    let limited = false;
    // Enumerate the working tree independently of editor and Git ignore patterns.
    // Inspect only the config of a real root .git directory, never a worktree pointer.
    while (directories.length && !token.isCancellationRequested && visited < DISCOVERY_LIMIT) {
      const directory = directories.shift()!;
      try {
        const absolute = path.join(folder.uri.fsPath, directory);
        if (directory) {
          const real = await fs.promises.realpath(absolute);
          if (path.relative(absolute, real) || (await fs.promises.lstat(absolute)).isSymbolicLink()) continue;
        }
        const handle = await fs.promises.opendir(absolute);
        for await (const entry of handle) {
          if (token.isCancellationRequested || visited >= DISCOVERY_LIMIT) break;
          visited++;
          const candidate = directory ? directory + "/" + entry.name : entry.name;
          if (entry.isDirectory() && candidate.toLowerCase() === ".git") {
            const config = await fs.promises.lstat(path.join(folder.uri.fsPath, candidate, "config")).catch(() => null);
            if (config?.isFile() && config.nlink === 1) relative.push(candidate + "/config");
          } else if (!isExcludedProjectPath(candidate)) {
            if (entry.isDirectory()) directories.push(candidate);
            else if (entry.isFile() && isScannablePath(candidate)) relative.push(candidate);
          }
        }
      } catch (error) {
        if (!directory) throw error;
        limited = true;
      }
    }
    const selection = selectProjectFiles(relative, MAX_PROJECT_FILES);
    const truncated = selection.truncated || visited >= DISCOVERY_LIMIT || limited;
    this.channel.appendLine(
      "[project] discovered " +
        String(selection.files.length) +
        " supported file(s) after filtering " +
        String(relative.length) +
        " files to check" +
        (truncated ? " (limit reached)" : "")
    );
    return { files: selection.files, truncated };
  }

  private async scanOneFile(
    engine: EngineClient,
    relative: string
  ): Promise<ProjectScanBatch> {
    const result = await engine.request<ScanResult>("scan.file", this.scanParams(relative));
    const parsed = parseScanFindings(result);
    if (parsed.rejected > 0) {
      this.channel.appendLine(
        "[project] " +
          relative +
          ": " +
          String(parsed.rejected) +
          " finding(s) did not match the canonical schema and were skipped."
      );
    }
    return {
      findings: parsed.findings,
      evidence: result.evidence,
      rejected: parsed.rejected,
      scanner: result.scanner,
      scanners: scannerCoverage(result),
      dependencyInventory: parseDependencyManifest(result.dependencyInventory, relative) ?? undefined,
    };
  }

  private async finishProjectScan(
    folder: vscode.WorkspaceFolder,
    startedAt: Date,
    startedMs: number,
    outcome: ProjectScanOutcome,
    files: readonly string[],
    truncated: boolean,
    mode: ScanMode = "standard"
  ): Promise<void> {
    const plain = correlateFindings(outcome.findings, outcome.evidence);
    // Diagnostics and fix availability are computed from the same document read.
    const findings = await this.applyProjectDiagnostics(folder, plain);
    this.scan = {
      phase: this.scanCancelled ? "cancelled" :
        truncated && outcome.phase === "completed" ? "partial" : outcome.phase,
      rootName: folder.name,
      mode,
      counts: {
        discovered: files.length,
        processed: outcome.counts.scanned + outcome.counts.skipped + outcome.counts.failed,
        scanned: outcome.counts.scanned,
        skipped: outcome.counts.skipped,
        failed: outcome.counts.failed,
      },
      findings,
      scanner: outcome.scanner,
      scanners: outcome.scanners,
      startedAt: startedAt.toISOString(),
      finishedAt: new Date().toISOString(),
      durationMs: outcome.durationMs,
      message: outcome.message,
      skipped: outcome.skipped,
      failures: outcome.failures,
      coverageOmissions: [...outcome.failures, ...outcome.skipped].slice(0, 5),
      invalidFindings: outcome.invalidFindings,
      fileLimitReached: truncated,
    };
    const manifests = outcome.dependencyInventories ?? [];
    if (manifests.length) {
      this.dependencySnapshot = { folder: folder.uri.toString(), manifests,
        data: collectDependencies(manifests, files.filter(isDependencyManifest).length,
          truncated || outcome.dependencyInventoryTruncated === true || this.scan.phase === "cancelled") };
    }
    if (mode !== "ai") await this.recordHistory(this.scan, truncated ? {} : outcome.fileCoverage ?? {}, manifests);

    this.notify(true);
    this.channel.appendLine(
      "[project] " +
        outcome.phase +
        ": " +
        String(outcome.counts.scanned) +
        " scanned, " +
        String(outcome.counts.skipped) +
        " skipped, " +
        String(outcome.counts.failed) +
        " failed, " +
        String(findings.length) +
        " finding(s) in " +
        String(Math.max(0, Date.now() - startedMs)) +
        " ms"
    );

    if (this.scan.phase === "cancelled") {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: scan cancelled."
      );
      return;
    }
    if (outcome.phase === "failed") {
      this.reportProjectFailure(
        outcome.message ?? "the scan could not be completed."
      );
      return;
    }
    if (this.scan.phase === "partial") {
      void vscode.window.showWarningMessage("CODE SENTINEL: project scan coverage is incomplete. Open Security Workspace for details.");
      return;
    }
    if (outcome.phase === "completed" && files.length === 0) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: no supported files found in " + folder.name + "."
      );
      return;
    }
    if (outcome.phase === "completed" && findings.length === 0) {
      void vscode.window.showInformationMessage(
        "CODE SENTINEL: no findings in " +
          String(outcome.counts.scanned) +
          " file(s)."
      );
    }
  }

  private async applyProjectDiagnostics(
    folder: vscode.WorkspaceFolder,
    findings: readonly FindingView[],
    replaceUri?: vscode.Uri,
    current = () => true,
  ): Promise<FindingView[]> {
    const byPath = new Map<string, FindingView[]>();
    for (const finding of findings) {
      const bucket = byPath.get(finding.path);
      if (bucket === undefined) {
        byPath.set(finding.path, [finding]);
      } else {
        bucket.push(finding);
      }
    }
    // Only files with findings are opened, and only to read their line text for
    // exact column conversion, boundary clamping and fix eligibility.  A read
    // failure falls back to the clamped, text-free range and reports that no fix
    // can be verified instead of dropping the diagnostic.
    const prepared = await Promise.all(
      [...byPath].map(async ([relative, entries]) => {
        if (!isWorkspaceRelativePath(relative)) return null;
        const uri = vscode.Uri.joinPath(folder.uri, ...relative.split("/"));
        let lines: string[] | null = null;
        try {
          const document = await vscode.workspace.openTextDocument(uri);
          lines = lineTextsOf(document);
        } catch (error) {
          this.channel.appendLine(
            "[diagnostics] could not read " + relative + ": " + firstLine(error)
          );
        }
        const info = fixInfoForDocument(lines);
        return { uri, lines, withFix: entries.map((finding) => ({ ...finding, fix: info(finding) })) };
      })
    );
    if (!current()) return [];
    if (replaceUri !== undefined) {
      this.findingsByUri.delete(replaceUri.toString());
      this.collection.delete(replaceUri);
    }

    // Keep the engine's deterministic order: findings are replaced by identity
    // and sorted with the canonical comparator.
    const byId = new Map<string, FindingView>();
    for (const entry of prepared) {
      if (entry === null) continue;
      const { uri, lines, withFix } = entry;
      this.findingsByUri.set(uri.toString(), withFix);
      this.collection.set(uri, withFix.filter((finding) => !this.suppressionFor(folder, finding))
        .map((finding) => this.findingDiagnostic(folder, finding, lines)));
      for (const finding of withFix) {
        byId.set(finding.id, finding);
      }
    }
    return findings
      .map((finding) => byId.get(finding.id) ?? finding)
      .sort(compareFindings);
  }

  private findingDiagnostic(folder: vscode.WorkspaceFolder, finding: FindingView, lines: readonly string[] | null): vscode.Diagnostic {
    const diagnostic = toDiagnostic(finding, lines);
    if (finding.trace) {
      diagnostic.relatedInformation = finding.trace.map((step) => {
        const uri = vscode.Uri.joinPath(folder.uri, ...step.path.split("/"));
        return new vscode.DiagnosticRelatedInformation(new vscode.Location(uri,
          new vscode.Range(step.line - 1, 0, step.line - 1, 0)), "Inferred flow: " + step.kind);
      });
    }
    return diagnostic;
  }

  private async recordHistory(scan: ProjectScanState, fileCoverage: Record<string, Record<string, string>>,
    manifests: readonly DependencyManifestInventory[]): Promise<void> {
    if (this.storageDirectory === undefined || this.client?.isRunning !== true ||
        this.verifiedEngine?.info.capabilities?.historyEvidence !== true ||
        (scan.phase !== "completed" && scan.phase !== "partial") || scan.counts.scanned === 0) return;
    const coverage = sha256Text("project-policy-2-per-file");
    try {
      const client = this.client;
      scan.history = await client.request<ScanHistory>("history.project", { scan: {
        coverage, fileCoverage, phase: scan.phase, finishedAt: scan.finishedAt,
        manifestDeclarations: Object.fromEntries(manifests.filter(({ sha256, omitted, declarations }) =>
          sha256 && !omitted && declarations.every(({ version }) => version !== null)).map(({ path, declarations }) =>
          [path, sha256Text(JSON.stringify([...new Set(declarations.map(({ name, version, optional, conditional }) =>
            JSON.stringify([name, version, optional, conditional])))].sort()))])),
        findings: scan.findings.map((finding) => ({
          fingerprint: sha256Text(finding.id), path: finding.path, line: finding.line,
          ruleId: finding.ruleId, priority: priorityScore(finding),
          evidenceKey: sha256Text(JSON.stringify([finding.ruleName, finding.cwe, finding.message,
            finding.trace?.map(({ kind }) => kind)])),
          ...(finding.trace?.length ? { tracePaths: [...new Set([finding.path, ...finding.trace.map(({ path }) => path)])] } : {}),
        })),
      } });
      this.savedHistory.set(client.workspace, { ...scan.history, comparison: null });
    } catch (error) {
      this.channel.appendLine("[history] Could not save this scan: " + firstLine(error));
    }
  }

  async showScanHistory(): Promise<void> {
    const folder = this.targetFolder();
    if (!folder || !this.storageDirectory || this.scanRunning || this.fixBusy) {
      void vscode.window.showInformationMessage("CODE SENTINEL: Open a workspace and finish the current scan or fix to view history.");
      return;
    }
    try {
      const engine = await this.ensureClient(folder.uri.fsPath);
      const history = await engine.request<ScanHistory>("history.project", {});
      if (history.recent.length === 0) {
        void vscode.window.showInformationMessage("CODE SENTINEL: No project scans have been saved.");
        return;
      }
      await vscode.window.showQuickPick(history.recent.map((scan) => ({
        label: scan.finishedAt + " · " + scan.phase,
        description: scan.findingCount + " observed" +
          (scan.suppressed === undefined ? "" : " · " + scan.suppressed + " suppressed at scan"),
        detail: scan.new + " new, " + scan.recurring + " recurring" +
          (scan.baselineId === null ? " · no comparable baseline" : " · baseline #" + scan.baselineId) +
          (scan.potentiallyResolved === null ? " · resolution comparison unavailable" :
            ", " + scan.potentiallyResolved + " potentially resolved") +
          (scan.unobserved == null ? "" : " · " + scan.unobserved + " unobserved") +
          (scan.possiblyMoved ? " · " + scan.possiblyMoved + " possibly moved" : "") +
          (scan.advisoriesNotObserved ? " · " + scan.advisoriesNotObserved + " advisories no longer observed" : "") +
          (scan.advisoriesWithChangedDeclarations ? " · " + scan.advisoriesWithChangedDeclarations + " of those with changed exact declarations" : "") +
          (scan.suppressedNotObserved ? " · " + scan.suppressedNotObserved + " suppressed and unobserved" : ""),
      })), { title: "Code Sentinel project scan history" });
    } catch (error) {
      this.reportError(error);
    }
  }

  async toggleSuppression(id: string, fromView = false): Promise<void> {
    const located = this.locateFinding(id, fromView);
    const folder = located && vscode.workspace.getWorkspaceFolder(located.uri);
    if (!folder || !located || !this.canChangeSuppression()) return;
    const { finding } = located;
    const fingerprint = sha256Text(finding.id);
    const existing = this.suppressionFor(folder, finding);
    if (existing) {
      await this.updateSuppression(folder, { action: "restore", fingerprint }, existing.path);
      return;
    }
    const reason = await vscode.window.showInputBox({
      title: "Suppress " + finding.ruleId + " at " + finding.path + ":" + finding.line,
      prompt: "Explain the decision in one line. Include no source text or secrets.",
      validateInput: (input) => input.trim().length < 1 || input.trim().length > 240 ||
        /[\u0000-\u001f\u007f-\u009f]/.test(input) ? "Enter a one-line reason of 1–240 characters." : undefined,
    });
    if (!reason?.trim() || !this.locateFinding(id, fromView)) return;
    await this.updateSuppression(folder, {
      action: "suppress", fingerprint, path: finding.path, line: finding.line,
      ruleId: finding.ruleId, reason: reason.trim(),
    }, finding.path);
  }

  async manageSuppressions(): Promise<void> {
    const folder = this.targetFolder();
    if (!folder || !this.canChangeSuppression()) return;
    try {
      const engine = await this.historyClient(folder);
      const { suppressions } = await engine.request<ScanHistory>("history.project", {});
      if (!suppressions?.length) {
        void vscode.window.showInformationMessage("CODE SENTINEL: No saved suppressions for this workspace folder.");
        return;
      }
      const selected = await vscode.window.showQuickPick(suppressions.map((item) => ({
        label: item.ruleId + " · " + item.path + ":" + item.line, detail: item.reason, item,
      })), { title: "Restore a suppressed Code Sentinel finding" });
      if (selected) await this.updateSuppression(folder,
        { action: "restore", fingerprint: selected.item.fingerprint }, selected.item.path);
    } catch (error) {
      this.reportError(error);
    }
  }

  private canChangeSuppression(): boolean {
    if (this.storageDirectory && vscode.workspace.isTrusted && !this.scanRunning &&
        !this.fixBusy && !this.suppressionBusy && !this.disposed) return true;
    void vscode.window.showInformationMessage("CODE SENTINEL: Suppression needs a trusted workspace and an idle scanner.");
    return false;
  }

  private historyClient(folder: vscode.WorkspaceFolder): Promise<EngineClient> {
    return this.ensureClient(folder.uri.fsPath);
  }

  private async updateSuppression(folder: vscode.WorkspaceFolder, change: SuppressionChange, relative: string): Promise<void> {
    if (!this.canChangeSuppression()) return;
    this.suppressionBusy = true;
    try {
      const engine = await this.historyClient(folder);
      const { suppressions } = await engine.request<ScanHistory>("history.project", { suppression: change });
      if (!suppressions) {
        void vscode.window.showWarningMessage("CODE SENTINEL: Install the matching Python engine to use suppression.");
        return;
      }
      this.suppressions.set(folder.uri.fsPath, new Map(suppressions.map((entry) => [entry.fingerprint, entry])));
      const uri = vscode.Uri.joinPath(folder.uri, ...relative.split("/"));
      const entries = this.findingsByUri.get(uri.toString())?.map((finding) => toFindingView(finding)) ?? [];
      if (entries.length) await this.applyProjectDiagnostics(folder, entries, uri);
      this.notify(true);
    } catch (error) {
      this.reportError(error);
    } finally {
      this.suppressionBusy = false;
    }
  }

  /** Replace the scan result for one path after a fix or a verification scan. */
  private refreshScanFindings(folder: vscode.WorkspaceFolder, relative: string, findings: readonly FindingView[],
      coverage: readonly ScannerOutcome[]): void {
    if (this.scan.finishedAt === null || this.scanRootId !== folder.uri.toString()) {
      return;
    }
    // A single-file scan may not rediscover flows that need a different entry
    // module. Retain those observations and update any flow seen again.
    const observed = new Map(findings.map((finding) => [finding.id, finding]));
    const complete = new Set(coverage.filter(({ status }) => status === "complete").map(({ name }) => name));
    const missingCoverage = (finding: FindingView) => finding.path === relative && !complete.has(findingScanner(finding.ruleId));
    const retained = this.scan.findings.filter((finding) => !observed.has(finding.id) &&
      (finding.path !== relative || finding.trace?.some((step) => step.path !== relative) || missingCoverage(finding)));
    if (retained.some(missingCoverage)) this.stalePaths.add(relative);
    const updated = new Map([...retained.map((finding) => [finding.id, finding] as const), ...observed]);
    this.scan.findings = [...updated.values()].sort(compareFindings);
    if (!retained.some((finding) => finding.path === relative || finding.trace?.some((step) => step.path === relative)) &&
        !vscode.workspace.textDocuments.some((document) =>
          document.isDirty && this.relativePathIn(folder, document.uri) === relative)) this.stalePaths.delete(relative);
    this.scan.findingsRefreshed = true;
    this.scan.history = undefined;
    this.ai.clear();
    this.invalidateAssistantScan();
    this.notify();
  }

  private isStale(finding: FindingView): boolean {
    return this.stalePaths.has(finding.path) || (finding.trace?.some(({ path }) => this.stalePaths.has(path)) ?? false);
  }

  private markScanPathChanged(uri: vscode.Uri): void {
    if (this.aiProposal?.document.uri.toString() === uri.toString()) {
      const proposal = this.aiProposal;
      this.aiProposal = undefined;
      if (this.aiFixState?.view.phase !== "applying") this.publishAiFix(proposal.folder.uri.toString(), {
        id: proposal.finding.id, phase: "manual", manualCode: proposal.suggestion,
        message: "File changed. This original suggestion is for reference only. Rescan before applying.",
      });
    }
    if (this.assistantSourceUri === uri.toString()) this.newAssistant(true);
    const relative = this.relativePathIn(this.folderById(this.scanRootId), uri);
    if (!relative || this.stalePaths.has(relative) || !isScannablePath(relative) || isExcludedProjectPath(relative) ||
        (this.scan.phase !== "running" && this.scan.finishedAt === null)) return;
    this.stalePaths.add(relative);
    this.ai.clear();
    this.invalidateAssistantScan();
    this.notify();
  }

  private reportProjectFailure(message: string): void {
    void vscode.window
      .showErrorMessage("CODE SENTINEL: project scan failed. " + message, "Show Output")
      .then((choice) => {
        if (choice === "Show Output") {
          this.channel.show(true);
        }
      });
  }

  private folderInfos(): WorkspaceFolderInfo[] {
    return (vscode.workspace.workspaceFolders ?? []).map((folder) => ({
      id: folder.uri.toString(),
      name: folder.name,
    }));
  }

  private folderById(id: string | undefined): vscode.WorkspaceFolder | undefined {
    if (id === undefined) {
      return undefined;
    }
    return (vscode.workspace.workspaceFolders ?? []).find(
      (folder) => folder.uri.toString() === id
    );
  }

  private targetFolder(): vscode.WorkspaceFolder | undefined {
    const scanning = this.scan.phase === "running" && this.folderById(this.scanRootId);
    if (scanning) return scanning;
    const selected = this.folderById(this.selectedFolderId);
    if (selected !== undefined) {
      return selected;
    }
    const editor = vscode.window.activeTextEditor;
    if (editor !== undefined) {
      const folder = vscode.workspace.getWorkspaceFolder(editor.document.uri);
      if (folder !== undefined) {
        return folder;
      }
    }
    return (vscode.workspace.workspaceFolders ?? [])[0];
  }

  private configuredPython(): string {
    const value = vscode.workspace.getConfiguration("codeSentinel").inspect<string>("pythonPath")?.globalValue;
    return typeof value === "string" ? value.trim() : "";
  }

  private effectivePython(): string {
    const configured = this.configuredPython();
    return configured && this.automaticForSetting === this.engineSettingKey(configured) ? "" : configured;
  }

  private async ensureClient(workspace: string): Promise<EngineClient> {
    if (!vscode.workspace.isTrusted || this.disposed) {
      throw new EngineStartupError("Trust this workspace before using the local engine.");
    }
    if (this.engineInstall) throw new EngineStartupError("Engine setup is in progress. Wait for setup to finish before scanning.");
    const setting = this.effectivePython();
    if (this.engineFailure?.setting === setting) throw new EngineStartupError(this.engineFailure.message);
    if (this.engineStart) {
      await this.engineStart;
      return this.ensureClient(workspace);
    }
    if (this.client?.isRunning && this.client.workspace === workspace && this.verifiedEngine?.setting === setting) {
      return this.client;
    }

    const operation = this.startEngine(workspace, setting);
    this.engineStart = operation;
    try {
      return await operation;
    } finally {
      if (this.engineStart === operation) this.engineStart = undefined;
    }
  }

  private async startEngine(workspace: string, setting: string): Promise<EngineClient> {
    this.engineSetup = { phase: "checking", message: "Verifying the local analysis engine…" };
    this.notify(true);
    await this.stopClient();
    const stillCurrent = () => !this.disposed && vscode.workspace.isTrusted && this.effectivePython() === setting &&
      !(this.scanRunning && this.scanCancelled);
    const choices = engineInterpreters(setting, this.scannerRoots());
    if (setting && !choices.some(({ source }) => source === "setting")) {
      this.channel.appendLine("[interpreter] " + setting + " (setting) skipped. Cannot launch sentinel_engine --workspace from this missing or unsafe path. Use Automatic Discovery.");
    }
    const preferred = this.verifiedEngine?.setting === setting
      ? choices.find(({ pythonPath }) => pythonPath === this.verifiedEngine?.choice.pythonPath) : undefined;
    if (preferred) choices.splice(0, choices.length, preferred, ...choices.filter((choice) => choice !== preferred));
    let message = setting ? "The configured interpreter is unavailable. Select Install Engine or Use Automatic Discovery." :
      "No compatible engine was found. Select Install Engine to set up the managed companion.";
    const historyDb = this.storageDirectory === undefined ? undefined : path.join(this.storageDirectory, "findings.sqlite3");
    for (const choice of choices) {
      if (!stillCurrent()) break;
      let client: EngineClient | undefined;
      try {
        this.channel.appendLine("[interpreter] " + choice.pythonPath + " (" + choice.source + ")");
        client = new EngineClient(choice.pythonPath, workspace, (line) => this.channel.appendLine(line), historyDb, this.scannerRoots());
        this.client = client;
        const info = await client.request<InitializeInfo>("initialize", {});
        if (!stillCurrent() || this.client !== client) throw new Error("Engine startup interrupted.");
        this.verifiedEngine = { setting, choice, info };
        if (historyDb) {
          try {
            const history = await client.request<ScanHistory>("history.project", {});
            const { suppressions } = history;
            this.savedHistory.set(workspace, history);
            if (suppressions) this.suppressions.set(workspace, new Map(suppressions.map((entry) => [entry.fingerprint, entry])));
          } catch {
            this.channel.appendLine("[history] Could not load saved suppression decisions.");
          }
        }
        if (!stillCurrent() || this.client !== client) throw new Error("Engine startup interrupted.");
        const capability = engineCapabilityStatus(info);
        const fallback = setting && choice.source !== "setting" ?
          " The configured interpreter was missing, inside the workspace or incompatible. Select Use Automatic Discovery to remember this choice without changing your setting. Using " + (choice.source === "installed" ? "the managed engine." : "an engine found on PATH.") : "";
        this.engineSetup = { phase: "ready", ...capability, fallback: !!fallback, message: capability.message + fallback };
        this.notify(true);
        return client;
      } catch (error) {
        if (this.client === client) this.client = undefined;
        await client?.stop();
        if (choice === choices[0]) message = engineSetupMessage(error);
        if (stillCurrent()) this.channel.appendLine("[engine setup] " +
          (error instanceof EngineStartupError ? error.message : firstLine(error)));
      }
    }
    if (stillCurrent()) {
      this.clearEngineReadiness();
      this.engineFailure = { setting, message };
      this.engineSetup = { phase: "unavailable", message };
    } else {
      this.engineSetup = this.verifiedEngine?.setting === setting
        ? { phase: "ready", message: "Verified Python and the Code Sentinel engine." }
        : { phase: "unchecked", message: "The engine check was interrupted. Recheck to continue." };
    }
    this.notify(true);
    throw new EngineStartupError(message);
  }

  private reportError(error: unknown): void {
    if (error instanceof EngineStartupError) {
      this.channel.appendLine(error.message);
      const summary = error.message.split("\n")[0];
      void vscode.window
        .showErrorMessage(
          "CODE SENTINEL: the analysis engine could not be started. " +
            summary +
            " See the CODE SENTINEL output channel.",
          ...(this.canInstallEngine() && !this.engineInstall ? ["Set Up Engine", "Show Output"] : ["Show Output"])
        )
        .then((choice) => {
          if (choice === "Show Output") {
            this.channel.show(true);
          }
          if (choice === "Set Up Engine") void this.setupEngine();
        });
      return;
    }

    if (error instanceof EngineError) {
      if (error.code === -32015) {
        void vscode.window.showInformationMessage(
          "CODE SENTINEL: a scan is already running."
        );
        return;
      }
      if (error.code === -32014) {
        void vscode.window.showErrorMessage(
          "CODE SENTINEL: the scanner is unavailable. Check the interpreter setting " +
            "and that the engine's dependencies are installed."
        );
        return;
      }
      void vscode.window.showErrorMessage(
        "CODE SENTINEL: engine error " + error.code + ": " + error.message
      );
      return;
    }

    const message = error instanceof Error ? error.message : String(error);
    this.channel.appendLine(message);
    void vscode.window.showErrorMessage("CODE SENTINEL: " + message);
  }

  private notify(immediate = false): void {
    if (this.disposed) {
      return;
    }
    this.revision += 1;
    if (immediate) {
      if (this.notifyTimer !== undefined) {
        clearTimeout(this.notifyTimer);
        this.notifyTimer = undefined;
      }
      this.post();
      return;
    }
    if (this.notifyTimer !== undefined) {
      return;
    }
    this.notifyTimer = setTimeout(() => {
      this.notifyTimer = undefined;
      this.post();
    }, PROGRESS_NOTIFY_MS);
  }

  private post(): void {
    const state = this.state();
    for (const listener of this.listeners) {
      try {
        listener(state);
      } catch (error) {
        this.channel.appendLine("[webview] state listener failed: " + firstLine(error));
      }
    }
  }
}
