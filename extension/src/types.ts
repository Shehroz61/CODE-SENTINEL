/**
 * Shared types.
 *
 * `Finding` mirrors `engine/src/sentinel_engine/findings.py` field for field
 * (REC-04) and is documented in `docs/02-architecture.md` section 6.  Every key
 * is always present; unknown values are `null`, never omitted.
 *
 * `FINDING_FIELDS` in `findings.ts` is the runtime half of the same contract.
 */

export type Severity = "low" | "medium" | "high" | "undefined";

export type AiMode = "off" | "auto" | "local" | "cloud";
export const AI_MODES = ["off", "auto", "local", "cloud"] as const;
export const PROJECT_AI_SUBJECT = "project";
export const CONVERSATION_AI_SUBJECT = "conversation";
export const MAX_QUESTION_LENGTH = 800;
export const AI_FINDING_TASKS = ["explain", "cause", "impact", "trace", "remediation", "proposal"] as const;
export type AiFindingTask = typeof AI_FINDING_TASKS[number];
export type AiTask = AiFindingTask | "summary" | "conversation" | "second-opinion";
export type AiSectionKind = "explanation" | "cause" | "impact" | "trace" | "remediation" | "summary" | "answer" |
  "possible-risk" | "finding-assessment" | "safer-alternative";

export interface AssistantTurn {
  question: string;
  answer: AiAnswer | null;
}

export interface AssistantState {
  context: "general" | "project" | "finding" | "selection" | "review";
  label: string;
  shape?: string;
  turns: AssistantTurn[];
  status: string;
}

export interface AiSection {
  kind: AiSectionKind;
  text: string;
  references: string[];
}

export interface AiAnswer {
  subject: string;
  source: "deterministic" | "local" | "cloud";
  model: string | null;
  task: AiTask;
  message: string;
  sections: AiSection[];
  evidence: Array<{ id: string; label: string }>;
  proposal: boolean;
  latencyMs?: number;
  attempts?: number;
}

export const OLLAMA_ACTIONS = ["install", "executable", "store", "start", "stop", "recheck", "download", "test", "remove"] as const;
export type OllamaAction = typeof OLLAMA_ACTIONS[number];
export interface OllamaState {
  phase: "idle" | "missing" | "stopped" | "starting" | "running" | "conflict" | "unreachable" | "failed";
  detail: string;
  owned: boolean;
  installed: boolean;
  autoStart: boolean;
  manage: boolean;
  version: string | null;
}

export interface AiState {
  mode: AiMode;
  status: string;
  busy: boolean;
  pending: string | null;
  result: AiAnswer | null;
  projectResult: AiAnswer | null;
  assistant: AssistantState;
  localProvider: "ollama" | "openai";
  endpoint: string | null;
  models: ReadonlyArray<{ name: string; bytes: number | null }>;
  ollama: OllamaState;
  configuredModel: string | null;
  selectedModel: string | null;
  sourceContext: boolean;
  fixCodeContext: boolean;
}

export interface Finding {
  /** workspace-relative, `/` separators */
  path: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  confidence: Severity;
  /** CWE number, or null when the scanner did not report one */
  cwe: number | null;
  message: string;
  /** 1-based line, always >= 1 */
  line: number;
  /** 0-based column, or null when the scanner gave no usable column */
  col: number | null;
  /** ascending, de-duplicated; may be empty */
  lineRange: number[];
}

export interface ScannerDescription {
  name: string;
  /**
   * The discovered distribution version, or `null` when the scanner is not
   * installed -- the engine reports `null` on the wire (`BanditAdapter.version`
   * returns `Optional[str]`), so the type must admit it rather than claim a
   * string that may never arrive.
   */
  version: string | null;
}

export interface ScanResult {
  path: string;
  scanner: ScannerDescription;
  scanners?: ScannerOutcome[];
  /** reported, never part of a determinism comparison */
  durationMs: number;
  findings: Finding[];
  evidence?: SemanticEvidence[];
  dependencyInventory?: unknown;
  syntaxValid?: boolean;
  syntaxErrorLine?: number | null;
}

export interface DependencyManifestInventory {
  path: string;
  sha256: string | null;
  omitted: number;
  advisoryCoverage: ScannerStatus;
  declarations: Array<{ name: string; version: string | null; line: number | null; optional: boolean; conditional: boolean }>;
  audited: Array<{ name: string; version: string; complete: boolean; ids: string[] }>;
}

export interface DependencyInventorySummary {
  manifests: number;
  unread: number;
  omitted: number;
  pinned: number;
  unresolved: number;
  checked: number;
  advisories: number;
  advisoryCoverage?: Partial<Record<ScannerStatus, number>>;
  limited: boolean;
  preview: Array<{ name: string; version: string | null; checked: boolean; advisories: number }>;
}

export interface TraceStep {
  path: string;
  line: number;
  kind: "source" | "assignment" | "argument" | "return" | "call result" | "sink";
}

export interface SemanticEvidence {
  path: string;
  ruleId: string;
  line: number;
  col: number | null;
  trace: TraceStep[];
}

export interface CorrelatedObservation {
  scanner: string;
  ruleId: string;
  path: string;
  line: number;
  col: number | null;
  severity?: Severity;
  confidence?: Severity;
}

export interface ScanComparison {
  baselineId: number | null;
  findingCount: number;
  new: number;
  recurring: number;
  potentiallyResolved: number | null;
  unobserved?: number | null;
  possiblyMoved?: number | null;
  advisoriesNotObserved?: number | null;
  advisoriesWithChangedDeclarations?: number | null;
  suppressed?: number;
  suppressedNotObserved?: number | null;
}

export interface FindingSuppression {
  fingerprint: string;
  path: string;
  line: number;
  ruleId: string;
  reason: string;
  createdAt: string;
}

export interface ScanHistory {
  suppressions?: FindingSuppression[];
  comparison: (ScanComparison & {
    newFingerprints: string[];
    recurringFingerprints: string[];
    potentiallyResolvedFindings: Array<{ fingerprint: string; path: string; line: number; ruleId: string }> | null;
  }) | null;
  recent: Array<ScanComparison & { id: number; phase: ScanPhase; finishedAt: string }>;
}

export const SETUP_COMPONENTS = ["engine", "bandit", "pip-audit", "opengrep", "gitleaks"] as const;
export type SetupComponentName = typeof SETUP_COMPONENTS[number];
export type NativeToolName = "opengrep" | "gitleaks";
export interface SetupComponent {
  name: SetupComponentName;
  state: "unchecked" | "ready" | "missing" | "failed" | "unavailable";
  version: string | null;
  source?: "explicit" | "managed" | "system" | null;
  detail?: string | null;
}

export interface ScannerAvailability extends ScannerDescription {
  available: boolean;
}

export type ScannerStatus = "complete" | "partial" | "failed" | "unavailable" | "disabled" | "not-applicable";

export interface ScannerOutcome extends ScannerAvailability {
  status: ScannerStatus;
  detail: string | null;
  durationMs?: number;
}

export interface ScannerCoverage extends ScannerAvailability {
  locations?: Partial<Record<ScannerStatus, string[]>>;
  counts: Partial<Record<ScannerStatus, number>>;
  details: string[];
  durationMs?: number;
}

export interface RpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface RpcResponse {
  jsonrpc: string;
  id: number | null;
  result?: unknown;
  error?: RpcError;
}

// -- M7 workspace view types ------------------------------------------------
//
// These types cross the extension/webview boundary.  They are declared here so
// both sides compile against one definition; the webview never imports anything
// that can reach Node or `vscode`.

export interface FindingFixInfo {
  /** `available` only for a verified deterministic fix (M8). */
  status: "available" | "unavailable";
  label: string;
  reason: string;
}

export interface FindingView extends Finding {
  /**
   * Stable identity derived from the engine's own fields.  Two identical
   * findings share an id; any different finding has a different id.
   */
  id: string;
  trace?: TraceStep[];
  related?: CorrelatedObservation[];
  aiReview?: AiEvidenceReview;
  suppression?: FindingSuppression;
  /**
   * Remediation availability computed from the current document text (M8).
   * Absent when the source could not be read; the view then says no verified
   * fix is available.  It never changes the finding itself.
   */
  fix?: FindingFixInfo;
}

export interface AiEvidenceReview {
  line: number;
  assessment: "unsafe-operation" | "untrusted-input" | "safeguard" | "insufficient-context";
}

export type ScanPhase =
  | "idle"
  | "running"
  | "completed"
  | "cancelled"
  | "partial"
  | "failed";

export interface ScanCounts {
  /** Python files discovered, capped by the documented project file limit. */
  discovered: number;
  /** Files attempted so far (scanned + skipped + failed). */
  processed: number;
  /** Files for which the engine returned a result. */
  scanned: number;
  skipped: number;
  failed: number;
}

export interface ScanNote {
  path: string;
  reason: string;
}

export interface ScanFailure {
  path: string;
  code: number | null;
  reason: string;
}

export const SCAN_MODES = ["standard", "ai", "hybrid"] as const;
export type ScanMode = typeof SCAN_MODES[number];
export const SCAN_SCOPES = ["project", "active", "selected"] as const;
export type ScanScope = typeof SCAN_SCOPES[number];

export interface AiScanCoverage {
  requests: number;
  responses: number;
  partial: number;
  skipped: number;
  rejected: number;
}

export interface ProjectScanState {
  phase: ScanPhase;
  /** Workspace folder the results belong to, by display name. */
  rootName: string | null;
  counts: ScanCounts;
  findings: FindingView[];
  scanner: ScannerDescription | null;
  scanners: ScannerCoverage[];
  /** ISO timestamps; null before a scan has run. */
  startedAt: string | null;
  finishedAt: string | null;
  durationMs: number | null;
  /** A user-facing explanation for a terminal state, or null. */
  message: string | null;
  skipped: ScanNote[];
  failures: ScanFailure[];
  coverageOmissions?: ScanNote[];
  /** Findings the schema guard rejected and skipped. Never rendered. */
  invalidFindings: number;
  /** True when the discovery cap stopped the scan from covering every file. */
  fileLimitReached: boolean;
  history?: ScanHistory;
  findingsRefreshed?: boolean;
  mode?: ScanMode;
  aiScan?: { phase: "running" | "completed" | "partial" | "unavailable" | "cancelled";
    total: number; processed: number; complete: number; empty: number; findings: number; detail: string;
    coverage: AiScanCoverage; review?: { requested: number; reviewed: number; failed: number } };
}

export interface WorkspaceFolderInfo {
  /** Opaque id used by the view selector; validated again by the extension. */
  id: string;
  name: string;
}

export interface WorkspaceInfo {
  folders: WorkspaceFolderInfo[];
  selectedId: string | null;
  trusted: boolean;
}

export type HealthLevel = "ok" | "warning" | "error" | "unknown";

export type HealthAction =
  | "runDiagnostics"
  | "openSettings"
  | "showOutput";

export interface HealthItem {
  id: "workspace" | "trust" | "interpreter" | "configuration" | "engine" | "scanner";
  label: string;
  level: HealthLevel;
  detail: string;
  action: HealthAction | null;
}

export interface HealthReport {
  level: HealthLevel;
  /** ISO timestamp of the last completed check, or null. */
  checkedAt: string | null;
  items: HealthItem[];
}

export interface WorkspaceState {
  /** Monotonic; the view uses it to ignore an out-of-order update. */
  revision: number;
  workspace: WorkspaceInfo;
  engineSetup: { phase: "unchecked" | "checking" | "ready" | "unavailable"; message: string;
    upgrade?: boolean; fallback?: boolean; canInstall?: boolean; customConfigured?: boolean; installing?: boolean;
    components?: SetupComponent[]; semantic?: ScannerAvailability };
  activeFile: string | null;
  fileScan: { phase: "running" | "completed" | "partial" | "cancelled" | "failed"; detail: string } | null;
  stalePaths: string[];
  scan: ProjectScanState;
  health: HealthReport;
  healthChecking: boolean;
  fixSimulation?: FixSimulationState;
  aiFix?: AiFixState;
  fixBusy?: boolean;
  latestFix?: { path: string; ruleId: string; operation: "apply" | "undo"; verification: string; canUndo: boolean };
  changeImpactAvailable?: boolean;
  changeImpact?: ChangeImpactState;
  dependencyInventory?: DependencyInventorySummary;
  policyThreshold?: Exclude<Severity, "undefined">;
  ai: AiState;
}

export interface ChangeImpactResult {
  path: string;
  filesInspected: number;
  filesSkipped: number;
  limited: boolean;
  relationships: Array<{
    path: string;
    imports: string;
    line: number;
    hops: number;
    callers: Array<{ function: string; line: number }>;
  }>;
}

export type ChangeImpactState = { id: string } & (
  { phase: "running" | "cancelled" | "failed"; message: string } |
  { phase: "completed"; result: ChangeImpactResult }
);

export interface AiFixState {
  id: string;
  phase: "generating" | "manual" | "candidate" | "simulating" | "applying" | "applied" | "apply-failed" | "write-unconfirmed";
  message: string;
  token?: string;
  rationale?: string;
  assumptions?: string[];
  limitations?: string[];
  followUp?: string[];
  reviewed?: boolean;
  verified?: boolean;
  unverified?: boolean;
  manualCode?: string;
  coverage?: string[];
}

export interface FixSimulationComparison {
  before: { findings: number; target: number; version: string };
  after: { findings: number; target: number; version: string };
  added: FixSimulationChanges;
  removed: FixSimulationChanges;
  checks: Array<{ name: string; before: ScannerStatus; after: ScannerStatus; comparable: boolean;
    beforeFindings: number; afterFindings: number }>;
}

interface FixSimulationChanges {
  groups: number;
  locations: Array<{ ruleId: string; line: number; count: number }>;
}

export type FixSimulationState = { id: string } & (
  { phase: "running" | "cancelled" | "failed"; message: string } |
  { phase: "completed"; comparison: FixSimulationComparison }
);

export type WorkspaceSnapshot = Omit<WorkspaceState, "scan"> & {
  scan: Omit<ProjectScanState, "findings" | "skipped" | "failures"> & { findings?: FindingView[] };
};

export type WebviewMessage =
  | { type: "ready" }
  | { type: "scanProject" }
  | { type: "runSecurityScan"; mode: ScanMode; scope: ScanScope }
  | { type: "scanActiveFile" }
  | { type: "exportReport" }
  | { type: "exportSbom" }
  | { type: "showHistory" }
  | { type: "manageSuppressions" }
  | { type: "toggleSuppression"; id: string }
  | { type: "cancelScan" }
  | { type: "runDiagnostics" }
  | { type: "chooseEngine" }
  | { type: "setupEngine" }
  | { type: "repairComponent"; name: SetupComponentName }
  | { type: "useAutomaticEngine" }
  | { type: "openSettings" }
  | { type: "showOutput" }
  | { type: "testAi" }
  | { type: "ollamaAction"; action: OllamaAction }
  | { type: "setOllamaAutoStart"; enabled: boolean }
  | { type: "refreshAiModels" }
  | { type: "chooseAiModel" }
  | { type: "selectAiModel"; model: string }
  | { type: "setAiMode"; mode: AiMode }
  | { type: "setAiProvider"; provider: "ollama" | "openai" }
  | { type: "setAiSourceContext" | "setFixCodeContext"; enabled: boolean }
  | { type: "editAiEndpoint" }
  | { type: "manageAiKey" }
  | { type: "askAi"; id: string; task: AiFindingTask }
  | { type: "assistantAsk"; question: string }
  | { type: "assistantContext"; context: "general" | "project" }
  | { type: "assistantFinding"; id: string }
  | { type: "assistantSelection" }
  | { type: "assistantSecondOpinion" }
  | { type: "assistantNew" }
  | { type: "assistantClear" }
  | { type: "assistantRetry" }
  | { type: "summarizeAi" }
  | { type: "cancelAi" }
  | { type: "openFinding"; id: string }
  | { type: "openTraceStep"; id: string; index: number }
  | { type: "openRelatedObservation"; id: string; index: number }
  | { type: "previewFix"; id: string }
  | { type: "simulateFix"; id: string }
  | { type: "cancelFixSimulation" }
  | { type: "generateAiFix"; id: string }
  | { type: "openAiFix" | "reviewAiFix" | "copyAiFix" | "editAiFix" | "simulateAiFix" | "applyAiFix" | "discardAiFix"; token: string }
  | { type: "inspectChangeImpact"; id: string }
  | { type: "cancelChangeImpact" }
  | { type: "openImpactLocation"; id: string; index: number; caller?: number }
  | { type: "undoLastFix" }
  | { type: "selectWorkspace"; id: string };
