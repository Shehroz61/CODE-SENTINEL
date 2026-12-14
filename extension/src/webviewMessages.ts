/**
 * Webview -> extension message validation (M7).
 *
 * Every message crossing the boundary is untrusted input: the webview runs in a
 * separate context and its DOM can be influenced by repository-derived text.
 * Only the exact, known message shapes are accepted; anything else is ignored.
 * The extension additionally resolves any id against its own current state, so
 * an id is never trusted on its own.
 */

import { AI_FINDING_TASKS, AI_MODES, MAX_QUESTION_LENGTH, OLLAMA_ACTIONS, SETUP_COMPONENTS, type AiFindingTask, type OllamaAction, type AiMode, type SetupComponentName, type WebviewMessage } from "./types";
import { validModel } from "./aiProvider";
import { IMPACT_CALLER_LIMIT, IMPACT_EDGE_LIMIT } from "./impactModel";
import { SCAN_MODES, SCAN_SCOPES, type ScanMode, type ScanScope } from "./types";

const MAX_ID_LENGTH = 4096;

function isPlainObject(value: unknown): value is { [key: string]: unknown } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_ID_LENGTH
  );
}

export function parseWebviewMessage(value: unknown): WebviewMessage | null {
  if (!isPlainObject(value)) {
    return null;
  }
  const type = value["type"];
  if (typeof type !== "string") {
    return null;
  }

  switch (type) {
    case "runSecurityScan":
      return Object.keys(value).length === 3 && SCAN_MODES.includes(value.mode as ScanMode) &&
        SCAN_SCOPES.includes(value.scope as ScanScope)
        ? { type, mode: value.mode as ScanMode, scope: value.scope as ScanScope } : null;
    case "ready":
    case "scanProject":
    case "cancelScan":
    case "runDiagnostics":
    case "openSettings":
    case "showOutput":
    case "undoLastFix":
      return { type };
    case "scanActiveFile":
    case "chooseEngine":
    case "setupEngine":
    case "useAutomaticEngine":
    case "assistantSelection":
    case "assistantSecondOpinion":
    case "assistantNew":
    case "assistantClear":
    case "assistantRetry":
    case "testAi":
    case "refreshAiModels":
    case "editAiEndpoint":
    case "manageAiKey":
    case "exportReport":
    case "exportSbom":
    case "showHistory":
    case "manageSuppressions":
    case "chooseAiModel":
    case "summarizeAi":
    case "cancelAi":
    case "cancelFixSimulation":
    case "cancelChangeImpact":
      return Object.keys(value).length === 1 ? { type } : null;
    case "repairComponent":
      return Object.keys(value).length === 2 && SETUP_COMPONENTS.includes(value.name as SetupComponentName)
        ? { type, name: value.name as SetupComponentName } : null;
    case "assistantAsk":
      return Object.keys(value).length === 2 && typeof value.question === "string" &&
        value.question.length <= MAX_QUESTION_LENGTH && value.question.trim() &&
        !/[\u0000-\u0008\u000b-\u001f\u007f]/.test(value.question)
        ? { type, question: value.question.trim() } : null;
    case "assistantContext":
      return Object.keys(value).length === 2 && (value.context === "general" || value.context === "project")
        ? { type, context: value.context } : null;
    case "assistantFinding":
      return Object.keys(value).length === 2 && isId(value.id) ? { type, id: value.id } : null;
    case "setAiMode":
      return Object.keys(value).length === 2 && AI_MODES.includes(value.mode as AiMode)
        ? { type, mode: value.mode as AiMode } : null;
    case "setAiProvider":
      return Object.keys(value).length === 2 && (value.provider === "ollama" || value.provider === "openai")
        ? { type, provider: value.provider } : null;
    case "ollamaAction":
      return Object.keys(value).length === 2 && OLLAMA_ACTIONS.includes(value.action as OllamaAction)
        ? { type, action: value.action as OllamaAction } : null;
    case "setOllamaAutoStart":
    case "setFixCodeContext":
    case "setAiSourceContext":
      return Object.keys(value).length === 2 && typeof value.enabled === "boolean"
        ? { type, enabled: value.enabled } : null;
    case "selectAiModel":
      return Object.keys(value).length === 2 && validModel(value.model)
        ? { type, model: value.model } : null;
    case "openTraceStep":
    case "openRelatedObservation":
      return Object.keys(value).length === 3 && isId(value.id) && typeof value.index === "number" &&
        Number.isInteger(value.index) && value.index >= 0 && value.index < 20
        ? { type, id: value.id, index: value.index } : null;
    case "generateAiFix":
    case "toggleSuppression":
    case "simulateFix":
    case "inspectChangeImpact":
      return Object.keys(value).length === 2 && isId(value.id) ? { type, id: value.id } : null;
    case "openAiFix":
    case "reviewAiFix":
    case "copyAiFix":
    case "editAiFix":
    case "simulateAiFix":
    case "applyAiFix":
    case "discardAiFix":
      return Object.keys(value).length === 2 && typeof value.token === "string" && /^[a-f0-9]{64}$/.test(value.token)
        ? { type, token: value.token } : null;
    case "openImpactLocation": {
      const { id, index, caller } = value;
      const keys = Object.keys(value).length;
      if (!isId(id) || typeof index !== "number" || !Number.isInteger(index) || index < 0 || index >= IMPACT_EDGE_LIMIT) return null;
      if (keys === 3 && caller === undefined) return { type, id, index };
      return keys === 4 && typeof caller === "number" && Number.isInteger(caller) && caller >= 0 && caller < IMPACT_CALLER_LIMIT
        ? { type, id, index, caller } : null;
    }
    case "askAi":
      return Object.keys(value).length === 3 && isId(value.id) && typeof value.task === "string" &&
        AI_FINDING_TASKS.includes(value.task as AiFindingTask)
        ? { type, id: value.id, task: value.task as AiFindingTask } : null;
    case "openFinding":
    case "previewFix":
    case "selectWorkspace":
      return isId(value.id) ? { type, id: value.id } : null;
    default:
      return null;
  }
}
