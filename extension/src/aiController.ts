/** VS Code settings, consent, model selection and a single cancellable request. */

import * as vscode from "vscode";
import { AiError, createProvider, OLLAMA_DEFAULT, resolveEndpoint, validModel, type AiEndpoint, type AiModel } from "./aiProvider";
import { conversationEvidence, deterministicAnswer, redactOutput, requestAssistance, type EvidencePackage } from "./aiEvidence";
import { sha256Text } from "./recovery";
import type { AiMode, AiState, AssistantState } from "./types";
import { CONVERSATION_AI_SUBJECT, MAX_QUESTION_LENGTH, PROJECT_AI_SUBJECT } from "./types";

interface AiSettings {
  mode: AiMode;
  localProtocol: "ollama" | "openai";
  localBase: string;
  cloudBase: string;
  model: string;
  timeoutMs: number;
  sourceContext: boolean;
}

function setting<T>(configuration: vscode.WorkspaceConfiguration, name: string, fallback: T): T {
  const entry = configuration.inspect<T>("ai." + name);
  const value = entry?.globalValue ?? entry?.defaultValue;
  return typeof value === typeof fallback ? value as T : fallback;
}

function readSettings(): AiSettings {
  const configuration = vscode.workspace.getConfiguration("codeSentinel");
  const chosenMode = setting<string>(configuration, "mode", "off");
  const mode = chosenMode === "auto" || chosenMode === "local" || chosenMode === "cloud" ? chosenMode : "off";
  const localProtocol = setting<string>(configuration, "localProvider", "ollama") === "openai" ? "openai" : "ollama";
  const timeout = setting<number>(configuration, "timeoutSeconds", 45);
  return {
    mode, localProtocol,
    localBase: setting(configuration, "localEndpoint", OLLAMA_DEFAULT),
    cloudBase: setting(configuration, "cloudEndpoint", ""),
    model: setting(configuration, mode === "cloud" ? "cloudModel" : "localModel", "").trim(),
    timeoutMs: 1_000 * (Number.isFinite(timeout) ? Math.max(5, Math.min(120, timeout)) : 45),
    sourceContext: setting<boolean>(configuration, "sourceContext", false),
  };
}

function endpointFor(settings: AiSettings): AiEndpoint | null {
  return resolveEndpoint(settings.mode, settings.localProtocol, settings.localBase, settings.cloudBase);
}

function credentialId(endpoint: AiEndpoint): string {
  return "codeSentinel.ai." + endpoint.mode + "." + sha256Text(endpoint.base);
}

function safeError(error: unknown): string {
  return error instanceof AiError ? error.message : "AI settings or the provider could not be accessed.";
}

function emptyAssistant(): AssistantState {
  return { context: "general", label: "General question", turns: [], status: "" };
}

export class AiController {
  private operation: AbortController | undefined;
  private view: AiState = {
    mode: "off", status: "Disabled. Built-in guidance is available.", busy: false, pending: null, result: null, projectResult: null,
    localProvider: "ollama", endpoint: null, models: [], configuredModel: null, selectedModel: null, sourceContext: false,
    assistant: emptyAssistant(),
  };

  constructor(private readonly secrets: vscode.SecretStorage, private readonly changed: () => void) {}

  state(): AiState {
    return this.view;
  }

  resetSettings(): void {
    this.operation?.abort();
    this.operation = undefined;
    const settings = readSettings();
    let endpoint: AiEndpoint | null = null;
    let status = "Disabled. Built-in guidance is available.";
    const configuredModel = validModel(settings.model) ? settings.model : null;
    try {
      endpoint = endpointFor(settings);
      if (endpoint) status = !vscode.workspace.isTrusted ? "AI requires a trusted workspace." :
        endpoint.mode === "cloud" ? "Test the connection or refresh models. Cloud requests require approval." :
        "Checking the local provider…";
    } catch (error) {
      status = safeError(error);
    }
    const models = endpoint && vscode.workspace.isTrusted && settings.mode === this.view.mode &&
      settings.localProtocol === this.view.localProvider && endpoint.base === this.view.endpoint
      ? this.view.models : [];
    if (models.length) status = this.connectionStatus(settings, models);
    this.view = {
      mode: settings.mode, status, busy: false, pending: null, result: null, projectResult: null,
      localProvider: settings.localProtocol, endpoint: endpoint?.base ?? null, models, configuredModel,
      selectedModel: this.selectedModel(settings, models), sourceContext: settings.sourceContext,
      assistant: emptyAssistant(),
    };
    this.changed();
    if (endpoint && !models.length && (settings.mode === "auto" || settings.mode === "local")) {
      void this.check(false, false);
    }
  }

  clear(): void {
    if (this.view.pending !== null && this.view.pending !== CONVERSATION_AI_SUBJECT) this.cancel();
    if (this.view.result !== null || this.view.projectResult !== null) this.publish({ result: null, projectResult: null });
  }

  cancel(): void {
    if (!this.operation) return;
    this.operation.abort();
    this.operation = undefined;
    const assistant = this.view.assistant;
    this.publish({ busy: false, pending: null, status: "AI request cancelled.",
      assistant: this.view.pending === CONVERSATION_AI_SUBJECT
        ? { ...assistant, status: "Request cancelled. Retry or ask another question." } : assistant });
  }

  setAssistantContext(context: AssistantState["context"], label: string, shape?: string): void {
    if (this.view.pending === CONVERSATION_AI_SUBJECT) this.cancel();
    this.publish({ assistant: { context, label, shape, turns: [], status: "" } });
  }

  newConversation(resetContext = false): void {
    const { context, label, shape } = resetContext ? emptyAssistant() : this.view.assistant;
    this.setAssistantContext(context, label, shape);
  }

  async askConversation(question: string | null, prepare: () => EvidencePackage | undefined): Promise<void> {
    if (this.operation) return;
    const assistant = this.view.assistant;
    const prompt = redactOutput((question ?? assistant.turns.at(-1)?.question ?? "").trim());
    if (!prompt || prompt.length > MAX_QUESTION_LENGTH) return;
    const recent = (question === null ? assistant.turns.slice(0, -1) : assistant.turns).slice(-7);
    const context = prepare();
    if ((assistant.context === "finding" || assistant.context === "project") && !context) {
      this.publish({ assistant: { ...assistant, status: "That scan evidence changed. Re-scan or choose a different context." } });
      return;
    }
    const settings = readSettings();
    const trusted = vscode.workspace.isTrusted;
    const review = assistant.context === "review";
    if (review && (!trusted || !assistant.shape)) return;
    const pkg = conversationEvidence(prompt, recent, context, trusted ? assistant.shape : undefined, review);
    const turns = [...recent, { question: prompt, answer: null }];
    let endpoint: AiEndpoint | null = null;
    let fallback = trusted ? "AI is disabled. Showing built-in guidance." :
      "Use a trusted workspace to connect AI. Showing built-in guidance.";
    try {
      endpoint = trusted ? endpointFor(settings) : null;
    } catch (error) {
      fallback = safeError(error) + " Showing built-in guidance.";
    }
    if (!endpoint) {
      const answer = deterministicAnswer(pkg, CONVERSATION_AI_SUBJECT, fallback);
      this.publish({ assistant: { ...assistant, turns: [...recent, { question: prompt, answer }], status: fallback } });
      return;
    }
    this.publish({ assistant: { ...assistant, turns, status: "Preparing a response…" } });
    const operation = this.begin(CONVERSATION_AI_SUBJECT, "Preparing AI assistance…");
    const answer = await requestAssistance(pkg, CONVERSATION_AI_SUBJECT, this.assistanceOptions(settings, endpoint, operation));
    if (this.operation !== operation) return;
    this.operation = undefined;
    this.publish({ busy: false, pending: null, status: answer.source === "deterministic" ? answer.message : "AI response received.",
      assistant: { ...assistant, turns: [...recent, { question: prompt, answer }],
        status: answer.source === "deterministic" ? answer.message : "Response received." } });
  }

  dispose(): void {
    this.operation?.abort();
    this.operation = undefined;
  }

  async ask(subject: string, prepare: (includeSource: boolean) => EvidencePackage): Promise<void> {
    if (this.operation) return;
    const settings = readSettings();
    const trusted = vscode.workspace.isTrusted;
    const pkg = prepare(trusted && settings.mode !== "off" && settings.sourceContext);
    const slot = subject === PROJECT_AI_SUBJECT ? "projectResult" : "result";
    let endpoint: AiEndpoint | null;
    try {
      endpoint = trusted ? endpointFor(settings) : null;
    } catch (error) {
      this.publish({ [slot]: deterministicAnswer(pkg, subject, safeError(error) + " Showing built-in guidance.") });
      return;
    }
    if (!endpoint) {
      this.publish({ [slot]: deterministicAnswer(pkg, subject, trusted
        ? "AI is off. Showing deterministic assistance."
        : "AI requests require a trusted workspace. Showing deterministic assistance.") });
      return;
    }
    const operation = this.begin(subject, "Preparing AI assistance…");
    const result = await requestAssistance(pkg, subject, this.assistanceOptions(settings, endpoint, operation));
    if (this.operation !== operation) return;
    this.operation = undefined;
    this.publish({ busy: false, pending: null, [slot]: result,
      status: result.source === "deterministic" ? result.message : "AI response received." });
  }

  private assistanceOptions(settings: AiSettings, endpoint: AiEndpoint, operation: AbortController):
      Parameters<typeof requestAssistance>[2] {
    return {
      endpoint, model: settings.model, timeoutMs: settings.timeoutMs, signal: operation.signal,
      credential: (target) => Promise.resolve(this.secrets.get(credentialId(target))),
      authorize: (purpose, origin) => this.authorize(purpose, origin),
    };
  }

  testConnection(): Promise<void> {
    return this.check(true, false);
  }

  chooseModel(): Promise<void> {
    return this.check(true, true);
  }

  refreshModels(): Promise<void> {
    return this.check(true, false, false);
  }

  async selectModel(model: string): Promise<void> {
    const settings = readSettings();
    if (this.operation || !vscode.workspace.isTrusted || !this.view.models.some(({ name }) => name === model) ||
        settings.mode !== this.view.mode || endpointFor(settings)?.base !== this.view.endpoint) return;
    await this.writeSetting(settings.mode === "cloud" ? "cloudModel" : "localModel", model);
  }

  setMode(mode: AiMode): Promise<void> {
    return this.writeSetting("mode", mode);
  }

  async setProvider(provider: AiSettings["localProtocol"]): Promise<void> {
    if (readSettings().mode === "local") await this.writeSetting("localProvider", provider);
  }

  setSourceContext(enabled: boolean): Promise<void> {
    return this.writeSetting("sourceContext", enabled);
  }

  async editEndpoint(): Promise<void> {
    const settings = readSettings();
    if (settings.mode !== "local" && settings.mode !== "cloud") return;
    const cloud = settings.mode === "cloud";
    const validate = (value: string): string | undefined => {
      try {
        resolveEndpoint(settings.mode, settings.localProtocol, value, value);
        return undefined;
      } catch (error) {
        return safeError(error);
      }
    };
    const endpoint = await vscode.window.showInputBox({
      title: cloud ? "Configure cloud AI endpoint" : "Configure local AI endpoint",
      value: this.view.endpoint ?? "",
      prompt: cloud ? "Enter the HTTPS API base. Store credentials using Manage API key." :
        "Enter a loopback address for the selected provider.",
      validateInput: validate,
    });
    const current = readSettings();
    if (endpoint !== undefined && !validate(endpoint) && current.mode === settings.mode &&
        current.localProtocol === settings.localProtocol) {
      await this.writeSetting(cloud ? "cloudEndpoint" : "localEndpoint", endpoint.trim());
    }
  }

  private async writeSetting(name: string, value: string | boolean): Promise<void> {
    await vscode.workspace.getConfiguration("codeSentinel").update("ai." + name, value, vscode.ConfigurationTarget.Global);
  }

  async manageKey(): Promise<void> {
    try {
      const target = endpointFor(readSettings());
      if (!target || target.protocol === "ollama") {
        void vscode.window.showInformationMessage("CODE SENTINEL: Select an OpenAI-compatible AI endpoint before managing its API key.");
        return;
      }
      const action = await vscode.window.showQuickPick(["Store API key", "Remove stored key"], {
        title: "Code Sentinel API key for " + target.origin,
      });
      if (action === "Remove stored key") {
        await this.secrets.delete(credentialId(target));
      } else if (action === "Store API key") {
        const key = await vscode.window.showInputBox({
          title: "Code Sentinel API key for " + target.origin, password: true, ignoreFocusOut: true,
          validateInput: (value) => value.trim() && value.length <= 4_096 && !/[\r\n]/.test(value)
            ? undefined : "Enter a non-empty API key of up to 4096 characters.",
        });
        if (key === undefined) return;
        await this.secrets.store(credentialId(target), key.trim());
      } else return;
      void vscode.window.showInformationMessage("CODE SENTINEL: The endpoint's stored key was updated.");
    } catch (error) {
      void vscode.window.showWarningMessage("CODE SENTINEL: " + safeError(error));
    }
  }

  private async check(explicit: boolean, selectModel: boolean, showNotification = explicit && !selectModel): Promise<void> {
    if (this.operation) return;
    const settings = readSettings();
    if (settings.mode === "off" || !vscode.workspace.isTrusted) {
      this.publish({ status: settings.mode === "off" ? "AI is off. Choose a mode in Settings." :
        "AI requests require a trusted workspace." });
      return;
    }
    if (settings.mode === "cloud" && !explicit) return;
    const operation = this.begin(null, "Checking AI connection…");
    let status = "Cloud connection was declined. No provider request was sent.";
    let models = this.view.models;
    let localOllama = false;
    try {
      const target = endpointFor(settings)!;
      localOllama = target.mode !== "cloud" && target.protocol === "ollama";
      if (target.mode === "cloud" && !(await this.authorize("connection", target.origin))) return;
      if (operation.signal.aborted) return;
      const key = target.protocol === "ollama" ? undefined : await this.secrets.get(credentialId(target));
      models = await createProvider(target, key).listModels(operation.signal);
      status = this.connectionStatus(settings, models);
      if (selectModel && models.length && this.operation === operation) {
        const model = await vscode.window.showQuickPick(models.map(({ name, bytes }) => ({
          label: name, description: bytes === null ? undefined : (bytes / 1e9).toFixed(1) + " GB on disk",
        })), { title: "Choose an available Code Sentinel AI model" });
        if (model && this.operation === operation) {
          this.operation = undefined;
          this.publish({ status, busy: false, pending: null, models, selectedModel: this.selectedModel(settings, models) });
          await this.selectModel(model.label);
        }
      }
    } catch (error) {
      status = safeError(error);
      if (localOllama && /Could not reach|timed out/.test(status)) {
        status = "Ollama is not responding. Start Ollama, then refresh models. Scanning works with AI disabled.";
      }
      models = [];
      if (this.operation !== operation && selectModel && !operation.signal.aborted) {
        void vscode.window.showWarningMessage("CODE SENTINEL: " + status);
      }
    } finally {
      if (this.operation === operation) {
        this.operation = undefined;
        this.publish({ status, busy: false, pending: null, models, selectedModel: this.selectedModel(settings, models) });
        if (showNotification) void vscode.window.showInformationMessage("CODE SENTINEL: " + status);
      }
    }
  }

  private selectedModel(settings: AiSettings, models: readonly AiModel[]): string | null {
    if (validModel(settings.model)) return settings.model;
    return !settings.model && settings.mode === "auto" ? models[0]?.name ?? null : null;
  }

  private connectionStatus(settings: AiSettings, models: readonly AiModel[]): string {
    if (!models.length) return "Provider reachable. No eligible chat models were found. Install a model in your provider, then refresh the list.";
    if (settings.model && !models.some(({ name }) => name === settings.model)) {
      return "Provider reachable. The configured model is unavailable. Select one from the available models.";
    }
    const selected = this.selectedModel(settings, models);
    return selected ? "Endpoint reachable · " + selected : "Endpoint reachable. Select a model to use it.";
  }

  private async authorize(
    purpose: "connection" | "metadata" | "source" | "conversation" | "conversation-source", origin: string,
  ): Promise<boolean> {
    const detail = purpose === "connection"
      ? "This connection test requests the provider's model list. It sends no project evidence."
      : purpose === "conversation" || purpose === "conversation-source"
        ? "This sends your question, recent questions and replies, and the selected context using file aliases." +
          (purpose === "conversation-source" ? " The context includes redacted Python syntax from your selection and any attached finding evidence." : "")
      : purpose === "source"
        ? "This sends normalized finding information, available trace locations with file aliases, and a redacted token shape from a source line."
        : "This sends normalized finding or scan metadata with file aliases. It sends no source snippets.";
    const answer = await vscode.window.showWarningMessage(
      "Allow Code Sentinel to contact " + origin + "?", { modal: true, detail }, "Allow once",
    );
    return answer === "Allow once";
  }

  private begin(subject: string | null, status: string): AbortController {
    const operation = new AbortController();
    this.operation = operation;
    this.publish({ pending: subject, status, busy: true,
      ...(subject === null || subject === CONVERSATION_AI_SUBJECT ? {} :
        subject === PROJECT_AI_SUBJECT ? { projectResult: null } : { result: null }) });
    return operation;
  }

  private publish(update: Partial<AiState>): void {
    this.view = { ...this.view, ...update };
    this.changed();
  }
}
