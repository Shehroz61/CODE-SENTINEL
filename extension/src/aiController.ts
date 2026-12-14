/** VS Code settings, consent, model selection and a single cancellable request. */

import * as vscode from "vscode";
import { AiError, createProvider, loopbackTransport, OLLAMA_DEFAULT, pullOllamaModel, removeOllamaModel, resolveEndpoint, validModel,
  type AiEndpoint, type AiFetch, type AiModel } from "./aiProvider";
import { acquireOllamaLease, OllamaLifecycle, ollamaHardware, OLLAMA_IDLE, type ManagedOllama, type OllamaSetup } from "./ollamaLifecycle";
import { windowsLoopbackOwner, windowsProcessStartTime } from "./ollamaIdentity";
import { conversationEvidence, deterministicAnswer, redactOutput, requestAssistance, type EvidencePackage } from "./aiEvidence";
import { sha256Text } from "./recovery";
import { requestAiFix, type AiFixContext, type AiFixResponse } from "./aiFix";
import { scanAiFile } from "./aiScan";
import type { AiMode, AiState, AssistantState, FindingView, OllamaAction } from "./types";
import { CONVERSATION_AI_SUBJECT, MAX_QUESTION_LENGTH, PROJECT_AI_SUBJECT } from "./types";

interface AiSettings {
  mode: AiMode;
  localProtocol: "ollama" | "openai";
  localBase: string;
  cloudBase: string;
  model: string;
  timeoutMs: number;
  sourceContext: boolean;
  fixCodeContext: boolean;
  ollamaPath: string;
  ollamaModels: string;
  ollamaAutoStart: boolean;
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
  const timeout = setting<number>(configuration, "timeoutSeconds", 90);
  return {
    mode, localProtocol,
    localBase: setting(configuration, "localEndpoint", OLLAMA_DEFAULT),
    cloudBase: setting(configuration, "cloudEndpoint", ""),
    model: setting(configuration, mode === "cloud" ? "cloudModel" : "localModel", "").trim(),
    timeoutMs: 1_000 * (Number.isFinite(timeout) ? Math.max(5, Math.min(120, timeout)) : 90),
    fixCodeContext: setting<boolean>(configuration, "fixCodeContext", false),
    sourceContext: setting<boolean>(configuration, "sourceContext", false),
    ollamaPath: setting(configuration, "ollamaPath", ""),
    ollamaModels: setting(configuration, "ollamaModels", ""),
    ollamaAutoStart: setting(configuration, "ollamaAutoStart", false),
  };
}

function endpointFor(settings: AiSettings): AiEndpoint | null {
  return resolveEndpoint(settings.mode, settings.localProtocol, settings.localBase, settings.cloudBase);
}

function consentConfiguration(settings: AiSettings): string {
  return JSON.stringify([settings.mode, settings.localProtocol, settings.localBase, settings.model, settings.sourceContext, settings.fixCodeContext,
    settings.ollamaPath, settings.ollamaModels, settings.ollamaAutoStart]);
}

function isOllama(endpoint: AiEndpoint | null): endpoint is AiEndpoint & { protocol: "ollama" } {
  return endpoint?.protocol === "ollama" && endpoint.mode !== "cloud";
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
  private consentSettings = "";
  private readonly externalApprovals = new Map<boolean, string | symbol>();
  private readonly ollama = new OllamaLifecycle((ollama) => {
    this.publish(ollama.phase === "running" ? { ollama } : { ollama, models: [] });
  });
  private view: AiState = {
    mode: "off", status: "Disabled. Built-in guidance is available.", busy: false, pending: null, result: null, projectResult: null,
    localProvider: "ollama", endpoint: null, models: [], configuredModel: null, selectedModel: null, sourceContext: false, fixCodeContext: false,
    assistant: emptyAssistant(), ollama: OLLAMA_IDLE,
  };

  constructor(private readonly secrets: vscode.SecretStorage, private readonly changed: () => void,
    private readonly roots: () => readonly string[]) {}

  private setup(settings: AiSettings, autoStart = settings.ollamaAutoStart): OllamaSetup {
    return { executable: settings.ollamaPath, models: settings.ollamaModels, autoStart, roots: this.roots() };
  }

  state(): AiState {
    return this.view;
  }

  resetSettings(): void {
    this.operation?.abort();
    this.operation = undefined;
    const settings = readSettings();
    const consentSettings = consentConfiguration(settings);
    if (this.consentSettings !== consentSettings || !vscode.workspace.isTrusted) this.externalApprovals.clear();
    this.consentSettings = consentSettings;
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
    const native = isOllama(endpoint) && vscode.workspace.isTrusted;
    this.ollama.configure(native ? endpoint : null, this.setup(settings));
    if (models.length) status = this.connectionStatus(settings, models);
    this.view = {
      mode: settings.mode, status, busy: false, pending: null, result: null, projectResult: null,
      localProvider: settings.localProtocol, endpoint: endpoint?.base ?? null, models, configuredModel,
      selectedModel: this.selectedModel(settings, models), sourceContext: settings.sourceContext, fixCodeContext: settings.fixCodeContext,
      assistant: emptyAssistant(), ollama: native ? { ...this.view.ollama, autoStart: settings.ollamaAutoStart } : OLLAMA_IDLE,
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
    const ollama = this.view.ollama.phase === "starting"
      ? { ...this.view.ollama, phase: "idle" as const, detail: "Startup cancelled. Select Recheck to check the server." }
      : this.view.ollama;
    this.publish({ busy: false, pending: null, ollama, status: this.view.status.startsWith("Downloading ")
      ? "Model download cancelled. Refresh models to check the current model store." : "AI request cancelled.",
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
    const review = assistant.context === "review" && recent.length === 0;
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
    const operation = this.begin(CONVERSATION_AI_SUBJECT, "Checking the provider and selected model…");
    const answer = await this.assist(pkg, CONVERSATION_AI_SUBJECT, settings, endpoint, operation);
    if (this.operation !== operation) return;
    this.operation = undefined;
    this.publish({ busy: false, pending: null, status: answer.source === "deterministic" ? answer.message : "AI response received.",
      assistant: { ...assistant, turns: [...recent, { question: prompt, answer }],
        status: answer.source === "deterministic" ? answer.message : "Response received." } });
  }

  dispose(): Promise<void> {
    this.operation?.abort();
    this.operation = undefined;
    return this.ollama.dispose();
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
        ? "AI is off. Showing built-in guidance."
        : "AI requests require a trusted workspace. Showing built-in guidance.") });
      return;
    }
    const operation = this.begin(subject, "Checking the provider and selected model…");
    const result = await this.assist(pkg, subject, settings, endpoint, operation);
    if (this.operation !== operation) return;
    this.operation = undefined;
    this.publish({ busy: false, pending: null, [slot]: result,
      status: result.source === "deterministic" ? result.message : "AI response received." });
  }

  private async assist(pkg: EvidencePackage, subject: string, settings: AiSettings, endpoint: AiEndpoint,
    operation: AbortController) {
    let transport: AiFetch | undefined;
    try {
      transport = await this.prepareInference(endpoint, settings, operation.signal);
    } catch (error) {
      return deterministicAnswer(pkg, subject, safeError(error) + " Showing built-in guidance.");
    }
    if (this.operation === operation && !operation.signal.aborted) {
      const status = endpoint.protocol === "ollama" ? "Requesting a response. The first request may load model weights." :
        endpoint.mode === "cloud" ? "Waiting for cloud approval and a response." : "Requesting a response from the local provider.";
      this.publish(subject === CONVERSATION_AI_SUBJECT
        ? { status, assistant: { ...this.view.assistant, status } } : { status });
    }
    return requestAssistance(pkg, subject, {
      endpoint, model: this.selectedModel(settings) ?? "", timeoutMs: settings.timeoutMs, signal: operation.signal,
      credential: (target) => Promise.resolve(this.secrets.get(credentialId(target))),
      authorize: (purpose, origin) => this.authorize(purpose, origin),
      fetch: transport,
    });
  }

  private async prepareInference(endpoint: AiEndpoint, settings: AiSettings, signal: AbortSignal): Promise<AiFetch | undefined> {
    if (endpoint.mode === "cloud") return;
    if (isOllama(endpoint)) {
      const { models, managed } = await this.ollama.ready(endpoint, this.setup(settings), true, signal);
      signal.throwIfAborted();
      this.publish({ models });
      if (managed?.cloudOffVerified) return managed.transport;
      return this.authorizeExternal(endpoint, settings, signal, false, managed);
    }
    return this.authorizeExternal(endpoint, settings, signal, false);
  }

  private async authorizeExternal(endpoint: AiEndpoint, settings: AiSettings, signal: AbortSignal, connectionOnly: boolean,
    managed?: ManagedOllama): Promise<AiFetch | undefined> {
    signal.throwIfAborted();
    const target = new URL(endpoint.base);
    const canCheckPeer = !managed && process.platform === "win32" && target.hostname === "127.0.0.1";
    const port = Number(target.port || (target.protocol === "https:" ? "443" : "80"));
    const peer = canCheckPeer ? await windowsLoopbackOwner(port, undefined, true) : undefined;
    if (canCheckPeer && peer === undefined) throw new AiError("The external loopback listener could not be identified.");
    const start = peer === undefined ? undefined : await windowsProcessStartTime(peer);
    const identity = managed?.identity ?? (start === undefined ? undefined : peer + ":" + start);
    signal.throwIfAborted();
    const configuration = consentConfiguration(settings);
    const checkConfiguration = () => {
      if (signal.aborted || !vscode.workspace.isTrusted || consentConfiguration(readSettings()) !== configuration) {
        throw new AiError("The local request was cancelled or the provider configuration changed.");
      }
    };
    checkConfiguration();
    for (const [scope, previous] of this.externalApprovals) {
      if (previous !== identity || this.consentSettings !== configuration) this.externalApprovals.delete(scope);
    }
    if (identity === undefined || this.externalApprovals.get(connectionOnly) !== identity) {
      const action = identity === undefined ? "Trust for this request" : "Trust until the service changes";
      const approved = await vscode.window.showWarningMessage(
        (managed ? "Trust this Ollama service without verified cloud-off operation at " :
          "Trust the external local AI service at ") + endpoint.origin + "?", {
        modal: true,
        detail: (connectionOnly
          ? "A connection check lists models and may send the API key stored for this endpoint. "
          : "AI requests may send your question, conversation history, scan evidence, authorized code context (including identifiers and selected literals when enabled), and any API key stored for this endpoint. ") +
          "The service may forward requests or data to another computer or a cloud provider." +
          (identity === undefined ? "" : " Approval is limited to this window and the current service and AI settings."),
      }, action);
      checkConfiguration();
      if (approved !== action) throw new AiError("External local AI authorization declined.");
      if (identity !== undefined) {
        this.consentSettings = configuration;
        this.externalApprovals.set(connectionOnly, identity);
      }
    }
    if (managed) return managed.transport;
    if (peer !== undefined) {
      return loopbackTransport(async (url, clientPort) => url.origin === endpoint.origin &&
        await windowsLoopbackOwner(port, clientPort) === peer &&
        (start === undefined || await windowsProcessStartTime(peer) === start) && !signal.aborted);
    }
  }

  async generateFix(context: AiFixContext, signal: AbortSignal): Promise<AiFixResponse> {
    const settings = readSettings();
    if (!vscode.workspace.isTrusted) throw new AiError("AI requires a trusted workspace.");
    const endpoint = endpointFor(settings);
    if (!endpoint || ((!context.manual || !!context.excerpts?.length || context.rich) && !settings.sourceContext) || (context.rich && !settings.fixCodeContext)) {
      throw new AiError("Enable AI and redacted source context in Settings to generate an editable fix.");
    }
    if (this.operation) throw new AiError("Finish the current AI request before generating a fix.");
    const operation = this.begin(null, "Connecting to the selected model…");
    try {
      const combined = AbortSignal.any([signal, operation.signal]);
      const transport = await this.prepareInference(endpoint, settings, combined);
      if (this.operation === operation && !combined.aborted) {
        this.publish({ status: endpoint.protocol === "ollama"
          ? "Generating fix… The model may take a moment to start."
          : endpoint.mode === "cloud" ? "Waiting for cloud approval to generate a patch." : "Generating fix…" });
      }
      return await requestAiFix(context, {
        endpoint, model: this.selectedModel(settings) ?? "", timeoutMs: settings.timeoutMs,
        signal: combined,
        credential: (target) => Promise.resolve(this.secrets.get(credentialId(target))),
        authorize: (origin) => this.authorize("remediation-source", origin),
        fetch: transport,
      });
    } finally {
      if (this.operation === operation) {
        this.operation = undefined;
        this.publish({ busy: false, pending: null, status: "Ready for AI requests." });
      }
    }
  }

  async scanSource<T>(signal: AbortSignal, scan: (analyze: (path: string, text: string, evidence?: readonly FindingView[]) =>
    ReturnType<typeof scanAiFile>, signal: AbortSignal) => Promise<T>): Promise<T> {
    const settings = readSettings();
    const endpoint = endpointFor(settings);
    const model = this.selectedModel(settings);
    if (!vscode.workspace.isTrusted || !endpoint || !settings.sourceContext || !model) {
      throw new AiError("Select a provider and model and enable masked Python context in a trusted workspace.");
    }
    if (this.operation) throw new AiError("Finish the current AI request before starting an AI scan.");
    const operation = this.begin(null, "Connecting to the selected model for security analysis…");
    const combined = AbortSignal.any([signal, operation.signal, AbortSignal.timeout(10 * 60_000)]);
    const authorize = async () => {
      if (endpoint.mode === "cloud" && !await this.authorize("security-scan", endpoint.origin)) {
        operation.abort();
        return false;
      }
      return !combined.aborted;
    };
    try {
      const transport = await this.prepareInference(endpoint, settings, combined);
      const key = endpoint.protocol === "ollama" ? undefined : await this.secrets.get(credentialId(endpoint));
      const provider = createProvider(endpoint, key, transport);
      this.publish({ status: "Analyzing masked Python…" });
      return await scan((path, text, evidence) => scanAiFile(provider, model, settings.timeoutMs, combined, path, text, authorize, evidence), combined);
    } finally {
      if (this.operation === operation) {
        this.operation = undefined;
        this.publish({ busy: false, pending: null, status: "AI security analysis ended." });
      }
    }
  }

  async ollamaAction(action: OllamaAction): Promise<void> {
    const settings = readSettings();
    if (!vscode.workspace.isTrusted || this.operation) return;
    let target: AiEndpoint | null;
    try { target = endpointFor(settings); } catch { return; }
    if (!isOllama(target)) return;

    if (action === "install") {
      if (process.platform !== "win32") return;
      const choice = await vscode.window.showInformationMessage(
        "Open the official Ollama download page for Windows?",
        { modal: true, detail: "The Ollama installer handles installation and its background app. Return here and select Recheck after setup." },
        "Open Ollama Download");
      if (choice === "Open Ollama Download") {
        await vscode.env.openExternal(vscode.Uri.parse("https://ollama.com/download/windows"));
      }
      return;
    }
    if (action === "executable" || action === "store") {
      const executable = action === "executable";
      if (process.platform !== "win32") return;
      const [picked] = await vscode.window.showOpenDialog({
        title: executable ? "Select the trusted portable ollama.exe" : "Select an existing Ollama model folder",
        canSelectFiles: executable, canSelectFolders: !executable, canSelectMany: false,
        filters: executable ? { "Windows executable": ["exe"] } : undefined,
      }) ?? [];
      if (picked?.scheme === "file" && vscode.workspace.isTrusted) {
        await this.writeSetting(executable ? "ollamaPath" : "ollamaModels", picked.fsPath);
      }
      return;
    }
    if (action === "start") {
      const approved = settings.ollamaAutoStart || await vscode.window.showInformationMessage(
        "Allow Code Sentinel to start Ollama when local AI is requested?",
        { modal: true, detail: "The server listens on this computer only. You can turn off automatic startup in AI Settings." },
        "Allow Automatic Startup") === "Allow Automatic Startup";
      const current = readSettings();
      let currentTarget: AiEndpoint | null;
      try { currentTarget = endpointFor(current); } catch { return; }
      if (approved && vscode.workspace.isTrusted && isOllama(currentTarget) &&
          currentTarget.base === target.base && !this.operation) {
        await this.check(true, false, false, this.setup(current, true));
        if (!current.ollamaAutoStart && this.view.ollama.phase === "running" && this.view.ollama.owned &&
            consentConfiguration(readSettings()) === consentConfiguration(current)) {
          await this.writeSetting("ollamaAutoStart", true);
        }
      }
      return;
    }
    if (action === "stop") {
      if (this.view.ollama.owned) await this.ollama.stop();
      return this.check(true, false, false);
    }
    if (action === "recheck") return this.check(true, false, false);
    await this.manageOllamaModel(action, target, settings);
  }

  async setOllamaAutoStart(enabled: boolean): Promise<void> {
    if (!vscode.workspace.isTrusted || this.view.mode === "off" || this.view.mode === "cloud" ||
        (this.view.mode === "local" && this.view.localProvider !== "ollama")) return;
    if (enabled) return this.ollamaAction("start");
    await this.writeSetting("ollamaAutoStart", false);
  }

  private async manageOllamaModel(action: "download" | "test" | "remove", target: AiEndpoint, settings: AiSettings): Promise<void> {
    const operation = this.begin(null, "Checking installed Ollama models…");
    const signal = operation.signal;
    let release: (() => void) | undefined;
    let models = this.view.models;
    try {
      const ready = await this.ollama.ready(target, this.setup(settings), action === "test", signal);
      models = ready.models;
      const transport = ready.managed?.transport;
      const provider = createProvider(target, undefined, transport);
      let message: string;
      if (action === "test") {
        const model = this.selectedModel(settings, models);
        if (!model || !models.some(({ name }) => name === model)) throw new AiError("Select an installed model before testing.");
        this.publish({ status: "Testing " + model + ". The first response may need to load model weights." });
        const started = performance.now();
        const content = await provider.complete(model, "Return the requested JSON object.",
          'Return {"ok":true}.', settings.timeoutMs, signal, {
            type: "object", required: ["ok"], additionalProperties: false, properties: { ok: { const: true } },
          });
        let ok = false;
        try { ok = JSON.parse(content)?.ok === true; } catch { /* Keep the model output private. */ }
        if (!ok) throw new AiError("The model did not return the expected test response.");
        message = "Model test passed in " + ((performance.now() - started) / 1_000).toFixed(1) + " s. No project data was sent.";
      } else {
        const model = await this.approveModelChange(action, models, settings.model);
        if (!model || signal.aborted) {
          if (!signal.aborted) this.publish({ status: this.connectionStatus(settings, models), models });
          return;
        }
        release = await acquireOllamaLease(target.base, "models");
        if (!release) throw new AiError("Another Code Sentinel window is changing this model store. Recheck before retrying.");
        signal.throwIfAborted();
        const fresh = await provider.listModels(signal);
        const installed = fresh.some(({ name }) => name === model);
        if (action === "download" && !installed) {
          this.publish({ status: "Downloading " + model + "…" });
          let lastProgress = 0;
          await pullOllamaModel(target, model, signal, ({ completed, total }) => {
            if (signal.aborted || this.operation !== operation || Date.now() - lastProgress < 200) return;
            lastProgress = Date.now();
            this.publish({ status: "Downloading " + model + " · " + (completed / 1e9).toFixed(2) + " of " +
              (total / 1e9).toFixed(2) + " GB reported by Ollama" });
          }, transport);
        } else if (action === "remove" && installed) {
          await removeOllamaModel(target, model, signal, transport);
        }
        models = await provider.listModels(signal);
        const available = models.some(({ name }) => name === model);
        if (action === "download" && !available) throw new AiError("The downloaded model is unavailable. Recheck the model list.");
        if (action === "remove" && available) throw new AiError("The model is still listed. Recheck the model store.");
        message = action === "download" ? model + " is installed. Select it to use it." :
          model + " was removed. " + (model === settings.model ? "Your saved selection points to the removed model." : "");
      }
      if (this.operation === operation) this.publish({ status: message.trim(), models });
      if (action === "test" && !signal.aborted) void vscode.window.showInformationMessage("CODE SENTINEL: " + message);
    } catch (error) {
      if (this.operation === operation && !signal.aborted) this.publish({ status: safeError(error), models });
    } finally {
      release?.();
      if (this.operation === operation) {
        this.operation = undefined;
        this.publish({ busy: false, pending: null });
      }
    }
  }

  private async approveModelChange(action: "download" | "remove", models: readonly AiModel[], selected: string): Promise<string | undefined> {
    if (action === "remove") {
      if (!models.some(({ name }) => name === selected)) throw new AiError("Select an installed model to remove.");
      return await vscode.window.showWarningMessage("Remove " + selected + " from the Ollama model store?",
        { modal: true, detail: "Other applications sharing this Ollama store will also lose access to the model." },
        "Remove Model") === "Remove Model" ? selected : undefined;
    }
    const hardware = ollamaHardware();
    const available = hardware.models.filter((model) => !models.some(({ name }) => name === model.name));
    if (!available.length) throw new AiError("All recommended models are already installed.");
    const pick = await vscode.window.showQuickPick(available.map((model) => ({
      label: model.name, description: model.size + " · " + model.description, detail: model.memory,
    })), { title: "Choose an Ollama model to download", placeHolder: hardware.summary });
    if (!pick) return undefined;
    const approved = await vscode.window.showInformationMessage("Download " + pick.label + " from the Ollama registry?",
      { modal: true, detail: pick.description + ". " + pick.detail + " " + hardware.summary +
        " Ollama can reuse existing layers. The selected model stays as configured." }, "Download Model");
    return approved === "Download Model" ? pick.label : undefined;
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

  setFixCodeContext(enabled: boolean): Promise<void> {
    return this.writeSetting("fixCodeContext", enabled);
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

  private async check(explicit: boolean, selectModel: boolean, showNotification = explicit && !selectModel,
    setupOverride?: OllamaSetup): Promise<void> {
    if (this.operation) return;
    const settings = readSettings();
    if (settings.mode === "off" || !vscode.workspace.isTrusted) {
      this.publish({ status: settings.mode === "off" ? "AI is off. Choose a mode in Settings." :
        "AI requests require a trusted workspace." });
      return;
    }
    if (!explicit && (settings.mode === "cloud" || settings.localProtocol === "openai" && settings.mode === "local")) return;
    const operation = this.begin(null, "Checking AI connection…");
    let status = "Cloud connection was declined. No provider request was sent.";
    let models = this.view.models;
    try {
      const target = endpointFor(settings)!;
      if (target.mode === "cloud" && !(await this.authorize("connection", target.origin))) return;
      if (operation.signal.aborted) return;
      if (isOllama(target)) {
        models = (await this.ollama.ready(target, setupOverride ?? this.setup(settings), !!setupOverride, operation.signal)).models;
      } else {
        const transport = target.mode === "cloud" ? undefined : await this.authorizeExternal(target, settings, operation.signal, true);
        const key = await this.secrets.get(credentialId(target));
        models = await createProvider(target, key, transport).listModels(operation.signal);
      }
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

  private selectedModel(settings: AiSettings, models = this.view.models): string | null {
    if (settings.model) return validModel(settings.model) ? settings.model : null;
    const recommended = "qwen3.5:2b-q4_K_M";
    const localOllama = settings.mode === "auto" || (settings.mode === "local" && settings.localProtocol === "ollama");
    return localOllama && models.some(({ name }) => name === recommended) ? recommended : null;
  }

  private connectionStatus(settings: AiSettings, models: readonly AiModel[]): string {
    if (!models.length) return settings.mode === "auto" || (settings.mode === "local" && settings.localProtocol === "ollama")
      ? "Ollama is reachable. No local chat models are installed. Choose Download model."
      : "Provider reachable. No eligible chat models were found. Install a model in your provider, then refresh the list.";
    if (settings.model && !models.some(({ name }) => name === settings.model)) {
      return "Provider reachable. The configured model is unavailable. Select one from the available models.";
    }
    const selected = this.selectedModel(settings, models);
    return selected ? "Endpoint reachable · " + selected : "Endpoint reachable. Select a model to use it.";
  }

  private async authorize(
    purpose: "connection" | "remediation-source" | "metadata" | "source" | "conversation" | "conversation-source" | "security-scan", origin: string,
  ): Promise<boolean> {
    const detail = purpose === "connection"
      ? "This connection test requests the provider's model list. It sends no project evidence."
      : purpose === "security-scan"
      ? "This sends masked Python with code identifiers, line numbers and imports. A Hybrid evidence review may include weakness categories and source-flow steps. String contents and comments are omitted."
      : purpose === "remediation-source"
      ? "This sends finding and advisory evidence, guidance and trace locations with file aliases. If source context is enabled, it can include nearby Python from linked files. Code context may include identifiers, SQL templates and selected argument literals. Check your settings before sharing private code."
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
