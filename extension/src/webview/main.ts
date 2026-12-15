import {
  SEVERITIES, SEVERITY_LABELS, countBySeverity, filterFindings, findingScanner, findingTitle,
  formatLocation, groupFindings, priorityScore, severityPolicyCounts, sortFindings,
  type FindingFilters, type FindingGroupKey, type FindingSortKey, type SortDirection,
} from "../findingModel";
import { guidanceFor, PASSWORD_HASH_EXAMPLE } from "../remediation";
import { CONVERSATION_AI_SUBJECT, PROJECT_AI_SUBJECT, type AiAnswer, type AiFindingTask, type AiMode, type AiSectionKind,
  type FindingView, type HealthItem, type ScanMode, type Severity, type WebviewMessage, type WorkspaceSnapshot } from "../types";

declare function acquireVsCodeApi(): { postMessage(message: WebviewMessage): void };
const api = acquireVsCodeApi();

const tabs = ["overview", "findings", "history", "assistant", "settings"] as const;
type Tab = typeof tabs[number];
type ViewState = WorkspaceSnapshot & { scan: { findings: FindingView[] } };
const pageSize = 40;
const severityLabels = { ...SEVERITY_LABELS, undefined: "Unrated" };
const modeLabels: Record<AiMode, string> = { off: "Disabled", auto: "Automatic", local: "Local", cloud: "Cloud" };
const filters: FindingFilters = { search: "", severities: [...SEVERITIES], minConfidence: "any" };
let state: ViewState | null = null;
let tab: Tab = "overview";
let selectedId: string | null = null;
let detailOpen = false;
let page = 0;
let sortKey: FindingSortKey = "priority";
let sortDirection: SortDirection = "desc";
let groupKey: FindingGroupKey = "none";
let showSuppressed = false;
let stalePaths = new Set<string>();
let lastResults: { findings: FindingView[]; key: string } | undefined;
let lastDetail = "";
let lastCoverage = "";
let lastHealth = "";
let lastFolder = "";
let lastHistory = "";
let lastModels = "";
let lastProject = "";
let lastAssistantTurns: WorkspaceSnapshot["ai"]["assistant"]["turns"] | undefined;
let lastAssistantContext = "";
let lastCounts: FindingView[] | undefined;
let lastCountStale = "";
const scanModeLabels: Record<ScanMode, string> = { standard: "Standard Scan", ai: "AI Security Scan", hybrid: "Deep Hybrid Scan" };

function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K, className?: string, text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setText(node: HTMLElement, value: string): void {
  if (node.textContent !== value) node.textContent = value;
}

function action(label: string, run: () => void, style = "secondary"): HTMLButtonElement {
  const button = element("button", "button button-" + style, label);
  button.type = "button";
  button.addEventListener("click", run);
  return button;
}

function plural(count: number, word: string): string {
  return String(count) + " " + word + (count === 1 ? "" : "s");
}

function formatDuration(ms: number): string {
  return ms < 1000 ? ms + " ms" : (ms / 1000).toFixed(ms < 10_000 ? 2 : 1) + " s";
}

function formatDate(date: string): string {
  return new Date(date).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function severityBadge(severity: Severity): HTMLElement {
  return element("span", "severity-badge sev-" + severity, severityLabels[severity]);
}

function stale(finding: FindingView): boolean {
  return stalePaths.has(finding.path) || (finding.trace?.some(({ path }) => stalePaths.has(path)) ?? false);
}

window.addEventListener("message", (event: MessageEvent) => {
  const data = event.data as { type?: string; state?: WorkspaceSnapshot } | null;
  if (data?.type === "showAssistant") {
    selectTab("assistant", true);
    return;
  }
  if (data?.type !== "state" || !data.state || (state && data.state.revision < state.revision)) return;
  const next = data.state;
  const findings = next.scan.findings ?? state?.scan.findings;
  if (findings === undefined) return;
  const changedFolder = state !== null && state.workspace.selectedId !== next.workspace.selectedId;
  if (changedFolder || (state && (state.scan.mode ?? "standard") !== (next.scan.mode ?? "standard"))) {
    filters.source = "";
    byId<HTMLSelectElement>("finding-source").value = "";
    page = 0;
  }
  state = { ...next, scan: { ...next.scan, findings } };
  stalePaths = new Set(next.stalePaths);
  if (changedFolder || (next.scan.phase !== "running" && selectedId &&
      !findings.some(({ id }) => id === selectedId))) {
    if (detailOpen && tab === "findings" && byId("finding-detail").contains(document.activeElement)) {
      byId("tab-findings").focus();
    }
    selectedId = null;
    detailOpen = false;
    if (changedFolder) page = 0;
  }
  renderWorkspace();
  renderEngineSetup();
  renderScan();
  renderLatestFix();
  renderAi();
  if (tab === "findings") {
    renderResults();
    renderDetail();
  }
  if (tab === "history") renderHistory();
  if (tab === "assistant") renderAssistant();
  if (tab === "overview" && byId<HTMLDetailsElement>("engine-install-steps").open) renderHealth();
});

function renderWorkspace(): void {
  if (!state) return;
  const { folders, selectedId } = state.workspace;
  const name = byId("workspace-name");
  const select = byId<HTMLSelectElement>("workspace-select");
  name.hidden = folders.length > 1;
  select.hidden = folders.length <= 1;
  setText(name, folders[0]?.name ?? "No folder open");
  const signature = JSON.stringify(folders);
  if (signature !== lastFolder) {
    select.replaceChildren(...folders.map((folder) => new Option(folder.name, folder.id)));
    lastFolder = signature;
  }
  if (selectedId) select.value = selectedId;
  select.disabled = state.scan.phase === "running" || state.fileScan?.phase === "running";
}

function renderScan(): void {
  if (!state) return;
  const { scan, fileScan, workspace, activeFile } = state;
  const running = scan.phase === "running";
  const busy = running || fileScan?.phase === "running" || scan.aiScan?.phase === "running";
  const ready = workspace.trusted && workspace.folders.length > 0;
  const engineReady = !state.engineSetup || state.engineSetup.phase === "ready";
  const checking = state.engineSetup?.phase === "checking" || state.healthChecking;
  const lines: Record<typeof scan.phase, string> = {
    idle: !workspace.folders.length ? "Open a folder to get started" :
      !workspace.trusted ? "Workspace is in Restricted Mode" : engineReady ? "Ready to scan" :
        checking ? "Checking local tools…" : "Set up the analysis engine to scan",
    running: "Scanning project…",
    completed: scan.counts.discovered ? "Project scan complete" : "No supported files found",
    partial: "Project scan finished with limited coverage",
    cancelled: "Project scan cancelled",
    failed: "Project scan failed",
  };
  let detail = "";
  if (scan.phase === "idle") {
    detail = !workspace.folders.length ? "Open a local folder containing Python source, dependencies or supported configuration files." :
      !workspace.trusted ? "Review Workspace Trust in VS Code before launching the local engine." :
      engineReady ? "Check Python source and supported project files with the local engine." :
        "Scanning, history and suppression are available once the engine is verified.";
  } else if (scan.finishedAt !== null) {
    const parts = [formatDate(scan.finishedAt), plural(scan.counts.scanned, "file") + " analyzed"];
    if (scan.counts.skipped) parts.push(plural(scan.counts.skipped, "file") + " skipped");
    if (scan.counts.failed) parts.push(plural(scan.counts.failed, "file") + " failed");
    if (scan.durationMs !== null) parts.push(formatDuration(scan.durationMs));
    detail = parts.join(" · ");
    if (scan.phase === "cancelled") detail += ". Results cover files processed before cancellation.";
    if (scan.phase === "partial") detail += ". Expand scanner coverage for gaps.";
    if (scan.phase === "failed") detail += ". Run engine diagnostics and retry.";
    if (scan.findingsRefreshed) detail += " Includes later file scans.";
    if (state.stalePaths.length) detail += " Source changed. Scan the project to refresh results.";
  }
  setText(byId("status-line"), scan.mode ? scanModeLabels[scan.mode] + " · " + lines[scan.phase] : lines[scan.phase]);
  setText(byId("status-detail"), detail);
  const modeSelect = byId<HTMLSelectElement>("scan-mode");
  const mode = modeSelect.value as ScanMode;
  modeSelect.disabled = busy;
  const canScan = ready && !state.fixBusy && (mode === "ai" || engineReady) && (mode === "standard" || !state.ai.busy);
  const scanButton = byId<HTMLButtonElement>("scan-button");
  scanButton.disabled = busy || !canScan;
  const fileButton = byId<HTMLButtonElement>("scan-file");
  fileButton.disabled = busy || !canScan || !activeFile || (mode === "ai" && !activeFile.toLowerCase().endsWith(".py"));
  byId<HTMLButtonElement>("scan-selected").disabled = busy || !canScan;
  const aiScan = scan.aiScan;
  const aiCoverage = aiScan?.coverage;
  setText(byId("ai-scan-status"), aiScan ? "AI analysis · " + aiScan.complete + " of " + aiScan.total +
    " Python files completed · " + aiScan.findings + " observations · " + aiScan.phase +
    (aiCoverage ? ". " + aiCoverage.responses + "/" + aiCoverage.requests + " responses, " + aiCoverage.partial +
      " partial, " + aiCoverage.skipped + " chunks skipped, " + aiCoverage.rejected + " observations rejected." : "") +
    (aiScan.review ? " Evidence review · " + aiScan.review.reviewed + "/" + aiScan.review.requested + " reviewed." : "") +
    (aiScan.detail ? " " + aiScan.detail : "") : mode !== "standard" && (!state.ai.sourceContext || state.ai.mode === "off")
    ? "Enable a model and masked Python context in AI settings." : "");
  fileButton.title = activeFile ?? "Open a supported file in this workspace";
  setText(byId("file-status"), fileScan?.detail ?? "");
  byId("cancel-button").hidden = !busy;
  byId("banner").hidden = !engineReady || (scan.phase !== "failed" && fileScan?.phase !== "failed" &&
    !(state.health.level === "error" && ready && !busy));
  byId("progress-block").hidden = !running;
  if (running) {
    const progress = byId<HTMLProgressElement>("scan-progress");
    if (scan.counts.discovered > 0) {
      progress.max = scan.counts.discovered;
      progress.value = scan.counts.processed;
    } else {
      progress.removeAttribute("value");
    }
    setText(byId("progress-text"), scan.counts.discovered ? scan.counts.processed + " / " + scan.counts.discovered + " files" : "Finding files…");
  }
  byId("severity-summary").hidden = scan.finishedAt === null || scan.phase === "failed";
  const staleKey = JSON.stringify(state.stalePaths);
  if (lastCounts !== scan.findings || lastCountStale !== staleKey) {
    lastCounts = scan.findings;
    lastCountStale = staleKey;
    const active = scan.findings.filter((finding) => !finding.suppression && !stale(finding));
    const counts = countBySeverity(active);
    const suppressed = scan.findings.filter((finding) => finding.suppression).length;
    const staleCount = scan.findings.filter((finding) => !finding.suppression && stale(finding)).length;
    const badges = SEVERITIES.map((severity) => {
      const item = element("li", "sev-" + severity);
      item.append(element("strong", undefined, String(counts[severity])), element("span", undefined, severityLabels[severity]));
      return item;
    });
    byId("severity-counts").replaceChildren(...badges);
    setText(byId("suppressed-count"), [
      suppressed ? suppressed + " suppressed" : "",
      staleCount ? staleCount + " need a re-scan" : "",
    ].filter(Boolean).join(" · "));
  }
  byId("view-findings").hidden = !scan.findings.length;
  const threshold = state.policyThreshold;
  byId("policy-summary").hidden = !threshold || !workspace.trusted;
  if (threshold && workspace.trusted) {
    const label = severityLabels[threshold] + " or higher. ";
    if (!scan.finishedAt || scan.phase === "running" || scan.phase === "failed" || !scan.counts.scanned) {
      setText(byId("policy-result"), label + "A project scan with observed results is needed.");
    } else {
      const { active, suppressed, outdated } = severityPolicyCounts(scan.findings, threshold, stale);
      setText(byId("policy-result"), label + active + " active and " + suppressed + " suppressed within observed results." +
        (outdated ? " " + outdated + " at this threshold need a re-scan." : "") +
        (scan.phase === "completed" ? "" : " Coverage was limited."));
    }
  }
  renderCoverage();
  renderDependencyInventory();
}

function renderDependencyInventory(): void {
  const inventory = state?.dependencyInventory;
  byId("dependency-inventory").hidden = !inventory;
  if (!inventory) return;
  const total = inventory.pinned + inventory.unresolved;
  setText(byId("dependency-inventory-label"), "Dependency inventory · " + plural(total, "component"));
  setText(byId("dependency-summary"), [
    plural(inventory.manifests, "manifest") + " in the last project scan",
    inventory.pinned + " exact · " + inventory.unresolved + " unresolved",
    inventory.checked + " fully checked for advisories · " + inventory.advisories + " advisory IDs observed",
    ...Object.entries(inventory.advisoryCoverage ?? {}).map(([status, count]) =>
      plural(count, "manifest") + " with " + status.replaceAll("-", " ") + " advisory coverage"),
    ...(inventory.limited ? [plural(inventory.unread, "manifest") + " unread · " + inventory.omitted + " declarations omitted or dynamic · limited inventory"] : []),
    ...(total > inventory.preview.length ? ["Showing " + inventory.preview.length + " of " + total] : []),
  ].join(". ") + ". Declared dependencies only.");
  byId("dependency-preview").replaceChildren(...inventory.preview.map((entry) => element("li", undefined,
    entry.name + " · " + (entry.version ?? "Version unresolved") + " · " +
    (entry.advisories ? entry.advisories + " advisory IDs observed" : entry.checked ? "Advisory check complete" : "Advisory coverage unconfirmed"))));
  byId<HTMLButtonElement>("export-sbom").disabled = !state?.workspace.trusted || state.scan.phase === "running";
}

function renderEngineSetup(): void {
  if (!state?.engineSetup) return;
  const { phase, message, upgrade, fallback, canInstall, customConfigured, installing, components = [], semantic } = state.engineSetup;
  const missing = components.filter(({ state: status }) => status === "missing" || status === "failed");
  const installable = missing.some(({ source }) => source !== "explicit");
  const busy = installing || phase === "checking" || !state.workspace.trusted || state.healthChecking ||
    state.scan.phase === "running" || state.fileScan?.phase === "running";
  const install = byId<HTMLButtonElement>("engine-setup");
  const showSetup = !!canInstall && (phase === "unavailable" || !!upgrade || installable || !!installing);
  byId("engine-setup-actions").hidden = !showSetup || !state.workspace.trusted;
  install.disabled = !!busy;
  setText(install, installing ? "Setting up tools…" : upgrade ? "Update tools" : "Install missing tools");
  setText(byId("engine-overview-status"), !state.workspace.trusted ? "Trust this workspace in VS Code to check the local tools." :
    phase === "ready" && !upgrade && !fallback
      ? missing.length ? "Engine ready. Some optional checks need attention." : "Engine ready."
      : message);
  byId<HTMLButtonElement>("run-diagnostics").disabled = !!busy;
  byId<HTMLButtonElement>("choose-engine").disabled = !!busy;
  byId<HTMLButtonElement>("automatic-engine").disabled = !!busy;
  byId("automatic-engine").hidden = !customConfigured;
  setText(byId("engine-install-help"), canInstall
    ? "Managed setup uses 64-bit Python 3.14. You can reuse a compatible interpreter."
    : "Managed setup is available in local Windows x64 VS Code. Choose a compatible interpreter for this host.");
  const busyState = !!busy;
  const { ai } = state;
  const native = ai.mode === "auto" || (ai.mode === "local" && ai.localProvider === "ollama");
  const provider = native ? "Ollama" : ai.mode === "cloud" ? "Cloud" : "Local OpenAI-compatible";
  const aiStatus = ai.mode === "off" ? "Off" : !state.workspace.trusted ? "Requires trust" :
    native && ai.ollama.phase === "running" || !native && ai.models.length
      ? ai.models.some(({ name }) => name === ai.selectedModel) ? "Ready" : "Select a model"
      : native && ai.ollama.phase === "stopped" ? "Stopped" :
        native && ai.ollama.phase === "missing" ? "Unavailable" :
          !ai.endpoint || native && ["conflict", "unreachable", "failed"].includes(ai.ollama.phase) ? "Needs attention" : "Not connected";
  const aiDetail = ai.mode === "off" ? "" : [provider, ai.selectedModel].filter(Boolean).join(" · ");
  const signature = JSON.stringify([components, semantic, phase, busyState, canInstall, customConfigured, aiStatus, aiDetail]);
  const list = byId("setup-components-overview");
  if (list.dataset.setup === signature) return;
  list.dataset.setup = signature;
  const focused = list.contains(document.activeElement) ? (document.activeElement as HTMLElement).id : "";
  const labels = { engine: "Analysis engine", bandit: "Bandit", "pip-audit": "pip-audit", opengrep: "Opengrep", gitleaks: "Gitleaks" };
  const states = { unchecked: "Not checked", ready: "Ready", missing: "Missing", failed: "Needs attention", unavailable: "Unavailable" };
  function row(label: string, status: string, note?: string | null): HTMLLIElement {
    const item = element("li", "readiness-row");
    const heading = element("div", "readiness-heading");
    heading.append(element("strong", undefined, label), element("span", "readiness-state", status));
    item.appendChild(heading);
    if (note) item.appendChild(element("p", "status-detail", note));
    return item;
  }
  const componentRows = components.map((component) => {
    const { name, detail, state: status } = component;
    const label = name === "engine" && component.source === "managed" ? "Managed engine" : labels[name];
    const auditOff = name === "pip-audit" && status === "ready" && detail === "Advisory lookups are off.";
    const item = row(label, auditOff ? "Lookups off" : states[status],
      auditOff ? "Installed. Online advisory lookups are optional." : status === "ready" ? null : detail);
    const olderEngine = name === "engine" && status === "ready" && /^0\.8\.[0-4]$/.test(component.version ?? "");
    if (olderEngine) item.appendChild(element("p", "status-detail", customConfigured
      ? component.version + " is compatible. After updating, select Use automatic discovery to switch from the configured interpreter."
      : component.version + " is compatible. You can install the matching engine here."));
    if (canInstall && component.source !== "explicit" && (olderEngine || status === "missing" || status === "failed")) {
      const repair = action(olderEngine ? "Update engine to 0.8.5" : (status === "missing" ? "Set up " : "Repair ") + label,
        () => api.postMessage({ type: "repairComponent", name }), "link");
      repair.id = "setup-" + name;
      repair.disabled = busyState;
      item.appendChild(repair);
    }
    return item;
  });
  list.replaceChildren(...componentRows,
    row("Semantic analysis", semantic?.available ? "Ready" : phase === "ready" ? "Unavailable" : "Not checked"),
    row("AI assistance", aiStatus, aiDetail));
  if (focused) (document.getElementById(focused) ?? byId("readiness-summary")).focus({ preventScroll: true });
}

function renderLatestFix(): void {
  const update = state?.latestFix;
  byId("latest-fix").hidden = !update;
  if (!update) return;
  const verification: Record<string, string> = {
    fixed: "Saved and verified. The target finding cleared.",
    "not-fixed": "Saved. The target finding is still reported.",
    "verification-failed": "Changes saved. Review the verification warning in Code Sentinel Output.",
    "finding-observed-after-undo": "Original source restored. The finding was observed again.",
    "finding-not-confirmed-after-undo": "Original source restored. The scanner did not confirm the finding.",
  };
  setText(byId("latest-fix-status"), update.path + " · " + update.ruleId + ". " +
    (verification[update.verification] ?? "Changes saved. Scanner comparison unavailable. Review coverage and scan again."));
  byId("undo-last-fix").hidden = !update.canUndo;
}


function renderCoverage(): void {
  if (!state) return;
  const { scan } = state;
  const details = byId("scanner-coverage");
  details.hidden = scan.scanners.length === 0 && !scan.fileLimitReached && !scan.invalidFindings && !scan.coverageOmissions?.length;
  const limited = scan.scanners.filter(({ counts }) => counts.partial || counts.failed || counts.unavailable || counts.disabled).length;
  const signature = JSON.stringify([scan.scanners, scan.fileLimitReached, scan.invalidFindings, scan.coverageOmissions]);
  if (signature === lastCoverage) return;
  lastCoverage = signature;
  setText(byId("coverage-summary"), "Scanner coverage map" + (limited ? " · " + limited + " limited" : ""));
  setText(byId("coverage-notes"), [
    scan.fileLimitReached ? "The project exceeded the file limit. Some files were not scanned." : "",
    scan.invalidFindings ? "Some scanner records could not be read." : "",
    "Counts reflect file checks. A completed check covers the scanner's supported patterns.",
  ].filter(Boolean).join(" "));
  const labels = { complete: "Completed", partial: "Partial", failed: "Failed", unavailable: "Unavailable", disabled: "Disabled", "not-applicable": "Outside supported scope" } as const;
  const rows = scan.scanners.map(({ name, version, counts, details, locations }) => {
    const row = element("li");
    row.appendChild(element("strong", undefined, name + (version ? " " + version : "")));
    const groups = element("div", "coverage-groups");
    for (const status of Object.keys(labels) as Array<keyof typeof labels>) {
      const count = counts[status];
      if (!count) continue;
      const sample = locations?.[status] ?? [];
      const group = element("section", "coverage-group");
      group.appendChild(element("strong", undefined, `${labels[status]} · ${count}`));
      if (sample.length) group.appendChild(element("p", "status-detail coverage-paths", sample.join(" · ") +
        (count > sample.length ? ` · ${count - sample.length} more` : "")));
      groups.appendChild(group);
    }
    row.appendChild(groups);
    if (details.length) row.appendChild(element("p", "status-detail", details.join(" ")));
    const next = counts.unavailable ? "Check scanner installation in Settings, then re-scan." :
      counts.failed ? "Check the scanner and affected files, then re-scan." :
        counts.partial ? (name === "semantic" ? "Review unresolved constructs at the listed files and check related findings." : "Review the reported limits and inspect affected files.") :
          counts.disabled && name === "pip-audit" ? "Enable dependency advisory lookup in Settings if you want these checks." : null;
    if (next) row.appendChild(element("p", "status-detail", next));
    return row;
  });
  if (scan.coverageOmissions?.length) {
    const row = element("li");
    row.append(element("strong", undefined, "File skips and failures"), ...scan.coverageOmissions.map(({ path, reason }) =>
      element("p", "status-detail coverage-paths", path + " · " + reason)));
    rows.push(row);
  }
  byId("coverage-list").replaceChildren(...rows);
}

function renderResults(): void {
  if (!state) return;
  const { findings, phase } = state.scan;
  const list = byId("findings-list");
  const empty = byId("empty-state");
  const key = JSON.stringify([findings.length ? null : phase, showSuppressed, filters, sortKey, sortDirection, groupKey, page, state.stalePaths]);
  if (lastResults?.findings === findings && lastResults.key === key) return;
  lastResults = { findings, key };
  byId("toolbar").hidden = findings.length === 0;
  const candidates = showSuppressed ? findings : findings.filter((finding) => !finding.suppression);
  const visible = sortFindings(filterFindings(candidates, filters), sortKey, sortDirection);
  const pages = Math.max(1, Math.ceil(visible.length / pageSize));
  page = Math.min(page, pages - 1);
  const from = page * pageSize;
  const to = Math.min(from + pageSize, visible.length);
  setText(byId("result-count"), findings.length
    ? (visible.length > pageSize ? (from + 1) + "–" + to + " of " : "") + visible.length + (visible.length === 1 ? " match" : " matches")
    : "");
  // Slice across groups so group order and counts stay consistent across pages.
  const nodes: HTMLElement[] = [];
  let offset = 0;
  for (const group of groupFindings(visible, groupKey)) {
    const current = group.findings.slice(Math.max(0, from - offset), Math.max(0, to - offset));
    offset += group.count;
    if (!current.length) continue;
    const section = element("section");
    if (group.label) {
      const heading = element("h3", "group-title");
      heading.append(element("span", undefined, group.label), element("span", "group-count", String(group.count)));
      section.appendChild(heading);
    }
    const rows = element("ul", "group-list");
    rows.append(...current.map(findingRow));
    section.appendChild(rows);
    nodes.push(section);
  }
  const focusedId = (list.contains(document.activeElement) ? document.activeElement as HTMLElement : null)?.dataset.id;
  list.replaceChildren(...nodes);
  if (focusedId) (rowFor(focusedId) ?? byId("search")).focus({ preventScroll: true });
  highlightRow();
  byId("pagination").hidden = pages < 2;
  setText(byId("page-number"), (page + 1) + " / " + pages);
  byId<HTMLButtonElement>("prev-page").disabled = page === 0;
  byId<HTMLButtonElement>("next-page").disabled = page + 1 >= pages;
  empty.hidden = visible.length > 0;
  if (visible.length) return;
  if (candidates.length) {
    empty.replaceChildren(element("h2", undefined, "No findings match"), action("Clear filters", clearFilters));
  } else if (findings.length) {
    empty.replaceChildren(element("h2", undefined, "All findings are suppressed"),
      action("Show suppressed findings", () => {
        showSuppressed = true;
        byId<HTMLInputElement>("show-suppressed").checked = true;
        renderResults();
        byId("search").focus();
      }));
  } else {
    const title = phase === "idle" ? "Run a project scan to see findings" :
      phase === "running" ? "Project scan in progress" : "No findings recorded";
    const body = state.stalePaths.length ? "Source changed. Scan the project again." :
      phase === "partial" ? "Some checks could not finish. Review scanner coverage in Overview." :
      phase === "completed"
      ? "Review scanner coverage to see which checks ran." : "Active-file results also appear in VS Code Problems.";
    empty.replaceChildren(element("h2", undefined, title), element("p", "detail-note", body),
      action("Open overview", () => selectTab("overview", true)));
  }
}

function clearFilters(): void {
  filters.search = "";
  filters.severities = [...SEVERITIES];
  filters.minConfidence = "any";
  filters.source = "";
  byId<HTMLInputElement>("search").value = "";
  byId<HTMLSelectElement>("confidence").value = "any";
  byId<HTMLSelectElement>("finding-source").value = "";
  syncSeverityChips();
  changeFilters();
  byId("search").focus();
}

function findingRow(finding: FindingView): HTMLLIElement {
  const item = element("li", "finding-item");
  const row = action("", () => {
    selectedId = finding.id;
    detailOpen = true;
    highlightRow();
    renderDetail();
    if (window.matchMedia("(max-width: 679px)").matches) focusDetail();
  });
  row.className = "finding-row sev-" + finding.severity;
  row.dataset.id = finding.id;
  const meta = element("span", "finding-meta");
  meta.appendChild(severityBadge(finding.severity));
  const labels = [
    finding.suppression ? "Suppressed" : "",
    stale(finding) ? "Needs re-scan" : "",
    finding.fix?.status === "available" && !finding.suppression && !stale(finding) ? "Fix preview available" : "",
  ];
  for (const label of labels.filter(Boolean)) meta.appendChild(element("span", "meta-text", label));
  row.append(element("span", "finding-title", findingTitle(finding)),
    element("span", "finding-location meta-text", formatLocation(finding)), meta);
  item.appendChild(row);
  return item;
}

function rowFor(id: string): HTMLElement | undefined {
  return Array.from(byId("findings-list").querySelectorAll<HTMLElement>(".finding-row")).find((row) => row.dataset.id === id);
}

function highlightRow(): void {
  const list = byId("findings-list");
  const old = list.querySelector(".is-selected");
  old?.classList.remove("is-selected");
  old?.removeAttribute("aria-current");
  const selected = selectedId && rowFor(selectedId);
  if (selected) {
    selected.classList.add("is-selected");
    selected.setAttribute("aria-current", "true");
  }
}

function focusDetail(): void {
  byId("finding-detail").focus({ preventScroll: true });
  byId("finding-detail").scrollIntoView({ block: "start" });
}

function closeDetail(): void {
  detailOpen = false;
  renderDetail();
  const row = selectedId ? rowFor(selectedId) : undefined;
  (row ?? (byId("toolbar").hidden ? byId("tab-findings") : byId("search"))).focus();
}

function renderDetail(): void {
  const detail = byId("finding-detail");
  const finding = detailOpen ? state?.scan.findings.find(({ id }) => id === selectedId) : undefined;
  if (!finding && detail.contains(document.activeElement)) byId("tab-findings").focus();
  detail.hidden = !finding;
  detail.parentElement?.classList.toggle("detail-open", !!finding);
  if (!finding || !state) return;
  const ai = state.ai;
  const aiResult = ai.result?.subject === finding.id && ai.result.task !== "summary" ? ai.result : null;
  const scanner = state.scan.scanners.find(({ name }) => name === findingScanner(finding.ruleId));
  const counts = scanner?.counts;
  const limitedTrace = state.scan.phase === "partial" || state.scan.fileLimitReached ||
    Boolean(counts?.partial || counts?.failed || counts?.unavailable || counts?.disabled);
  const outdated = stale(finding);
  const simulation = state.fixSimulation?.id === finding.id ? state.fixSimulation : undefined;
  const impact = state.changeImpact?.id === finding.id ? state.changeImpact : undefined;
  const proposal = state.aiFix?.id === finding.id ? state.aiFix : undefined;
  const proposalBusy = proposal?.phase === "generating" || proposal?.phase === "simulating" || proposal?.phase === "applying";
  const canChange = state.workspace.trusted && !state.fixBusy && state.scan.phase !== "running" && state.scan.aiScan?.phase !== "running" && state.fileScan?.phase !== "running" &&
    state.fixSimulation?.phase !== "running" && state.changeImpact?.phase !== "running" && !proposalBusy;
  const canSimulate = canChange && state.engineSetup.phase === "ready" && !state.healthChecking;
  const showImpact = finding.path.toLowerCase().endsWith(".py") && state.changeImpactAvailable;
  const signature = JSON.stringify([finding, scanner?.version, limitedTrace, outdated, canChange, canSimulate,
    simulation, proposal, showImpact, impact, ai.mode, ai.sourceContext, ai.fixCodeContext, ai.busy, ai.pending === finding.id, aiResult,
    proposal?.phase === "generating" ? ai.status : null]);
  if (signature === lastDetail) return;
  lastDetail = signature;

  const sameFinding = detail.dataset.findingId === finding.id;
  const openPanels = new Set(sameFinding
    ? Array.from(detail.querySelectorAll<HTMLDetailsElement>("details[open][id]")).map(({ id }) => id) : []);
  const focusId = sameFinding && detail.contains(document.activeElement) ? (document.activeElement as HTMLElement)?.id : "";
  const previousQuestion = sameFinding ? detail.querySelector<HTMLSelectElement>("#ai-question")?.value : undefined;
  const header = element("div", "detail-header");
  header.appendChild(severityBadge(finding.severity));
  if (finding.suppression) header.appendChild(element("span", "meta-text", "Suppressed"));
  if (outdated) header.appendChild(element("span", "meta-text", "Needs re-scan"));
  const back = action("Back to findings", closeDetail, "link");
  back.classList.add("back-to-findings");
  const source = action("Open source", () => api.postMessage({ type: "openFinding", id: finding.id }));
  source.id = "open-source";
  const primary = element("div", "scan-actions");
  const manual = ai.mode === "off" || outdated || finding.suppression || !state.workspace.trusted;
  const suggest = action(proposal?.token ? "Review proposed fix" : manual
    ? "View built-in guidance" : proposal ? "Regenerate" : "Generate fix", () => {
    if (proposal?.token) byId("proposal-title").focus();
    else if (manual) openDetailSection("manual-fix-guidance", "manual-fix-summary");
    else api.postMessage({ type: "generateAiFix", id: finding.id });
  }, "primary");
  suggest.id = "generate-ai-fix";
  suggest.disabled = proposalBusy || (!manual && !proposal?.token && (!canChange || ai.busy));
  const explain = action("Explain finding", () => openDetailSection("finding-assistance", "finding-explanation-summary"));
  explain.id = "explain-finding";
  primary.append(suggest, explain, source);
  if (!outdated && !finding.suppression && (!ai.fixCodeContext || !ai.sourceContext || ai.mode === "off" || proposal?.phase === "manual")) {
    const settings = action(ai.mode === "off" ? "Enable AI in Settings" : "AI and source permissions", () => {
      selectTab("settings", true);
      byId<HTMLDetailsElement>("ai-context").open = true;
      byId(ai.mode === "off" ? "ai-mode" : !ai.sourceContext ? "ai-source" : "ai-code").focus();
    }, "link");
    primary.appendChild(settings);
  }
  const fix = finding.fix;
  const fixActions = element("div", "scan-actions");
  if (fix?.status === "available" && !outdated && !finding.suppression) {
    const preview = action("Preview built-in fix", () => api.postMessage({ type: "previewFix", id: finding.id }), "primary");
    preview.id = "preview-fix";
    preview.disabled = !canChange;
    const simulate = action("Simulate built-in fix", () => api.postMessage({ type: "simulateFix", id: finding.id }));
    simulate.id = "simulate-fix";
    simulate.disabled = !canSimulate;
    fixActions.append(preview, simulate);
  }
  const status = outdated ? "A file in this finding changed after analysis. Scan again to refresh the evidence." :
    finding.suppression ? "Suppression reason: " + finding.suppression.reason : "";
  const guidance = guidanceFor(finding);
  const cause = element("section", "detail-section");
  cause.append(element("h3", undefined, "Why it matters"), element("p", "detail-body", guidance.summary));
  const response = element("details", "disclosure");
  const steps = element("ol", "guidance-steps");
  steps.append(...guidance.steps.map((step) => element("li", undefined, step)));
  response.id = "manual-fix-guidance";
  response.open = openPanels.has(response.id) || !!simulation || proposal?.phase === "manual" || (!sameFinding && !!fixActions.childElementCount);
  const remediationTitle = element("summary", undefined, fixActions.childElementCount ? "Suggested fix and manual steps" : "Manual remediation");
  remediationTitle.id = "manual-fix-summary";
  response.appendChild(remediationTitle);
  if (fixActions.childElementCount) {
    response.append(element("p", "detail-note", "The built-in edit is checked against the saved file. Preview the diff before approving it."), fixActions);
  }
  if (ai.mode === "off" || !ai.sourceContext) response.appendChild(element("p", "detail-note", ai.mode === "off"
    ? "AI is disabled. These are built-in recommendations." : "Source context is off. AI can explain manual changes using finding evidence only."));
  response.appendChild(steps);
  if (/^B(?:303|324)$/.test(finding.ruleId)) {
    response.appendChild(element("h4", "detail-section", "Built-in example for password storage"));
    appendAnswerText(response, "\x60\x60\x60python\n" + PASSWORD_HASH_EXAMPLE + "\n\x60\x60\x60");
    response.appendChild(element("p", "detail-note", "This changes the stored record format. Tune the cost for your environment and migrate existing records before switching callers."));
  }
  const description = element("p", "detail-body", finding.message);
  const generic = finding.message.startsWith("Bandit flagged this security pattern.");
  const location = element("p", "finding-location detail-note", formatLocation(finding));

  const technical = element("details", "disclosure");
  technical.id = "finding-technical";
  technical.open = openPanels.has(technical.id);
  const meta = element("dl", "detail-meta");
  appendMeta(meta, "Rule", finding.ruleId + (finding.ruleName ? " · " + finding.ruleName : ""));
  appendMeta(meta, "Weakness (CWE)", finding.cwe === null ? "Unreported" : "CWE-" + finding.cwe);
  appendMeta(meta, "Detection source", (finding.ruleId.startsWith("AI-") ? "AI analysis" : findingScanner(finding.ruleId)) +
    (scanner?.version ? " " + scanner.version : ""));
  appendMeta(meta, "Confidence", severityLabels[finding.confidence]);
  appendMeta(meta, "Priority", priorityScore(finding) + " / 93. Based on severity, confidence, trace evidence and scanner agreement.");
  if (finding.lineRange.length > 1) appendMeta(meta, "Also reported on", finding.lineRange.join(", "));
  const technicalTitle = element("summary", undefined, "Technical details");
  technicalTitle.id = "finding-technical-summary";
  technical.append(technicalTitle, meta);
  if (generic) technical.appendChild(description);
  if (fix && (fix.status !== "available" || !finding.suppression && !outdated)) {
    technical.appendChild(element("p", "detail-note", fix.reason));
  }
  const nodes: HTMLElement[] = [back, header, element("h2", "detail-title", findingTitle(finding)), ...(generic ? [] : [description]), location, primary];
  if (status) nodes.push(element("p", "detail-note", status));
  nodes.push(response);
  if (simulation && (!outdated || simulation.phase === "running")) {
    const result = element("section", "detail-section");
    result.appendChild(element("h3", undefined, "Built-in fix simulation"));
    const details = element("div");
    details.setAttribute("role", "status");
    if (simulation.phase === "completed") {
      const { before, after, added, removed, checks } = simulation.comparison;
      const summary = element("dl", "detail-meta");
      appendMeta(summary, "Original", plural(before.findings, "finding") + " across comparable checks");
      appendMeta(summary, "After", plural(after.findings, "finding") + " across comparable checks");
      appendMeta(summary, "Target at this line", !before.target ? "Original scan did not reproduce the target" :
        after.target ? "Still reported after the change" : "No longer reported after the change");
      details.append(summary, element("p", "detail-note", "Single-file checks in isolation. Project-wide analysis and advisory lookups were outside this comparison. Deltas require complete checks with matching versions."));
      const coverage = element("ul", "coverage-list");
      for (const check of checks) {
        coverage.appendChild(element("li", undefined, `${check.name} · original ${check.before.replaceAll("-", " ")} (${check.beforeFindings}) · after ${check.after.replaceAll("-", " ")} (${check.afterFindings})` +
          (check.comparable ? " · compared" : " · excluded from delta")));
      }
      details.appendChild(coverage);
      for (const [label, { groups, locations }] of [["Added", added], ["Removed", removed]] as const) {
        if (!groups) continue;
        const list = element("ul", "reference-list");
        list.append(...locations.map(({ ruleId, line, count }) =>
          element("li", undefined, ruleId + " · line " + line + (count > 1 ? " · " + plural(count, "observation") : ""))));
        details.append(element("p", "detail-note", label + " · grouping by rule and line"), list);
        if (groups > locations.length) details.appendChild(element("p", "detail-note", "Showing " + locations.length + " of " + groups + " groups."));
      }
    } else {
      details.appendChild(element("p", "detail-note", simulation.message));
    }
    result.appendChild(details);
    if (showImpact && simulation.phase === "completed") {
      result.appendChild(action("Review potential change impact", () => {
        const panel = document.getElementById("change-impact") as HTMLDetailsElement | null;
        if (panel) {
          panel.open = true;
          byId("change-impact-summary").focus();
        }
      }, "link"));
    }
    if (simulation.phase === "running") {
      const cancel = action("Cancel simulation", () => api.postMessage({ type: "cancelFixSimulation" }));
      cancel.id = "cancel-fix-simulation";
      result.appendChild(cancel);
    }
    nodes.push(result);
  }
  if (proposal) {
    const panel = element("section", "detail-section");
    const heading = element("h3", undefined, proposal.token ? "Suggested fix" :
      proposal.phase === "apply-failed" ? "Fix could not be applied" :
        proposal.phase === "write-unconfirmed" ? "Editor state unconfirmed" : "Fix guidance");
    heading.id = "proposal-title";
    heading.tabIndex = -1;
    panel.appendChild(heading);
    const status = element("p", "detail-note", proposal.phase === "generating" && ai.busy ? ai.status : proposal.message);
    status.setAttribute("role", "status");
    panel.appendChild(status);
    if (proposal.coverage?.length) panel.appendChild(element("p", "detail-note", "Comparable scanners · " + proposal.coverage.join(", ")));
    if (proposal.rationale) appendAnswerText(panel, proposal.rationale);
    if (/^B(?:303|324)$/.test(finding.ruleId)) panel.appendChild(element("p", "detail-note",
      "For passwords, check salt generation and storage. Python scrypt returns bytes. Use .hex() for text storage. See the built-in example below."));
    const notes = element("details", "disclosure");
    notes.id = "proposal-notes";
    notes.open = openPanels.has(notes.id) || proposal.phase === "manual";
    if (proposal.manualCode) {
      const code = element("textarea", "manual-code");
      const previous = sameFinding && detail.querySelector<HTMLTextAreaElement>(".manual-code");
      code.defaultValue = proposal.manualCode;
      if (previous && previous.defaultValue === proposal.manualCode) code.value = previous.value;
      code.setAttribute("aria-label", "Edit suggestion for manual review");
      code.rows = Math.min(16, Math.max(4, code.value.split("\n").length + 1));
      code.spellcheck = false;
      const copy = action("Copy for manual review", async () => {
        try {
          await navigator.clipboard.writeText(code.value);
          copy.textContent = "Copied";
        } catch { copy.textContent = "Select the text and press Ctrl+C"; }
      });
      panel.append(element("p", "detail-note", "Editable suggestion for manual review. Changes here stay in this panel."), code, copy);
    }
    const notesTitle = element("summary", undefined, "Review notes");
    notesTitle.id = "proposal-notes-summary";
    notes.appendChild(notesTitle);
    for (const [title, entries] of [["Assumptions", proposal.assumptions], ["Limitations and side effects", proposal.limitations],
        ["Manual follow-up", proposal.followUp]] as const) {
      const useful = entries?.filter((entry) => entry.trim() && !/^(none|n\/a|null|no (assumptions|limitations|follow[- ]?up)( needed)?)\.?$|^\x60{3}\w*$/i.test(entry.trim()));
      if (!useful?.length) continue;
      const list = element("ul", "guidance-steps");
      for (const entry of useful) {
        const item = element("li");
        appendAnswerText(item, entry);
        list.appendChild(item);
      }
      notes.append(element("h4", undefined, title), list);
    }
    if (proposal.token && !outdated && !finding.suppression) {
      const token = proposal.token;
      const controls = element("div", "scan-actions");
      for (const [type, label, enabled] of [
        ["openAiFix", proposal.reviewed ? "Review changes" : "Preview changes", canChange],
        ["editAiFix", "Edit fix", canChange],
        ["copyAiFix", "Copy code", canChange],
        ["reviewAiFix", "Discuss patch in Assistant", canChange && !ai.busy && ai.sourceContext],
        ["simulateAiFix", "Simulate fix", canSimulate],
        ["applyAiFix", "Apply changes",
          canSimulate && (proposal.verified || proposal.unverified) && proposal.reviewed],
        ["discardAiFix", "Discard", canChange],
      ] as const) {
        const control = action(label, () => api.postMessage({ type, token }),
          type === "applyAiFix" && enabled || type === "openAiFix" && !proposal.reviewed ? "primary" : "secondary");
        control.id = type;
        control.disabled = !enabled;
        if (!enabled) control.title = type === "applyAiFix" && !proposal.reviewed ? "Preview changes before applying." :
          type === "reviewAiFix" && !ai.sourceContext ? "Enable source context in Settings." :
          !canChange || ai.busy ? "Wait for the current operation to finish." :
          !canSimulate ? "Check engine setup in Overview." : proposal.message;
        controls.appendChild(control);
      }
      const regenerate = action("Regenerate", () => api.postMessage({ type: "generateAiFix", id: finding.id }));
      regenerate.id = "regenerate-ai-fix";
      regenerate.disabled = !canChange || ai.busy;
      controls.appendChild(regenerate);
      if (proposal.reviewed && proposal.unverified && !proposal.coverage) {
        panel.appendChild(element("p", "detail-note", "No completed comparison. Simulate the fix before applying if possible."));
      }
      panel.appendChild(controls);
      const apply = controls.querySelector<HTMLButtonElement>("#applyAiFix");
      if (apply?.disabled) {
        const reason = element("p", "detail-note", "Apply unavailable. " + apply.title);
        reason.id = "apply-reason";
        reason.setAttribute("role", "status");
        apply.setAttribute("aria-describedby", reason.id);
        panel.appendChild(reason);
      }
    }
    if (proposal.phase === "simulating" || proposal.phase === "generating") {
      const cancel = action(proposal.phase === "simulating" ? "Cancel simulation" : "Cancel generation",
        () => api.postMessage({ type: "cancelFixSimulation" }));
      cancel.id = "cancel-ai-fix";
      panel.appendChild(cancel);
    }
    if (notes.childElementCount > 1) panel.appendChild(notes);
    nodes.splice(nodes.indexOf(response), 0, panel);
  }
  if (finding.trace?.length) {
    const evidence = evidenceGraph(finding, finding.trace, scanner?.version, Boolean(limitedTrace));
    evidence.open = openPanels.has(evidence.id);
    nodes.push(evidence);
  }
  if (finding.aiReview) {
    const review = finding.aiReview;
    const section = element("section", "detail-section");
    section.append(element("h3", undefined, "AI evidence review"), element("p", "detail-note",
      review.assessment.replaceAll("-", " ") + " · line " + review.line + ". Model assessment for review."));
    nodes.push(section);
  }
  if (showImpact || impact) {
    const panel = element("details", "disclosure");
    panel.id = "change-impact";
    panel.open = openPanels.has(panel.id);
    const summary = element("summary", undefined, "Potential change impact");
    summary.id = "change-impact-summary";
    const check = action("Check local import relationships", () => api.postMessage({ type: "inspectChangeImpact", id: finding.id }));
    check.id = "run-change-impact";
    check.disabled = !canSimulate || !showImpact || outdated;
    panel.append(summary, element("p", "detail-note", "Look for files that import this saved Python file directly or through other files. " +
      "Dynamic imports, runtime behavior and files outside the bounded search are beyond this check."), check);
    if (impact && (!outdated || impact.phase === "running")) {
      const status = element("div");
      status.setAttribute("role", "status");
      panel.appendChild(status);
      if (impact.phase === "completed") {
        const { filesInspected, filesSkipped, limited, relationships } = impact.result;
        status.appendChild(element("p", "detail-note", plural(filesInspected, "Python file") + " inspected" +
          (filesSkipped ? " · " + plural(filesSkipped, "file") + " skipped" : "") +
          (limited ? " · Search or binding coverage limited" : "") + "."));
        if (!relationships.length) {
          status.appendChild(element("p", "detail-note", "This check found no supported local import relationships."));
        }
        const list = element("ul", "evidence-observations");
        for (const [index, edge] of relationships.entries()) {
          const row = element("li", "evidence-node");
          const link = action(edge.path + ":" + edge.line, () => api.postMessage({ type: "openImpactLocation", id: finding.id, index }), "link");
          link.id = "impact-location-" + index;
          link.setAttribute("aria-label", "Open import at " + edge.path + ":" + edge.line);
          row.append(link, element("span", "meta-text", "Imports " + edge.imports + (edge.hops === 1 ? " · Direct" : " · " + edge.hops + " hops")));
          for (const [caller, site] of edge.callers.entries()) {
            const call = action(site.function + "() · line " + site.line,
              () => api.postMessage({ type: "openImpactLocation", id: finding.id, index, caller }), "link");
            call.id = "impact-caller-" + index + "-" + caller;
            call.setAttribute("aria-label", "Open call using the import in " + site.function + " at " + edge.path + ":" + site.line);
            row.appendChild(call);
          }
          list.appendChild(row);
        }
        if (list.childElementCount) panel.appendChild(list);
      } else {
        status.appendChild(element("p", "detail-note", impact.message));
      }
      if (impact.phase === "running") {
        const cancel = action("Cancel change impact check", () => api.postMessage({ type: "cancelChangeImpact" }));
        cancel.id = "cancel-change-impact";
        panel.appendChild(cancel);
      }
    }
    nodes.push(panel);
  }
  nodes.push(technical);

  const assistance = element("details", "disclosure");
  assistance.id = "finding-assistance";
  assistance.open = openPanels.has(assistance.id);
  const explanationTitle = element("summary", undefined, "Finding explanation");
  explanationTitle.id = "finding-explanation-summary";
  assistance.append(explanationTitle, cause);
  appendFindingAi(assistance, finding, aiResult, previousQuestion, outdated);
  if (!outdated) {
    const discuss = action("Discuss with Assistant", () => {
      api.postMessage({ type: "assistantFinding", id: finding.id });
      selectTab("assistant", true);
    }, "link");
    discuss.id = "discuss-finding";
    assistance.appendChild(discuss);
  }
  nodes.push(assistance);
  const suppression = action(finding.suppression ? "Restore finding" : "Suppress finding",
    () => api.postMessage({ type: "toggleSuppression", id: finding.id }), "link");
  suppression.id = "toggle-suppression";
  suppression.disabled = !canChange || (outdated && !finding.suppression);
  suppression.classList.add("detail-section");
  nodes.push(suppression);
  detail.replaceChildren(...nodes);
  detail.dataset.findingId = finding.id;
  if (focusId) {
    const target = document.getElementById(focusId);
    if (target?.matches(":enabled, summary")) target.focus({ preventScroll: true });
    else if ((["generate-ai-fix", "regenerate-ai-fix", "simulateAiFix"].includes(focusId)) && document.getElementById("cancel-ai-fix")) {
      byId("cancel-ai-fix").focus({ preventScroll: true });
    } else if (focusId === "cancel-ai-fix") byId("generate-ai-fix").focus({ preventScroll: true });
    else if (focusId === "simulate-fix" && simulation?.phase === "running") byId("cancel-fix-simulation").focus({ preventScroll: true });
    else if (focusId === "cancel-fix-simulation" && document.getElementById("simulate-fix")) byId("simulate-fix").focus({ preventScroll: true });
    else if (focusId === "run-change-impact" && impact?.phase === "running") byId("cancel-change-impact").focus({ preventScroll: true });
    else if (focusId === "cancel-change-impact" && showImpact) byId("run-change-impact").focus({ preventScroll: true });
    else if (focusId === "ask-ai" || focusId === "cancel-finding-ai") {
      byId("ai-question").focus({ preventScroll: true });
    } else {
      detail.focus({ preventScroll: true });
    }
  }
}

function openDetailSection(id: string, summary: string): void {
  byId<HTMLDetailsElement>(id).open = true;
  byId(summary).focus();
}

function evidenceGraph(finding: FindingView, trace: NonNullable<FindingView["trace"]>, version: string | null | undefined,
  limited: boolean): HTMLDetailsElement {
  const graph = element("details", "disclosure");
  graph.id = "finding-trace";
  const summary = element("summary", undefined, "Evidence graph · " + plural(trace.length, "step"));
  summary.id = "evidence-graph-summary";
  const path = element("ol", "evidence-path");
  const roles = {
    source: ["Input source", ""], assignment: ["Assignment", "Value assigned"],
    argument: ["Argument", "Value passed to call"], return: ["Return", "Value returned"],
    "call result": ["Call result", "Returned value received"], sink: ["Sink", "Value reaches the reported operation"],
  };
  trace.forEach((step, index) => {
    const row = element("li", "evidence-step");
    const [role, edge] = roles[step.kind];
    if (index > 0) row.appendChild(element("span", "evidence-edge", edge));
    const button = action(step.path + ":" + step.line,
      () => api.postMessage({ type: "openTraceStep", id: finding.id, index }), "link");
    button.id = "trace-step-" + index;
    button.setAttribute("aria-label", role + " at " + step.path + ":" + step.line);
    const node = element("div", "evidence-node");
    node.append(element("strong", undefined, role), button);
    row.appendChild(node);
    path.appendChild(row);
  });
  graph.append(summary, element("p", "detail-note", "Semantic analyzer" + (version ? " " + version : "") +
    " · " + severityLabels[finding.confidence] + " confidence. This inferred path covers supported code only. " +
    "Check that the input can reach this operation at runtime."), path);
  if (limited) graph.appendChild(element("p", "detail-note", "Scan coverage is incomplete. See Overview for gaps."));
  if (finding.related?.length) {
    const branch = element("section", "evidence-branch");
    const list = element("ul", "evidence-observations");
    finding.related.slice(0, 20).forEach((observation, index) => {
      const row = element("li", "evidence-node");
      const button = action(observation.path + ":" + observation.line,
        () => api.postMessage({ type: "openRelatedObservation", id: finding.id, index }), "link");
      button.id = "evidence-observation-" + index;
      const rule = observation.scanner + " " + observation.ruleId;
      button.setAttribute("aria-label", rule + " at " + observation.path + ":" + observation.line);
      row.append(element("strong", undefined, rule), button);
      if (observation.confidence) row.appendChild(element("span", "meta-text", severityLabels[observation.confidence] + " confidence"));
      if (observation.severity) row.appendChild(element("span", "meta-text", severityLabels[observation.severity] + " severity"));
      list.appendChild(row);
    });
    branch.append(element("h3", undefined, "Correlated at the sink"),
      element("p", "detail-note", "Separate scanner observations on the same line for the same weakness class."), list);
    if (finding.related.length > 20) branch.appendChild(element("p", "detail-note", "Showing 20 of " + finding.related.length + " observations."));
    graph.appendChild(branch);
  }
  return graph;
}


const tasks: ReadonlyArray<readonly [AiFindingTask, string]> = [
  ["explain", "Explain this finding"], ["cause", "What causes this?"], ["impact", "What could be affected?"],
  ["trace", "Explain the evidence path"], ["remediation", "What should I change?"], ["proposal", "Recommend a fix"],
];
const sectionNames: Record<AiSectionKind, string> = {
  explanation: "Explanation", cause: "Cause", impact: "Impact", trace: "Evidence path",
  remediation: "Remediation", summary: "Project summary",
  answer: "Response",
  "possible-risk": "Risk", "finding-assessment": "Assessment", "safer-alternative": "Safer alternative",
};

function appendFindingAi(container: HTMLElement, finding: FindingView, result: AiAnswer | null, previous: string | undefined, outdated: boolean): void {
  if (!state) return;
  const ai = state.ai;
  const select = element("select");
  select.id = "ai-question";
  select.setAttribute("aria-label", "Assistance question");
  for (const [task, label] of tasks) select.add(new Option(label, task));
  select.value = previous ?? result?.task ?? "explain";
  const ask = action(ai.mode === "off" ? "Show guidance" : "Ask", () => {
    api.postMessage({ type: "askAi", id: finding.id, task: select.value as AiFindingTask });
  });
  ask.id = "ask-ai";
  ask.disabled = ai.busy || outdated;
  const controls = element("div", "assistance-controls");
  controls.append(select, ask);
  container.appendChild(controls);
  if (ai.pending === finding.id) {
    const cancel = action("Cancel request", () => api.postMessage({ type: "cancelAi" }));
    cancel.id = "cancel-finding-ai";
    container.appendChild(element("p", "detail-note", "Waiting for assistance…"));
    container.lastElementChild?.setAttribute("role", "status");
    container.appendChild(cancel);
  }
  if (result) {
    appendAiAnswer(container, result);
    if (result.proposal && !outdated && !finding.suppression && finding.fix?.status === "available") {
      container.appendChild(action("Preview supported edit", () => api.postMessage({ type: "previewFix", id: finding.id })));
    }
  }
}

function appendAnswerText(container: HTMLElement, text: string): void {
  // Model output is always text, including HTML inside fenced examples.
  const parts = text.split(/\x60{3}(?:[\w+-]+)?[ \t]*\r?\n([\s\S]*?)\x60{3}/g);
  parts.forEach((part, index) => {
    if (!part.trim()) return;
    if (index % 2 === 0) {
      container.appendChild(element("p", "detail-body answer-text", part.trim()));
      return;
    }
    const code = element("pre", "answer-code", part.trimEnd());
    code.tabIndex = 0;
    const copy = action("Copy code", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent ?? "");
        copy.textContent = "Copied";
      } catch { copy.textContent = "Select the code and press Ctrl+C"; }
    });
    container.append(code, copy);
  });
}

function appendAiAnswer(container: HTMLElement, answer: AiAnswer): void {
  const title = answer.source === "deterministic" ? "Built-in guidance" :
    answer.task === "second-opinion" ? "AI code review" : answer.task === "conversation" ? "AI Assistant" : "Security analysis";
  container.appendChild(element("p", "detail-body strong", title));
  if (answer.model) container.appendChild(element("p", "detail-note",
    (answer.source === "local" ? "Local" : "Cloud") + " · " + answer.model +
    (answer.latencyMs === undefined ? "" : " · " + formatDuration(answer.latencyMs))));
  if (answer.message) container.appendChild(element("p", "detail-note", answer.message));
  const used = new Set<string>();
  for (const section of answer.sections) {
    if (section.kind !== "answer") container.appendChild(element("h4", "detail-section", sectionNames[section.kind]));
    appendAnswerText(container, section.text);
    for (const ref of section.references) used.add(ref);
  }
  const list = element("ul", "reference-list");
  for (const reference of answer.evidence) {
    if (reference.label && used.has(reference.id)) list.appendChild(element("li", undefined, reference.id + " · " + reference.label));
  }
  if (list.childElementCount) {
    const references = element("details", "disclosure");
    references.append(element("summary", undefined, "Referenced evidence"), list);
    container.appendChild(references);
  }
}

function renderAi(): void {
  if (!state) return;
  const { ai, scan, workspace } = state;
  const off = ai.mode === "off";
  const cloud = ai.mode === "cloud";
  const automatic = ai.mode === "auto";
  const modelLabel = ai.selectedModel && !ai.status.includes(ai.selectedModel) ? " · " + ai.selectedModel : "";
  setText(byId("ai-status"), off ? "AI disabled. Built-in guidance is available." :
    ai.pending === PROJECT_AI_SUBJECT ? "Preparing the project summary…" :
      modeLabels[ai.mode] + " AI" + modelLabel + ". " + ai.status);
  byId<HTMLButtonElement>("ai-summary").disabled = ai.busy || scan.finishedAt === null ||
    scan.phase === "failed" || state.stalePaths.length > 0;
  byId("ai-summary").title = state.stalePaths.length ? "Scan the project again to refresh the summary." :
    ai.busy ? "Wait for the current AI request." : "Summarize the latest project scan";
  byId("ai-summary").hidden = scan.finishedAt === null || scan.phase === "failed";
  byId("ai-cancel").hidden = !ai.busy;
  const answer = ai.projectResult?.subject === PROJECT_AI_SUBJECT && ai.projectResult.task === "summary" ? ai.projectResult : null;
  const signature = JSON.stringify(answer);
  if (signature !== lastProject) {
    lastProject = signature;
    const result = byId("ai-project-result");
    result.hidden = !answer;
    result.replaceChildren();
    if (answer) appendAiAnswer(result, answer);
  }
  if (tab !== "settings") return;
  setText(byId("ai-health-status"), ai.status);
  byId<HTMLSelectElement>("ai-mode").value = ai.mode;
  byId("ai-config").hidden = off;
  byId("ai-provider-field").hidden = ai.mode !== "local";
  byId<HTMLSelectElement>("ai-provider").value = ai.localProvider;
  byId("ai-endpoint").hidden = automatic;
  byId("ai-key").hidden = !ai.endpoint || automatic || (!cloud && ai.localProvider !== "openai");
  setText(byId("ai-endpoint-label"), (cloud ? "OpenAI-compatible provider · " : "") +
    (ai.endpoint ?? "Set an endpoint to connect."));
  byId<HTMLInputElement>("ai-source").checked = ai.sourceContext;
  byId<HTMLInputElement>("ai-code").checked = ai.fixCodeContext;
  byId<HTMLInputElement>("ai-code").disabled = !ai.sourceContext;
  setText(byId("ai-privacy"), cloud ?
    "Each cloud request requires approval. Requests use normalized findings and file aliases. API keys are stored in VS Code." :
    "Requests go to a loopback address. External providers require trust before inference.");
  byId("ai-cancel-settings").hidden = !ai.busy;
  for (const id of ["ai-refresh", "ai-test"]) {
    byId<HTMLButtonElement>(id).disabled = ai.busy || !workspace.trusted || !ai.endpoint;
  }

  const models = byId<HTMLSelectElement>("ai-model");
  const modelKey = JSON.stringify([ai.models, ai.selectedModel, ai.configuredModel]);
  if (modelKey !== lastModels) {
    lastModels = modelKey;
    const options = ai.models.map(({ name, bytes }) => new Option(name +
      (bytes === null ? "" : " · " + (bytes / 1e9).toFixed(2) + " GB"), name));
    if (!options.some(({ value }) => value === ai.selectedModel)) {
      options.unshift(new Option(ai.selectedModel ? ai.selectedModel + " (configured)" :
        ai.models.length ? "Select a model" : "Refresh to list models", ""));
      options[0].disabled = true;
    }
    models.replaceChildren(...options);
  }
  models.value = ai.models.some(({ name }) => name === ai.selectedModel) ? ai.selectedModel ?? "" : "";
  models.disabled = ai.busy || !workspace.trusted || !ai.models.length;
  const native = !off && !cloud && (automatic || ai.localProvider === "ollama");
  const local = ai.ollama;
  const running = local.phase === "running";
  const unavailable = ai.busy || !workspace.trusted || !ai.endpoint;
  byId("ollama-settings").hidden = !native;
  byId("ollama-managed").hidden = !local.manage;
  const setupStatus = local.version ? "Ollama " + local.version + " · " + local.detail :
    local.detail === ai.status ? "" : local.detail;
  setText(byId("ollama-status"), setupStatus);
  byId("ollama-status").hidden = !setupStatus;
  const autoStart = byId<HTMLInputElement>("ollama-autostart");
  autoStart.checked = local.autoStart;
  autoStart.disabled = unavailable;
  for (const [id, hidden, disabled] of [
    ["install", !local.manage || running || local.installed, unavailable],
    ["start", !local.manage || running, unavailable || !local.installed],
    ["stop", !local.owned, unavailable],
    ["recheck", false, unavailable],
    ["executable", false, unavailable],
    ["store", false, unavailable],
    ["download", !native, unavailable || !running],
    ["test", !native, unavailable || !(models.value || (local.autoStart && !running && ai.configuredModel)) ||
      (!running && !local.autoStart)],
    ["remove", !native || !running || !models.value, unavailable],
  ] as const) {
    const button = byId<HTMLButtonElement>("ollama-" + id);
    button.hidden = hidden;
    button.disabled = disabled;
  }
  byId("ai-test").hidden = native;
  byId("ai-refresh").hidden = native;
  setText(byId("ai-model-info"), ai.configuredModel && !models.value
    ? running || ai.models.length ? "The saved model is unavailable. Select an installed model." :
      "Model availability will be checked when Ollama starts."
    : "");
}

function appendMeta(list: HTMLElement, label: string, value: string): void {
  const row = element("div", "detail-meta-row");
  row.append(element("dt", undefined, label), element("dd", undefined, value));
  list.appendChild(row);
}

function renderAssistant(): void {
  if (!state?.ai.assistant) return;
  const { ai, scan, stalePaths, workspace } = state;
  const assistant = ai.assistant;
  const chatting = ai.pending === CONVERSATION_AI_SUBJECT;
  const protocol = ai.mode === "cloud" ? "Cloud provider" :
    ai.mode === "auto" || ai.localProvider === "ollama" ? "Local Ollama" : "Local OpenAI-compatible";
  const provider = ai.mode === "off" ? "AI disabled · Built-in guidance" :
    protocol + " · " + (ai.selectedModel ?? "No model selected");
  setText(byId("assistant-provider"), provider);
  setText(byId("assistant-context"), assistant.label);
  setText(byId("assistant-status"), ai.busy && !chatting ? "Another AI action is in progress." : assistant.status);
  setText(byId("assistant-shape"), assistant.shape ?? "");
  byId("assistant-shape-details").hidden = !assistant.shape;
  byId("assistant-review-controls").hidden = !assistant.shape || assistant.context === "finding";
  byId<HTMLButtonElement>("assistant-review").disabled = ai.busy || ai.mode === "off" || !workspace.trusted;
  for (const [id, context] of [["assistant-general", "general"], ["assistant-project", "project"],
    ["assistant-selection", "selection"]] as const) {
    byId(id).setAttribute("aria-pressed", String(assistant.context === context || (context === "selection" && assistant.context === "review")));
  }
  byId<HTMLButtonElement>("assistant-project").disabled = scan.finishedAt === null ||
    (scan.phase !== "completed" && scan.phase !== "partial") || stalePaths.length > 0;
  byId<HTMLButtonElement>("assistant-selection").disabled = !workspace.trusted;
  byId("assistant-cancel").hidden = !chatting;
  byId("assistant-retry").hidden = !assistant.turns.length;
  byId<HTMLButtonElement>("assistant-retry").disabled = ai.busy;
  byId("assistant-new").hidden = !assistant.turns.length;
  byId("assistant-clear").hidden = !assistant.turns.length && assistant.context === "general";
  const question = byId<HTMLTextAreaElement>("assistant-question");
  if (lastAssistantContext && lastAssistantContext !== assistant.label) question.value = "";
  lastAssistantContext = assistant.label;
  byId<HTMLButtonElement>("assistant-send").disabled = ai.busy || !question.value.trim();
  if (lastAssistantTurns === assistant.turns || JSON.stringify(lastAssistantTurns) === JSON.stringify(assistant.turns)) return;
  lastAssistantTurns = assistant.turns;
  const transcript = byId("assistant-turns");
  const follow = document.documentElement.scrollHeight - window.scrollY - innerHeight < 160 ||
    document.activeElement === question;
  transcript.replaceChildren(...assistant.turns.map(({ question, answer }, index) => {
    const turn = element("article", "assistant-turn");
    turn.appendChild(element("p", "assistant-question", question));
    if (answer) appendAiAnswer(turn, answer);
    else if (index === assistant.turns.length - 1 && chatting) {
      turn.appendChild(element("p", "status-detail", "Waiting for a response…"));
    }
    return turn;
  }));
  if (transcript.childElementCount && follow) {
    byId("assistant-form").scrollIntoView({ block: "nearest" });
  }
}

function renderHistory(): void {
  if (!state) return;
  const { scan, workspace, fileScan } = state;
  const busy = scan.phase === "running" || fileScan?.phase === "running";
  byId("export-report").hidden = scan.finishedAt === null || busy;
  for (const id of ["scan-history", "manage-suppressions"]) {
    byId<HTMLButtonElement>(id).disabled = busy || !workspace.trusted || !workspace.folders.length ||
      (!!state.engineSetup && state.engineSetup.phase !== "ready");
  }
  const recent = scan.history?.recent ?? [];
  const signature = JSON.stringify([recent, scan.findingsRefreshed]);
  if (signature === lastHistory) return;
  lastHistory = signature;
  setText(byId("history-status"), recent.length
    ? "Each row compares against its recorded baseline. Possibly moved findings stay unobserved. External advisory differences are tracked separately from code remediation."
    : scan.findingsRefreshed ? "File re-scans updated the current results. Browse saved scans to see earlier project comparisons."
      : "Run a project scan to build a local history, or browse scans saved in earlier sessions.");
  byId("history-list").replaceChildren(...recent.map((entry) => {
    const row = element("li");
    const baseline = recent.find(({ id }) => id === entry.baselineId);
    const comparison = entry.baselineId === null ? "No comparable baseline" :
      "Baseline #" + entry.baselineId + (baseline ? " · " + formatDate(baseline.finishedAt) : "");
    const details = [
      entry.phase === "completed" ? "Complete" : entry.phase === "partial" ? "Limited coverage" : entry.phase,
      entry.new + " new", entry.recurring + " recurring",
      entry.potentiallyResolved === null ? "Resolution comparison unavailable" : entry.potentiallyResolved + " potentially resolved",
    ];
    if (entry.unobserved != null) details.push(entry.unobserved + " unobserved");
    if (entry.possiblyMoved) details.push(entry.possiblyMoved + " possibly moved");
    if (entry.advisoriesNotObserved) details.push(entry.advisoriesNotObserved + " advisories no longer observed");
    if (entry.advisoriesWithChangedDeclarations) details.push(entry.advisoriesWithChangedDeclarations + " of those on manifests with changed exact declarations");
    if (entry.suppressed != null) details.push(entry.suppressed + " suppressed and observed");
    if (entry.suppressedNotObserved) details.push(entry.suppressedNotObserved + " suppressed and absent");
    row.append(element("strong", undefined, "Scan #" + entry.id + " · " + formatDate(entry.finishedAt)),
      element("p", "status-detail", comparison), element("p", "status-detail", details.join(" · ")));
    return row;
  }));
}

function renderHealth(): void {
  if (!state) return;
  const { health, healthChecking } = state;
  const signature = JSON.stringify([health, healthChecking]);
  if (signature === lastHealth) return;
  lastHealth = signature;
  const summary = healthChecking ? "Checking the local engine…" :
    !health.items.length ? "Diagnostics have not run." :
      health.level === "error" ? "Setup needs attention." : health.level === "warning"
        ? "Some checks have limited availability." : "Engine checks passed.";
  setText(byId("health-summary"), summary);
  byId("health-list").replaceChildren(...health.items.map(healthRow));
}

function healthRow(item: HealthItem): HTMLElement {
  const row = element("li", "health-item");
  const header = element("div", "health-item-header level-" + item.level);
  const label = { ok: "Ready", warning: "Limited", error: "Action needed", unknown: "Unchecked" };
  header.append(element("h3", undefined, item.label), element("span", "health-badge", label[item.level]));
  row.append(header, element("p", "status-detail", item.detail));
  if (item.action !== null && item.action !== "runDiagnostics") {
    const type = item.action;
    const labels = { runDiagnostics: "Check again", openSettings: "Open VS Code settings", showOutput: "Show output" };
    row.appendChild(action(labels[type], () => api.postMessage({ type })));
  }
  return row;
}

function selectTab(name: Tab, focus: boolean): void {
  tab = name;
  for (const name of tabs) {
    const button = byId("tab-" + name);
    const active = tab === name;
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
    byId("panel-" + name).hidden = !active;
  }
  if (tab === "findings") {
    renderResults();
    renderDetail();
  }
  if (tab === "history") renderHistory();
  if (tab === "assistant") renderAssistant();
  if (tab === "settings") renderAi();
  if (tab === "overview") renderHealth();
  if (focus) byId("tab-" + name).focus();
}

function syncSeverityChips(): void {
  document.querySelectorAll<HTMLButtonElement>(".chip").forEach((chip) => {
    chip.setAttribute("aria-pressed", String(filters.severities.includes(chip.dataset.severity as Severity)));
  });
}

function changeFilters(): void {
  page = 0;
  renderResults();
}

const fixedActions: Record<string, WebviewMessage> = {
  "cancel-button": { type: "cancelScan" },
  "scan-history": { type: "showHistory" }, "export-report": { type: "exportReport" },
  "export-sbom": { type: "exportSbom" },
  "manage-suppressions": { type: "manageSuppressions" }, "undo-last-fix": { type: "undoLastFix" },
  "run-diagnostics": { type: "runDiagnostics" }, "open-settings": { type: "openSettings" },
  "choose-engine": { type: "chooseEngine" }, "engine-setup": { type: "setupEngine" },
  "automatic-engine": { type: "useAutomaticEngine" },
  "ai-summary": { type: "summarizeAi" }, "ai-cancel": { type: "cancelAi" }, "ai-cancel-settings": { type: "cancelAi" },
  "ai-refresh": { type: "refreshAiModels" }, "ai-test": { type: "testAi" },
  "ollama-install": { type: "ollamaAction", action: "install" },
  "ollama-executable": { type: "ollamaAction", action: "executable" },
  "ollama-store": { type: "ollamaAction", action: "store" },
  "ollama-start": { type: "ollamaAction", action: "start" },
  "ollama-stop": { type: "ollamaAction", action: "stop" },
  "ollama-recheck": { type: "ollamaAction", action: "recheck" },
  "ollama-download": { type: "ollamaAction", action: "download" },
  "ollama-test": { type: "ollamaAction", action: "test" },
  "ollama-remove": { type: "ollamaAction", action: "remove" },
  "ai-endpoint": { type: "editAiEndpoint" }, "ai-key": { type: "manageAiKey" },
  "assistant-general": { type: "assistantContext", context: "general" },
  "assistant-project": { type: "assistantContext", context: "project" },
  "assistant-selection": { type: "assistantSelection" }, "assistant-review": { type: "assistantSecondOpinion" },
  "assistant-retry": { type: "assistantRetry" },
  "assistant-cancel": { type: "cancelAi" },
};
for (const [id, message] of Object.entries(fixedActions)) {
  byId(id).addEventListener("click", () => api.postMessage(message));
}
byId("scan-mode").addEventListener("change", renderScan);
for (const [id, scope] of [["scan-button", "project"], ["scan-file", "active"], ["scan-selected", "selected"]] as const) {
  byId(id).addEventListener("click", () => {
    const mode = byId<HTMLSelectElement>("scan-mode").value as ScanMode;
    if (mode === "standard" && scope === "project") {
      api.postMessage({ type: "scanProject" });
    } else {
      api.postMessage({ type: "runSecurityScan", mode, scope });
    }
  });
}
function showReadiness(showDiagnostics: boolean): void {
  selectTab("overview", false);
  byId<HTMLDetailsElement>("readiness-details").open = true;
  if (showDiagnostics) byId<HTMLDetailsElement>("engine-install-steps").open = true;
  renderHealth();
  byId("readiness-summary").focus();
}
byId("banner-action").addEventListener("click", () => showReadiness(true));
byId("engine-install-steps").addEventListener("toggle", renderHealth);
byId("readiness-details").addEventListener("toggle", renderHealth);
byId("readiness-ai").addEventListener("click", () => selectTab("settings", true));

byId("view-findings").addEventListener("click", () => selectTab("findings", true));
byId("open-assistant").addEventListener("click", () => selectTab("assistant", true));
byId("engine-guide").addEventListener("click", () => showReadiness(false));
byId("ai-setup").addEventListener("click", () => selectTab("settings", true));
const question = byId<HTMLTextAreaElement>("assistant-question");
question.addEventListener("input", renderAssistant);
question.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    byId<HTMLFormElement>("assistant-form").requestSubmit();
  }
});
byId("assistant-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!state || state.ai.busy || !question.value.trim()) return;
  api.postMessage({ type: "assistantAsk", question: question.value });
  question.value = "";
  question.focus();
  renderAssistant();
});
for (const [id, type] of [["assistant-new", "assistantNew"], ["assistant-clear", "assistantClear"]] as const) {
  byId(id).addEventListener("click", () => {
    question.value = "";
    api.postMessage({ type });
    question.focus();
  });
}
const suppressed = byId<HTMLInputElement>("show-suppressed");
suppressed.addEventListener("change", () => {
  showSuppressed = suppressed.checked;
  changeFilters();
});
const search = byId<HTMLInputElement>("search");
search.addEventListener("input", () => {
  filters.search = search.value;
  changeFilters();
});
document.querySelectorAll<HTMLButtonElement>(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const severity = chip.dataset.severity as Severity;
    filters.severities = filters.severities.includes(severity)
      ? filters.severities.filter((item) => item !== severity) : [...filters.severities, severity];
    syncSeverityChips();
    changeFilters();
  });
});

function selectOnChange(id: string, handle: (value: string) => void): void {
  const select = byId<HTMLSelectElement>(id);
  select.addEventListener("change", () => handle(select.value));
}
selectOnChange("confidence", (value) => { filters.minConfidence = value as Severity | "any"; changeFilters(); });
selectOnChange("finding-source", (value) => { filters.source = value; changeFilters(); });
selectOnChange("sort", (value) => {
  sortKey = value as FindingSortKey;
  changeFilters();
});
selectOnChange("group", (value) => { groupKey = value as FindingGroupKey; changeFilters(); });
selectOnChange("workspace-select", (id) => api.postMessage({ type: "selectWorkspace", id }));
selectOnChange("ai-mode", (mode) => api.postMessage({ type: "setAiMode", mode: mode as AiMode }));
selectOnChange("ai-provider", (provider) => api.postMessage({ type: "setAiProvider", provider: provider as "ollama" | "openai" }));
selectOnChange("ai-model", (model) => api.postMessage({ type: "selectAiModel", model }));
byId("ollama-autostart").addEventListener("change", () => {
  const field = byId<HTMLInputElement>("ollama-autostart");
  api.postMessage({ type: "setOllamaAutoStart", enabled: field.checked });
  field.checked = state?.ai.ollama.autoStart ?? false;
});
byId("ai-code").addEventListener("change", () => {
  api.postMessage({ type: "setFixCodeContext", enabled: byId<HTMLInputElement>("ai-code").checked });
});
byId("ai-source").addEventListener("change", () => {
  api.postMessage({ type: "setAiSourceContext", enabled: byId<HTMLInputElement>("ai-source").checked });
});
byId("sort-direction").addEventListener("click", () => {
  sortDirection = sortDirection === "asc" ? "desc" : "asc";
  const label = sortDirection === "asc" ? "Ascending" : "Descending";
  setText(byId("sort-direction"), label);
  byId("sort-direction").setAttribute("aria-label", "Sort direction: " + label.toLowerCase());
  changeFilters();
});
for (const [id, direction] of [["prev-page", -1], ["next-page", 1]] as const) {
  byId(id).addEventListener("click", () => {
    page += direction;
    renderResults();
    (byId("findings-list").querySelector<HTMLElement>(".finding-row") ?? byId("search")).focus();
  });
}

for (const [index, name] of tabs.entries()) {
  const button = byId("tab-" + name);
  button.addEventListener("click", () => selectTab(name, false));
  button.addEventListener("keydown", (event) => {
    const key = (event as KeyboardEvent).key;
    const next = key === "Home" ? 0 : key === "End" ? tabs.length - 1 :
      key === "ArrowLeft" ? (index + tabs.length - 1) % tabs.length :
        key === "ArrowRight" ? (index + 1) % tabs.length : -1;
    if (next < 0) return;
    event.preventDefault();
    selectTab(tabs[next], true);
  });
}
byId("finding-detail").addEventListener("keydown", (event) => {
  if ((event as KeyboardEvent).key === "Escape") closeDetail();
});
api.postMessage({ type: "ready" });
