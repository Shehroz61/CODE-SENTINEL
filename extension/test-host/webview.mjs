import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { transformSync } from "esbuild";

const extension = fileURLToPath(new URL("../", import.meta.url));
const baseline = process.argv[2];
const chrome = process.env.SENTINEL_CHROME ??
  path.join(process.env.ProgramFiles ?? "", "Google", "Chrome", "Application", "chrome.exe");
if (!existsSync(chrome)) throw new Error("Set SENTINEL_CHROME to a Chromium browser executable.");

const buildDir = baseline ?? extension;
const template = baseline ? execFileSync("git", ["show", "private-rc-9bf745d:extension/src/webview/html.ts"],
  { cwd: extension, encoding: "utf8" }) : readFileSync(path.join(extension, "src/webview/html.ts"), "utf8");
const require = createRequire(import.meta.url);
const module = { exports: {} };
const mockVscode = { Uri: { joinPath: (_uri, folder, file) => "./" + folder + "/" + file } };
new Function("require", "module", "exports", transformSync(template, { loader: "ts", format: "cjs" }).code)(
  (name) => name === "vscode" ? mockVscode : require(name), module, module.exports);
const html = module.exports.renderWorkspaceHtml({ cspSource: "file:", asWebviewUri: (value) => value }, {});
const nonce = html.match(/script nonce="([a-f0-9]+)"/)[1];

const temp = mkdtempSync(path.join(os.tmpdir(), "sentinel-webview-"));
try {
  copyFileSync(path.join(buildDir, "dist/webview.js"), path.join(temp, "webview.js"));
  copyFileSync(path.join(buildDir, "media/workspace.css"), path.join(temp, "workspace.css"));
  writeFileSync(path.join(temp, "bootstrap.js"),
    "window.sent = []; window.acquireVsCodeApi = () => ({ postMessage: (message) => sent.push(message) });");
  writeFileSync(path.join(temp, "checks.js"), "(" + checks.toString() + ")(" + Boolean(baseline) + ");");
  const script = (file) => '<script nonce="' + nonce + '" src="./' + file + '"></script>';
  writeFileSync(path.join(temp, "view.html"), html.replace("./media/workspace.css", "./workspace.css")
    .replace("./dist/webview.js", "./webview.js")
    .replace('<script nonce="' + nonce, script("bootstrap.js") + '<script nonce="' + nonce)
    .replace("</body>", script("checks.js") + "</body>"));
  for (const width of baseline ? [300] : [200, 300, 480, 780]) {
    const wrapper = path.join(temp, "test-" + width + ".html");
    writeFileSync(wrapper, '<!doctype html><body><output id="result"></output><iframe style="width:' + width +
      'px;height:800px;border:0" src="view.html"></iframe><script>addEventListener("message",event=>{' +
      'document.getElementById("result").textContent=btoa(JSON.stringify(event.data));});</script></body>');
    const run = spawnSync(chrome, ["--headless", "--disable-gpu", "--disable-background-networking", "--no-first-run",
      "--no-default-browser-check", "--disable-sync", "--disable-extensions", "--dump-dom",
      "--user-data-dir=" + path.join(temp, "profile-" + width), pathToFileURL(wrapper).href],
    { encoding: "utf8", timeout: 30_000, windowsHide: true });
    assert.equal(run.status, 0, run.error?.message ?? run.stderr);
    const encoded = run.stdout.match(/<output id="result">([^<]+)<\/output>/)?.[1];
    assert.ok(encoded, "The " + width + "px webview did not complete its checks.");
    const result = JSON.parse(Buffer.from(encoded, "base64").toString("utf8"));
    assert.ok(!result.error, result.error);
    console.log(JSON.stringify({ width, ...result }));
  }
} finally {
  rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

// This code runs in Chromium against the same HTML, JS and CSS installed by the VSIX.
function checks(baseline) {
  const byId = (id) => document.getElementById(id);
  const expect = (condition, message) => { if (!condition) throw new Error(message); };
  const rows = () => [...document.querySelectorAll(".finding-row")];
  const click = (id) => byId(id).click();
  const select = (id, value) => {
    byId(id).value = value;
    byId(id).dispatchEvent(new Event("change"));
  };
  const row = {
    id: "one", path: "src/one.py", ruleId: "B506", ruleName: "yaml_load", severity: "medium", confidence: "high",
    cwe: 20, message: "First finding", line: 5, col: null, lineRange: [],
    fix: { status: "available", label: "Use safe loader", reason: "Fixture fix" },
    trace: [{ path: "src/from.py", line: 1, kind: "source" }, { path: "src/one.py", line: 5, kind: "sink" }],
    related: [{ scanner: "bandit", ruleId: "B608", path: "src/one.py", confidence: "low", line: 5, col: 3 }],
  };
  const other = { ...row, id: "two", path: "src/two.py", ruleId: "B501", severity: "high", trace: undefined, related: undefined };
  const ai = {
    mode: "off", status: "Disabled", pending: null, busy: false, result: null, projectResult: null,
    assistant: { context: "general", label: "General question", turns: [], status: "" },
    localProvider: "ollama", endpoint: null, models: [], configuredModel: null, selectedModel: null, sourceContext: false,
  };
  const workspace = { folders: [{ name: "Demo", id: "demo" }], selectedId: "demo", trusted: true };
  const state = {
    revision: 0, workspace, activeFile: "one.py", fileScan: null, stalePaths: [], ai,
    changeImpactAvailable: true,
    engineSetup: { phase: "ready", message: "Engine verified." },
    health: { items: [], checkedAt: null }, healthChecking: false,
    scan: {
      phase: "partial", counts: { discovered: 2, processed: 2, scanned: 2, failed: 0, skipped: 0 },
      scanner: null, scanners: [], finishedAt: "2026-12-10T00:00:00Z", findings: [row, other],
      durationMs: 1200,
    },
  };
  let revision = 0;
  function send(value) {
    const data = { type: "state", state: { ...value, revision: ++revision } };
    const json = JSON.stringify(data);
    window.dispatchEvent(new MessageEvent("message", { data: JSON.parse(json) }));
    return json.length;
  }
  try {
    expect(window.sent.some(({ type }) => type === "ready"), "Webview did not initialize");
    if (!baseline) {
      send({ ...state, engineSetup: { phase: "unavailable", message: "Install the companion engine." } });
      expect(!byId("engine-onboarding").hidden && byId("scan-button").disabled, "Unavailable engine must gate scans");
      click("engine-guide");
      expect(byId("engine-install-steps").open, "Onboarding did not open installation instructions");
      send({ ...state, engineSetup: { phase: "ready", upgrade: true, message: "Code Sentinel engine 0.3.0 verified. Install the matching wheel." } });
      expect(!byId("engine-onboarding").hidden && !byId("scan-button").disabled &&
        byId("engine-overview-status").textContent.includes("0.3.0"), "Compatible older engine hid its upgrade guidance or gated scanning");
      send({ ...state, policyThreshold: "high" });
      expect(!byId("policy-summary").hidden && byId("policy-result").textContent.includes("High or higher. 1 active") &&
        byId("policy-result").textContent.includes("Coverage was limited"), "Severity policy did not reflect observed high findings");
      send({ ...state, policyThreshold: "medium", stalePaths: ["src/two.py"], scan: { ...state.scan, findings: [
        { ...row, suppression: { reason: "Acknowledged" } }, other,
      ] } });
      expect(byId("policy-result").textContent.includes("0 active and 1 suppressed") &&
        byId("policy-result").textContent.includes("1 at this threshold need a re-scan"), "Policy conflated suppression and stale findings");
      send({ ...state, dependencyInventory: { manifests: 1, unread: 0, omitted: 1, pinned: 1, unresolved: 1, checked: 0,
        advisories: 0, limited: true, preview: [{ name: "fixture", version: null, checked: false, advisories: 0 }] } });
      byId("dependency-inventory").open = true;
      expect(byId("dependency-summary").textContent.includes("Declared dependencies only"), "Inventory did not describe coverage");
      click("export-sbom");
      expect(window.sent.at(-1).type === "exportSbom", "SBOM export did not use a fixed local action");
      send({ ...state, scan: { ...state.scan, scanners: [{ name: "semantic", version: "6",
        counts: { complete: 1, partial: 2, "not-applicable": 1 }, locations: { complete: ["a.py"], partial: ["src/long-location.py"] },
        details: ["Unsupported control flow"] }] } });
      byId("scanner-coverage").open = true;
      const coverage = byId("coverage-list").textContent;
      expect(coverage.includes("Partial · 2") && coverage.includes("src/long-location.py") &&
        coverage.includes("Outside supported scope") && coverage.includes("Review unresolved constructs"), "Coverage map omitted a status, location, or next step");
      expect(document.documentElement.scrollWidth <= innerWidth, "Coverage map overflowed its webview");
      const baseline = { id: 1, baselineId: null, phase: "partial", finishedAt: "2026-12-10T00:00:00Z", new: 3,
        recurring: 0, potentiallyResolved: null, findingCount: 3 };
      const recent = [{ ...baseline, id: 2, baselineId: 1, new: 1, recurring: 1,
        potentiallyResolved: 1, unobserved: 1, possiblyMoved: 1, advisoriesNotObserved: 2,
        advisoriesWithChangedDeclarations: 1, suppressed: 1, suppressedNotObserved: 2 }, baseline];
      send({ ...state, scan: { ...state.scan, history: { recent, comparison: null } } });
      click("tab-history");
      const history = byId("history-list").textContent;
      expect(history.includes("Baseline #1") && history.includes("1 potentially resolved") &&
        history.includes("1 possibly moved") && history.includes("2 advisories no longer observed") &&
        history.includes("1 of those on manifests with changed exact declarations") && history.includes("2 suppressed and absent"),
      "History did not separate the baseline, coverage, and suppression categories");
      click("tab-assistant");
      const question = byId("assistant-question");
      question.value = "How should I bind a value?";
      question.dispatchEvent(new Event("input"));
      byId("assistant-form").requestSubmit();
      expect(window.sent.at(-1).type === "assistantAsk", "Assistant did not submit the user question");
      expect(document.documentElement.scrollWidth <= innerWidth, "Assistant overflowed the webview");
    }
    send(state);
    click("tab-findings");
    const selectionRow = rows().find(({ dataset }) => dataset.id === "one");
    selectionRow.click();
    const rebuiltOnSelect = !selectionRow.isConnected;
    if (!baseline) {
      expect(!rebuiltOnSelect, "Selecting a finding rebuilt the row");
      expect(!byId("finding-detail").hidden, "Selecting a finding did not show detail");
      byId("finding-trace").open = true;
      click("trace-step-0");
      expect(window.sent.at(-1).type === "openTraceStep" && window.sent.at(-1).index === 0 &&
        window.sent.at(-1).id === "one", "Trace navigation leaked or lost its evidence reference");
      expect(byId("finding-trace").textContent.includes("coverage is incomplete"), "Graph omitted the coverage limit");
      expect(document.querySelectorAll(".evidence-edge").length === 1, "A scanner observation became a flow edge");
      click("evidence-observation-0");
      expect(window.sent.at(-1).type === "openRelatedObservation" && window.sent.at(-1).index === 0 &&
        window.sent.at(-1).id === "one", "Correlated navigation did not use the validated evidence index");
      expect(document.documentElement.scrollWidth <= innerWidth, "Evidence graph overflowed the webview");
      byId("simulate-fix").focus();
      click("simulate-fix");
      expect(window.sent.at(-1).type === "simulateFix" && window.sent.at(-1).id === "one",
        "Simulation did not send the selected finding ID");
      send({ ...state, fixSimulation: { id: "one", phase: "running", message: "Comparing isolated files" } });
      expect(byId("preview-fix").disabled, "The existing apply preview was not gated during simulation");
      expect(document.activeElement.id === "cancel-fix-simulation", "A keyboard user lost focus when simulation started");
      click("cancel-fix-simulation");
      expect(window.sent.at(-1).type === "cancelFixSimulation", "Simulation did not expose cancellation");
      send({ ...state, fixSimulation: { id: "one", phase: "completed", comparison: {
        before: { version: "1.0", findings: 2, target: 1 }, after: { version: "1.0", findings: 1, target: 0 },
        checks: [{ name: "semantic", before: "partial", after: "partial", comparable: false, beforeFindings: 1, afterFindings: 1 }],
        added: { groups: 0, locations: [] }, removed: { groups: 1, locations: [{ ruleId: "B506", line: 5, count: 1 }] },
      } } });
      expect(byId("finding-detail").textContent.includes("No longer reported in the candidate"), "Candidate result was missing");
      expect(document.activeElement.id === "simulate-fix", "Simulation completion did not restore focus");
      expect(byId("finding-detail").textContent.includes("Project-wide analysis") &&
        byId("finding-detail").textContent.includes("excluded from delta"), "Simulation scope or partial coverage was missing");
      const impactLink = [...byId("finding-detail").querySelectorAll("button")].find((node) => node.textContent === "Review potential change impact");
      impactLink.click();
      expect(byId("change-impact").open && document.activeElement.id === "change-impact-summary",
        "The simulation-to-impact link did not open the panel and focus its summary");
      byId("run-change-impact").focus();
      click("run-change-impact");
      expect(window.sent.at(-1).type === "inspectChangeImpact" && window.sent.at(-1).id === "one", "Impact ignored the selected finding");
      send({ ...state, changeImpact: { id: "one", phase: "running", message: "Checking local imports" } });
      expect(document.activeElement.id === "cancel-change-impact", "A keyboard user lost focus when the check started");
      click("cancel-change-impact");
      expect(window.sent.at(-1).type === "cancelChangeImpact", "No impact cancellation was sent");
      send({ ...state, changeImpact: { id: "one", phase: "completed", result: {
        filesInspected: 2, filesSkipped: 1, limited: true, relationships: [
          { path: "src/client.py", imports: "src/one.py", line: 1, hops: 1, callers: [{ function: "run", line: 4 }] },
        ],
      } } });
      expect(document.activeElement.id === "run-change-impact", "Impact completion did not restore focus");
      expect(byId("impact-caller-0-0").getAttribute("aria-label").includes("src/client.py:4"), "Call location lacks an accessible name");
      click("impact-caller-0-0");
      expect(window.sent.at(-1).type === "openImpactLocation" && window.sent.at(-1).caller === 0, "Impact call navigation lost its reference");
      expect(byId("change-impact").textContent.includes("coverage limited"), "Impact did not report incomplete coverage");
      expect(document.documentElement.scrollWidth <= innerWidth, "Change impact overflowed the webview");
    }
    const answer = { task: "explain", subject: "one", message: "Answer belongs to one", source: "deterministic",
      model: null, proposal: false, sections: [], evidence: [] };
    send({ ...state, ai: { ...ai, result: answer } });
    rows().find(({ dataset }) => dataset.id === "two").click();
    const misplacedAnswer = !byId("ai-project-result").hidden;
    if (!baseline) expect(!misplacedAnswer, "Finding reply appeared in project panel");
    select("group", "file");
    const groupRendered = Boolean(document.querySelector(".group-title"));
    if (!baseline) {
      expect(groupRendered, "Grouping changed without regrouping the same IDs");
      const changed = { ...other, fix: undefined };
      send({ ...state, scan: { ...state.scan, findings: [row, changed] } });
      expect(!rows().find(({ dataset }) => dataset.id === "two").textContent.includes("Fix preview available"),
        "Fix availability was stale after an update with the same ID");
      send({ ...state, stalePaths: ["src/from.py"] });
      expect(rows().find(({ dataset }) => dataset.id === "one").textContent.includes("Needs re-scan"),
        "A changed trace source did not mark its finding stale");
      if (!byId("findings-column").getClientRects().length) document.querySelector(".back-to-findings").click();
      expect(byId("finding-detail").hidden || innerWidth >= 680, "Narrow detail did not return to the list");
      const search = byId("search");
      search.value = "two.py";
      search.dispatchEvent(new Event("input"));
      expect(rows().length === 1 && rows()[0].dataset.id === "two", "Search matched the wrong row");
      search.value = "";
      search.dispatchEvent(new Event("input"));
      select("group", "none");
      select("sort", "location");
      click("sort-direction");
      expect(rows()[0].dataset.id === "one", "Ascending location order was not applied");
      const settings = byId("tab-settings");
      settings.click();
      settings.focus();
      settings.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
      expect(document.activeElement.id === "tab-overview", "Home did not focus the first tab");
      send({ ...state, ai: { ...ai, mode: "auto", endpoint: "http://127.0.0.1:11434",
        models: [{ name: "qwen3:1.7b", bytes: 1359293444 }], selectedModel: "qwen3:1.7b" } });
      settings.click();
      const model = byId("ai-model");
      expect(model.options[0].value === "qwen3:1.7b" && model.options[0].textContent.includes("GB"),
        "Model labels and provider IDs are not separate");
      model.dispatchEvent(new Event("change"));
      expect(window.sent.at(-1).model === "qwen3:1.7b", "Model selection did not send the exact provider ID");
      expect(document.documentElement.scrollWidth <= innerWidth, "Settings overflowed the webview horizontally");
      click("tab-findings");
    }
    select("group", "none");
    const findings = Array.from({ length: 2000 }, (_, index) => ({
      ...other, trace: undefined, id: "bulk-" + index, path: "src/bulk-" + index + ".py", line: index + 1,
    }));
    const bulk = { ...state, scan: { ...state.scan, findings } };
    const time = performance.now();
    const firstBytes = send(bulk);
    // Force a layout and measure the same number of unchanged-state messages.
    const firstRows = rows().length;
    void document.body.offsetHeight;
    const firstMs = performance.now() - time;
    let bytes = 0;
    const start = performance.now();
    for (let i = 0; i < 25; i++) {
      const { findings: _findings, ...scan } = bulk.scan;
      bytes += send(baseline ? bulk : { ...bulk, scan });
    }
    void document.body.offsetHeight;
    const updatesMs = performance.now() - start;
    if (!baseline) {
      expect(firstRows === 40, "Page size is not bounded");
      click("next-page");
      expect(byId("page-number").textContent.startsWith("2 / "), "Pagination did not advance");
      expect(document.documentElement.scrollWidth <= innerWidth, "Findings overflowed the webview horizontally");
    }
    parent.postMessage({ groupRendered, rebuiltOnSelect, misplacedAnswer, firstRows, firstBytes, bytes,
      firstMs: +firstMs.toFixed(2), updatesMs: +updatesMs.toFixed(2) }, "*");
  } catch (error) {
    parent.postMessage({ error: error.message }, "*");
  }
}
