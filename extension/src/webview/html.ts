/**
 * Workspace webview HTML shell (M7).
 *
 * Security posture:
 *  - nonce-based CSP: `default-src 'none'`, no inline script, no remote origin;
 *  - scripts and styles are local files served through `asWebviewUri`;
 *  - the shell contains no repository-derived text at all.  Findings, paths and
 *    messages are inserted later by `main.ts` using DOM text nodes, never by
 *    parsing HTML.
 *
 * The markup is intentionally stable: the client script looks elements up by id,
 * and only dynamic regions are rebuilt.
 */

import { randomBytes } from "crypto";
import * as vscode from "vscode";

function uri(webview: vscode.Webview, extensionUri: vscode.Uri, ...parts: string[]): string {
  return webview.asWebviewUri(vscode.Uri.joinPath(extensionUri, ...parts)).toString();
}

export function renderWorkspaceHtml(
  webview: vscode.Webview,
  extensionUri: vscode.Uri
): string {
  const nonce = randomBytes(16).toString("hex");
  const styleUri = uri(webview, extensionUri, "media", "workspace.css");
  const scriptUri = uri(webview, extensionUri, "dist", "webview.js");
  const csp = [
    "default-src 'none'",
    "img-src " + webview.cspSource + " data:",
    "style-src " + webview.cspSource,
    "font-src " + webview.cspSource,
    "script-src 'nonce-" + nonce + "'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CODE SENTINEL</title>
<link rel="stylesheet" href="${styleUri}">
</head>
<body>
<div class="app">
  <header class="app-header">
    <h1>Python security</h1>
    <div class="workspace-meta">
      <span id="workspace-name" class="workspace-name">No folder open</span>
      <select id="workspace-select" hidden aria-label="Workspace folder"></select>
    </div>
  </header>

  <nav class="tabs" role="tablist" aria-label="Security workspace sections">
    <button type="button" id="tab-overview" role="tab" aria-selected="true" aria-controls="panel-overview" tabindex="0">Overview</button>
    <button type="button" id="tab-findings" role="tab" aria-selected="false" aria-controls="panel-findings" tabindex="-1">Findings</button>
    <button type="button" id="tab-history" role="tab" aria-selected="false" aria-controls="panel-history" tabindex="-1">History</button>
    <button type="button" id="tab-assistant" role="tab" aria-selected="false" aria-controls="panel-assistant" tabindex="-1">Assistant</button>
    <button type="button" id="tab-settings" role="tab" aria-selected="false" aria-controls="panel-settings" tabindex="-1">Settings</button>
  </nav>

  <main class="panels">
    <section id="panel-overview" role="tabpanel" aria-labelledby="tab-overview">
      <section class="engine-onboarding" id="engine-onboarding" aria-labelledby="engine-title">
        <h2 id="engine-title">Readiness</h2>
        <p class="status-detail" id="engine-overview-status" role="status">Checking local tools…</p>
        <div class="scan-actions" id="engine-setup-actions" hidden>
          <button type="button" class="button button-primary" id="engine-setup">Set up tools</button>
        </div>
        <details class="disclosure readiness-details" id="readiness-details">
          <summary id="readiness-summary">Tools and AI status</summary>
          <ul class="readiness-list" id="setup-components-overview" aria-label="Tools and AI"></ul>
          <div class="scan-actions">
            <button type="button" class="button button-secondary" id="run-diagnostics">Recheck tools</button>
            <button type="button" class="button button-link" id="readiness-ai">AI settings</button>
          </div>
          <details class="disclosure" id="engine-install-steps">
            <summary>Tool settings and diagnostics</summary>
            <p class="status-detail" id="health-summary"></p>
            <p class="status-detail" id="engine-install-help"></p>
            <div class="scan-actions">
              <button type="button" class="button button-secondary" id="automatic-engine">Use automatic discovery</button>
              <button type="button" class="button button-secondary" id="choose-engine">Choose Python interpreter</button>
              <button type="button" class="button button-link" id="open-settings">All VS Code settings</button>
            </div>
            <ul class="health-list" id="health-list"></ul>
          </details>
        </details>
      </section>
      <section class="overview-section scan-summary" aria-labelledby="scan-title">
        <h2 id="scan-title">Project scan</h2>
        <p class="status-line" id="status-line" role="status">Checking workspace…</p>
        <p class="status-detail" id="status-detail"></p>
        <div class="scan-actions">
          <label class="field">
            <span class="field-label">Scan mode</span>
            <select id="scan-mode">
              <option value="standard">Standard Scan</option>
              <option value="ai">AI Security Scan (experimental)</option>
              <option value="hybrid">Deep Hybrid Scan</option>
            </select>
          </label>
          <button type="button" class="button button-primary" id="scan-button" disabled>Scan project</button>
          <button type="button" class="button button-secondary" id="scan-file" disabled>Scan active file</button>
          <button type="button" class="button button-secondary" id="scan-selected" disabled>Scan selected files</button>
          <button type="button" class="button button-secondary" id="cancel-button" hidden>Cancel scan</button>
        </div>
        <p class="status-detail" id="ai-scan-status" role="status"></p>
        <p class="status-detail" id="file-status" role="status"></p>
        <div class="progress-block" id="progress-block" hidden>
          <progress id="scan-progress" max="100" aria-label="Project scan progress"></progress>
          <span class="progress-text" id="progress-text"></span>
        </div>
        <div class="scan-actions" id="banner" hidden>
          <button type="button" class="button button-secondary" id="banner-action">Open readiness diagnostics</button>
        </div>
      </section>

      <section class="overview-section" id="severity-summary" aria-labelledby="severity-title" hidden>
        <h2 id="severity-title">Active findings</h2>
        <ul class="severity-summary" id="severity-counts"></ul>
        <p class="status-detail" id="suppressed-count"></p>
        <button type="button" class="button button-secondary" id="view-findings">Review findings</button>
      </section>

      <section class="overview-section" id="policy-summary" aria-labelledby="policy-title" hidden>
        <h2 id="policy-title">Severity policy</h2>
        <p class="status-detail" id="policy-result" role="status"></p>
      </section>
      <details class="disclosure" id="scanner-coverage" hidden>
        <summary id="coverage-summary">Scanner coverage map</summary>
        <p class="status-detail" id="coverage-notes"></p>
        <ul class="coverage-list" id="coverage-list"></ul>
      </details>
      <details class="disclosure" id="dependency-inventory" hidden>
        <summary id="dependency-inventory-label">Dependency inventory</summary>
        <p class="status-detail" id="dependency-summary" role="status"></p>
        <ul class="coverage-list" id="dependency-preview"></ul>
        <div class="scan-actions">
          <button type="button" class="button button-secondary" id="export-sbom" aria-describedby="dependency-summary">Export CycloneDX SBOM</button>
        </div>
      </details>

      <section class="overview-section" aria-labelledby="assistance-title">
        <h2 id="assistance-title">Project assistance</h2>
        <p class="status-detail" id="ai-status"></p>
        <div class="scan-actions">
          <button type="button" class="button button-secondary" id="ai-summary" disabled>Summarize findings</button>
          <button type="button" class="button button-link" id="open-assistant">Open Assistant</button>
          <button type="button" class="button button-link" id="ai-setup">AI settings</button>
          <button type="button" class="button button-secondary" id="ai-cancel" hidden>Cancel AI request</button>
        </div>
        <div id="ai-project-result" aria-live="polite" hidden></div>
      </section>
    </section>

    <section id="panel-findings" role="tabpanel" aria-labelledby="tab-findings" hidden>
      <section class="fix-result" id="latest-fix" aria-labelledby="latest-fix-title" hidden>
        <h2 id="latest-fix-title">Latest fix</h2>
        <p class="status-detail" id="latest-fix-status" role="status"></p>
        <button type="button" class="button button-secondary" id="undo-last-fix" hidden>Undo last applied fix</button>
      </section>
      <div class="findings-layout">
        <div class="findings-column" id="findings-column">
          <div class="toolbar" id="toolbar" hidden>
            <label class="field" for="search">
              <span class="field-label">Search findings</span>
              <input id="search" type="search" autocomplete="off" spellcheck="false" placeholder="Title, rule or file">
            </label>
            <div class="chip-row" role="group" aria-label="Severity filters">
              <button type="button" class="chip" data-severity="high" aria-pressed="true">High</button>
              <button type="button" class="chip" data-severity="medium" aria-pressed="true">Medium</button>
              <button type="button" class="chip" data-severity="low" aria-pressed="true">Low</button>
              <button type="button" class="chip" data-severity="undefined" aria-pressed="true">Unrated</button>
            </div>
            <details class="findings-options">
              <summary>Sort, group and filter</summary>
              <div class="findings-options-fields">
                <label class="field">
                  <span class="field-label">Detection source</span>
                  <select id="finding-source">
                    <option value="">All sources</option>
                    <option value="bandit">Bandit</option>
                    <option value="opengrep">Opengrep</option>
                    <option value="semantic">Semantic analysis</option>
                    <option value="gitleaks">Gitleaks</option>
                    <option value="pip-audit">pip-audit</option>
                    <option value="ai">AI analysis</option>
                  </select>
                </label>
                <label class="field">
                  <span class="field-label">Sort by</span>
                  <select id="sort">
                    <option value="priority">Priority</option>
                    <option value="severity">Severity</option>
                    <option value="confidence">Confidence</option>
                    <option value="location">File and line</option>
                    <option value="rule">Rule</option>
                  </select>
                </label>
                <button type="button" class="button button-secondary sort-direction" id="sort-direction" aria-label="Sort direction: descending">Descending</button>
                <label class="field">
                  <span class="field-label">Group by</span>
                  <select id="group">
                    <option value="none">None</option>
                    <option value="file">File</option>
                    <option value="rule">Rule</option>
                    <option value="severity">Severity</option>
                  </select>
                </label>
                <label class="field">
                  <span class="field-label">Confidence</span>
                  <select id="confidence">
                    <option value="any">Any</option>
                    <option value="low">Low or higher</option>
                    <option value="medium">Medium or higher</option>
                    <option value="high">High only</option>
                  </select>
                </label>
              </div>
              <label class="checkbox"><input id="show-suppressed" type="checkbox"> Include suppressed findings</label>
            </details>
          </div>
          <p class="result-count" id="result-count" role="status"></p>
          <div class="findings-list" id="findings-list"></div>
          <div class="empty-state" id="empty-state" hidden></div>
          <nav class="pager" id="pagination" aria-label="Finding pages" hidden>
            <button type="button" class="button button-secondary" id="prev-page">Previous</button>
            <span id="page-number"></span>
            <button type="button" class="button button-secondary" id="next-page">Next</button>
          </nav>
        </div>
        <aside class="finding-detail" id="finding-detail" aria-label="Finding details" tabindex="-1" hidden></aside>
      </div>
    </section>

    <section id="panel-history" role="tabpanel" aria-labelledby="tab-history" hidden>
      <h2>Scan history</h2>
      <p class="status-detail" id="history-status"></p>
      <ul class="history-list" id="history-list"></ul>
      <div class="scan-actions">
        <button type="button" class="button button-secondary" id="scan-history">Browse saved scans</button>
        <button type="button" class="button button-secondary" id="export-report" hidden>Export report</button>
      </div>
      <section class="overview-section" aria-labelledby="review-tools">
        <h2 id="review-tools">Review tools</h2>
        <div class="scan-actions">
          <button type="button" class="button button-secondary" id="manage-suppressions">Manage suppressions</button>
        </div>
      </section>
    </section>

    <section id="panel-assistant" role="tabpanel" aria-labelledby="tab-assistant" hidden>
      <h2>Sentinel Assistant</h2>
      <p class="status-detail" id="assistant-provider"></p>
      <p class="status-detail" id="assistant-context"></p>
      <div class="scan-actions" aria-label="Assistant context" role="group">
        <button type="button" class="button button-secondary" id="assistant-general" aria-pressed="true">General</button>
        <button type="button" class="button button-secondary" id="assistant-project" aria-pressed="false">Project scan</button>
        <button type="button" class="button button-secondary" id="assistant-selection" aria-pressed="false">Use editor selection</button>
      </div>
      <details class="disclosure" id="assistant-shape-details" hidden>
        <summary>Preview redacted syntax</summary>
        <pre id="assistant-shape"></pre>
      </details>
      <div class="scan-actions" id="assistant-review-controls" hidden>
        <button type="button" class="button button-secondary" id="assistant-review" aria-describedby="assistant-review-scope">Review selected code</button>
        <p class="status-detail" id="assistant-review-scope">Uses the redacted selection and a current scanner observation if exactly one matches the selected lines.</p>
      </div>
      <p class="status-detail">Changing context starts a new conversation. Replies stay in this window session.</p>
      <div class="assistant-turns" id="assistant-turns" aria-label="Conversation"></div>
      <form class="assistant-form" id="assistant-form">
        <label class="field" for="assistant-question">
          <span class="field-label">Ask about security or Python code</span>
          <textarea id="assistant-question" maxlength="800" rows="3" placeholder="How should I pass values to a SQL query?" aria-describedby="assistant-privacy"></textarea>
        </label>
        <p class="status-detail" id="assistant-privacy">Avoid including credentials or confidential text. Cloud requests require approval each time.</p>
        <p class="status-detail" id="assistant-status" role="status"></p>
        <div class="scan-actions">
          <button type="submit" class="button button-primary" id="assistant-send" disabled>Send</button>
          <button type="button" class="button button-secondary" id="assistant-cancel" hidden>Cancel</button>
          <button type="button" class="button button-secondary" id="assistant-retry" hidden>Retry last question</button>
          <button type="button" class="button button-secondary" id="assistant-new" hidden>New conversation</button>
          <button type="button" class="button button-link" id="assistant-clear" hidden>Clear all</button>
        </div>
      </form>
    </section>

    <section id="panel-settings" role="tabpanel" aria-labelledby="tab-settings" hidden>
      <section aria-labelledby="ai-title">
        <h2 id="ai-title">AI assistance</h2>
        <p class="status-detail" id="ai-health-status" role="status"></p>
        <div class="settings-fields">
          <label class="field">
            <span class="field-label">Mode</span>
            <select id="ai-mode">
              <option value="off">Disabled</option>
              <option value="auto">Automatic (local Ollama)</option>
              <option value="local">Local</option>
              <option value="cloud">Cloud</option>
            </select>
          </label>
          <div class="settings-fields" id="ai-config" hidden>
            <label class="field" id="ai-provider-field">
              <span class="field-label">Local provider</span>
              <select id="ai-provider">
                <option value="ollama">Ollama</option>
                <option value="openai">OpenAI-compatible</option>
              </select>
            </label>
            <p class="status-detail" id="ai-endpoint-label"></p>
            <div class="scan-actions">
              <button type="button" class="button button-secondary" id="ai-endpoint">Edit endpoint</button>
              <button type="button" class="button button-secondary" id="ai-key">Manage API key</button>
            </div>
            <div class="settings-fields" id="ollama-settings" hidden>
              <p class="status-detail" id="ollama-status" role="status"></p>
              <div class="scan-actions" id="ollama-lifecycle">
                <button type="button" class="button button-secondary" id="ollama-install">Get Ollama for Windows</button>
                <button type="button" class="button button-secondary" id="ollama-start">Start</button>
                <button type="button" class="button button-secondary" id="ollama-stop">Stop</button>
                <button type="button" class="button button-secondary" id="ollama-recheck">Recheck and refresh models</button>
              </div>
              <details class="disclosure" id="ollama-managed">
                <summary>Ollama startup settings</summary>
                <label class="checkbox"><input id="ollama-autostart" type="checkbox"> Allow automatic startup when local AI is requested</label>
                <div class="scan-actions">
                  <button type="button" class="button button-secondary" id="ollama-executable">Choose portable executable</button>
                  <button type="button" class="button button-secondary" id="ollama-store">Choose existing model folder</button>
                </div>
              </details>
            </div>
            <label class="field">
              <span class="field-label">Model</span>
              <select id="ai-model" aria-describedby="ai-model-info"><option value="">No models listed</option></select>
            </label>
            <p class="status-detail" id="ai-model-info"></p>
            <div class="scan-actions">
              <button type="button" class="button button-secondary" id="ai-refresh">Refresh models</button>
              <button type="button" class="button button-secondary" id="ai-test">Test connection</button>
              <button type="button" class="button button-secondary" id="ollama-download" hidden>Download model</button>
              <button type="button" class="button button-secondary" id="ollama-test" hidden>Test selected model</button>
              <button type="button" class="button button-secondary" id="ollama-remove" hidden>Remove selected model</button>
              <button type="button" class="button button-secondary" id="ai-cancel-settings" hidden>Cancel request</button>
            </div>
            <details class="disclosure" id="ai-context" open>
              <summary>Privacy and source context</summary>
              <p class="status-detail" id="ai-privacy"></p>
              <label class="checkbox"><input id="ai-source" type="checkbox"> Include masked Python context</label>
              <label class="checkbox"><input id="ai-code" type="checkbox"> Include names, SQL templates and selected argument literals in fixes</label>
              <p class="status-detail">AI scans use identifiers and code structure with masked string contents. Fixes may use nearby and linked code. Use a trusted provider. Redaction can miss sensitive data.</p>
            </details>
          </div>
        </div>
      </section>

      <section class="overview-section" aria-labelledby="tool-settings-title">
        <h2 id="tool-settings-title">Analysis tools</h2>
        <button type="button" class="button button-secondary" id="engine-guide">Open readiness and setup</button>
      </section>
    </section>
  </main>
</div>
<noscript>CODE SENTINEL needs scripts enabled in this webview to display scan results.</noscript>
<script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
}
