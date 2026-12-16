# Architecture

| Layer | Responsibility |
|---|---|
| `extension/src/extension.ts`, `workspaceController.ts`, and `webview/` | Register commands, enforce workspace trust, coordinate runs, render evidence, and manage diagnostics and exports. |
| `extension/src/engineClient.ts`, `engine/src/sentinel_engine/server.py`, and framing modules | Launch and verify the companion engine, correlate framed JSON-RPC requests, and handle cancellation and shutdown. |
| `engine/src/sentinel_engine/adapters/` | Invoke applicable static analyzers with argument vectors and bounded subprocess handling. Normalize results and report scanner coverage. |
| `engine/src/sentinel_engine/semantic.py` and `impact.py` | Infer supported SQL, command, file path, code evaluation, deserialization, request URL, redirect and HTML trust flows and inspect bounded local import relationships. Report unresolved or unsupported analysis where applicable. |
| `engine/src/sentinel_engine/history.py` and `dependencies.py` | Record scan comparisons in local SQLite and parse supported Python manifests. |
| `extension/src/aiProvider.ts`, `aiEvidence.ts`, and `aiController.ts` | Manage optional inference, session context, redaction, response schema, evidence validation, and deterministic fallback. |
| `extension/src/fixModel.ts`, `fixSimulation.ts`, `recovery.ts`, and `receipt.ts` | Validate deterministic edits, compare isolated candidates, apply approved edits and guard undo. |

The extension owns the companion process. It checks protocol and feature capabilities before enabling the corresponding workflows. The engine reads contained workspace files as data and preserves independent scanner results when optional tools fail or are absent. [Normalized finding contract](02-architecture.md)

## From editor to finding

The view posts a command and the host selects the trusted workspace. Before active-file or project scans, the user can save modified inputs or cancel. Results retain scanner coverage and can become stale after edits. During a project scan, the engine normalizes locations, follows supported Python flows and records local history. The extension groups unambiguous observations for the same location and weakness. The [priority function](../extension/src/findingModel.ts#L145) weights severity rank by 20 and confidence rank by 6, adds 10 for a trace and 5 for related evidence. The score orders review. It does not estimate exploit probability. See the [source map](source-map.md).

## Scan paths

The [workspace controller](../extension/src/workspaceController.ts) selects eligible project, active or selected files. Standard sends bounded per-file requests to the engine. Working-tree discovery includes supported text and the root Git config while excluding Git history, dependency trees, links and model stores. Native tools retain independent outcomes. Opengrep loads [32 local rules](opengrep-0.8.2.md). Gitleaks matches secrets without exposing values. The inventory handles exact pins and supported lockfile entries.

Standard Scan is the recommended default. Experimental independent AI scanning prepares numbered and masked Python chunks and validates the returned category and source location. It keeps separate request, response, rejected-observation and incomplete-coverage counts. [AI scan implementation](../extension/src/aiScan.ts)

Deep Hybrid first displays conventional findings. It adds independently discovered observations through same-location correlation. A separate request selects up to four conventional findings per eligible file and provides masked source near each sink, a weakness class and available trace steps. A valid assessment cites a line in its own excerpt. The view and report show it as a review. The conventional severity, confidence and priority are retained. [Finding correlation](../extension/src/findingModel.ts)

The semantic analyzer evaluates nested calls before accessing response attributes. It follows supported function aliases, file-path operations and unsafe YAML or binary deserialization flows. Unsupported expressions and guards can leave coverage partial. The local provider verifies managed Ollama's binary signature and listener ownership. External and cloud providers still use their existing trust or consent gates. [0.8.4 coverage](coverage-0.8.4.md)

## Evidence and coverage

Findings link to workspace-relative locations. Semantic traces represent inferred paths within supported syntax. Change impact reports potential relationships through bounded imports and call sites. Coverage identifies which checks completed and where evidence remains limited. History uses compatible observations, leaves possible relocations uncertain, and records advisory absence separately. [Coverage](images/analysis-coverage.png) · [Change impact](images/change-impact.png) · [History](images/history-trends.png)

The semantic status reports bounded analysis, and the [unseen-code test](evidence/unseen-code-0.8.2.md) showed that a complete status can coexist with a missed flow. Inference coverage and scanner coverage are shown separately.

## Data and remediation boundaries

See [security and privacy](../SECURITY.md) for local storage and network controls. Core analysis is local. The dependency service receives only validated package names and exact versions after opt-in. Optional model requests use bounded, redacted context as applicable, with cloud authorization per request and credentials stored in VS Code SecretStorage.

Simulation compares supported checks on isolated copies. A supported edit still goes through diff preview, approval, and source checks. Recovery depends on a matching saved file and the retained snapshot. Receipt verification checks integrity and supplies no proof of authenticity.

## From finding to saved change

1. A supported built-in pattern supplies a fixed edit. For optional AI, `aiFix.ts` prepares a bounded context, masks values, validates line references and retains usable manual text. The host controls the file path. A response cannot select an arbitrary destination.
2. Editing a proposed change invalidates earlier review. The user previews the exact diff. Simulation runs isolated before and after scans. The AI comparison projects unchanged locations across insertions and deletions, accounts for repeated occurrences and treats ambiguous movement as unresolved. A new unmatched warning blocks the simulated change.
3. A skipped or incomplete comparison cannot establish resolution. A write still requires valid Python syntax for AI edits, current source and explicit approval. The host checks saved bytes and rescans. Only a comparable result can confirm an AI repair. A built-in rescan checks the target rule.
4. Undo uses the retained original bytes and requires the expected post-edit content. It expires after 30 minutes. Re-run the project scan to refresh cross-file evidence. Model output, simulation, saved-file evidence and functional tests answer different questions.

## Protocol 1 in 0.8.5

The extension sends JSON-RPC 2.0 over the owned process's standard streams. Content-Length counts the UTF-8 body bytes. A blank line separates the header from the JSON payload. Requests correlate by ID. The client enforces deadlines and the engine can cancel worker activity. The process lifecycle ends with shutdown and exit.

The initialize result names sentinel-engine and advertises protocolVersion 1 and engineVersion 0.8.5. The client checks scanFile, multiScanner, changeImpact, dependencyInventory, perFindingHistory, historyEvidence and patchSyntaxValidation. A compatible earlier companion retains its supported subset. Missing patchSyntaxValidation on 0.8.x fails compatibility.

A scan.file request with profile all returns normalized findings and scanner status. With validateSyntax enabled it also reports syntaxValid. The syntaxOnly option checks a candidate without invoking scanners for a reviewed unverified edit. A known regression still blocks approval. The isolated original and candidate must have comparable versions and complete applicable checks for AI verification. The controller owns location selection and digest approval. guardedPersistence.ts stages exact bytes and verifies the replacement and reload. A competing write can still be lost between the last check and replacement. impact.file and history.project serve change impact and project history.

See [engine handshake](../extension/src/engineClient.ts), [server dispatch](../engine/src/sentinel_engine/server.py), [AI proposal validation](../extension/src/aiFix.ts) and [managed Ollama lifecycle](../extension/src/ollamaLifecycle.ts).


## Review and recovery in 0.8.5

The controller scopes manual active-file scans to the selected mode. Automatic save scans keep conventional findings separate from independent AI results. Changing interpreters invalidates the old readiness state. A cancelled Ollama startup probe finishes cleanup before another caller retries.

A built-in preview uses a read-only virtual document. Python validation checks the proposed file and, on failure, checks the saved file separately to report actionable line numbers. Editing invalidates review. The extension checks the saved bytes and applicable scanner evidence after approval. An incomplete comparison remains explicitly unverified. The in-memory undo snapshot ends with the session. Exported receipts can still be compared with a file after restart.

[Release coverage](coverage-0.8.5.md) · [Installed evidence](evidence/0.8.5-installed.md)
