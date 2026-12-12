# Architecture

| Layer | Responsibility |
|---|---|
| `extension/src/extension.ts`, `workspaceController.ts`, and `webview/` | Register commands, enforce workspace trust, coordinate runs, render evidence, and manage diagnostics and exports. |
| `extension/src/engineClient.ts`, `engine/src/sentinel_engine/server.py`, and framing modules | Launch and verify the companion engine, correlate framed JSON-RPC requests, and handle cancellation and shutdown. |
| `engine/src/sentinel_engine/adapters/` | Invoke applicable static analyzers with argument vectors and bounded subprocess handling. Normalize results and report scanner coverage. |
| `engine/src/sentinel_engine/semantic.py` and `impact.py` | Infer supported SQL and command flows and inspect bounded local import relationships. Report unresolved or unsupported analysis where applicable. |
| `engine/src/sentinel_engine/history.py` and `dependencies.py` | Record scan comparisons in local SQLite and parse supported Python manifests. |
| `extension/src/aiProvider.ts`, `aiEvidence.ts`, and `aiController.ts` | Manage optional inference, session context, redaction, response schema, evidence validation, and deterministic fallback. |
| `extension/src/fixModel.ts`, `fixSimulation.ts`, `recovery.ts`, and `receipt.ts` | Validate deterministic edits, compare isolated candidates, apply approved edits and guard undo. |

The extension owns the companion process. It checks protocol and feature capabilities before enabling the corresponding workflows. The engine reads contained workspace files as data and preserves independent scanner results when optional tools fail or are absent. [Normalized finding contract](02-architecture.md)

## Evidence and coverage

Findings link to workspace-relative locations. Semantic traces represent inferred paths within supported syntax. Change impact reports potential relationships through bounded imports and call sites. Coverage identifies which checks completed and where evidence remains limited. History uses compatible observations, leaves possible relocations uncertain, and records advisory absence separately. [Coverage](images/analysis-coverage.png) · [Change impact](images/change-impact.png) · [History](images/history-trends.png)

## Data and remediation boundaries

Core analysis is local. The dependency service receives only validated package names and exact versions after opt-in. Optional model requests use bounded, redacted context as applicable, with cloud authorization per request and credentials stored in VS Code SecretStorage.

Simulation compares supported checks on isolated copies. A supported edit still goes through diff preview, approval, and source checks. Recovery depends on a matching saved file and the retained snapshot. Receipt verification checks integrity and supplies no proof of authenticity.

## Protocol 1 in 0.8.1

The extension sends JSON-RPC 2.0 over the owned process's standard streams. Content-Length counts the UTF-8 body bytes. A blank line separates the header from the JSON payload. Requests correlate by ID. The client enforces deadlines and the engine can cancel worker activity. The process lifecycle ends with shutdown and exit.

The initialize result names sentinel-engine and advertises protocolVersion 1 and engineVersion 0.8.1. The client checks scanFile, multiScanner, changeImpact, dependencyInventory, perFindingHistory, historyEvidence and patchSyntaxValidation. A compatible earlier companion retains its supported subset. Missing patchSyntaxValidation on 0.8.x fails compatibility.

A scan.file request with profile all returns normalized findings and scanner status. With validateSyntax enabled it also reports syntaxValid. The syntaxOnly option checks a candidate without invoking scanners for a reviewed unverified edit. A known regression still blocks approval. The isolated original and candidate must have comparable versions and complete applicable checks for AI verification. The controller owns location selection and digest approval. guardedPersistence.ts stages exact bytes and verifies the replacement and reload. A competing write can still be lost between the last check and replacement. impact.file and history.project serve change impact and project history.

See [engine handshake](../extension/src/engineClient.ts), [server dispatch](../engine/src/sentinel_engine/server.py), [AI proposal validation](../extension/src/aiFix.ts) and [managed Ollama lifecycle](../extension/src/ollamaLifecycle.ts).
