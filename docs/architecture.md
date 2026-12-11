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
