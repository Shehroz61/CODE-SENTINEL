# CODE SENTINEL 0.8.1 • Windows release verification

13 December 2026 · Accepted development commit `989dc2d` · Development baseline `f1d3cc6`

**509 passed, zero failed, two skipped.** The totals count each suite once. See the [installation and migration guide](../../INSTALL.md) and [classroom walkthrough](../../demo/classroom/README.md).

## Installed evidence

VS Code 1.150.0 loaded the CLI-installed VSIX in isolated profiles. A separate
test extension drove commands, webview messages, dialog selections and captures.
It checked the installed directory and bundle hash. The title bar therefore
says **Extension Development Host**. Approvals came from the test driver in
disposable windows with the Workspace Trust prompt disabled for those fixtures. The user subsequently accepted the candidate.

| Check | Result observed |
|---|---|
| Installation and repair | A fresh managed home used prepared offline wheels and pinned archives. Bandit 1.9.4, pip-audit 2.10.1, Opengrep 2.1.0, Gitleaks 8.30.1 and semantic engine 6 reported ready. Gitleaks repair kept the runtime pointer. Engine repair switched runtimes and retained pip-audit. |
| Migration and restart | A missing in-project interpreter triggered recovery. The explicit setting survived automatic selection. A new window on a different classroom folder found all components without another setup. A second profile verified 0.7.1 and 0.8.0. After targeted repair the explicitly selected 0.8.0 remained in use until automatic discovery selected 0.8.1. |
| Scan and navigation | [Eight inputs](screenshots-0.8.1/01-project.png) returned nine displayed findings in 8.87 s of command time. Five high, three medium, one low. File navigation, the cross-module trace and correlated evidence were checked. The three taint rows scored 87 each. |
| Offline remediation | Built-in steps were available with AI off. The B501 simulation and exact [TLS edit](screenshots-0.8.1/02-tls-applied.png) changed only `False` to `True`. The saved file re-scan cleared the target. Undo restored all bytes and the finding. |
| Local AI | Ollama 0.40.21 started with authorization on loopback, found all three installed models and stopped after use. No weights were copied or downloaded. With `qwen2.5-coder:1.5b`, a SQL cause explanation took 19.60 s and a contextual priority and fix answer took 23.65 s. |
| [SQL suggestion](screenshots-0.8.1/03-sql-assistant.png) | Coder supplied `?` and `(title,)` in 8.795 s but kept an f-string prefix. Simulation still saw B608. A developer edit removed the prefix. Fresh review and simulation cleared the target with no new observations. The SQL file was never written. |
| Other local models | `qwen3.5:2b-q4_K_M` produced the plain parameterized query in 16.84 s. It passed simulation unchanged. `qwen3:1.7b` explained binding but repeated the original line in 14.58 s. Its answer stayed manual. Results are from individual runs. |
| [Command suggestion](screenshots-0.8.1/04-command.png) | Coder generated an argument list with `shell=False` in 7.954 s. Simulation surfaced B603 and prevented approval. The command was never run or saved. Windows executable choice still needs review. |
| [YAML suggestion](screenshots-0.8.1/05-yaml.png) | Coder returned `yaml.safe_load(payload)` in 5.905 s. A whitespace edit invalidated review. The driver reopened the diff, simulated, confirmed the exact edit and checked the saved re-scan. B506 cleared. Undo restored the bytes and finding. |
| Unverified application | A separate run skipped simulation. Python syntax rejection left the original bytes intact. After correction, fresh review and explicit **Apply unverified**, the saved result remained `verification-unavailable` without a comparable baseline. Undo restored the original bytes. |
| Manual advice | The linked SQL response gave an alias-bound diff that omitted the return and required correction. The credential reply missed the structured format. It remained visible as manual advice on revocation, rotation and runtime storage. Neither could write a file. |
| Inventory and reports | The manifest listed `requests==2.19.1`, one pin and zero checked. The UI explained limited coverage. Markdown, JSON, SARIF and CycloneDX were exported and checked for omission of the synthetic secret. The SBOM included the pinned package URL. |

The screenshots show the original proposals before editing. The Assistant
conversation stays on SQL while the editor displays each successive diff.
Scanner-observed resolution is limited to the checks run. It does not establish
functional equivalence or application safety.

## Verification and limits

| Windows check | Result |
|---|---|
| Node 26.13.0, npm 11.20.0, TypeScript and esbuild | Typecheck, production build and VSIX packaging passed |
| Extension tests | 199 passed, including AI, consent, scanning, reports and recovery. The focused remediation rerun passed 73 tests from this set. |
| Python 3.14.10 | 264 engine tests passed, one skipped. All 15 Mutation Lab tests passed. The research corpus was unchanged. |
| VS Code host | 31 passed, one skipped. Includes startup recovery, cancellation, trace retention, suppression, approved edits and refusal after intervening changes. |
| Chromium webview | Passed at 200, 300, 480 and 780 px with 609 findings and 40 initial rows. Checked migration, selection without list rebuild, grouping, fix controls and Assistant routing. |
| Distribution | All 35 VSIX entries checked for archive integrity. Version metadata, bundled wheel, setup scripts, built JS, media, Python modules and rules matched the corresponding files. |

Both skips require explicit live PyPI consent. Advisory evidence matching and
refusal to invent a fixed version passed offline tests. A live advisory finding
was not exercised in the installed extension. Cloud traffic used test doubles.
Online provisioning and model downloads were outside this run. The host and
additional model tests used the same engine and extension host bundle. A final
comparison found only `dist/webview.js` changed for the 0.8.0 update button.
The Chromium tests and main installed acceptance ran again on the packaged UI.

Initial failures exposed an installer variable collision, a stale model path
in the lifecycle test environment, an incomplete interpreter diagnostic and a
missing manifest in the host fixture. A sink-only scan also marked an unchanged
cross-file trace stale. These were corrected and the affected suites rerun.
No open blocker was observed in the tested workflows.

## Changes and measurements

The extension reuses the original JSON-RPC worker, scanner adapters, evidence,
Assistant and recovery ledger. Each current finding offers remediation. An
authorized model can use bounded nearby code and linked evidence. The richer
setting exposes identifiers and selected strings. Use it only with trusted
projects. Explicit cloud approval is separate. Manual responses have no write
authority. A supported edit stays within one host-selected file and is bound
to source identity, reviewed bytes and approval. Editing resets review.
Undo expires after 30 minutes or earlier if the file changes or closes.

| Comparable local workload | Baseline | 0.8.1 |
|---|---:|---:|
| External scanner suite over the eight demo inputs, median | 11.338 s | 6.297 s |
| Fix eligibility for 30 B506 locations in 1,500 lines, median | 12.116 ms | 0.736 ms |

The first comparison alternated the original sequential adapter and one
additional Gitleaks worker in A-B-B-A-A-B order. Times in ms were
11,494 / 6,297 / 6,441 / 11,338 / 10,566 / 5,756 with Ollama and test windows
closed. All six runs returned equal normalized findings, coverage and inventory
apart from duration. Files remain sequential. Bandit and Opengrep retain their
order and each tool retains cancellation and its own outcome. Concurrent
activity was noisier, with medians of 19.159 s and 15.950 s. Neither comparison
measures total project or AI latency.

The second comparison used the baseline and candidate JS builds, three warmups
and 21 timed runs per build. Each result matched. A single lexical mask per
document batch replaces repeated masking. No cross-scan cache was introduced.

Production physical lines include comments and blanks across `extension/src/**/*.ts`
including declarations, `extension/media/*.css`, `engine/src/**/*.py` and
`scripts/{install-engine.ps1,scanner-setup.py}`. The count moves from **18,459**
in 56 files to **18,524** in 55 files (+65). TypeScript changed from 13,855 to
13,902, Python from 4,278 to 4,295, CSS from 261 to 262 and PowerShell stayed at 65.
Development-only `@types/node` 22.20.8 and transitive `undici-types` 6.21.0
replace 203 handwritten declaration lines. Runtime dependencies are unchanged.

The review retained the strict exact-pin subset and `tomllib` manifest reader,
which serves inventory and audit together. The source mask handles incomplete
editor text. The engine checks Python syntax separately. File byte recovery,
process cancellation, scanner normalization and framed RPC have different
invariants. They remain in their existing modules. No second AI or undo
implementation was added.

## Source map for the defense

Paths below start in `extension/src` for TypeScript and
`engine/src/sentinel_engine` for Python. Existing student responsibilities and
individual handovers are unchanged.

| Follow this operation | Entry points and algorithms | Tests to open |
|---|---|---|
| Start and scan | `extension.ts` registers commands. `workspaceView.ts` checks messages through `webviewMessages.ts`. `workspaceController.ts` drives `runProjectScan` in `projectScan.ts`. `engineClient.ts` frames requests to `__main__.py` and `server.py`. `interpreter.ts` and `engineInstall.ts` handle setup. | `interpreter.test.mjs`, `projectScan.test.mjs`, `test_p2_server.py` |
| Identify and rank | `ScannerSuite.scan` in `adapters/suite.py` merges independent results. `semantic.py` follows values through `Analyzer.expression`, `call` and `invoke`. `impact.py` follows imports. `findingModel.ts` correlates observations and computes severity × 20 + confidence × 6 + 10 for a trace + 5 for corroboration. | `test_scanner_suite.py`, `test_semantic.py`, `test_impact.py` |
| Explain and fix | `webview/main.ts` renders findings. `aiController.ts`, `ollamaLifecycle.ts`, `aiEvidence.ts` and `aiProvider.ts` handle consent and inference. `aiFix.ts` builds context and validates edits. `remediation.ts` supplies guidance. `fixModel.ts` offers built-ins. `fixSimulation.ts` compares observations. `recovery.ts` and `guardedPersistence.ts` own writes and undo. | `aiFix.test.mjs`, `fix.integration.test.mjs`, `recovery.test.mjs`, `ollama.test.mjs` |
| Track and export | `history.py` stores scoped fingerprints and suppressions in SQLite. `dependencies.py` reads manifests. `dependencyInventory.ts`, `report.ts` and `receipt.ts` export inventory, scans and edit evidence. | `test_history.py`, `dependencyInventory.test.mjs`, `report.test.mjs` |

Find tests under `extension/test`, `extension/test-host`, `engine/tests` and
`benchmark/mutation/tests`. See `benchmark/mutation` and `scripts/evaluate-*.mjs`
for research evaluation.
