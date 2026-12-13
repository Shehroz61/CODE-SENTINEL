# CODE SENTINEL

**University of Sargodha · Department of Computer Science**

BSCS, Fifth Semester · Regular 2024–2028

Submitted to **Sir Farooq Javed** for the demonstration on **15 December 2026**.

[**Classroom release**](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1-classroom) · [Install](INSTALL.md) · [Demo](demo/classroom/README.md) · [Source map](docs/source-map.md) · [Verification](docs/evidence/classroom-final.md) · [Changes](CHANGELOG.md)

CODE SENTINEL helps a developer inspect Python security findings in VS Code. It shows how input may reach a risky operation, explains why a finding deserves attention and checks proposed edits before and after saving. Analysis reads the project as data without running its applications.

## Which build to use

Use **`v0.8.1-classroom`** for assessment. The [classroom VSIX](https://github.com/Shehroz61/CODE-SENTINEL/releases/download/v0.8.1-classroom/code-sentinel-0.8.1-classroom.vsix) includes the matching 0.8.1 engine. The earlier [v0.8.1 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1) has the same extension version and predates the classroom corrections. Check the filename and [SHA-256 manifest](https://github.com/Shehroz61/CODE-SENTINEL/releases/download/v0.8.1-classroom/SHA256SUMS.txt).

## Problem and objectives

Different scanners may report the same operation, disagree about severity or miss a path that crosses a module boundary. An empty result may also mean a scanner could not finish. Our objectives are to preserve each tool's evidence, explain which findings to review first, and let a developer test a proposed repair without risking the original work.

## Installation and quick demonstration

Use desktop VS Code 1.146 or later and 64-bit CPython 3.14 on Windows x64. Download and [verify the six release files](INSTALL.md#verify-the-release). Run PowerShell in the download folder.

```powershell
code.cmd --install-extension ".\code-sentinel-0.8.1-classroom.vsix" --force
```

Reload VS Code. From the root of the extracted **tagged source**, make a fresh workspace.

```powershell
$demo = & .\demo\new-classroom.ps1
code.cmd --new-window $demo
```

The [standalone demo ZIP](https://github.com/Shehroz61/CODE-SENTINEL/releases/download/v0.8.1-classroom/code-sentinel-0.8.1-classroom-demo.zip) also works [without a checkout](INSTALL.md#classroom-demo-and-reset). Do not run the example programs or install the demo package pin.

1. Open the shield in the trusted copy. Under **Overview → Tools and AI status**, approve **Install missing tools** if needed. Leave AI and advisory lookup off. Choose **Scan project** and inspect coverage.
2. In **Findings**, follow the SQL evidence from `entry.py` to `catalog.py`. Compare the priority score with the original rule, confidence and source location. Review potential change impact.
3. Select B501 in `transport.py`. Choose **Simulate built-in fix**, then **Preview built-in fix**. Confirm that verification changes to `True` and the timeout stays intact. Approve **Apply changes**, inspect the rescan and run **Code Sentinel: Undo Last Applied Fix**. Try B506 in `loader.py` for a second example.
4. Optionally [connect local Ollama](INSTALL.md#optional-ai). On `lookup.py`, generate a fix and inspect the placeholder and separate argument tuple. Preview and simulate before deciding whether to apply. Export the project report from **History**.

## Architecture and technical contributions

| Layer | Technology and behavior |
|---|---|
| Editor | TypeScript, VS Code APIs and a webview present diagnostics, coverage, evidence, policy and the Assistant. The extension manages a Python process over framed JSON-RPC. |
| Scanning | The Python engine runs Bandit and the built-in analyzer. Optional Opengrep and Gitleaks supply independent observations. pip-audit can check exact dependency pins with explicit consent. |
| Semantic analysis | Our analyzer follows supported Python syntax, local imports and function calls to infer SQL and command flows. Change-impact analysis follows bounded import and call relationships. |
| Evidence and priority | Correlation links observations at the same operation while keeping scanner IDs. Priority combines severity, confidence, trace evidence and corroboration. It is a review order. It does not estimate probability. |
| Remediation | Built-in fixes and optional contextual AI suggestions share a review workflow. Isolated what-if scans compare warnings. The extension checks source freshness, requires approval, rescans saved changes and guards undo. |
| History and reporting | SQLite stores local comparisons and suppression records. Exports include JSON, Markdown, SARIF and a CycloneDX dependency inventory. |
| Research | Mutation Lab generates labeled variants of small Python examples to measure how scanners respond to code changes. |

See the [architecture](docs/architecture.md), [user guide](docs/user-guide.md), [installation notes](docs/installation.md) and [third-party notices](docs/third-party.md). For a code review, start with [the scan controller](extension/src/workspaceController.ts), [semantic analysis](engine/src/sentinel_engine/semantic.py), [correlation and ranking](extension/src/findingModel.ts) and [comparison logic](extension/src/fixSimulation.ts).

## Evaluation

| Checkpoint | Recorded results |
|---|---|
| [Mutation Lab, engine 0.7.0](docs/evaluation.md#mutation-lab) | On 59 synthetic cases the combined conservative recall was 31/31 for cases and 23/27 for exact sinks. Semantic coverage was partial on 18 cases. |
| [Published v0.8.1](docs/evidence/final-0.8.1.md) | 509 passed, zero failed, two live checks skipped. On the controlled eight-input workload, median external scanner time fell from 11.34 to 6.30 seconds. Median eligibility processing for 30 fixes fell from 12.12 to 0.74 milliseconds. |
| [Classroom acceptance](docs/evidence/classroom-final.md) | 205 extension tests passed. Extension Host had 31 passes and one opt-in skip. Four webview widths passed. The sample reproduced 13 findings, with both guidance and AI action routing available for 13/13. The fresh walkthrough passed and restored 9/9 files byte-for-byte. No runtime dependencies were added. |

These runs overlap. Keep the counts separate. The earlier [context correction](docs/evidence/ai-remediation-context.md) records 13 real local requests. In the final classroom workspace, built-in TLS and YAML edits cleared their target on rescan and were undone. AI SQL and command suggestions passed simulation only. The command suggestion changed program behavior. The sample's MD5 suggestion needed manual correction.

Incomplete coverage limits conclusions. A model can misstate a fix, and a scanner cannot establish runtime equivalence. Multi-file edits and dependency changes require manual review. AI starts disabled. Source sharing has separate controls and every cloud request needs approval.

## Assigned technical responsibilities

| Team member | Roll number | Assigned area |
|---|---|---|
| Shehroz Hameed | R050 | Security intelligence, risk prioritization and VS Code integration |
| Abdullah Nazer | R027 | Scanner integration, engine communication, persistence and dependency intelligence |
| Anus Javed | S102 | AI assistance, secure remediation, simulation and recovery |
| Burhan Faisal | S044 | Semantic analysis, change impact and research evaluation |

The table follows the individual technical handovers. The private publication history records release snapshots. The [source map](docs/source-map.md) identifies the corresponding development revision and tests.
