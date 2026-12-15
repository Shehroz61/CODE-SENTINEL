# CODE SENTINEL

**University of Sargodha · Department of Computer Science**

BSCS, Fifth Semester · Regular 2024–2028

Submitted to **Sir Farooq Javed** for the demonstration on **15 December 2026**.

[0.8.5 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.5) · [Acceptance](docs/evidence/0.8.5-installed.md) · [Install](INSTALL.md) · [Classroom walkthrough](demo/classroom/README.md) · [Source map](docs/source-map.md) · [Evaluation](docs/evidence/unseen-code-0.8.2.md)

CODE SENTINEL helps developers and students investigate Python security issues inside VS Code. It combines scanner observations with an original bounded semantic analyzer, so students can follow how input reaches a sensitive operation, compare the evidence and review a proposed correction. Scans read project files as data.

Install the checksum-verified 0.8.5 release. Use an isolated VS Code profile for classroom exercises if you want to keep your everyday project state separate. The [published 0.8.2 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.2) remains available. The [0.8.1 classroom build](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1-classroom) is available as a fallback. [Installation](INSTALL.md)

## Scan modes

| Mode | Use in the demonstration |
|---|---|
| **Standard Scan** | Recommended default. Runs the applicable conventional scanners and semantic analysis. Works without a model. Start here on unfamiliar code. |
| **AI Security Scan (experimental)** | Independently reviews numbered, masked Python and validates the referenced locations. Results are model observations for manual review. |
| **Deep Hybrid Scan** | Shows Standard results, independent AI observations and a separate review of selected scanner evidence. Review assessments leave scanner findings and priority intact. |

## What to demonstrate

1. Open a disposable classroom workspace. Check **Tools and AI status**. Leave advisory lookup off for the offline walkthrough and run **Standard Scan**.
2. Follow the SQL evidence between `entry.py` and `catalog.py`. Compare the priority score, scanner data, trace and potential change impact.
3. Simulate and preview the built-in TLS edit in `transport.py` or the YAML edit in `loader.py`. Approve the exact diff, inspect the saved-file result and run **Code Sentinel: Undo Last Applied Fix**.
4. If Ollama is ready, use a small selected-file review. Keep the scanner coverage, AI source labels and review controls visible. [Demonstration instructions](demo/classroom/README.md)

## Architecture and original contributions

| Area | What the project implements |
|---|---|
| Static scanning | A VS Code extension manages a Python engine over framed JSON-RPC. Bandit, the 32 local Opengrep rules and Gitleaks return separate coverage and findings. |
| Working-tree secrets | Gitleaks checks eligible text, environment files, extensionless inputs and the contained root Git config. Outputs omit matched values. |
| Semantic evidence | The bounded AST analyzer follows supported cross-function and cross-module flows. Change-impact analysis examines local import and caller relationships. |
| Triage | The extension normalizes scanner evidence and correlates unique same-location matches. Priority combines severity, confidence, a semantic trace and corroboration. |
| Dependency intelligence | The local inventory parses exact requirements, supported PEP 621 declarations and versioned `pylock*.toml`. Advisory lookups require permission. CycloneDX export reports declared dependency coverage. |
| Remediation and recovery | Built-in and AI guidance support diff review, isolated simulation, explicitly approved single-file edits, saved-file checks and guarded undo. |
| Research | Mutation Lab generates labeled Python variations and measures detection and localization with separate coverage and recall denominators. |

[Installed screenshots](docs/evidence/screenshots-0.8.5/README.md) · [Architecture](docs/architecture.md) · [User guide](docs/user-guide.md) · [Opengrep inventory](docs/opengrep-0.8.2.md) · [Bandit inventory](docs/bandit-0.8.2.md) · [Third-party attribution](docs/third-party.md)

## Evaluation

### 0.8.5 installed acceptance

The Windows installation passed the supported local checks. The extension and engine both reported 0.8.5. Four built-in fixes and a reviewer-edited local YAML suggestion were saved, checked and undone. Invalid Python now shows a line-specific explanation before approval. A separate edit without a completed comparison retained its unverified status.

The [action matrix](docs/evidence/0.8.5-installed-actions.csv) records 331 passes, eight qualified entries, 11 inapplicable entries and two excluded live-service checks. Entries overlap. Cloud inference, live advisory lookups and live model downloads remain unverified. Independent AI remains experimental.

[Installed results](docs/evidence/0.8.5-installed.md) · [Coverage](docs/coverage-0.8.5.md) · [Gate review](docs/evidence/0.8.5-gates.csv) · [Download the evidence archive](https://github.com/Shehroz61/CODE-SENTINEL/releases/download/v0.8.5/Code-Sentinel-0.8.5-Installed-Acceptance.zip)

### Historical evidence

[0.8.4 acceptance and model measurements](docs/evidence/0.8.4-closure.md)

### Published 0.8.2 comparison

| Run | Precision | Recall | F1 | Time |
|---|---:|---:|---:|---|
| Standard, 32 independent issues | 90.5% | 59.4% | 71.7% | 93.0 s for the 125-file corpus including mutations |
| Standard, 23 mutation issues | 86.7% | 56.5% | 68.4% | Same run |
| Standard, matched subset | 100.0% | 62.5% | 76.9% | 13.6 s |
| AI Security, matched subset | 25.0% | 12.5% | 16.7% | 66.1 s |
| Deep Hybrid, matched subset | 55.6% | 62.5% | 58.8% | 92.8 s |

The 16-file subset contained eight labeled issues. Standard and Hybrid found the same five. Hybrid added four false positives. Both AI runs had partial coverage. Standard missed every labeled SSRF, authentication, authorization and deserialization case in the full corpus. The semantic analyzer reported complete coverage on a tested expression it missed. Use the detailed results when interpreting a quiet scan. [Unseen-code report](docs/evidence/unseen-code-0.8.2.md) · [0.8.2 coverage matrix](docs/coverage-0.8.2.md) · [0.8.4 coverage](docs/coverage-0.8.4.md)

The 0.8.2 extension suite passed 209 tests. The engine, scanner and Mutation Lab suites passed 289 with one live PyPI skip. The fixture Extension Host run passed 31 with one live PyPI skip. The separate repository-wide host run timed out. Earlier performance, release tests and original Mutation Lab measurements keep their original denominators. [0.8.2 build verification](docs/evidence/capability-0.8.2.md) · [Research evaluation](docs/evaluation.md)

## Assigned technical responsibilities

| Team member | Roll number | Assigned area |
|---|---|---|
| Shehroz Hameed | R050 | Security intelligence, risk prioritization and VS Code integration |
| Abdullah Nazer | R027 | Scanner integration, engine communication, persistence and dependency intelligence |
| Anus Javed | S102 | AI assistance, secure remediation, simulation and recovery |
| Burhan Faisal | S044 | Semantic analysis, change impact and research evaluation |

The assignments follow the existing academic handovers. [Academic changes summary](docs/academic-changes-0.8.5.md)
