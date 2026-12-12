# CODE SENTINEL 0.8.1

Review Python security findings in VS Code, trace how input reaches a risky operation and check a proposed fix before changing the file. The Python engine reads source as data. It never runs the analyzed application.

[Install on Windows](INSTALL.md) · [Release files](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1) · [Classroom walkthrough](demo/classroom/README.md) · [Changes](CHANGELOG.md) · [Evidence and source map](docs/evidence/final-0.8.1.md)

## Try the classroom demo

Use desktop VS Code 1.146 or later and 64-bit CPython 3.14 on Windows x64. After installation, run these commands from the source checkout for a fresh disposable workspace.

```powershell
$demo = .\demo\new-classroom.ps1
code.cmd --new-window $demo
```

1. Open the shield. In **Overview**, approve **Install missing tools** if needed, check **Tools and AI status** and choose **Scan project**. Leave advisory lookup disabled for the offline demo. The inventory still shows the package pin and its unchecked status.
2. Sort **Findings** by priority. Follow the SQL trace from `entry.py` to `catalog.py`. Compare severity, confidence and corroborating scanner evidence. A trace is an inference through supported syntax.
3. Select B501 in `transport.py`. Simulate the built-in TLS fix, preview the diff and approve the change. Inspect the file re-scan, then use **Undo Last Applied Fix** with the document open and unchanged.
4. For AI, follow the [local setup](INSTALL.md#optional-ai). Try **Generate fix** on `lookup.py`, `labels.py` or B506 in `loader.py`. Review each candidate and check new findings before approval. Leave the demo files and package pin unexecuted.

## What you can review

| Area | Behavior |
| --- | --- |
| Coverage | Bandit and the built-in semantic analyzer work with the installed Python engine alone. Opengrep and Gitleaks provide optional checks. Each tool reports its own outcome. pip-audit sends validated package names and exact versions to PyPI only after settings consent. |
| Evidence and policy | Bounded SQL and command traces, correlated findings, change impact and priority help triage. History compares compatible coverage. Set a severity threshold, justify suppressions and restore findings. |
| Reporting | Export Markdown, JSON, SARIF and a CycloneDX 1.6 SBOM of declared dependencies. Check incomplete coverage and stale observations before drawing conclusions. |
| Assistance | AI starts disabled. The Assistant supports explanations, evidence questions and patch discussion. Automatic discovery stays on loopback. Source context has separate permissions. Cloud requests require approval each time. |
| Fixes | Each finding offers a remediation path. Review, edit, copy or regenerate a suggestion. A supported single-file edit needs a fresh diff and explicit confirmation. Simulation checks scanner changes. A known regression blocks approval. Skipped or incomplete comparison has a separate **Apply unverified** path with syntax validation. Secrets, dependency changes and linked-file suggestions require manual review. |

## Verified results

**509 tests passed, zero failed and two live PyPI checks were skipped.** On the controlled eight-input workload, median external scanner time fell from **11.34 to 6.30 seconds**. Median eligibility processing for 30 fixes fell from **12.12 to 0.74 milliseconds**. Production grew by 65 lines after removing 203 handwritten declaration lines. Runtime dependencies stayed unchanged.

The installed tests applied, re-scanned and reversed an AI YAML edit and a built-in TLS repair byte for byte. One model's SQL edit passed simulation unchanged and a second needed an edit. The command suggestion introduced B603 and was blocked. Scanner results cannot establish functional correctness. See the [measured results and screenshots](docs/evidence/final-0.8.1.md) for model-specific outcomes and limits.

[User guide](docs/user-guide.md) · [Architecture](docs/architecture.md) · [Research and evaluation](docs/evaluation.md) · [Third-party notices](docs/third-party.md)
