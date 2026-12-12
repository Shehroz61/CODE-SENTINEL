# CODE SENTINEL 0.8.0

Review Python security findings in VS Code, trace how data reaches a risky operation, and check a proposed repair before changing the file. Core scanning runs locally with the installed Python engine. Analyzed code is never executed.

[Install on Windows](INSTALL.md) · [User guide](docs/user-guide.md) · [Release assets](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.0) · [Changes](CHANGELOG.md)

## First scan

Install the VSIX in desktop VS Code 1.146+ with 64-bit CPython 3.14 on Windows x64. Open a disposable copy of the [static demo](demo/security-workspace/README.md). Leave the fixtures unexecuted.

1. Open the shield and expand **Overview → Readiness → Tools and AI status**. Approve managed provisioning if needed. Check each component, then choose **Scan project**.
2. In **Findings**, follow the SQL evidence graph from `catalog_input.py` to `catalog_queries.py`. Review related scanner evidence, severity, confidence and priority. The trace describes an inferred path through supported syntax.
3. Try a YAML fix. Compare the exact change, check the simulation and inspect the verification result after approval. Restore the demo with **Undo last applied fix**.

## What the results mean

| Area | What to review |
| --- | --- |
| Scanners | Bandit and a custom cross-module semantic analyzer provide core Python checks. Optional Opengrep and Gitleaks add patterns and secret detection. Each scanner retains its own coverage and results. Installing pip-audit leaves public advisory lookup off. Its separate opt-in sends only validated package names and exact versions. |
| Evidence and priority | The analyzer follows bounded SQL and command flows. Evidence correlation, trace steps, scanner agreement and change impact help prioritize findings. Dynamic code and incomplete coverage can leave gaps. |
| History and policy | Compare scans with compatible coverage, inspect possible relocations, set a workspace severity threshold and record reasons for suppressions. Review declared dependencies, export a CycloneDX 1.6 SBOM, or save Markdown, JSON and SARIF security reports. |
| Remediation | Every finding has an entry point. Eligible built-in fixes and bounded AI candidates have a guarded write workflow. Use manual guidance for secret rotation, upgrades, migrations, wider SQL or command repairs and changes outside verified scope. |

## Optional assistance

AI defaults off. Automatic discovery stays on loopback. The extension guides you to the official Ollama installer and can start a signed installation after approval. Refresh, select, test, download or remove models from Settings. Downloads and removals need confirmation. Only verified extension-owned Ollama 0.40.21 with cloud disabled and confirmed listener ownership qualifies for project requests without a separate service prompt. Older or external services require informed consent and may forward data. Explicit HTTPS cloud mode asks per request. There is no silent cloud fallback.

For eligible AI changes, opt into redacted source context. Review the read-only diff, use **Edit proposal** to revise it, then preview and simulate again. The engine checks syntax, target removal and new observations under comparable coverage. **Approve and apply** binds approval to the reviewed diff. A rescan checks the saved result. Scanner success cannot prove functional correctness. Check model claims and test intended behavior separately.

## Release scope

Windows x64 was verified. Linux and macOS remain unverified. Run managed setup in one window at a time and use a trusted wheelhouse when reproducibility matters. Python setup has no cross-window lock or full transitive wheel hash lock. Pause concurrent file writers during apply and undo because the final replacement can overwrite a racing write.

The final privacy suite passed **44/44** against the corrected build. The [evaluation record](docs/evaluation.md) separates full runs, focused repeats, mocked model transfers and actual local inference by checkpoint.

[Architecture and protocol](docs/architecture.md) · [Third-party notices](docs/third-party.md)
