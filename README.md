# Code Sentinel

Code Sentinel is a VS Code extension for developers reviewing Python code. It runs static checks on saved files, brings related warnings together and helps you follow data from an input to a risky operation. You can review a proposed change, compare scan results and undo the edit without leaving the editor.

**Version 0.8.5 · Build from source · Windows x64**

[Installation](INSTALL.md) · [User guide](docs/user-guide.md) · [Security and privacy](SECURITY.md) · [Coverage and limitations](docs/coverage-0.8.5.md) · [Changelog](CHANGELOG.md)

## First scan

1. [Build and install the extension and Python engine](INSTALL.md#build-from-source) from this checkout. The Windows procedure uses desktop VS Code, 64-bit CPython 3.14, PowerShell and Node.js with npm. Keep the engine outside the folder you scan.
2. From the repository root, open a disposable copy of the [sample workspace](demo/classroom/README.md) in the same VS Code profile.

   ```powershell
   $demo = .\demo\new-classroom.ps1
   code.cmd --new-window $demo
   ```

3. Inspect the sample before granting Workspace Trust. **Do not run the samples or install their dependencies.** Open the shield in the Activity Bar. Use **Code Sentinel: Choose Engine Interpreter** to select the Python executable from setup.
4. Leave AI and dependency lookups off. Choose **Standard Scan** and **Scan project**. Check **Scanner coverage** before opening **Findings**.
5. Look for Bandit **B506** on line 5 of `loader.py`. The sample calls `yaml.load(payload)`. Inspect the proposed `yaml.safe_load` change and consider whether the application needs custom YAML types. The example needs no model, API key or native scanner.

## Review a finding

- **Follow the evidence.** Select a finding to open its source. For a cross-file example, follow the inferred SQL path from `entry.py` to `catalog.py`. Change impact lists possible callers and imports. Neither view records runtime execution.
- **Prioritize.** The extension groups unambiguous matches at the same location. Its [priority score](extension/src/findingModel.ts#L145) combines severity and confidence with bonuses for a trace and related evidence. Inspect the underlying rules before acting.
- **Compare and apply.** For eligible YAML, TLS and Flask findings, simulate the built-in edit on isolated copies. Preview the exact diff and approve only the change you intend. Check the saved-file rescan, then run your own functional tests. A cleared rule says nothing about behavior outside that check.
- **Recover and track.** Use **Code Sentinel: Undo Last Applied Fix** with the unchanged file open in the same session, within 30 minutes. Rescan the project to refresh traces and history. Suppressions require a reason and can be restored. Export results as Markdown, JSON or SARIF.

## Choose what runs

| Mode or component | What it does | Requirements |
| --- | --- | --- |
| **Standard Scan** | Checks an active file, selected files or a project. Bandit and the built-in Python syntax tree analyzer provide local findings and bounded data-flow traces. | Installed engine and its dependencies. Works offline after setup with external options off. |
| Optional scanners | Opengrep applies 32 bundled Python rules. Gitleaks checks eligible working-tree files. Each tool reports its own coverage. | Separate executables. Missing tools leave independent results available. |
| Dependency inventory | Reads supported declarations and exports a CycloneDX 1.6 SBOM. An unchecked pin has no advisory verdict. | Local by default. Opt-in pip-audit sends validated names and exact versions to PyPI. |
| **AI Security Scan** (experimental) | Asks a model to review numbered, masked Python independently. Check every reported location. | Configured provider and source-context permission. |
| **Deep Hybrid Scan** | Runs Standard, adds independent observations and requests a separate assessment of selected scanner evidence. | AI review needs a provider and permissions. Conventional findings retain their priority. |

### Configuration and privacy

Open **Code Sentinel: Open Settings**. Scan on save, AI, source sharing and advisory lookups start off. Static analysis, prioritization, local history, built-in guidance, supported edits, undo and reports work without AI.

Automatic AI discovery checks loopback Ollama. Local mode also supports a loopback OpenAI-compatible API. Cloud mode requires an HTTPS OpenAI-compatible endpoint and approval per request. Depending on your choices, requests can include questions, previous turns, scanner evidence, masked Python, identifiers, SQL templates and selected literals. Even a local service can forward data. Review [what leaves the machine](SECURITY.md#network-access) before enabling integrations.

## Scope and evidence

The extension sends framed JSON-RPC over standard streams to a Python process. The engine reads files as data, runs bounded scanner processes and stores local history in SQLite. The extension validates results and controls the review and write steps. [Architecture](docs/architecture.md) · [Source map](docs/source-map.md)

A completed scan can miss issues. Dynamic dispatch, unsupported control flow and file limits can hide paths. Gitleaks does not audit Git history. The inventory does not resolve a complete installed dependency graph. Model output can be wrong even when its citations are valid.

The [0.8.5 installed checks](docs/evidence/0.8.5-installed.md) cover specific Windows workflows. In the [earlier 0.8.2 evaluation](docs/evidence/unseen-code-0.8.2.md), Standard and Hybrid each detected five of eight labeled issues on the same small subset. Hybrid also added four false positives. Those measurements do not establish accuracy on other projects. See the [current verification record](docs/evidence/source-verification.md) for the checks repeated on this source.

## Development and distribution

Use the [build instructions](INSTALL.md) and [test commands](docs/evaluation.md#reproduction). The [troubleshooting guide](docs/installation.md) covers startup, coverage and setup. The extension manifest declares VS Code `^1.146.0`. The verified environment used VS Code 1.150.0 on Windows x64. Other operating systems and remote hosts remain unverified here.

This guide supports a source build. It assumes no Marketplace listing or public binary downloads. The project declares no public software license. [Third-party terms and attribution](docs/third-party.md) apply to their respective components.

## Contributors

The project credits the following contributors and areas of responsibility. Individual commit attribution remains in Git history.

| Contributor | Area |
| --- | --- |
| Shehroz Hameed | Security analysis, prioritization and VS Code integration |
| Abdullah Nazer | Scanner integration, engine communication, storage and dependency analysis |
| Anus Javed | AI assistance, remediation, simulation and recovery |
| Burhan Faisal | Semantic analysis, change impact and evaluation |
