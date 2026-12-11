# CODE SENTINEL

CODE SENTINEL is a VS Code extension for static Python security analysis. A local Python engine combines scanner observations with bounded source-to-sink analysis, then presents findings, coverage, and remediation evidence in the editor. The core workflow runs offline.

![CODE SENTINEL project overview showing coverage, severity policy, and dependency inventory](docs/images/overview-inventory-policy.png)

## What it does

| Capability | How it works |
|---|---|
| Multi-scanner analysis | Bandit and the built-in semantic analyzer cover the core Python workflow. Opengrep and Gitleaks are optional. Dependency advisory lookup through pip-audit requires explicit opt-in. Each applicable scanner reports its own status. |
| Semantic evidence | The custom analyzer follows supported SQL and command data flows across bounded paths. Findings can expose a navigable evidence graph, related observations, and potential change impact through supported imports and call sites. |
| Review and remediation | Preview an eligible deterministic fix or compare it with the original in an isolated what-if scan. Applying a change requires approval. Guarded undo and hash-based receipts support recovery and review. |
| History and reports | Compare observed findings under compatible coverage, review a workspace severity threshold, manage suppressions with a recorded reason, and export Markdown, JSON, or SARIF. |
| Dependency intelligence | Inventory supported Python declarations, distinguish exact pins from unresolved versions, and export a CycloneDX 1.6 SBOM with observed advisory coverage. |
| Sentinel Assistant | Ask follow-up questions or request a second opinion on a redacted selection. AI is off by default. Local inference uses loopback. An explicitly configured HTTPS cloud provider requires consent per request. Model replies are separate from scanner evidence. |

## Install on Windows

Use **64-bit CPython 3.14** and **VS Code 1.146 or later**. Extract the **0.7.0 offline Windows bundle**, keep its contents together, and run these commands from that folder.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-Code-Sentinel-Engine.ps1
code --install-extension .\code-sentinel-0.7.0.vsix --force
```

See [Installation](docs/installation.md) for interpreter discovery, upgrades, optional components, and source builds.

## Quick start

1. Open a trusted Python workspace in VS Code. The [synthetic demo](demo/security-workspace/README.md) is suitable for a first scan. Its fixtures are designed for static analysis.
2. Open the CODE SENTINEL shield and choose **Scan project**. Expand **Scanner coverage map** to see which checks completed or had limits.
3. Open **Findings** to inspect a source location, follow its evidence graph, or open an eligible fix. **Simulate fix** compares supported single-file checks without writing to the workspace.
4. Review **History** for coverage-aware comparisons and exports. Configure **Assistant** only if you want optional model help.

| Evidence graph | Isolated what-if comparison |
|---|---|
| ![A four-step inferred Python data-flow trace](docs/images/evidence-graph.png) | ![The Bandit result before and after a simulated YAML fix](docs/images/what-if-remediation.png) |

## Architecture and evaluation

The TypeScript extension manages the workspace UI, diagnostics, and engine lifecycle. The Python engine runs applicable static analyzers and exchanges framed JSON-RPC messages over stdio. It never executes the analyzed project. [Architecture](docs/architecture.md)

The 0.7.0 release verification recorded **448 passing automated tests** and **two skipped opt-in live PyPI checks**. In the 59-case Mutation Lab, semantic case recall was **14/14** under completed coverage and **14/24** conservatively. The evaluation records scanner-specific results, exact sink localization, and the limited real-model sample. [Evaluation and reproduction](docs/evaluation.md)

## Scope

Static inference is bounded. Dynamic imports, runtime behavior, unresolved dependencies, and unsupported constructs can leave gaps. A completed scanner status describes the supported check. What-if results report comparable observations within an isolated file. Model schema and citation checks validate response structure and references. Review the technical claims in model replies against the code and scanner evidence. Release verification was performed on Windows.

[User guide](docs/user-guide.md) · [Changelog](CHANGELOG.md) · [Third-party notices](docs/third-party.md)
