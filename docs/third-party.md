# Third-party components

The project uses private release metadata with no public project license grant. See the [extension notice](../extension/NOTICE.md).

The 0.7.1 VSIX carries the first-party engine wheel and installer. Runtime
dependencies are obtained during approved setup. The [wheel notice inventory](evidence/runtime-wheel-notices.json)
describes the historical offline build. Preserve upstream license and copyright notices
on any separately distributed components.

The npm lockfile records development tools. No npm runtime dependencies are declared in the VSIX. Optional Opengrep, Gitleaks, pip-audit, model runtimes, and model weights are distributed separately by their providers. Their upstream terms apply, including any component notices and model-specific terms.
