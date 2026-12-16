# Third-party components

The project uses private release metadata with no public project license grant. See the [extension notice](../extension/NOTICE.md).

The 0.8.5 VSIX and earlier builds since 0.7.1 carry the first-party engine wheel and installer. Runtime
dependencies are obtained during approved setup. The [wheel notice inventory](evidence/runtime-wheel-notices.json)
describes the historical offline build. Preserve upstream license and copyright notices
on any separately distributed components.

The npm lockfile records development tools, including the MIT-licensed declaration packages `@types/node` 22.20.8 and `undici-types` 6.21.0. These packages are used for typechecking and stay outside the VSIX. No npm runtime dependencies are declared in the VSIX. Optional Opengrep, Gitleaks, pip-audit, model runtimes, and model weights are distributed separately by their providers. Their upstream terms apply, including any component notices and model-specific terms.

## Components and redistribution

| Component reviewed | Upstream licensing | Packaging boundary |
|---|---|---|
| Bandit 1.9.4 and stevedore 5.10.0 | Apache-2.0, from installed package metadata | Installed as Python dependencies |
| Pydantic 2.14.4, pydantic-core 2.50.5, PyYAML 6.0.4 | MIT, from installed package metadata | Installed as Python dependencies |
| [pip-audit 2.10.1](https://github.com/pypa/pip-audit/blob/v2.10.1/LICENSE) | Apache-2.0 | Installed in managed setup, lookups optional |
| [Opengrep 2.1.0](https://github.com/opengrep/opengrep/blob/v2.1.0/LICENSE) | LGPL 2.1 text in the tagged upstream license. Review upstream component notices if packaging it. | Optional external executable |
| [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE) | MIT | Optional external executable |
| [Ollama 0.40.21](https://github.com/ollama/ollama/blob/v0.40.21/LICENSE) and model files | Ollama carries its upstream license. Model weights have their own terms. | Optional local runtime and separate models |
| Node toolchain | Direct and transitive metadata in `extension/package-lock.json`, with license texts in upstream packages | Developer tooling. No npm runtime dependencies declared. |

The VSIX contains the extension, the project wheel and installation helpers.
The scanner binaries, Python packages, npm tools and model weights are
installed separately. The 0.8.5 wheel bundles seven project-authored Opengrep rules and 25 MIT-licensed GitLab Python rules from the pinned Qodana collection. The wheel carries the full upstream license. [Rule inventory and attribution](opengrep-0.8.2.md) · [Packaged notice](../extension/NOTICE.md)

Keep original license and copyright notices when redistributing
third-party copies, and include applicable NOTICE files. Before bundling
an Opengrep binary, review the exact build's LGPL and corresponding-source
requirements, along with its component notices. Review weight licenses
separately before any model redistribution. The private project
package uses `UNLICENSED` metadata. The owner retains the project
licensing and publication decisions.
