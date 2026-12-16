# Security and privacy

## Before scanning

Open only folders you trust. Code Sentinel analyzes files as data. It runs an installed Python engine and scanner executables, so verify those programs and keep them outside your projects. Do not run the example programs or install packages from the fixture manifests.

Standard Scan uses local checks. The host validates engine responses and keeps scanner coverage separate. File size, supported syntax, path containment, timeouts and cancellation limit what can be checked. A tool marked unavailable or incomplete has not cleared the project. See [architecture](docs/architecture.md) and [coverage](docs/coverage-0.8.5.md).

## Network access

| Action | Data and destination |
| --- | --- |
| Install or repair | Source builds resolve packages through npm and pip. Approved managed setup can obtain Python dependencies and pinned native tools from package indexes and GitHub. An [offline wheelhouse](docs/user-guide.md#offline-setup) can supply them locally. |
| Dependency audit | Off by default. Enabling `codeSentinel.dependencyAudit` permits pip-audit to query public PyPI for validated package names and exact versions from supported declarations. Private package names can themselves be sensitive. Manifest contents and project code stay local. |
| Local AI | Off by default. Auto checks loopback Ollama. Local accepts a loopback Ollama or OpenAI-compatible endpoint. A separate server could forward requests. Read the identity and trust prompt before approving any context. Starting Ollama, listing models and downloading a model are different actions. A pull contacts the model registry. |
| Cloud AI | A configured HTTPS OpenAI-compatible provider receives approved requests. Use **Manage AI API Key** to store the key in VS Code SecretStorage. Check each request before approval. Provider rules govern data after it leaves your machine. |

Depending on the feature, AI requests can include your question, conversation history, finding descriptions, location and trace evidence, and selected code. The `codeSentinel.ai.sourceContext` switch permits masked Python with identifiers. The additional `codeSentinel.ai.fixCodeContext` permission can include nearby and linked code, SQL templates and selected argument literals. Masking can miss sensitive content. Keep these options off for confidential projects unless their use has been approved. See the [provider controls](docs/user-guide.md#optional-assistance).

## Local records and changes

- Working-tree secret checks can examine environment files and the root Git configuration. They do not inspect Git history. The adapter omits matched secret values from normalized findings. If a real credential was exposed, address it with the issuer even after removing it from a file.
- Local SQLite history, suppression reasons, file names, hashes and exports can reveal project information. Inspect reports, SBOMs, screenshots and receipts before sharing them. Keep credentials out of questions, comments and suppression reasons.
- Code changes require review. Check the exact diff and saved-file rescan. An incomplete comparison leaves the outcome unverified. A concurrent writer can still change the file during replacement. Keep separate backups or version control. An unsigned receipt can help compare files but cannot establish who created it.
- Model output is a suggestion. Schema and citation validation cannot establish that a proposed change is correct or that a finding is real.

## Reporting a concern

Keep credentials, private source and identifying details out of public issues. Prepare a minimal synthetic example with the extension and engine versions, platform, relevant settings and expected behavior. For sensitive reports, confirm a private contact route with the repository owner before sharing details. This repository specifies no dedicated reporting channel or response deadline.
