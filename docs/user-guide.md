# Code Sentinel user guide

## Install on Windows

[Build the extension and engine](../INSTALL.md#build-from-source) for a local Windows x64 installation. Open a trusted folder, select **Code Sentinel: Choose Engine Interpreter** and choose the external Python executable that contains the installed wheel. In the shield view, check **Tools and AI status**. Start with the [sample workspace](../demo/classroom/README.md) or scan a saved Python file.

### Managed installation

As an alternative to the explicit source environment, **Install missing tools** can install a managed engine. Managed setup requires 64-bit CPython 3.14. If setup reports that Python is missing, use **Get Python**, complete the installation and retry.

Managed setup installs the bundled engine with Bandit and pip-audit 2.10.1 in a new per-user environment. It downloads pinned Opengrep and Gitleaks archives from their official GitHub releases unless an approved offline wheelhouse is configured. **Tools and AI status** lists readiness for each check. **Recheck tools** refreshes those states. Set up or repair individual missing or failed components from their rows. Repairing the engine, Bandit, or pip-audit verifies a replacement Python runtime before activating it. A failed scanner install leaves successful components usable. Managed tools are discovered in other workspaces and after restart.

**Migrating from an earlier build** — Check the engine version in **Tools and AI status**. A compatible 0.7.1 engine can run core scans. Choose **Update tools** for AI patch validation. A compatible earlier 0.8.x engine keeps its original coverage. Choose **Update engine to 0.8.5** on the engine row for the matching companion. A valid explicit interpreter outside the open projects retains priority. If an old interpreter is missing or inside a workspace, select **Use automatic discovery** once. This remembers the choice and preserves the configured value. Recheck tools after changing paths.

Advisory lookups have their own opt-in setting. Installing pip-audit leaves that setting off. Explicit scanner paths from the process environment take precedence over managed copies and trusted system discovery. A broken explicit path is reported so it can be corrected.

Repairing the engine builds and verifies a fresh isolated environment before activating it. A failed setup leaves the previous working engine available. **Use automatic discovery** lets the extension ignore a custom setting without erasing it. An advanced user can still choose a custom interpreter. To retry a startup failure, use **Overview → Tools and AI status → Recheck tools**. Interpreter options and detailed checks are under **Tool settings and diagnostics**. Setup controls become available after Workspace Trust is granted.

[Troubleshoot startup and incomplete setup](installation.md). Use one setup window and independently verified wheels when repeatability matters.

### Offline setup

An offline managed setup accepts a trusted `SENTINEL_ENGINE_WHEELHOUSE` directory outside the workspace. Populate it with Windows x64 CPython 3.14 wheels for the bundled engine's `[audit]` extra and the exact release ZIPs listed in [dependencies](dependencies.md). For example, run `python -m pip download --only-binary=:all: --dest <wheelhouse> "<engine-wheel>[audit]"` from the supported development runtime. A core-only wheelhouse can set up the engine and report the two native tools as missing.

## Settings

Open **Code Sentinel: Open Settings** or search VS Code Settings for `codeSentinel`. These names and defaults come from the [manifest](../extension/package.json).

| Setting | Default | Effect |
| --- | --- | --- |
| `codeSentinel.pythonPath` | Empty | Select an external interpreter with the installed engine, or use discovery. |
| `codeSentinel.scanOnSave` | `false` | Scan a saved Python file while idle in a trusted workspace. |
| `codeSentinel.policy.severityThreshold` | `off` | Show a workspace summary for `low`, `medium` or `high` and above. |
| `codeSentinel.dependencyAudit` | `false` | Allow exact package pins to be checked against PyPI. |
| `codeSentinel.ai.mode` | `off` | Choose `auto` for Ollama discovery, `local` for a configured server or `cloud` for approved HTTPS requests. |
| `codeSentinel.ai.localProvider` and `localEndpoint` | `ollama` at `http://127.0.0.1:11434` | Local also accepts `openai` for a loopback OpenAI-compatible API. Set `localModel` to an exact model name in Local mode. |
| `codeSentinel.ai.cloudEndpoint` and `cloudModel` | Empty | Configure an HTTPS API base and exact model ID. Store keys through **Manage AI API Key**. |
| `codeSentinel.ai.sourceContext` and `fixCodeContext` | Both `false` | Separately permit masked source, then richer context for fixes. |
| `codeSentinel.ai.ollamaAutoStart` | `false` | Permit starting a trusted local runtime when requested. |
| `codeSentinel.ai.timeoutSeconds` | `90` | Set the inference timeout from 5 to 120 seconds. |

Read [security and privacy](../SECURITY.md) before enabling external requests.

## Scanner setup

| Check | Configuration |
|---|---|
| Bandit and semantic analysis | Installed with the engine. Covers the core Python workflow. |
| [Opengrep](https://github.com/opengrep/opengrep/releases/tag/v2.1.0) | Optional Windows executable. Put it on PATH or set `SENTINEL_OPENGREP` to its full path. |
| [Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) | Optional Windows executable. Put it on PATH or set `SENTINEL_GITLEAKS` to its full path. |
| pip-audit | Optional. Install `pip-audit==2.10.1` in the engine environment and enable **Code Sentinel: Dependency Audit** if exact package pins may be sent to public PyPI. |

Restart VS Code after changing environment variables. The core demo works with the Python engine and Bandit alone.

## Scan modes

Select **Standard Scan** on Overview for ordinary use. Choose **Scan project**, **Scan active file** or **Scan selected files**. Review coverage and follow the source.

- **Standard Scan** runs conventional tools and semantic analysis. New working-tree inputs include environment variants, extensionless files and the workspace root Git config. Binary, oversized and linked files are outside scope.
- **AI Security Scan (experimental)** independently reviews eligible Python with the configured provider. Enable **Include masked Python context**. Review each cited operation. The tested local models missed vulnerabilities and flagged secure code.
- **Deep Hybrid Scan** shows conventional results during inference, adds independent AI observations and attaches a separate **AI evidence review** to selected scanner findings. Use **Detection source** to filter observations. A review is a model assessment. [0.8.4 measurements](evidence/0.8.4-closure.md) · [Historical 0.8.2 comparison](evidence/unseen-code-0.8.2.md)

## Run and review a scan

1. In **Overview**, choose **Scan project** or open a supported file and choose
   **Scan active file**. File scans show their results in VS Code **Problems**.
   If prompted, choose **Save and scan** to use the editor changes. Cancelling leaves the buffer and file intact. A **Needs re-scan** label means the observation may be outdated.
   Optional **Scan On Save** scans a saved Python file when the engine is idle.
2. Review **Scanner coverage map** before interpreting counts. Completed,
   unavailable, disabled, partial and failed scanner outcomes have
   different meanings.
3. In **Findings**, search by title, rule or file. Use the severity filters or
   expand **Sort, group and filter** to change grouping, sort order or
   confidence. Open a finding and choose **View built-in guidance** or **Generate fix**,
   depending on your AI settings. You can also use
   **Explain finding**, or **Open source**. Expand **Evidence graph**
   and select a location. The graph shows the inferred flow, scanner confidence
   and coverage limits. Observations that agree at the sink appear separately.
   Use **Potential change impact** to review workspace files that import the
   saved finding file directly or through other files, and supported function
   call sites that use those imports. The check follows up to three import hops
   across up to 48 Python files and omits runtime behavior and dynamic imports.
4. Re-scan findings marked **Needs re-scan** after editing affected files.
   The finding may still apply. Reports retain it with its freshness status.
5. Use **History** for comparisons between recorded project scans.
   Each row shows its baseline, new and recurring observations, and
   suppressions. A finding is potentially resolved only when its scanner
   completed compatible checks at the required locations. Findings absent
   under insufficient coverage or with possible relocations are shown as
   unobserved. History reports missing external advisories separately and
   identifies when recorded exact declarations in the manifest also changed.
   Earlier records
   without per-file coverage stay in History and are outside the new baseline policy.

Set **Code Sentinel › Policy: Severity Threshold** in VS Code workspace
settings to show findings at or above Low, Medium, or High in the Overview
policy summary. The summary uses observed findings and separates suppressed
and stale observations. Findings, scan coverage, history and exports are
independent of this setting. The default is Off.

### Dependency inventory and SBOM

After a project scan, expand **Dependency inventory** in Overview or run
**Export CycloneDX Dependency SBOM**. The inventory reads `requirements*.txt`
and static `[project]` dependencies and optional groups in `pyproject.toml`.
It reads supported package entries from versioned `pylock*.toml` and distinguishes exact declarations from unresolved versions, including
extras and supported hash-locked pins in requirements files. Markers stay
unevaluated. Other lockfile formats, includes and dependency resolution are
outside the inventory. Opt-in advisory requests use only validated base
package names and exact unconditional versions. Hashes do not verify artifacts.
The SBOM records incomplete coverage
and includes only advisory evidence from the current opt-in scan. Export
performs no installation or lookup and requires unchanged manifest files.
[CycloneDX 1.6 specification](https://cyclonedx.org/docs/1.6/json/)

## Suppress, fix and export

- **Suppress finding** requires a one-line justification. Use **Include suppressed
  findings** under the filters to review it, or **History → Manage suppressions**
  to restore a saved decision. Suppression changes visibility and keeps the observation in
  scanner totals. Moving a finding can change its fingerprint.
- **Preview built-in fix** presents an exact diff for eligible B506 YAML, B501 Requests,
  B323 TLS client context, and B201 Flask debug fixes. The B323 edit requires a
  direct, argument-free standard-library TLS client factory. Review the diff
  and approve the change. The extension checks the file against disk before
  preview and again before writing.
  It then re-scans to check the target rule. **Undo Last Applied Fix**
  uses a guarded snapshot held for up to 30 minutes in the current session.
- **Simulate built-in fix**, also offered as a native Quick Fix, compares single-file scanner results
  for the original and proposed edit in a temporary copy. It checks up to 512 KiB,
  reports added and removed groups by rule and line, and rejects changes to the
  real source during the comparison. The simulation runs locally and covers
  Bandit, semantic analysis and available optional local scanners. Only
  complete matching-version checks contribute to deltas. Project imports,
  project-wide analysis and advisory lookups are outside the simulation.
  Use **Preview built-in fix** to review the proposed edit.
- With AI off, choose **View built-in guidance**. To request help, configure a provider through **Enable AI in Settings**. In **Privacy and source context**, the first checkbox permits masked Python. The second permits ordinary names, selected arguments and SQL templates for fixes. Treat names and schema information as sensitive when deciding what to share.
- Select **Generate fix** on a current finding. Names such as `password` and `token` can appear in approved context. Confidential values are masked where recognized. A fix may remove a literal without reproducing it. Rotate any exposed value independently. Review cross-file and dependency suggestions manually.
- Use **Edit fix**, **Copy code** or **Regenerate** as needed. An incomplete response may still supply editable text. Manual text cannot write a file. Read the reason and check imports, return values and behavior before copying code.
- Choose **Preview changes** and **Simulate fix**. **Review changes** reopens a reviewed diff. Editing invalidates the review. An unresolved or relocated target or a new warning blocks the simulated edit. For B603, check the executable and allowed arguments even when the shell is disabled.
- If the proposed Python fails validation, inspect the line number next to Apply. When the saved file also fails, correct it and rescan or edit the proposal to address both errors. A shell wrapper saved with a Python extension must be separated from the Python source.
- **Apply changes** asks for confirmation. A skipped or incomplete comparison requires explicit acknowledgment and valid syntax. It cannot establish resolution. After applying, check the saved-file rescan. A passing simulation alone changes no source. Use **Undo Last Applied Fix** with the unchanged file open in the same session. Refresh project evidence with **Scan project**.
- Apply and undo use a guarded file replacement that bypasses editor save
  participants such as format-on-save. Keep the source buffer clean and wait
  for it to reload. Review the editor and the saved file if the change cannot
  be confirmed. Code Sentinel checks file identity and bytes before and after
  writing. A separate process can still modify the file between those checks.
- **History → Export report** saves Markdown, JSON or SARIF. Suppression reasons
  are included, so keep confidential information out of them.
  **Export Remediation Evidence** records file hashes and verification
  after supported apply or undo actions.
- Run **Verify Remediation Receipt** from the Command Palette to check the
  last receipt in the window or choose an exported JSON file. Verification
  checks the fields and, when recorded, the receipt checksum. It compares the
  saved file in the selected trusted folder against both recorded hashes when
  available. The checksum is unsigned and provides no proof of authenticity.

## Optional assistance

Open **Settings → AI assistance**. **Disabled** uses built-in guidance.
**Automatic** discovers loopback Ollama. **Local** supports a configured
loopback provider. **Cloud** uses an HTTPS OpenAI-compatible provider and
asks for permission per request. Store credentials for OpenAI-compatible
providers with **Manage API key**, which uses VS Code SecretStorage.
Requests carrying AI context to an external loopback service or an Ollama
runtime with unverified cloud-off behavior require explicit approval. The
dialog explains that the service may forward data to another computer or a
cloud provider. On Windows IPv4 loopback, Code Sentinel checks the connected
process before releasing a request. **Trust until the service changes**
applies in the current window while the process and AI settings match.
**Trust for this request** is used when a stable process identity is unavailable.
Approval for a model list does not authorize sharing project context.

### Set up Ollama on Windows

1. Choose **Automatic (local Ollama)** for the standard loopback port, or
   **Local → Ollama** to specify a loopback endpoint. **Recheck and refresh models** detects an
   existing server or an installed executable.
2. If Ollama is missing, choose **Get Ollama for Windows** and approve opening the
   [official Windows download page](https://ollama.com/download/windows).
   Complete setup in Ollama and select **Recheck and refresh models**. If you already use a
   portable copy, open **Ollama startup settings** and choose its trusted
   executable with a valid Ollama Inc. signature. You can also choose its
   existing model folder. Both paths must be outside your open workspaces.
   For an older portable install, select the existing model folder containing
   `blobs` and `manifests`. This also overrides a stale `OLLAMA_MODELS` path for
   managed startup. If the files are still inside a workspace, stop Ollama,
   confirm a backup, then move the whole portable folder to a trusted location
   on the same drive. Reselect its executable and model folder. Verify the model
   list before considering any cleanup.
3. Select **Start** if Ollama is stopped. Approving startup lets Code
   Sentinel start an installed copy on HTTP loopback when local assistance
   needs it. **Stop** is available for the server owned by the current window.
   Turn off this permission under **Ollama startup settings**.
4. Refresh the list, select an installed model, then choose **Test selected
   model**. The first test may take longer while Ollama loads the weights.
   Your model selection is saved across windows and workspaces.
5. **Download model** shows the published size and an estimate of free RAM
   before approval. Ollama obtains the model from its registry, verifies its
   layers and reuses cached data. Cancel from Settings and refresh to check
   the current list. Choose the new model explicitly if you want to use it.
   **Remove selected model** requires confirmation because the store may be
   shared across apps.

Code Sentinel starts one server per loopback port across its VS Code windows on Windows.
A stopped or unexpectedly exited server can start again on the next local
request if permission is enabled. Existing servers keep their own settings.
Startup approval lets Code Sentinel launch the server. Sending project
context without a separate prompt also requires a verified Ollama Inc.
signature and an owned IPv4 loopback listener launched with
`OLLAMA_NO_CLOUD=1`. Code Sentinel verifies that the connected process
reports Ollama `0.40.21`, the release reviewed for cloud-off enforcement.
Other versions can start and require explicit approval before receiving
project context. Native Ollama inference uses eligible installed local chat
models only. The checks assume a trusted Windows account, OS and Ollama
installation, including its adjacent libraries and model store.
The extension limits its native requests to a 2,048-token context and gives
CPU-based sizing guidance. Available memory and speed vary during use. If
local AI is unavailable, scanning and built-in guidance are still available.

Use **Finding assistance** for the selected finding or **Overview → Summarize
findings** for the project. A model response displays its provider mode,
model and inference duration.

### Sentinel Assistant

Attach an editor selection and choose **Review selected code**, or invoke
**Code Sentinel: Review Selected Code with AI**. The review uses
the redacted selection and one current scanner observation if it is the only
one on the selected lines. Each possible risk, false-positive assessment or
defensive alternative cites the selection. Review the advice against the source. Asking alone leaves findings, suppressions and files unchanged.
When a model response fails validation, built-in guidance is available.
Local inference can retry once within the original time limit when a returned
response is invalid. Native Ollama uses a response schema, and Sentinel
still validates the returned citations and sections independently.
Redacted SQL syntax can suggest what to check locally. It cannot establish
the receiver type, query text, or how placeholders are quoted.

Open **Assistant** to ask a defensive security or Python question and follow
up. Select **Project scan** to include fresh scan counts, coverage and leading
active findings, or choose **Discuss with Assistant** from a finding to
attach its evidence. To discuss code, select up to six lines in a Python
editor inside the current trusted folder and use **Use editor selection** or
the **Code Sentinel: Discuss Selected Python in Assistant** command. Preview
the redacted syntax before sending. It limits the model's ability to reason
about exact literals, identifiers, and code outside the selection.

**New conversation** starts over with the same context. **Clear all** drops
the conversation and returns to a general question. Changing context or
providers starts a new conversation. Code Sentinel keeps replies in memory
for the current window session. Cancel or retry the latest question at any
point. A cloud request requires explicit approval for the current question,
recent turns and attached context.

Defensive examples appear in copyable code blocks. Check the provider attribution or built-in guidance label. The product validates reference IDs. Review model interpretations against
the actual scanner evidence and bundled guidance. Source context is off
by default. **Privacy and source context** has separate switches for masked
Python and richer fix context. Names and query structure can be sensitive.
Cloud requests still require individual approval. [Local model measurements](evaluation.md)

## Practice and verification

Use a fresh [sample workspace](../demo/classroom/README.md) and see the
[source verification](evidence/source-verification.md) and [source map](source-map.md).
Use the [reproduction commands](evaluation.md#reproduction) for the engine, extension, webview and host suites.

Set the native scanner environment variables before running tests that
exercise those tools. The live public advisory fixture is separately
opt-in. For the webview regression, set `SENTINEL_CHROME` if Chromium is
installed outside the default Windows Chrome path. Benchmark commands and
denominators are in the
[evaluation record](evaluation.md).


[Installed 0.8.5 results and external-service limits](evidence/0.8.5-installed.md)
