# User guide

## Install on Windows

Follow the [Windows installation guide](installation.md) to install the matching engine and extension. Open the shield in a trusted workspace and check engine readiness.

## Scanner setup

| Check | Configuration |
|---|---|
| Bandit and semantic analysis | Installed with the engine. Covers the core Python workflow. |
| [Opengrep](https://github.com/opengrep/opengrep/releases/tag/v2.1.0) | Optional Windows executable. Put it on PATH or set `SENTINEL_OPENGREP` to its full path. |
| [Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) | Optional Windows executable. Put it on PATH or set `SENTINEL_GITLEAKS` to its full path. |
| pip-audit | Optional. Install `pip-audit==2.10.1` in the engine environment and enable **Code Sentinel: Dependency Audit** if exact package pins may be sent to public PyPI. |

Restart VS Code after changing environment variables. The optional
scanners are installed separately. No executable, model or advisory
lookup is required for the core demo.

## Run and review a scan

1. In **Overview**, choose **Scan project** or open a supported file and choose
   **Scan active file**. File scans show their results in VS Code **Problems**.
   Optional **Scan On Save** scans a saved Python file when the engine is idle.
2. Review **Scanner coverage map** before interpreting counts. Completed,
   unavailable, disabled, partial and failed scanner outcomes have
   different meanings.
3. In **Findings**, search by title, rule or file. Use the severity filters or
   expand **Sort, group and filter** to change grouping, sort order or
   confidence. Open a finding, use **Open source**, or expand **Evidence graph**
   and select a location. The graph shows the inferred flow, scanner confidence
   and coverage limits. Observations that agree at the sink appear separately.
   Use **Potential change impact** to review workspace files that import the
   saved finding file directly or through other files, and supported function
   call sites that use those imports. The check follows up to three import hops
   across up to 48 Python files and omits runtime behavior and dynamic imports.
   Use the matching companion engine for the full capability set.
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
It distinguishes exact declarations from unresolved versions, including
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
- **Preview fix** presents an exact diff for eligible B506 YAML, B501 Requests,
  B323 TLS client context, and B201 Flask debug fixes. The B323 edit requires a
  direct, argument-free standard-library TLS client factory. Review the diff
  and approve the change. The extension checks the file against disk before
  preview and again before writing.
  It then re-scans to check the target rule. **Undo Last Applied Fix**
  uses a guarded snapshot held for up to 30 minutes in the current session.
- **Simulate fix**, also offered as a native Quick Fix, compares single-file scanner results
  for the original and proposed edit in a temporary copy. It checks up to 512 KiB,
  reports added and removed groups by rule and line, and rejects changes to the
  real source during the comparison. The simulation runs locally and covers
  Bandit, semantic analysis and available optional local scanners. Only
  complete matching-version checks contribute to deltas. Project imports,
  project-wide analysis and advisory lookups are outside the simulation.
  Use **Preview fix** to review any actual edit.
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
asks for permission per request. Test the connection or refresh the list,
then select a model from the provider. Store credentials with **Manage API key**,
which uses VS Code SecretStorage.

Use **Finding assistance** for the selected finding or **Overview → Summarize
findings** for the project. A model response displays its provider mode,
model and inference duration.

### Sentinel Assistant

Attach an editor selection and choose **Request second opinion**, or invoke
**Code Sentinel: Request Second Opinion on Selected Code**. The review uses
the redacted selection and one current scanner observation if it is the only
one on the selected lines. Each possible risk, false-positive assessment or
defensive alternative cites the selection. The reply is an unverified review
and leaves scanner findings, suppressions and files as they were.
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

The product validates reference IDs. Review model interpretations against
the actual scanner evidence and bundled guidance. Source context is off
by default. Enabled context uses a redacted token shape and requires
separate consent for cloud requests. [Local model measurements](evaluation.md#local-assistant)

## Demonstration

Use the [static demonstration](../demo/security-workspace/README.md) in a disposable folder. See [Evaluation and reproduction](evaluation.md) for the source checks and benchmark commands.
