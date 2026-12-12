# CODE SENTINEL classroom walkthrough

Use these eight static inputs only for analysis. Leave the Python files and
package pin unexecuted. The credential is synthetic. No project packages are needed.

## Start or reset

From the folder containing `new-classroom.ps1`, run these PowerShell commands.

```powershell
$demo = .\new-classroom.ps1
code.cmd --new-window $demo
```

In the source checkout the script is under `demo\`. Each run opens a fresh
temporary copy when you run both commands. Keep any earlier copy with edits.
Choose a trusted copy and check **Overview → Tools and AI status**.

## Show the class

1. Leave AI and advisory lookup off. Choose **Scan project**. Inspect scanner
   coverage. The declared `requests==2.19.1` pin can appear in the inventory
   even though no advisory was checked. Partial coverage is expected.
2. Sort **Findings** by priority. Open `catalog.py` and follow the inferred
   input in `entry.py` through `find_author` to the SQL sink. Compare the
   linked evidence on `lookup.py` with the separate YAML and TLS tool rows.
   Explain how severity, confidence, trace and corroboration affect priority.
3. Select B501 in `transport.py`. **Simulate fix**, then **Preview built-in fix**.
   Check the timeout is unchanged, approve the switch to `verify=True`, inspect
   the file re-scan and choose **Code Sentinel: Undo Last Applied Fix**. Keep
   the tab open and unmodified for undo. Repeat on B506 in `loader.py` if desired.
4. For local AI, choose a trusted Ollama installation and an existing model.
   For the SQL example, try `qwen3.5:2b-q4_K_M` if installed. For YAML, try
   `qwen2.5-coder:1.5b`. Enable both **Privacy and source context** checkboxes for this
   synthetic project. Ask about `lookup.py` in the Assistant. Use **Generate fix**.
   Look for a plain SQL string with an unquoted `?` and a separate `(title,)`.
   If an unused f-string prefix remains, remove it with **Edit proposal**.
   **Preview exact diff** and **Simulate fix** again. Compare the model's
   explanation with the evidence and the displayed score.
5. In `labels.py`, review separate arguments and shell handling. A warning
   about executable choice can still block the change. Leave such proposals
   unapplied. For a full AI apply and undo cycle try `yaml.safe_load(payload)`
   on B506. Use the built-in preview if the model only returns advice.
6. Open the Gitleaks finding in `demo.env`. Explain revocation, rotation and
   secret storage. Review the inventory and export CycloneDX. Only enable
   advisory lookup if sending exact pins to PyPI is approved. Use any returned
   advisory to research a compatible release. Never infer a safe version from
   an unchecked pin.
7. **Scan project** again to refresh project history and traces. Use
   **History → Export report** and select JSON, Markdown or SARIF. Export outside
   this folder. A cleared scanner finding still needs functional testing in a
   real application.
