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
Choose a trusted copy and check **Overview → Tools and AI status**. For the academic submission use the [0.8.2 installation instructions](https://github.com/Shehroz61/CODE-SENTINEL/blob/v0.8.2/INSTALL.md).

## Show the class

1. Leave AI and advisory lookup off. Select **Standard Scan**, then choose **Scan project**. Inspect scanner
   coverage. The declared `requests==2.19.1` pin can appear in the inventory
   even though no advisory was checked. Partial coverage is expected.
2. Sort **Findings** by priority. Open `catalog.py` and follow the inferred
   input in `entry.py` through `find_author` to the SQL sink. Compare the
   linked evidence on `lookup.py` with the separate YAML and TLS tool rows.
   Explain how severity, confidence, trace and corroboration affect priority.
3. Select B501 in `transport.py`. **Simulate built-in fix**, then **Preview built-in fix**.
   Check the timeout is unchanged, choose **Apply changes** for `verify=True`, inspect
   the file re-scan and choose **Code Sentinel: Undo Last Applied Fix**. Keep
   the tab open and unmodified for undo. Repeat on B506 in `loader.py` if desired.
4. For local AI, use **Settings → AI assistance**. Test an existing Ollama
   model such as `qwen2.5-coder:1.5b`. Enable both **Privacy and source context**
   options only for this approved synthetic project. Ask the Assistant how
   binding separates SQL from input. On `lookup.py`, select **Generate fix**.
   Look for an unquoted `?` and a separate `(title,)`. Choose **Edit fix** if
   needed, then **Preview changes** and **Simulate fix**. Reopen the preview
   after editing. Leave the suggestion unapplied for the comparison.
5. In `labels.py`, discuss why avoiding a shell matters. Returning a string
   can clear a warning while changing the output and return type. A B603
   warning requires checking the executable and allowed arguments. Keep
   this example in preview. For a scan-mode comparison, select **AI Security Scan** or **Deep Hybrid Scan** on the same small file selection. Hybrid displays conventional results before inference finishes. Inspect the source of each result and return to Standard Scan for unfamiliar projects.
   For a reproducible apply and undo demonstration use the built-in TLS or
   YAML fix from step 3.
6. Open the Gitleaks finding in `demo.env`. Explain revocation, rotation and
   secret storage. Review the inventory and export CycloneDX. Only enable
   advisory lookup if sending exact pins to PyPI is approved. Keep advisory lookup off for the offline walkthrough. Never infer a safe version from
   an unchecked pin.
7. **Scan project** again to refresh project history and traces. Use
   **History → Export report** and select JSON, Markdown or SARIF. Export outside
   this folder. A cleared scanner finding still needs functional testing in a
   real application.

## Reference run

The 0.8.1 classroom run recorded nine findings across eight static inputs with partial coverage. The 0.8.2 installed walkthrough recorded eight displayed rows and separately checked the TLS and YAML apply and undo paths. The unseen-code evaluation measured the scan modes on another corpus. Tool availability can change the results. The two built-in edits cleared their targets and were undone. The AI suggestions on SQL and command handling were simulated only. All nine files, including this guide, were restored in the test copy. See the [0.8.2 classroom evidence](https://github.com/Shehroz61/CODE-SENTINEL/blob/v0.8.2/docs/evidence/capability-0.8.2.md) and [unseen-code evaluation](https://github.com/Shehroz61/CODE-SENTINEL/blob/v0.8.2/docs/evidence/unseen-code-0.8.2.md).


## 0.8.5 academic demonstration

Start with Standard Scan. On a configured local service, Deep Hybrid can separately review the existing YAML and TLS findings in `loader.py` and `transport.py`. Open a reviewed finding and inspect **AI evidence review**. The independent AI mode is experimental. For a deterministic repair demonstration, preview and simulate the TLS fix, approve the exact diff, confirm the saved-file scanner result and Undo.

[0.8.5 installation](../../INSTALL.md) | [Acceptance matrix](../../docs/evidence/0.8.5-installed.md)


Use the disposable classroom copy and never execute the sample applications. Show detection source and coverage before changing filters. Compare the saved result with the simulated result, export the report and undo in the same window. Use an installed local model only. The demonstration requires no cloud inference, live advisory query or registry download.
