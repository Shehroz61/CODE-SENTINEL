# Scan a disposable Python workspace

These files contain intentionally risky patterns and a synthetic credential. Analyze them as static inputs. **Do not execute the files or install the sample dependencies.**

## Start or reset

After [installing from source](../../INSTALL.md), run these commands from the repository root. Each run of the script creates a new temporary copy, leaving prior edits intact.

```powershell
$demo = .\demo\new-classroom.ps1
code.cmd --new-window $demo
```

Inspect the copy before trusting it. Open the shield, check the engine in **Tools and AI status** and select **Standard Scan → Scan project**. Leave AI and advisory lookup off. Check scanner coverage first. The exact number of findings depends on available tools.

## Review and undo a change

1. Open **Findings** and select B506 in `loader.py`. Inspect the call to `yaml.load`. Choose **Simulate built-in fix** to compare the original with a temporary candidate.
2. Choose **Preview built-in fix**. Check the change to `yaml.safe_load` before approving it in this copy. Compare the saved-file result with the simulation.
3. Keep the file open and unchanged. Run **Code Sentinel: Undo Last Applied Fix** within 30 minutes in the same window. Check the original call is back. Repeat with TLS check B501 in `transport.py` if desired.
4. Run **Scan project** to refresh cross-file evidence and history. Try **History → Export report** outside the sample folder. Inspect the file before sharing.

## Explore the remaining findings

- Follow the inferred path from `entry.py` through `find_author` to the SQL operation in `catalog.py`. Compare the trace with a warning in `lookup.py`. Check the rule, confidence and related evidence.
- Review the handling of arguments in `labels.py`. A change that clears a warning can still alter return types or output.
- If Gitleaks is installed, look for a redacted match in `demo.env`. Review the declared package in the dependency inventory without sending a lookup. Export a CycloneDX SBOM to inspect its coverage.
- With a trusted [optional provider](../../docs/user-guide.md#optional-assistance), select a small Python file and compare experimental AI observations with Standard. Deep Hybrid also shows a separate review of selected evidence. Inspect each citation before relying on it.

[Historical installed results](../../docs/evidence/0.8.5-installed.md) · [Coverage limits](../../docs/coverage-0.8.5.md)
