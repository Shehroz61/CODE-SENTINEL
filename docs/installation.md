# Troubleshoot Code Sentinel

Start with [installation from source](../INSTALL.md). Run **Code Sentinel: Run Engine Diagnostics** in a trusted local window. Review **Overview → Tools and AI status** and the Code Sentinel Output channel. Keep paths and logs private when sharing diagnostics.

## Engine startup

| Symptom | What to check |
| --- | --- |
| No setup or scan actions | Check Workspace Trust and open a local folder. The managed installer targets a Windows x64 extension host with 64-bit CPython 3.14. |
| Python found but engine missing | The selected interpreter must contain the installed wheel. A source directory alone cannot start the engine. Use the checks below, then **Code Sentinel: Choose Engine Interpreter**. |
| An interpreter is ignored | Move the installation outside every workspace folder. Both the configured path and its resolved target are checked. Select the new executable, then recheck tools. |
| An old version starts | A valid explicit interpreter takes priority. Select the matching 0.8.5 environment or use **Code Sentinel: Use Automatic Engine Discovery** to check managed installations and PATH. Older engines may lack patch validation or other capabilities. |
| Setup failed or stalled | Use one window for setup. Check package access, disk space and the [offline inputs](dependencies.md). Recheck individual components before repairing them. A failed optional tool does not invalidate a working engine. |

For the [source installation](../INSTALL.md#build-from-source), check the same interpreter that VS Code will use.

```powershell
$python = Join-Path $env:LOCALAPPDATA 'CodeSentinel\source-0.8.5\Scripts\python.exe'
& $python -I -c "import sentinel_engine; print(sentinel_engine.__version__)"
& $python -m pip check
& $python -I -m sentinel_engine --help
```

## Scanning and review

- **Missing tool or partial coverage.** [Check the scanner paths](user-guide.md#scanner-setup). Restart VS Code after changing environment variables. An invalid explicit path can prevent discovery of a managed copy. Review skipped, oversized and unsupported inputs before concluding a rule did not match.
- **No advisory information.** An inventory can show declarations with lookup off. Unsupported versions, markers and other unresolved entries do not establish a safe dependency. Keep lookup off when package names cannot be shared.
- **Stale findings.** Save the intended changes and repeat the scan. Rerun the project scan after editing files to refresh related traces, history and inventory.
- **Apply or undo unavailable.** Check the indicated syntax line, the current file contents and whether the editor has unsaved changes. Editing a proposal invalidates its preview. Undo needs the matching post-edit file in the same session within 30 minutes. Use version control for later recovery.
- **Model unavailable.** Standard Scan remains available. Check the [provider, model and permissions](user-guide.md#optional-assistance) before testing the connection. Do not grant additional context just to troubleshoot discovery.

## Build from source

The [build steps](../INSTALL.md#build-from-source) stage a single matching engine wheel before packaging. If multiple wheel directories exist, use the path printed by the successful setup run. [Development checks](evaluation.md#reproduction) use an isolated host and external engine.
