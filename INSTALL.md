# Install CODE SENTINEL 0.8.0 on Windows

Verified on Windows x64 with VS Code 1.150.0. Use desktop VS Code 1.146 or later and 64-bit CPython 3.14. Linux, macOS and remote hosts were outside release verification.

## Verify the download

Download all four assets from the [private v0.8.0 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.0) into one folder. In PowerShell, run the following there. Stop on a missing file or digest mismatch. The checksum list covers the other three files. Use the release page as your trusted source.

```powershell
Get-Content -LiteralPath .\SHA256SUMS.txt | ForEach-Object {
    $digest, $file = $_ -split '  ', 2
    if ($digest -notmatch '^[a-f0-9]{64}$' -or $file -notmatch '^[a-zA-Z0-9_.-]+$') { throw 'Invalid checksum row' }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ne $digest) { throw "Mismatch in $file" }
    Write-Output "Verified $file"
}
```

## Install or upgrade

1. In Extensions, select **… → Install from VSIX** and choose `code-sentinel-0.8.0.vsix`. Reload if prompted. The included engine is identical to `sentinel_engine-0.8.0-py3-none-any.whl`. Managed setup needs no separate wheel install.
2. Open a trusted local folder. On the CODE SENTINEL shield, open **Overview → Readiness → Tools and AI status**. Choose **Install missing tools** or update the engine, review the downloads and approve setup. Complete any required Python installation first. Run setup in one window at a time.
3. Setup prepares an isolated engine with Bandit and pip-audit from PyPI or an approved wheelhouse. It can provision pinned Windows Opengrep and Gitleaks archives from upstream GitHub releases. Choose **Recheck tools** after setup. Repair individual missing tools as needed. The core engine works offline after installation. Check scanner coverage even when no findings appear.
4. An explicit interpreter keeps priority after repair. Select **Use Automatic Discovery** to switch to the managed copy. A compatible 0.7.1 companion retains core scans. AI patching requires 0.8.0 with syntax validation.
5. Choose **Scan project**, inspect **Findings**, and expand evidence and technical details. **History → Export report** offers Markdown, JSON and SARIF. Dependency inventory can export a CycloneDX SBOM. Advisory lookups remain off until enabled in settings and submit only validated package names with exact versions.

## Optional tools

For offline setup, set `SENTINEL_ENGINE_WHEELHOUSE` before starting VS Code to a trusted directory outside the workspace containing the CPython 3.14 Windows x64 wheels required for the engine's `[audit]` extra. Include the exact Opengrep and Gitleaks ZIPs in the [dependency list](https://github.com/Shehroz61/CODE-SENTINEL/blob/v0.8.0/docs/dependencies.md) for native setup. Keep the original ZIPs intact.

AI starts disabled. In **Settings → AI assistance**, choose Automatic for loopback Ollama or configure a local endpoint. **Get Ollama for Windows** opens the official installer page. Complete installation yourself, refresh, authorize startup if desired, and select an installed model or approve a download. Test the selected model. Startup permission covers a signed installed copy. Only a verified, extension-owned Ollama 0.40.21 with cloud disabled and verified socket ownership can receive project context without a further service prompt. Other services may forward data and need informed consent. Cloud mode needs HTTPS and approval per request. Store keys with **Manage API key**. Redacted source context has a separate setting. Avoid sensitive text in questions.

## Review and recovery

Use **Suggested fix** or **Generate fix**. For an eligible AI proposal, review **Preview exact diff**, edit if necessary and **Simulate fix**. Repeat preview and simulation after edits. Approve only the intended diff. Inspect the rescan result and use **Undo last applied fix** while the snapshot and saved bytes still match. Pause formatters, sync jobs and other writers during apply and undo. A concurrent save in the final replacement interval can be lost. Inspect disk and editor on any unconfirmed result. Test behavior separately. Static checks and model replies can miss functional defects. Use manual guidance for unsupported changes.

## Two Medium installation limits

* Managed Python setup has no cross-window lock. Concurrent installs can duplicate environments and the last successful publication can change the runtime found by another window. Finish one setup and recheck the other windows.
* Binary-only pip setup does not hash-lock every transitive wheel. Online resolutions can change. Use a trusted, independently verified wheelhouse when reproducibility matters. The release checksums cover only the listed assets.

## Build from source

Use the v0.8.0 source tree. In PowerShell from its root run `./scripts/setup.ps1`, then `npm.cmd --prefix extension ci`, `npm.cmd --prefix extension run types` and `npm.cmd --prefix extension run build`. Stage the matching engine with `./scripts/stage-engine-setup.ps1 -Wheel <path-to-wheel>` before `npm.cmd --prefix extension run package:rc`. Keep build outputs outside version control.
