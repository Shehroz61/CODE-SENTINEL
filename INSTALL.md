# Install CODE SENTINEL 0.8.2 academic release on Windows

Use desktop VS Code 1.146 or later and 64-bit CPython 3.14 on Windows x64. Verification used VS Code 1.150.0 and CPython 3.14.10. Linux, macOS and remote hosts were outside release verification.

## Verify the release

Download all six files from the [private 0.8.2 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.2) into one folder. Use the uploaded `INSTALL.md` asset for verification. Run this PowerShell block there. Stop if any file is missing or any SHA-256 value differs.

```powershell
$expected = @("code-sentinel-0.8.2-capability.vsix", "sentinel_engine-0.8.2-py3-none-any.whl", "INSTALL.md", "code-sentinel-0.8.2-classroom-demo.zip", "unseen-code-0.8.2.md")
$rows = @(Get-Content -LiteralPath .\SHA256SUMS.txt -ErrorAction Stop)
if ($rows.Count -ne $expected.Count) { throw "Unexpected checksum count" }
foreach ($file in $expected) {
    $row = @($rows | Where-Object { $_.EndsWith("  " + $file) })
    if ($row.Count -ne 1 -or $row[0] -cnotmatch '^[a-f0-9]{64}  [A-Za-z0-9_.-]+$') { throw "Invalid checksum for $file" }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ne $row[0].Substring(0,64)) { throw "Mismatch in $file" }
    Write-Output "Verified $file"
}
```

The 0.8.2 VSIX SHA-256 is `3d19324164b888c7ddca1f367bb71a8c9f0ecba0cf974d4499c73c60bf44fbc3`. The downloaded `unseen-code-0.8.2.md` is also available [in the repository with its evidence links](https://github.com/Shehroz61/CODE-SENTINEL/blob/v0.8.2/docs/evidence/unseen-code-0.8.2.md).

## Install or upgrade

The packaged wheel belongs to 0.8.2. The [0.8.1 classroom release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1-classroom) remains available for a separate profile. Use the exact tested package for the demonstration.

```powershell
$profile = Join-Path $env:TEMP "CodeSentinel082-profile"
$extensions = Join-Path $env:TEMP "CodeSentinel082-extensions"
code.cmd --user-data-dir $profile --extensions-dir $extensions --install-extension ".\code-sentinel-0.8.2-capability.vsix" --force
code.cmd --user-data-dir $profile --extensions-dir $extensions --new-window
```

Alternatively, choose **Extensions → … → Install from VSIX**. Run **Developer: Reload Window** after installing. The VSIX includes the matching engine wheel. Managed setup handles its installation.

1. Open a trusted local folder. Open the shield and check **Overview → Readiness → Tools and AI status**. Choose **Install missing tools** if necessary. Approve setup in one window at a time.
2. Setup prepares an isolated Python runtime with Bandit and pip-audit using PyPI or a trusted wheelhouse. It can provision pinned Opengrep and Gitleaks archives. **Recheck tools** and repair individual missing or failed components. Core scans work offline with the installed engine alone.
3. If the engine row shows 0.8.0 or 0.8.1, use **Update engine to 0.8.2**. Earlier engines retain their own scanner scope. A valid explicit interpreter outside open workspaces retains priority. Choose **Use automatic discovery** once to switch to the managed copy without erasing your setting. Missing and workspace-contained interpreter paths are skipped. Correct obsolete scanner environment overrides and restart VS Code.
4. Keep **Standard Scan** selected and choose **Scan project**. Inspect coverage and findings before exporting Markdown, JSON or SARIF in **History**. Inventory can export a CycloneDX SBOM. Installing pip-audit leaves lookups off. Only enable **Code Sentinel: Dependency Audit** if sending validated names and exact versions to PyPI is approved.

For offline setup set `SENTINEL_ENGINE_WHEELHOUSE` before starting VS Code. Use a trusted folder outside the workspace with Windows x64 CPython 3.14 wheels for the engine's `[audit]` extra and the original ZIPs from the [pinned scanner list](https://github.com/Shehroz61/CODE-SENTINEL/blob/v0.8.2/docs/dependencies.md).

## Classroom demo and reset

Run from the download folder. Each run makes a fresh temporary copy.

```powershell
$folder = Join-Path $env:TEMP ("SentinelDemo-" + [guid]::NewGuid().ToString("N"))
Expand-Archive -LiteralPath ".\code-sentinel-0.8.2-classroom-demo.zip" -DestinationPath $folder
$demo = & "$folder\new-classroom.ps1"
code.cmd --user-data-dir $profile --extensions-dir $extensions --new-window $demo
```

Follow `classroom/README.md` in the extracted folder. Scan the eight static inputs without executing them or installing their declared packages. The demo credential is fabricated. Follow the trace between `entry.py` and `catalog.py`, then try the TLS preview and undo in `transport.py`.

## Optional AI

AI starts disabled. In **Settings → AI assistance**, choose **Automatic** for loopback Ollama or **Local → Ollama** for a configured loopback endpoint. **Get Ollama for Windows** opens the official installer. For an existing portable setup, choose its signed executable and the existing model folder containing `blobs` and `manifests` outside open workspaces. This avoids downloading weights again and overrides stale `OLLAMA_MODELS` during managed startup. Refresh, authorize startup, select and test an installed model.

Only the verified, extension-owned Ollama 0.40.21 with cloud disabled and confirmed listener ownership qualifies for project requests without further service approval. Other services may forward data and require informed consent. HTTPS cloud requests require approval per request. Use **Manage API key** for credentials. **Privacy and source context** offers masked Python and a separate option for names, query templates and selected arguments. Enable them only for code you intend to share with that provider.

Turn on **Include masked Python context** for AI Security Scan. Use it on selected files when you want an independent model review. Deep Hybrid shows conventional results before the local review finishes. On the matched evaluation set it retained five correct detections and added four false positives. Standard Scan is recommended for the demonstration.

## Review and recovery

Select **Generate fix** or use the built-in steps. For a supported proposal, edit or regenerate if needed, preview the exact diff and simulate. A new finding or unresolved target blocks application. **Apply changes** requires a reviewed diff, valid syntax and explicit approval. If you skip comparison or coverage is incomplete, the confirmation explains the gap. The result remains unverified. With AI disabled use **View built-in guidance**. For B501 or B506 use **Simulate built-in fix** and **Preview built-in fix**. Inspect the saved file re-scan. Use **Undo Last Applied Fix** within 30 minutes in the same session while the document remains open and unchanged. Re-scan the project for cross-file changes.

Pause formatters, synchronization jobs and other writers during apply and undo. A competing write during final replacement can be lost. Inspect disk and editor on any unconfirmed result. Review behavior separately. Removing a literal from code does not rotate it. Revoke exposed credentials and review related files and deployment settings separately. Apply dependency and cross-file suggestions manually.

## Two Medium installation limits

- Concurrent managed Python installs have no cross-window lock. Finish setup in one window and recheck the other windows.
- Binary-only pip setup does not hash-lock every transitive wheel. Use an independently verified wheelhouse for reproducibility. Release checksums cover the five listed files. The sixth file is the checksum manifest.

## Build from source

For development only, use a fresh checkout of `v0.8.2` with Python 3.14, Node.js and npm. Run these commands at the repository root. The setup script prints the wheel path. Use that path when prompted. A local rebuild can differ from the accepted VSIX.

```powershell
.\scripts\setup.ps1
npm.cmd --prefix extension ci
npm.cmd --prefix extension run types
npm.cmd --prefix extension run build
$wheel = Read-Host "Full path of the 0.8.2 wheel printed by setup"
.\scripts\stage-engine-setup.ps1 -Wheel $wheel
npm.cmd --prefix extension run package:rc -- --out ..\.verify\classroom-local.vsix
```
