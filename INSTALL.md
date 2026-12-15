# Install Code Sentinel 0.8.5 on Windows

Use desktop VS Code 1.146 or later and 64-bit CPython 3.14. The verification workstation ran VS Code 1.150.0 and CPython 3.14.10. Download the VSIX, engine wheel and checksum manifest from the [private 0.8.5 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.5). A GitHub collaborator account can access the release.

## Verify the release

Place the downloaded files and `SHA256SUMS.txt` in one folder. PowerShell verifies the files present in the folder. The VSIX and wheel are required.

```powershell
$required = @('code-sentinel-0.8.5.vsix', 'sentinel_engine-0.8.5-py3-none-any.whl')
$verified = @{}
foreach ($row in Get-Content -LiteralPath .\SHA256SUMS.txt) {
    if ($row -cnotmatch '^([a-f0-9]{64})  ([A-Za-z0-9_.-]+)$') { throw 'Malformed checksum entry' }
    $expected, $file = $Matches[1], $Matches[2]
    if (Test-Path -LiteralPath $file -PathType Leaf) {
        if ($verified.ContainsKey($file)) { throw "Duplicate checksum for $file" }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $expected) { throw "Checksum mismatch for $file" }
        $verified[$file] = $true
        Write-Output "Verified $file"
    }
}
foreach ($file in $required) {
    if (!$verified.ContainsKey($file)) { throw "Missing verified asset $file" }
}
```

## Install or upgrade

```powershell
code.cmd --install-extension .\code-sentinel-0.8.5.vsix --force
```

For a disposable classroom profile, add `--user-data-dir "$env:TEMP\CodeSentinel085-profile" --extensions-dir "$env:TEMP\CodeSentinel085-extensions"` to installation and launch commands. The [0.8.1 classroom release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1-classroom) can stay in a separate profile.

1. Open a trusted local folder and the Code Sentinel shield. In **Overview → Readiness**, approve engine setup if needed. For a previously managed engine, select **Update engine to 0.8.5** on the engine row. The bundled wheel matches the standalone asset. An explicitly selected compatible interpreter retains priority.
2. Confirm the extension and engine both show 0.8.5. Choose **Standard Scan** first. Review each tool's coverage. Advisory lookups remain opt-in. Standard Scan works with the installed Python engine when optional native tools are absent.
3. For optional local AI, use the signed managed Ollama or approve a trusted existing loopback service. The existing model store stays outside workspaces. Independent AI Security Scan is experimental. Begin with selected files in Deep Hybrid Scan and compare the separate model assessment against scanner evidence.
4. For an offline presentation, leave advisory lookups off and use an already installed local model. Cloud inference, live advisories and registry downloads were outside the release test. A fresh computer may require package installation or an offline wheelhouse.
5. On a disposable valid Python file, review the diff and simulation, approve the change, check the saved-file result and undo in the same session. If the saved Python is invalid, correct the indicated line and rescan.

[Classroom walkthrough](demo/classroom/README.md) · [Acceptance and limitations](docs/evidence/0.8.5-installed.md) · [Coverage documentation](docs/coverage-0.8.5.md)
