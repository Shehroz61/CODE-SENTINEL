# Install Code Sentinel 0.8.5 from source

Use a fresh checkout of this repository. Both the extension and its Python companion are built here. You do not need a release download, an AI account or credentials for a model.

## Windows prerequisites

- Desktop VS Code with `code.cmd` on PATH. The [manifest](extension/package.json) requires `^1.146.0`. The tested version was 1.150.0 on Windows x64.
- 64-bit CPython **3.14** with the Windows `py` launcher and pip. The [engine metadata](engine/pyproject.toml) declares `>=3.14`, while the setup script specifically checks for 3.14.
- PowerShell and Node.js with npm. The packaging tool requires Node 22 or later and some locked tools require at least 22.12 on the 22.x line. The verified build used Node 26.13.0 and npm 11.20.0.
- Network access to the Python and npm package registries for a fresh build. The npm toolchain uses a lockfile. The Python setup pins direct runtime dependencies but resolves build tools, pytest and transitive packages at install time.

Run each block in the same PowerShell window from the repository root. Stop if a command fails. Review the scripts before running them. Use a new environment directory if the example location is already in use.

## Build from source

### 1. Install the engine

```powershell
$runtime = Join-Path $env:LOCALAPPDATA 'CodeSentinel\source-0.8.5'
$python314 = py -3.14 -c "import sys; print(sys.executable)"
powershell.exe -NoProfile -File .\scripts\setup.ps1 -Python $python314 -VenvDir $runtime -EvidenceDir .verify\source
$python = Join-Path $runtime 'Scripts\python.exe'
& $python -m pip check
& $python -I -m sentinel_engine --help
```

[Setup](scripts/setup.ps1) builds a wheel and installs it with Bandit, the audit extra and pytest. It also checks that the installed module comes from site-packages. Installing pip-audit leaves advisory queries disabled. Keep the interpreter outside **all** open workspace folders.

### 2. Build the extension and stage the matching wheel

```powershell
npm.cmd --prefix extension ci --no-audit --no-fund
npm.cmd --prefix extension run types
npm.cmd --prefix extension run build
$wheel = (Get-ChildItem .verify\source\dist-*\sentinel_engine-0.8.5-py3-none-any.whl).FullName
if (!$wheel -or @($wheel).Count -ne 1) { throw 'Select the single wheel path printed by the setup run.' }
powershell.exe -NoProfile -File .\scripts\stage-engine-setup.ps1 -Wheel $wheel
npm.cmd --prefix extension run package:rc
```

If you have built before, set `$wheel` to the full path printed by the latest successful setup. The [staging script](scripts/stage-engine-setup.ps1) copies the wheel and setup helpers into the extension. Packaging produces `extension\code-sentinel-0.8.5.vsix`. Keep the build outputs and environment out of Git.

### 3. Install in VS Code

In **Extensions**, open the **…** menu, choose **Install from VSIX…** and select the file you just built. Alternatively, use the CLI below. For an existing installation, use a separate test profile if you want to keep it untouched.

```powershell
code.cmd --install-extension .\extension\code-sentinel-0.8.5.vsix
$demo = .\demo\new-classroom.ps1
code.cmd --new-window $demo
$python
```

Check the sample files before granting Workspace Trust. Use **Code Sentinel: Choose Engine Interpreter** and select the path printed by `$python`. Run **Code Sentinel: Run Engine Diagnostics**. Check the engine version and **Tools and AI status**. With the matching engine installed, you can skip managed installation.

Choose **Standard Scan → Scan project** and [check the sample findings](demo/classroom/README.md). Leave the Python files unexecuted. Do not install the sample requirements.

## Optional managed setup

On a local Windows x64 host, **Code Sentinel: Install / Update / Repair Engine** can provision a separate managed runtime from the staged wheel after approval. It may contact package indexes and download optional native scanner archives from GitHub. For offline setup see the [wheelhouse instructions](docs/user-guide.md#offline-setup) and [pinned archives](docs/dependencies.md). Avoid concurrent setup from multiple windows. Transitive Python dependencies are not locked by hash. Retain an independent copy of trusted dependencies if repeatability matters.

[Startup and troubleshooting](docs/installation.md) · [Settings and workflows](docs/user-guide.md) · [Verification](docs/evidence/source-verification.md)
