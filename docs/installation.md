# Installation

## Offline Windows bundle

Use 64-bit CPython **3.14** and **VS Code 1.146 or later**. In the extracted 0.7.0 Windows bundle, keep the VSIX, engine wheel, installer, and `wheelhouse/` together. `SHA256SUMS.txt` records the bundle contents.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-Code-Sentinel-Engine.ps1
code --install-extension .\code-sentinel-0.7.0.vsix --force
```

If the launcher is unavailable, pass `-Python "C:\path\to\Python314\python.exe"` to the installer. VS Code also supports **Extensions → Install from VSIX**. The installer uses the bundled wheels without internet access and installs the engine under `%LOCALAPPDATA%\CodeSentinel\engine` by default.

Open a trusted Python workspace and select the CODE SENTINEL shield. The extension checks the per-user engine and compatible interpreters on PATH. If a check ran before installation, select **Recheck engine**. For an explicitly managed environment, choose its `Scripts\python.exe` in **Settings → Analysis engine**.

For an upgrade, run the matching companion installer and replace the VSIX. The extension reports missing capabilities in supported older engines and rejects incompatible engines.

![Settings showing verification of engine 0.7.0 and AI disabled](images/engine-readiness-ai-settings.png)

## Optional components

Bandit and the semantic analyzer are included in the offline engine workflow. Configure Opengrep, Gitleaks, pip-audit, or AI separately if needed. Public advisory lookups require a separate setting. [Configuration and consent](user-guide.md#scanner-setup)

## Build from source

Use Python 3.14, Node.js, and npm. The source build resolves development dependencies. Run from the repository root using PowerShell.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/setup.ps1 -Python "C:\path\to\Python314\python.exe"
npm.cmd --prefix extension ci
npm.cmd --prefix extension run types
npm.cmd --prefix extension run build
npm.cmd --prefix extension run package:rc -- --out ../.verify/code-sentinel-0.7.0.vsix
```

For source tests, set `SENTINEL_TEST_PYTHON` to the interpreter installed by the setup script. [Test and evaluation commands](evaluation.md#reproduction)
