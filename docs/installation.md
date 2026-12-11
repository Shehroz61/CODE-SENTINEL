# Install or upgrade Code Sentinel 0.7.1

**Requirements:** local Windows, 64-bit CPython 3.14, and VS Code 1.146 or later.

1. Install `code-sentinel-0.7.1.vsix` through **Extensions → Install from VSIX**.
2. Open a trusted local folder and select the Code Sentinel shield. Choose **Install / Repair Engine** or **Update Engine** and approve setup.
3. When verification finishes, choose **Scan project**.

The VSIX includes the matching first-party engine wheel. Approved setup installs Bandit and the required Python libraries into an isolated per-user environment. Setup normally needs access to PyPI. An administrator can supply an approved offline wheelhouse via `SENTINEL_ENGINE_WHEELHOUSE` outside the workspace. Core scanning works offline after setup. If Python is missing, use **Get Python**, install the 64-bit 3.14 runtime, and retry.

The extension remembers its verified managed engine across restarts and workspace changes. An update or repair verifies a fresh environment before activating it. It preserves the custom interpreter setting. **Use Automatic Engine Discovery** lets the extension use a working managed interpreter without erasing that setting. **Recheck Engine** retries startup. Managed setup requires Workspace Trust.

## Optional tools

- **Opengrep and Gitleaks:** Obtain the Windows executables from the official [Opengrep](https://github.com/opengrep/opengrep/releases/tag/v2.1.0) and [Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) releases. Verify the publisher’s integrity information, then keep the executables in a stable folder outside the workspace. Add the folder to your user PATH or set the user environment variables `SENTINEL_OPENGREP` and `SENTINEL_GITLEAKS` to the full executable paths. Restart VS Code and recheck scanner diagnostics. The paths persist independently of a managed engine upgrade.
- **pip-audit:** With the default managed install, run the PowerShell commands below once per managed runtime. Repair or upgrade may activate a new environment, so repeat this step if pip-audit is reported unavailable. Enable **Code Sentinel: Dependency Audit** separately only if you approve sending supported exact package pins to the public advisory service.

```powershell
$engine = Join-Path $env:LOCALAPPDATA 'CodeSentinel\engine'
$slot = (Get-Content -Raw -LiteralPath (Join-Path $engine 'active-runtime.txt')).Trim()
if ($slot -cnotmatch '^runtime-[A-Za-z0-9]{6}$') { throw 'Invalid managed runtime' }
$python = Join-Path $engine "$slot\Scripts\python.exe"
& $python -m pip --isolated install --only-binary=:all: 'pip-audit==2.10.1'
```

- **Ollama:** Install and start [Ollama for Windows](https://docs.ollama.com/windows), then install a model of your choice through Ollama. In **Code Sentinel → Settings → AI assistance**, select **Automatic**, refresh models, and select an installed model if needed. Automatic mode discovers eligible local models over loopback. If the provider is unreachable, start Ollama and refresh. If the provider is reachable but a model is missing, install or select one in Ollama. Models live in Ollama and persist independently of engine upgrades. Model downloads and cloud requests require separate user action.

## Build from source

Run `scripts/setup.ps1` with Python 3.14 to build a companion wheel and prepare the
development environment. Stage the wheel with `scripts/stage-engine-setup.ps1 -Wheel <path-to-wheel>`.
Then run `npm --prefix extension ci`, `npm --prefix extension run build`,
and `npm --prefix extension run package:rc`.
