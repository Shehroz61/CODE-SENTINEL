# Source verification for Code Sentinel 0.8.5

16 December 2026 · Windows x64 · Source revision `5ba72784ecfe6d1edbcd7e3cf2566129756d44a8`

This run checked the software at `v0.8.5` while preparing the documentation update. The update changes Markdown only. This record covers local installation and tests. It does not certify public distribution, model accuracy or the security of a scanned project.

## Environment and packaging

Desktop VS Code 1.150.0, CPython 3.14.10 x64, Node 26.13.0 and npm 11.20.0 were used. The unqualified `python` on this machine was a different installation. The commands below use the Windows launcher. Run them from a fresh checkout. Each command in this section exited 0. Both setup runs built an installed wheel, checked its isolated import and command help, and installed pytest 9.2.0.

```powershell
py -0p
node --version
npm.cmd --version
code.cmd --version
$python314 = py -3.14 -c "import sys; print(sys.executable)"
powershell.exe -NoProfile -File .\scripts\setup.ps1 -Python $python314
$runtime = Join-Path $env:LOCALAPPDATA 'CodeSentinel\source-0.8.5'
powershell.exe -NoProfile -File .\scripts\setup.ps1 -Python $python314 -VenvDir $runtime -EvidenceDir .verify\source
$python = (Resolve-Path .sentinel/venv/Scripts/python.exe).Path
& $python -m pip check
& $python -I -m sentinel_engine --help
$env:SENTINEL_TEST_PYTHON = Join-Path $runtime 'Scripts\python.exe'
& $env:SENTINEL_TEST_PYTHON -m pip check
npm.cmd --prefix extension ci --no-audit --no-fund
npm.cmd --prefix extension run types
npm.cmd --prefix extension run build
$wheel = (Get-ChildItem .verify\source\dist-*\sentinel_engine-0.8.5-py3-none-any.whl).FullName
powershell.exe -NoProfile -File .\scripts\stage-engine-setup.ps1 -Wheel $wheel
npm.cmd --prefix extension run package:rc
```

Both environments passed `pip check`. npm installed 248 packages with deprecation and install-script notices. The manifest, lockfile, engine metadata and installed handshake agreed on 0.8.5. The 36-entry VSIX carried the staged wheel, setup helpers, notices, bundled extension and webview. The wheel had 26 entries, including both rule files and the GitLab license. Its RECORD hashes and sizes verified. Against the original 0.8.5 packages, normalized file contents matched except for the embedded wheel container and its generated RECORD. This was a fresh build, not a byte-reproducibility test.

## Regression suites

These commands exited 0. Run the first group without explicit scanner paths.

```powershell
$env:SENTINEL_TEST_PYTHON = $python
$env:SENTINEL_LIVE_AUDIT = '0'
& $python benchmark/mutation/generate.py --check
& $python -m pytest -q -c engine/pyproject.toml engine/tests benchmark/mutation/tests
node --test "extension/test/*.test.mjs"
node extension/test-host/webview.mjs
```

| Check | Passed | Failed | Skipped | Scope |
| --- | ---: | ---: | ---: | --- |
| Engine and Mutation Lab | 298 | 0 | 3 | Two explicit binary checks and live PyPI skipped |
| Same Python suite with native paths | 300 | 0 | 1 | Opengrep 2.1.0 and Gitleaks 8.30.1 enabled, live PyPI skipped |
| Node extension | 216 | 0 | 0 | Includes the installed engine, controlled AI transports, consent, redaction, simulation and recovery |
| Webview | 4 widths | 0 | 0 | 200, 300, 480 and 780 px |
| Repository Extension Host | 31 | 0 | 1 | Isolated managed directory, live PyPI skipped |
| Native fixture Extension Host | 31 | 0 | 1 | Separate fixture workspace, live PyPI skipped |

The two Python runs overlap. The two host runs also overlap. Do not sum them as distinct cases.

### Host and native tools

The successful repository run used an external interpreter and isolated discovery. Both host runs exited 0 and reported no remaining scoped engine processes. The retained profiles live outside Git.

```powershell
$env:SENTINEL_TEST_PYTHON = Join-Path $runtime 'Scripts\python.exe'
$env:SENTINEL_ENGINE_HOME = Join-Path $env:TEMP ("sentinel-empty-" + [guid]::NewGuid().ToString('N'))
npm.cmd --prefix extension run test:host -- --timeout 900 --keep-temp
```

For the native checks, `$tools` denotes the local directory with the verified [native archives](../dependencies.md) and extracted versioned folders. The Python suite used the in-checkout test interpreter. The native host used the external interpreter, another empty discovery directory and the unchanged runner. All tests ran without a name filter.

```powershell
$env:SENTINEL_OPENGREP = Join-Path $tools 'opengrep-2.1.0\opengrep.exe'
$env:SENTINEL_GITLEAKS = Join-Path $tools 'gitleaks-8.30.1\gitleaks.exe'
& $python -m pytest -q -c engine/pyproject.toml engine/tests benchmark/mutation/tests -rs
$fixture = Join-Path $env:TEMP ("sentinel-fixture-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$fixture\extension","$fixture\benchmark","$fixture\engine" | Out-Null
Copy-Item -Path extension\package.json,extension\test-host,extension\dist,extension\media,extension\engine-setup -Destination "$fixture\extension" -Recurse
Copy-Item -Path benchmark\corpus,benchmark\scanners,benchmark\receiver-provenance -Destination "$fixture\benchmark" -Recurse
Copy-Item -Path engine\pyproject.toml -Destination "$fixture\engine"
npm.cmd --prefix "$fixture\extension" run test:host -- --timeout 600 --keep-temp
```

### Installed extension and first scan

The wheelhouse was populated before launch. The [managed setup runner](../../extension/test-host/managedSetup.mjs) installs the VSIX with VS Code's bundled CLI. It isolates the profile, extension directory and managed home. Its [assertions](../../extension/test-host/managedSetupRunner.cjs) cover cancellation, partial setup, damaged archives, repair, native discovery and restart.

```powershell
$python = Join-Path $runtime 'Scripts\python.exe'
& $python -m pip download --disable-pip-version-check --only-binary=:all: --dest .verify\wheels "$wheel[audit]"
$code = Join-Path $env:LOCALAPPDATA 'Programs\Microsoft VS Code\Code.exe'
node extension/test-host/managedSetup.mjs $code extension/code-sentinel-0.8.5.vsix .verify/wheels $tools
```

Download exited 0. The first runner attempt installed the extension but exceeded its 240-second launch timeout and exited 1. A fresh profile with the same unmodified command passed both install and restart, exit 0. Both sessions reported B506, the Opengrep YAML rule and a Gitleaks match on the synthetic input. The manual Extensions menu and a personal profile upgrade were outside this run.

A separate no-AI check copied the [sample](../../demo/classroom/README.md) and selected the external interpreter with the built discovery module. The built EngineClient negotiated protocol 1, engine 0.8.5. A `scan.file` request for `loader.py` with profile `all` returned B506 on line 5. Bandit and semantic analysis completed, Opengrep and Gitleaks were unavailable and pip-audit was inapplicable. Client shutdown succeeded. The check exited 0.

## Evaluation and unsuccessful attempts

- The manifest check passed. [Mutation Lab reproduction](../evaluation.md#reproduction) evaluated 59 static cases from 14 bases, exit 0. The evaluator reported 22 gaps across scanner and localization observations, including incomplete semantic coverage. It scores Bandit and semantic analysis only. The first invocation with `--workspace .verify/mutation-lab/work` exited 2 because the checkout was under a protected parent. A unique directory under the system temporary folder passed the workspace guard.
- `npm.cmd --prefix extension run test:host -- --timeout 420` exited 1 with an internal timeout status of 124. The partial log had 12 passes, 11 failures and one skip. Discovery found existing tools while the test expected engine-only diagnostics. The invalid-interpreter check also saw a fallback. A concurrent nested fixture run affected process isolation. The separate repository rerun above kept all assertions.
- `npm.cmd --prefix "$fixture\extension" run test:host -- --timeout 600` initially recorded 29 passes, two failures and one skip. The fixture omitted the engine manifest required by the SBOM assertion. A Flask diagnostic remained visible immediately after applying the edit. Profile cleanup also hit a Windows file lock. The separate fixture with the manifest and retained profile passed all applicable cases. The earlier timing failure remains a reason to monitor host stability.
- Live advisory queries, cloud inference, local model inference, model downloads and live scanner downloads were outside this verification. The [previous installed report](0.8.5-installed.md) and [historical model evaluation](0.8.4-closure.md) have separate scopes. Other platforms were not tested.
