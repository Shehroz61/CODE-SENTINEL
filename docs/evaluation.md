# Evaluation and reproduction

See [0.8.5 source verification](evidence/source-verification.md) for the current checks and [reproduction](#reproduction) for local commands. The historical records below describe separate runs. Keep overlapping counts and distinct workloads separate.

## 0.8.2 unseen-code evaluation

The [evaluation](evidence/unseen-code-0.8.2.md) freezes ground truth before scanning and separates independent programs, mutations, capacity probes and the 16-file matched comparison. The [coverage matrix](coverage-0.8.2.md) links the case and program CSV results. Standard is recommended. Hybrid matched Standard's five true positives and introduced four false positives on the matched subset.

The [release build evidence](evidence/capability-0.8.2.md) records package, offline setup, recovery, native scanner and regression checks. The repository-wide Extension Host attempt timed out and the prescribed fixture run passed. The checkpoints below remain historical.

## 0.8.1 maintenance build · 14 December 2026

The [final installed record](evidence/classroom-final.md) covers 205 extension passes, 31 Extension Host passes with one PyPI skip, four viewport widths and a fresh walkthrough. The sample reproduced 13 findings. Guidance and local action routing worked for all 13. The [earlier correction](evidence/ai-remediation-context.md) recorded individual model requests for each finding. These checks overlap the earlier release suites.

On the separate sample workspace, the two built-in changes cleared B501 and B506 on rescan. Undo restored both observations. All nine files matched their originals. AI SQL and command edits reached simulation only.

## Original 0.8.1 verification on Windows x64

[Final results, screenshots and source map](evidence/final-0.8.1.md) record 509 passes, zero failures and two skipped live PyPI checks. The 73 focused remediation tests are a subset of the 199 extension tests. The 264 engine, 31 host and 15 Mutation Lab passes complete the total.

## 0.8.0 verification on Windows x64

Counts belong to the indicated checkpoints. Runs overlap. The focused rows exercise changed paths and must stay separate from the full suites.

| Checkpoint | Results |
| --- | --- |
| M16 audit · 794fc7c | Python 264 passed, 1 skipped. Node 184 passed, 0 skipped. Native Host 31 passed, 1 skipped. This candidate failed review. |
| R1 · cf5faaa and signature correction b64ca4e | Python 264 passed, 1 skipped. Node 189 passed, 0 skipped. Core and native Host each 31 passed, 1 skipped. Final focused Host 5 passed. The full native run preceded the isolated signature correction. |
| R2 · 5f86aa3 | Focused Node 32 passed and installed Host 6 passed. Older managed Ollama versions still blocked release. |
| R3 · f1d3cc6 | Focused Node 44 passed and installed Host 4 passed. Real Ollama 0.40.21 with cached qwen2.5-coder:1.5b produced the exact synthetic YAML preview in 23.144 seconds. |
| Final clearance · f1d3cc6 | Production build passed. Independent repeat of the three privacy suites passed 44, failed 0, skipped 0. Installed demo with the same real model produced a local Assistant answer and exact YAML change. Four comparable scanners, controlled fixture approval, verified rescan and byte-exact undo. |

Live PyPI checks account for the full-suite skips. The earlier audit exercised opt-in lookup separately. Model transfer, cancellation and deletion used a mock service in the installed walkthrough. Real inference used existing weights. A local response can pass structural checks while getting the task wrong. In the earlier M12 rerun all three models met the YAML expectation and two met the TLS expectation. The third TLS proposal cleared the scanner but failed the fixture expectation. R1 narrowed YAML and TLS validation. This sample does not measure general model accuracy.

That release recorded two Medium limitations concerning concurrent setup and transitive wheel provenance. See [managed setup precautions](../INSTALL.md#optional-managed-setup). All research results below retain their original baselines.

## 0.7.1 installation verification

The release regression sweep recorded **450 passing tests** (258 Python, 162 Node, and
30 native VS Code Host), with two live PyPI checks skipped. Packaged tests verified recovery
from a dependency installation failure, upgrade with a configured older interpreter,
stale-path fallback, and reuse after restarting in a different workspace with AI unreachable.
The setup smoke used a local wheelhouse. The research and inference measurements below are
from 0.7.0.

## 0.7.0 release verification

The 0.7.0 release was measured on Windows 11 with 64-bit CPython 3.14 and VS Code 1.150.0.

| Suite | Passed | Skipped |
|---|---:|---:|
| Python engine and Mutation Lab | 257 | 1 live PyPI check |
| Node extension tests | 161 | 0 |
| Native VS Code Extension Host | 30 | 1 live PyPI check |
| **Total** | **448** | **2** |

The TypeScript build and Chromium webview checks also passed at 200, 300, 480, and 780 px. A focused 21-test History follow-up exercised the final relocation logic and is excluded from the suite total. The installed-package smoke verified offline engine discovery, isolated B323 comparison without writes, supported lock declarations, and a cross-file relocation recorded as uncertain in History.

## Mutation Lab

The 0.7.0 run used engine 0.7.0, semantic analyzer 6, and Bandit 1.9.4. It ran against 59 synthetic cases built from 14 bases, with 38 security-preserving variants and 7 deliberate security changes. The measured run took 44.5 seconds. The [machine-readable record](evidence/mutation-0.7.0-semantic-6.json) contains the run's original provenance and manifest digest.

| Recall | Bandit | Semantic | Combined |
|---|---:|---:|---:|
| Case, coverage-conditioned | 31/31 | 14/14 | 21/21 |
| Case, conservative | 31/31 | 14/24 | 31/31 |
| Exact sink, coverage-conditioned | 19/27 | 14/14 | 17/17 |
| Exact sink, conservative | 19/27 | 14/24 | 23/27 |

Coverage-conditioned metrics use completed applicable checks. Conservative scoring includes applicable positive cases without qualifying evidence as misses. Incomplete negative results are indeterminate. Semantic analysis reported 18 partial cases. The lower sink denominators reflect cases without an applicable labeled operation. Synthetic corpus results measure the defined cases and are limited as evidence of behavior on other codebases. Earlier analyzer-3 and analyzer-5 evaluations are historical and outside these release figures.

## Local Assistant

One installed Ollama model, `qwen3.5:2b-q4_K_M`, received three requests with synthetic questions or redacted YAML syntax. Each response passed structural and citation validation on the first attempt. Fallback was exercised separately in controlled tests and was unused in this live sample.

| Task | Inference time | Factual review |
|---|---:|---|
| SQL parameter binding | 14.2 s | Correct separation of values from query text. Dynamically built SQL text remains outside that protection. |
| Conversational follow-up | 10.1 s | Correct unquoted placeholder guidance. Mention of f-strings could confuse interpolation with binding. |
| Selected YAML second opinion | 17.5 s | Cited the selection in all three sections and suggested `safe_load`. It overstated the role of malformed input. |

These were observed replies from one model. Citation checks validate references and response shape. Live cloud requests were outside release verification. Privacy and consent were tested with controlled transports.

## Reproduction

After [building from source](../INSTALL.md#build-from-source), run from the repository root. Use the external environment prepared by setup. If you chose another location, change `$python` accordingly. The host launches desktop VS Code with a temporary profile. Use a clean checkout and a Chromium installation for webview tests.

```powershell
$python = Join-Path $env:LOCALAPPDATA 'CodeSentinel\source-0.8.5\Scripts\python.exe'
$env:SENTINEL_TEST_PYTHON = $python
$env:SENTINEL_LIVE_AUDIT = '0'
& $python -m pip check
npm.cmd --prefix extension run types
npm.cmd --prefix extension run build
& $python -m pytest -q -c engine/pyproject.toml engine/tests benchmark/mutation/tests -rs
node --test "extension/test/*.test.mjs"
node extension/test-host/webview.mjs
```

For the engine-only host run, start without scanner overrides or native binaries on PATH. Isolate discovery from per-user managed tools. Keep the test interpreter variable set as above.

```powershell
$env:SENTINEL_ENGINE_HOME = Join-Path $env:TEMP ("sentinel-empty-" + [guid]::NewGuid().ToString('N'))
npm.cmd --prefix extension run test:host -- --timeout 900 --keep-temp
```

`--keep-temp` retains a temporary profile for inspection. Keep it outside Git. To exercise native tools, set `SENTINEL_OPENGREP` and `SENTINEL_GITLEAKS` to the full paths of the [verified binaries](dependencies.md) before starting the suites. The host tests use these variables to decide which diagnostic counts to expect. Automatically discovered tools can give different counts. Live PyPI checks require separate explicit opt-in and are excluded here. Set `SENTINEL_CHROME` if Chrome is outside the default Windows location.

To reproduce the static evaluation, generate a fresh report under ignored scratch space. Supply the source revision used for the run.

```powershell
& $python benchmark/mutation/generate.py --check
$scratch = Join-Path $env:TEMP ("sentinel-mutation-" + [guid]::NewGuid().ToString('N'))
& $python benchmark/mutation/evaluate.py --source-commit (git rev-parse HEAD) --workspace $scratch --json .verify/mutation-lab/current.json --markdown .verify/mutation-lab/current.md
```

[Mutation Lab](../benchmark/mutation/README.md) defines the ground truth and scoring. The scripts also include corpus and semantic holdout evaluators. Keep synthetic programs unexecuted.
