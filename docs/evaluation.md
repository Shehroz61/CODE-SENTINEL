# Evaluation and reproduction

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

The current run used engine 0.7.0, semantic analyzer 6, and Bandit 1.9.4. It ran against 59 synthetic cases built from 14 bases, with 38 security-preserving variants and 7 deliberate security changes. The measured run took 44.5 seconds. The [machine-readable record](evidence/mutation-0.7.0-semantic-6.json) contains the run's original provenance and manifest digest.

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

After [building from source](installation.md#build-from-source), run from the repository root. Use the Python interpreter prepared by the setup script.

```powershell
$python = (Resolve-Path .sentinel/venv/Scripts/python.exe).Path
$env:SENTINEL_TEST_PYTHON = $python
& $python -m pytest -q -c engine/pyproject.toml engine/tests benchmark/mutation/tests
npm.cmd --prefix extension test
node extension/test-host/webview.mjs
npm.cmd --prefix extension run test:host
```

To reproduce the static evaluation, generate a fresh report under ignored scratch space. Supply the source revision used for the run.

```powershell
& $python benchmark/mutation/generate.py --check
& $python benchmark/mutation/evaluate.py --source-commit (git rev-parse HEAD) --workspace .verify/mutation-lab/work --json .verify/mutation-lab/current.json --markdown .verify/mutation-lab/current.md
```

[Mutation Lab](../benchmark/mutation/README.md) defines the ground truth and scoring. The scripts also include corpus and semantic holdout evaluators. Keep synthetic programs unexecuted.
