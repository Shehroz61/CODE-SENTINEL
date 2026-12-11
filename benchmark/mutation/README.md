# Mutation Lab

An automated, deterministic evaluation of CODE SENTINEL detection on synthetic
Python programs. It reuses the existing benchmark pattern: labeled cases, a
ground-truth manifest, a scanner evaluation script and a [versioned results record](../../docs/evaluation.md).

The lab derives variants from hand-written base cases with AST-level
transformations:

| Transformation | What it changes | Security outcome |
|---|---|---|
| `rename` | function, parameter and stored names | preserved |
| `chain` | one assignment becomes a temporary and a copy | preserved |
| `alias` | a value is read through an alias variable | preserved |
| `string_style` | f-string becomes `str.format` | preserved |
| `indirection` | a computed value passes through an identity helper | preserved |
| `conditional` | trailing statements move under `if True:` | preserved |
| `parameterize` | built SQL plus inline input becomes a bound parameter | **changed** (safe) |
| `unparameterize` | a bound parameter is inlined into SQL text | **changed** (vulnerable) |
| `deshellify` | shell string with `shell=True` becomes an argument list | **changed** (safe) |
| `shellify` | an argument list becomes a shell string with `shell=True` | **changed** (vulnerable) |

Every case states its expected outcome, its category and whether the security
behaviour was preserved or changed. The generator skips a mutation that does not
change the source, so a profile never adds a duplicate case.

## Layout

| Path | Purpose |
|---|---|
| `cases.py` | independent synthetic base cases |
| `mutations.py` | deterministic AST transformations |
| `generate.py` | case generation and ground-truth manifest |
| `metrics.py` | confusion-matrix rules |
| `evaluate.py` | Bandit and semantic evaluation, JSON and Markdown reports |
| `manifest.json` | committed ground truth with file hashes |
| `tests/` | determinism, label, metric and reproducibility tests |
| `.generated/` | scanner workspace (git-ignored) |

## Reproduce

Run with the engine interpreter that `scripts/setup.ps1` creates. The semantic
analyzer needs `pydantic`; Bandit is one of the engine's pinned dependencies.

```bash
python benchmark/mutation/generate.py --check
python benchmark/mutation/evaluate.py
python -m pytest benchmark/mutation/tests -q
```

`generate.py --manifest <path>` rewrites the ground truth after an intentional
base or mutation change. `generate.py --write-sources <dir>` writes every case
source for manual inspection.

## Counting rules

- A case is one generated program and one CWE.
- Case expectations come from the committed manifest; they are not inferred from
  the scan.
- Coverage-conditioned metrics use complete scans only. Conservative metrics
  count applicable positives that went unobserved as misses, including when
  the scanner was unavailable. An incomplete negative is indeterminate.
  Cases outside a scanner's supported categories are excluded from both.
- Exact rule allowlists qualify observations. Localization requires one labeled
  call identified from its AST and a matching file and start line. Preserving
  mutation profiles show stable, comparable and candidate counts separately.
- A scanner is measured only on categories it is documented to support; the
  semantic analyzer covers CWE-89 and CWE-78.

## Boundaries

Fixtures are static and never executed. Each run owns and cleans its own
generated directory. Use a scratch subdirectory under `.verify` or the
system temporary directory with `--workspace`. Existing contents are kept.
Updated reports go to `.verify/mutation-lab/` by default.
The committed labels are the ground truth. The legacy SQL cases describe cursor contracts supplied
by a hypothetical caller even when the receiver cannot be established from the
case source.
