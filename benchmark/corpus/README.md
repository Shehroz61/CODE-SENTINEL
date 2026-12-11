# Fixture corpus (T01–T03)

Hand-built, three tasks, **no human study and no generated fixtures**. The
manifest (`manifest.json`, validated by `manifest.schema.json`) records each
task's *candidate* expectations before the first run, so a later run can be
checked against a prediction rather than described after the fact.

| Task | File | Expectation (unverified) |
|---|---|---|
| T01 | `tasks/T01/app.py` | at least one finding, candidate rule `B608` (CWE-89) |
| T02 | `tasks/T02/config.py` | findings for a hardcoded credential and a swallowed exception, candidates `B105`, `B110` |
| T03 | `tasks/T03/clean.py` | **no** findings; `findings` must be `[]`, never `null` |

Every task's `status` is `"unverified"`. It becomes `"verified"` or `"refuted"`
only when `docs/spike-report.md` records an actual run (`A8a`), and the recorded
`scanner.version` is quoted with it.

## What is deliberately absent

- **No large fixture is committed.** The 512 KiB size boundary and the 8 MiB
  framing ceiling are synthesized by the tests in temporary directories, so the
  repository carries no half-megabyte blob and no stale generated file.
- **No expected-output blob.** A recorded sample is produced by a real run and
  stored as `docs/evidence/a8-findings-sample.json`; while that file is absent,
  the extension's sample test skips instead of passing on invented data.
- **No scoring script.** Precision/recall over three hand-built files would be
  meaningless, so none is reported.

## Running it later (not executed in M0)

```bash
python -m sentinel_engine --workspace benchmark/corpus   # then send scan.file
python -m pytest engine/tests                            # A8a / A8d procedures
```
