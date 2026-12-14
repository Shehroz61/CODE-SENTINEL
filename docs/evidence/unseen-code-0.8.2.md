# CODE SENTINEL 0.8.2 unseen Python acceptance

**14 December 2026 · Windows · VS Code 1.150.0 · installed local candidate**

**Demonstration verdict.** Standard Scan is suitable for a supervised investigation of unfamiliar Python. It found useful issues across multiple styles and exposed where coverage was limited. On this corpus it missed all labeled SSRF, authorization, authentication and deserialization issues. Use AI for optional review and proposal discussion. On the matched test set, neither AI mode improved recall and both added false alarms.

## Tested scope and scoring

The test installed the existing 0.8.2 VSIX into disposable profiles and verified 33 installed payload files against the package. It also compared 21 installed engine source and rules files directly with the embedded wheel. The VSIX SHA-256 was `3d19324164b888c7ddca1f367bb71a8c9f0ecba0cf974d4499c73c60bf44fbc3`. Bandit 1.9.4, Opengrep 2.1.0, Gitleaks 8.30.1 and semantic analyzer 7 were active. The inventory parsed three manifests and recorded three exact pins, one unresolved version and zero advisory queries.

The 125-file scoring workspace comprises 29 independent positive programs with 32 labeled issues, 30 secure controls, three separate coverage groups and 23 positive and 23 secure mutation groups. It includes classes, inheritance, decorators, nested functions, loops, branches, async handlers, aliasing, indirect calls, Flask, Django, FastAPI and cross-module packages. Mutations alter names, aliases, call layout or statement form while retaining the intended behavior. The separate size-and-depth project and the capacity controls do not contribute to these accuracy scores.

Expected categories and locations were frozen before scanning. The ground-truth SHA-256 was `8f48531b5cf8e3209afa2454fe3b03f7766b3c5fb397e81b4e00e4222a3d9a15`. The scoring-policy SHA-256 was `40cb6f918293bea9b39aad02608940609381a03a9c141786ca88dcce782ec9e4`. A match requires both the category and a predeclared file and line. Alternate locations are allowed only where predefined for one underlying issue. Each labeled issue contributes at most one true positive. Unmatched in-scope observations count once per file, line and category. Import-only notices and other out-of-scope observations are reported separately. Severity and confidence came from the installed product. No application code ran, no real credentials were used and the model's input omitted the scoring markers.

## Accuracy

| Mode and workload | TP | FP | FN | Precision | Recall | F1 | Wall time |
|---|---:|---:|---:|---:|---:|---:|---:|
| Standard · independent bases | 19 | 2 | 13 | 90.5% | 59.4% | 71.7% | Same corpus run |
| Standard · mutations | 13 | 2 | 10 | 86.7% | 56.5% | 68.4% | Same corpus run |
| Standard · all 125 labeled and coverage files | 32 | 4 | 23 | 88.9% | 58.2% | 70.3% | 93.0 s |
| Standard · matched 16-file subset | 5 | 0 | 3 | 100.0% | 62.5% | 76.9% | 13.6 s |
| AI Security · same 16 files | 1 | 3 | 7 | 25.0% | 12.5% | 16.7% | 66.1 s |
| Deep Hybrid · same 16 files | 5 | 4 | 3 | 55.6% | 62.5% | 58.8% | 92.8 s |

There are 16 files and eight labeled issues in the matched subset. The comparison uses real Ollama 0.40.21 inference with the existing `qwen2.5-coder:1.5b` model. AI-only found the unsafe JWT configuration. The model also misclassified a Django request-field lookup as SSRF, flagged a fixed allowlist for outbound requests and flagged a JWT call that specifies verification parameters. Hybrid kept Standard's five matches and added four unmatched observations across three secure controls. It showed the conventional results after 16.5 seconds while inference continued.

Each model run made 13 successful generation requests. Median response time was 4.5 seconds for AI-only and 5.3 seconds for Hybrid. Each run marked seven files complete and nine partial. Three selected files produced no provider request because no supported anchor was found. One of those was the vulnerable Path-based file reader. Per-file completion therefore does not establish that the model examined every vulnerability family in that file.

### Standard coverage by category

| Category | Independent bases found / labeled | Mutations found / labeled |
|---|---:|---:|
| SQL injection | 3/3 | 2/2 |
| Command injection | 2/2 | 1/1 |
| Credential exposure | 4/4 | 1/1 |
| TLS verification | 3/4 | 3/4 |
| Path traversal | 2/3 | 2/2 |
| XSS | 1/2 | 1/2 |
| JWT | 1/2 | 2/3 |
| Weak cryptography | 1/2 | 1/2 |
| Weak token randomness | 1/1 | — |
| Python code evaluation | 1/1 | — |
| Unsafe deserialization | 0/2 | 0/2 |
| SSRF | 0/2 | 0/1 |
| Unsafe redirect | 0/1 | — |
| Authentication | 0/1 | 0/1 |
| Authorization | 0/2 | 0/2 |

Thirteen variants of detected issues remained detectable. The ten variants of missed issues stayed missed. The mutation cohort contains a different mix of issue types, so the aggregate rates do not measure a regression caused by mutation alone.

### Error and correlation review

- The fixed-choice file lookup produced one semantic false alarm on the base control and another on its alias mutation. The analyzer propagates lookup-index taint into the result even when all values are fixed safe paths.
- Opengrep flagged a nonsecurity cache hash that explicitly used `usedforsecurity=False`. This was the other base false alarm.
- Two of 30 independent secure controls raised a scored finding. One of 23 secure mutation controls raised a scored finding. Three import notices and two observations outside the target categories remained visible in the product and were tracked separately.
- The fourth strict false positive was a localization mismatch, not a second TLS defect. Opengrep placed the observation at the start of the multi-line call and Bandit placed it on the predeclared argument line. The issue was already a true positive. The frozen scoring rule counts the unmatched observation separately.
- The direct SSRF case was missed when the expression immediately accessed an attribute of the response. A separate, unscored probe moved that attribute access after assignment. The same installed analyzer then emitted `CS-HTTP-TAINT`. Both forms reported complete semantic coverage. This is a confirmed limit of the coverage indicator.
- Indirect pickle dispatch, imported YAML loader aliases, Path-based file reads, indirectly supplied JWT options, callback forms of TLS configuration, HTML response construction and business authorization guards exposed blind spots. A pickle import warning did not count as detection of its indirect call.
- Conventional scanners produced 60 normalized observations and displayed 52 rows. All eight attached pairs matched the same labeled issue. Seven of 16 issues with evidence from multiple conventional scanners collapsed into a single row. Some linked operations remained separate. One valid AI JWT observation was correctly linked in Hybrid. The four unrelated AI observations remained visible as separate rows.

## Stability, scale and remediation

Standard processed all 125 eligible files in the scoring workspace. Bandit failed to parse the malformed file, semantic analysis marked it partial and Opengrep reported complete for that file. This was a scanner reporting gap. The host retained other results. Semantic analysis reported partial coverage on 56 of 115 Python files.

The scale workspace discovered 86 files after excluding a dependency directory. It scanned 85 in 66.0 seconds and skipped the file larger than 512 KiB with the stated reason. It found the expected TLS issue 14 directories down and left the safe counterpart quiet. A separate 2,048-file capacity check displayed the 2,000-file discovery cap after 0.21 seconds and was deliberately cancelled before a full scan. Cancellation returned in 1.87 seconds. The AI cancellation check also finished with the provider busy state cleared. No scored host run crashed or reached its timeout. No completed local inference request returned an HTTP or transport error.

All 52 Standard rows in the scored corpus were addressable through finding review. The marker-free copy reproduced all 52 primary and related findings, with the same locations, severity, confidence and accuracy scores, in 99.9 seconds. None offered a built-in edit in the main corpus with or without markers.

The simple TLS factory in the separate size-and-depth project was a special case. Its inline marker prevented the exact-form built-in check from matching. A two-file copy with those markers removed kept the same Python ASTs and restored the built-in B323 offer. Its isolated simulation reduced the target count from one to zero. The diff was previewed and the confirmation declined. The real local-model SQL request produced a reviewable diff, and its simulation did not establish a verified repair. All original and marker-free inputs passed their final hash checks.

## Audit files

The [coverage matrix](../coverage-0.8.2.md) links the published CSVs, scoring policy and structured results.

The local evaluation directory is `.verify/unseen082`. It contains the static corpora, frozen ground truth and policy, normalized run logs, per-program and per-observation CSVs, scoring results and the separate semantic probe. The inspection verified every original fixture's bytes after scanning and checked the evaluation against a pre-run fingerprint of the workspace source. Earlier research records and release assets retain their recorded contents.
