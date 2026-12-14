# Vulnerability coverage matrix

The [unseen-code evaluation](evidence/unseen-code-0.8.2.md) defines the frozen line-and-category scoring method. An entry gives true positives, false positives and false negatives in that order. A dash indicates that the category had neither a labeled issue nor a scored observation for the workload. The matched subset uses the same 16 files across all three modes. Base and mutation programs use separate denominators.

| Category | Standard bases | Standard mutations | Standard matched | AI matched | Hybrid matched |
|---|---|---|---|---|---|
| Authentication | 0 / 0 / 1 | 0 / 0 / 1 | — | — | — |
| Authorization | 0 / 0 / 2 | 0 / 0 / 2 | — | — | — |
| Code evaluation | 1 / 0 / 0 | — | — | — | — |
| Command injection | 2 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 0 / 0 / 1 | 1 / 0 / 0 |
| Credential exposure | 4 / 0 / 0 | 1 / 0 / 0 | — | — | — |
| Weak cryptography | 1 / 1 / 1 | 1 / 0 / 1 | — | — | — |
| Unsafe deserialization | 0 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 1 | 0 / 0 / 1 | 0 / 0 / 1 |
| JWT validation | 1 / 0 / 1 | 2 / 0 / 1 | 1 / 0 / 0 | 1 / 1 / 0 | 1 / 1 / 0 |
| Path traversal | 2 / 1 / 1 | 2 / 1 / 0 | 0 / 0 / 1 | 0 / 0 / 1 | 0 / 0 / 1 |
| Weak token randomness | 1 / 0 / 0 | — | — | — | — |
| Unsafe redirect | 0 / 0 / 1 | — | — | — | — |
| SQL injection | 3 / 0 / 0 | 2 / 0 / 0 | 1 / 0 / 0 | 0 / 0 / 1 | 1 / 0 / 0 |
| SSRF | 0 / 0 / 2 | 0 / 0 / 1 | 0 / 0 / 1 | 0 / 2 / 1 | 0 / 3 / 1 |
| TLS verification | 3 / 0 / 1 | 3 / 1 / 1 | 1 / 0 / 0 | 0 / 0 / 1 | 1 / 0 / 0 |
| XSS | 1 / 0 / 1 | 1 / 0 / 1 | 1 / 0 / 0 | 0 / 0 / 1 | 1 / 0 / 0 |

## Per-file records and scope

- [Program results](evidence/unseen-0.8.2/program-results.csv) includes positive cases, secure controls, coverage cases and marker-free repetitions.
- [Finding-level CSV](evidence/unseen-0.8.2/case-results.csv) includes matched observations, scored false alarms, missed issues and rows outside the scoring scope. Related rows may match the same underlying issue.
- [Structured scores](evidence/unseen-0.8.2/scores.json), [frozen issue and location manifest](evidence/unseen-0.8.2/ground-truth.json) and [scoring policy](evidence/unseen-0.8.2/policy.json) record the denominators, runs and coverage.
- [Semantic probe](evidence/unseen-0.8.2/diagnosis.json) records the response-attribute blind spot separately from the scored measures.
- [Opengrep rule inventory](opengrep-0.8.2.md) and [Bandit plugin inventory](bandit-0.8.2.md) cover the installed rules. A supported rule family can still miss unfamiliar expressions. See the [capability guide](capability-0.8.2.md) for Gitleaks scope and semantic support.
