# Code Sentinel 0.8.4 coverage

Use Standard Scan for unfamiliar Python projects. Tool coverage describes the checks that completed for the inputs and supported constructs. A quiet result does not establish that a project is secure. [Acceptance matrix](evidence/0.8.4-closure.md)

| Check | Evidence and scope |
| --- | --- |
| Bandit, Opengrep and Gitleaks | The applicable conventional tools ran in the installed classroom workflow. Coverage and attribution remain distinct. The [32-rule Opengrep inventory](opengrep-0.8.2.md) and [Bandit plugin inventory](bandit-0.8.2.md) remain the published rule references. |
| Semantic source-to-sink analysis | Supported response-attribute expressions, indirect deserialization and `pathlib.Path` operations were checked with frozen positive and negative controls. Unsupported control flow, dynamic dispatch and framework-dependent guards can still prevent inference. |
| Experimental independent AI | Numbered masked Python, bounded local or approved cloud requests, verified source references and explicit partial coverage. Tested local model findings require human review. |
| Deep Hybrid | The two-file installed test retained three conventional rows. Two independently discovered observations attached as related AI evidence. A separate guided pass returned three valid unsafe-operation assessments. This test checked workflow and attribution and used no recall comparison. |
| Dependencies and secrets | Declared dependencies feed local inventory and CycloneDX. Advisory requests require consent and pinned versions. Gitleaks reports eligible working-tree secret patterns without revealing matched values. |
| Repair coverage | A real YAML suggestion passed edited-preview, isolated simulation, approval, saved-file verification and byte-exact undo. A password-hash proposal reached the local provider deadline and left the file untouched. An incomplete comparison remains unverified. |

## Focused semantic evaluation

The same labeled files were compared with both installed engines. Five labels cover the selected semantic families. The independent negative control included parameterized SQL, a fixed file map, a fixed request destination and a process invocation with static arguments. [Measured results and test boundaries](evidence/0.8.4-closure.md)

| Family | Labels | 0.8.3 TP / FP / FN | 0.8.4 TP / FP / FN |
| --- | ---: | --- | --- |
| Request URL with immediate response attribute access | 1 | 0 / 0 / 1 | 1 / 0 / 0 |
| File read through a known path object | 1 | 0 / 0 / 1 | 1 / 0 / 0 |
| Aliased deserialization and unsafe YAML loader | 2 | 0 / 0 / 2 | 2 / 0 / 0 |
| SQL text built from input | 1 | 1 / 0 / 0 | 1 / 0 / 0 |
| Total | 5 | 1 / 0 / 4 | 5 / 0 / 0 |

## Separate research records

- [0.8.4 independent model results](evidence/0.8.4-model-results.csv) cover nine labels from six files. The strongest model detected three, generated nine false positives and missed six. Its median request time was 24.40 seconds.
- The [published 0.8.2 coverage matrix](coverage-0.8.2.md) preserves the original per-category measurements. Its matched subset found the same five issues in Standard and Hybrid. Hybrid added four false positives and took longer. [Unseen-code study](evidence/unseen-code-0.8.2.md)
- The [original Mutation Lab and baseline evaluation](evaluation.md) keeps its prior denominators and cohort definitions.
