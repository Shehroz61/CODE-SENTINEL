# CODE SENTINEL 0.8.2 capability guide

Use the academic release with desktop VS Code 1.146 or later and the 0.8.2 companion engine on Windows x64 with 64-bit CPython 3.14. Keep the verified 0.8.1 classroom VSIX available for the demonstration.

## Installation

Use the released VSIX and SHA-256 manifest. The [installation guide](../INSTALL.md) gives the isolated profile command, Windows requirements and offline setup steps.

## Scan modes

| Mode | What it runs |
|---|---|
| Standard Scan | Bandit, the local Opengrep rules, Gitleaks and semantic analysis as applicable. Advisory queries use pip-audit when explicitly enabled. |
| AI Security Scan | Independent masked Python review using the configured provider. Enable **Include masked Python context** and select a model in AI settings. |
| Deep Hybrid Scan | Runs Standard Scan and shows its results. It then adds independent AI observations to the same Findings view. |

Use **Scan project**, **Scan active file** or **Scan selected files**. Finding details show the detection source. Use **Detection source** under **Sort, group and filter**, or search by rule ID, title or CWE. The same review tools apply to findings selected in this view.

Standard Scan scopes discovery to the open working tree, including supported text, dotfiles and extensionless inputs. It inspects the contained root `.git/config` without traversing Git history or objects. It skips binary, oversized and linked files. Dependency, build, cache and model directories are outside the discovery scope. It processes up to 2,000 targets and stops enumeration after 20,000 entries. Coverage reports gaps, unavailable tools and failures.

AI scans Python in numbered masked chunks with bounded import context. Literals and comments are masked, as are most custom identifiers. The provider receives a maximum of 24 files per scan, up to 96 KiB of UTF-8 Python per eligible file and six chunks per file within a ten-minute request budget. It proposes a category, a severity estimate and an anchor on a supplied line. Only valid locations and anchors in current source are shown. Cloud providers require consent for each chunk. Cancel from Overview. A model can miss findings or misread context. AI findings use low confidence and never establish scanner verification.

## Coverage and remediation

- Bandit runs its [applicable default plugins](bandit-0.8.2.md) without severity or confidence thresholds. Scanner severity and confidence remain visible. A syntax error can limit one scanner without invalidating independent results.
- Opengrep runs a curated local rule set. Some checks flag a risky operation without confirming how it can be reached. See the [complete rule inventory](opengrep-0.8.2.md) and [upstream attribution](../extension/NOTICE.md).
- Gitleaks runs its built-in rules on eligible files. Local checks cover literal application credentials, unquoted dotenv values and passwords embedded in connection URLs. Finding output omits matching values. Verify and rotate real credentials independently.
- Semantic analysis follows supported flows to SQL and command execution, file opens, Python evaluation, executable deserialization, request URLs, redirects and explicit HTML trust APIs. It does not assume unknown function parameters are external inputs. Supported sources include console input, command-line arguments, Flask request access and supported fields on annotated Django requests. Dynamic framework bindings, arbitrary objects and runtime behavior can remain unresolved.
- Dependency inventory includes exact requirements, supported PEP 621 declarations and versioned `pylock*.toml` entries. Conditional entries and entries with custom sources stay outside advisory lookup. Available patched versions come from the advisory. Installation state, dependency resolution and arbitrary lockfile formats remain outside this workflow.
- Verification follows existing preview, syntax, approval, rescan and undo controls. An AI-only observation cannot establish a scanner-confirmed repair. A scanner-cleared result does not establish functional correctness. Cross-file edits and dependency changes remain manual.

See the [coverage matrix](coverage-0.8.2.md), [unseen-code evaluation](evidence/unseen-code-0.8.2.md) and [verification record](evidence/capability-0.8.2.md) for scope, workload measurements and outcomes.
