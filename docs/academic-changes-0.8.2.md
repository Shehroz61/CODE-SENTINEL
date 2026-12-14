# Academic updates for CODE SENTINEL 0.8.2

University of Sargodha · Department of Computer Science

BSCS, Fifth Semester · Regular 2024–2028

Submitted to Sir Farooq Javed · 15 December 2026

The [0.8.2 release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.2) adds working-tree scanner coverage, independent local-model review and Hybrid presentation to the earlier classroom workflow. The [0.8.1 classroom release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1-classroom) remains available. Use the existing individual technical handovers for the assignment of responsibilities.

| Assigned area | What to show in 0.8.2 |
|---|---|
| Shehroz Hameed · R050 | Explain the scan-mode selector, source filters, correlation and priority. Show how scanner severity and related observations remain distinguishable. |
| Abdullah Nazer · R027 | Show the 32 Python Opengrep rules, wider Gitleaks discovery, coverage outcomes and supported Python dependency inventory. Leave PyPI lookup off for the offline example. |
| Anus Javed · S102 | Compare optional AI review with Standard. Show review, simulation, explicit approval, saved-file verification and byte-exact undo on a supported built-in repair. |
| Burhan Faisal · S044 | Trace the cross-module SQL case and explain bounded semantic evidence. Use the unseen-code report to discuss missed sinks, secure controls and the distinction between base programs and mutations. |

## Results for the report and presentation

- The original release test totals, performance records and [Mutation Lab denominators](evaluation.md#mutation-lab) belong to their recorded versions.
- The [0.8.2 verification record](evidence/capability-0.8.2.md) records matching package hashes, installed checks, individual test suites and the repository-wide host harness timeout.
- In the [unseen-code evaluation](evidence/unseen-code-0.8.2.md), Standard detected 19 of 32 base issues and 13 of 23 mutation issues. On the common 16-file subset, Standard found five of eight with no scored false positives in 13.6 seconds. AI Security found one with three false positives in 66.1 seconds. Hybrid found the same five as Standard and added four false positives in 92.8 seconds.
- Use Standard first. Show the AI source on any AI observation and review it against the code. The semantic coverage label can say complete in a missed flow, and the AI requests covered part of the selected source.
- The controlled classroom TLS and YAML edits cleared their targets after approved saves and were restored exactly. The model's SQL proposal in the unseen test reached preview and simulation without verified repair. Source-level results and program behavior are distinct.

[Release source map](source-map.md) · [Coverage matrix](coverage-0.8.2.md) · [Demonstration steps](../demo/classroom/README.md)
