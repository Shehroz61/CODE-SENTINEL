# What changed after the original 0.8.1 release

The [classroom submission](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1-classroom) uses the same engine wheel and version as [the 13 December release](https://github.com/Shehroz61/CODE-SENTINEL/releases/tag/v0.8.1). Its extension and installed acceptance evidence changed. Use this note alongside the existing academic documents.

## Main report and slides

- Keep the original 509 passes, zero failures and two skips with the original performance measurements. The controlled external scanner median moved from 11.34 to 6.30 seconds. Processing 30 fixes moved from 12.12 to 0.74 milliseconds. Removing 203 handwritten declaration lines yielded a net increase of 65 production lines across that release. These figures belong to the earlier release.
- Report the [14 December classroom run](evidence/classroom-final.md) separately. There were 205 extension passes and 31 Extension Host passes with one opt-in skip. Four webview widths passed. No runtime dependencies were added. Preserve the original [Mutation Lab denominators](evaluation.md#mutation-lab).
- The supplied sample produced 13 findings with partial semantic coverage. The [earlier correction](evidence/ai-remediation-context.md) sent 13 contextual requests. The classroom build checked all 13 action paths and repeated representative model interactions. Neither measure counts repairs.
- The five [installed screenshots](evidence/final-0.8.1.md) document the original release. Use the live classroom build for current labels. Show the transition from preview to simulation, approval, rescan and undo on B501 or B506.

## Individual handovers

| Assigned area | What to explain during the demonstration |
|---|---|
| Shehroz Hameed · R050 | Show the clearer vulnerability title alongside the underlying observations, priority breakdown and stale state. Explain **Save and scan** for modified files. |
| Abdullah Nazer · R027 | The same engine and scanner contracts remain in use. Distinguish missing tools, partial coverage, unchecked pins and observed results. Compare history after restoring the demo. |
| Anus Javed · S102 | Explain the separate source permissions, masked values, editable manual output, password storage and guarded application. Show **Edit fix**, **Preview changes**, **Simulate fix** and **Apply changes**. The real MD5 draft required correction. The built-in password example was checked separately. |
| Burhan Faisal · S044 | Trace the cross-module SQL flow and potential change impact. Explain why a relocated warning cannot establish resolution and why partial coverage matters to recall. Semantic algorithms and original research measurements are unchanged. |

## Claims supported by the walkthrough

Built-in TLS and YAML fixes were applied, cleared their targets on rescan and were undone. All nine classroom files matched the original bytes. The AI proposals on `lookup.py` and `labels.py` passed isolated checks only. Returning a label changes program behavior. The cross-file suggestion needed manual correction. The separate sample's AI TLS edit was approved and undone with incomplete scanner comparison. No verified sample AI repair was recorded.

[Current source map](source-map.md) · [Walkthrough](../demo/classroom/README.md) · [User guide](user-guide.md)
