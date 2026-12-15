# Academic changes in 0.8.5

This maintenance release keeps the 0.8.4 analysis rules, bounded semantic analysis and research records. It improves the reliability of the workflows used in the demonstration.

| Earlier behavior | Correction and observed outcome |
|---|---|
| An invalid saved file could reach approval before failing a generic syntax check. | The engine reports line information and the view distinguishes errors in the proposed and saved files. The invalid example stayed unchanged. |
| Closing a rejected preview could raise a save prompt. | A read-only preview presents the proposed change. Cancelling preserved bytes and left no dirty preview. |
| Active-file results could mix conventional observations into an independent AI run. | Scope follows the selected scan mode. A nine-cell mode and scope check kept attribution separate. |
| A retry could reuse an already cancelled local service probe. | A new request waits for cleanup. Installed tests also exercised exclusive service ownership in two simultaneous windows. |
| Failed automatic interpreter discovery could show the previous engine as ready. | Changing interpreters clears stale readiness and permits installation or repair. |

The [installed report](evidence/0.8.5-installed.md) records four built-in repairs and one reviewer-edited AI repair with saved-file checks and undo. Another edit remained unverified. Password hashing received fallback guidance when inference was unavailable. The [gate review](evidence/0.8.5-gates.csv) also records native Windows copies, model isolation and external-service boundaries.

The [0.8.4 results](evidence/0.8.4-closure.md) and [unseen-code study](evidence/unseen-code-0.8.2.md) retain their original workloads and denominators. The new workflow checks provide no estimate of improved recall.

[Source map](source-map.md) · [Demonstration](../demo/classroom/README.md) · [Third-party attribution](third-party.md)
