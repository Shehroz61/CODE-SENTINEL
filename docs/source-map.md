# Classroom source map

The [submission tag](https://github.com/Shehroz61/CODE-SENTINEL/tree/v0.8.2) records the accepted 0.8.2 working tree. The classroom development base was 02615696a5d6a29f6d50a8dd9e1d7aff7c887e6e. The publication commit descends from the existing private main history. The companion wheel, extension and rule set match the tested implementation. The implementation fingerprint manifest records the published source hashes.

## Follow one operation

Line numbers refer to the tagged source. Start with the project scan, follow the Python trace, inspect its priority and then follow a reviewed edit through comparison and recovery.

| Operation | Implementation | Checks |
|---|---|---|
| Open VS Code and register commands | [activate · L23](../extension/src/extension.ts#L23) · [workspaceView.ts](../extension/src/workspaceView.ts) · [webviewMessages.ts](../extension/src/webviewMessages.ts) · [appendAiAnswer · L1020](../extension/src/webview/main.ts#L1020) | [webviewMessages.test.mjs](../extension/test/webviewMessages.test.mjs) · [webview.mjs](../extension/test-host/webview.mjs) |
| Discover the engine and negotiate capabilities | [interpreter.ts](../extension/src/interpreter.ts) · [engineInstall.ts](../extension/src/engineInstall.ts) · [engineClient.ts](../extension/src/engineClient.ts) · [server.py](../engine/src/sentinel_engine/server.py) · [framing.py](../engine/src/sentinel_engine/framing.py) | [interpreter.test.mjs](../extension/test/interpreter.test.mjs) · [test_p2_server.py](../engine/tests/test_p2_server.py) |
| Scan saved inputs and handle cancellation | [scanActiveFile · L662](../extension/src/workspaceController.ts#L662) · [scanProject · L839](../extension/src/workspaceController.ts#L839) · [discoverScanFiles · L2854](../extension/src/workspaceController.ts#L2854) · [runProjectScan · L248](../extension/src/projectScan.ts#L248) | [projectScan.test.mjs](../extension/test/projectScan.test.mjs) · [test_cancel_latch.py](../engine/tests/test_cancel_latch.py) |
| Combine independent scanner results | [scan · L96](../engine/src/sentinel_engine/adapters/suite.py#L96) · [bandit.py](../engine/src/sentinel_engine/adapters/bandit.py) · [native_tools.py](../engine/src/sentinel_engine/native_tools.py) | [test_scanner_suite.py](../engine/tests/test_scanner_suite.py) · [test_scan_file.py](../engine/tests/test_scan_file.py) |
| Follow input through Python calls | [expression · L239](../engine/src/sentinel_engine/semantic.py#L239) · [call · L297](../engine/src/sentinel_engine/semantic.py#L297) · [invoke · L394](../engine/src/sentinel_engine/semantic.py#L394) | [test_semantic.py](../engine/tests/test_semantic.py) |
| Identify affected imports and callers | [inspect_change · L90](../engine/src/sentinel_engine/impact.py#L90) · [impactModel.ts](../extension/src/impactModel.ts) | [test_impact.py](../engine/tests/test_impact.py) · [impactModel.test.mjs](../extension/test/impactModel.test.mjs) |
| Correlate, label and rank observations | [correlateFindings · L159](../extension/src/findingModel.ts#L159) · [findingTitle · L57](../extension/src/findingModel.ts#L57) · [priorityScore · L145](../extension/src/findingModel.ts#L145) | [findingModel.test.mjs](../extension/test/findingModel.test.mjs) |
| Inspect history, suppressions and inventory | [access_history · L125](../engine/src/sentinel_engine/history.py#L125) · [dependencies.py](../engine/src/sentinel_engine/dependencies.py) · [dependencyInventory.ts](../extension/src/dependencyInventory.ts) | [test_history.py](../engine/tests/test_history.py) · [dependencyInventory.test.mjs](../extension/test/dependencyInventory.test.mjs) |
| Check provider trust and review answers | [aiController.ts](../extension/src/aiController.ts) · [aiProvider.ts](../extension/src/aiProvider.ts) · [ollamaLifecycle.ts](../extension/src/ollamaLifecycle.ts) · [makePrompt · L224](../extension/src/aiEvidence.ts#L224) · [validateAnswer · L295](../extension/src/aiEvidence.ts#L295) | [ai.test.mjs](../extension/test/ai.test.mjs) · [assistant.test.mjs](../extension/test/assistant.test.mjs) · [ollama.test.mjs](../extension/test/ollama.test.mjs) |
| Run independent model discovery and Hybrid review | [runAiSecurityScan · L1028](../extension/src/workspaceController.ts#L1028) · [scanAiFile · L91](../extension/src/aiScan.ts#L91) · [parseAiScan · L54](../extension/src/aiScan.ts#L54) · [aiController.ts](../extension/src/aiController.ts) | [aiScan.test.mjs](../extension/test/aiScan.test.mjs) · [webviewMessages.test.mjs](../extension/test/webviewMessages.test.mjs) |
| Prepare contextual AI suggestions | [generateAiFix · L1746](../extension/src/workspaceController.ts#L1746) · [buildAiFixContext · L158](../extension/src/aiFix.ts#L158) · [checkAiCandidate · L295](../extension/src/aiFix.ts#L295) · [aiFixManualReason · L261](../extension/src/remediation.ts#L261) | [aiFix.test.mjs](../extension/test/aiFix.test.mjs) · [remediation.test.mjs](../extension/test/remediation.test.mjs) |
| Review built-in changes | [planFix · L404](../extension/src/fixModel.ts#L404) · [previewFix · L2129](../extension/src/workspaceController.ts#L2129) · [simulateFix · L2321](../extension/src/workspaceController.ts#L2321) | [fixModel.test.mjs](../extension/test/fixModel.test.mjs) |
| Compare isolated scans and repeated warnings | [compareFixInIsolation · L150](../extension/src/fixSimulation.ts#L150) · [assessAiFix · L56](../extension/src/fixSimulation.ts#L56) · [simulateAiFix · L2023](../extension/src/workspaceController.ts#L2023) | [aiFix.test.mjs](../extension/test/aiFix.test.mjs) · [fix.integration.test.mjs](../extension/test/fix.integration.test.mjs) |
| Apply reviewed bytes and recover | [applyAiFix · L2058](../extension/src/workspaceController.ts#L2058) · [applySnapshot · L1056](../extension/src/recovery.ts#L1056) · [guardedPersistence.ts](../extension/src/guardedPersistence.ts) · [undoSnapshot · L1120](../extension/src/recovery.ts#L1120) · [undoLastFix · L2433](../extension/src/workspaceController.ts#L2433) | [guardedPersistence.test.mjs](../extension/test/guardedPersistence.test.mjs) · [recovery.test.mjs](../extension/test/recovery.test.mjs) · [runner.js](../extension/test-host/runner.js) |
| Export project evidence and receipts | [report.ts](../extension/src/report.ts) · [receipt.ts](../extension/src/receipt.ts) | [report.test.mjs](../extension/test/report.test.mjs) |
| Reproduce the research protocol | [generate.py](../benchmark/mutation/generate.py) · [evaluate.py](../benchmark/mutation/evaluate.py) · [metrics.py](../benchmark/mutation/metrics.py) | [test_mutation_lab.py](../benchmark/mutation/tests/test_mutation_lab.py) |

## Repository guide

- [Extension manifest](../extension/package.json) lists commands and settings. [Webview HTML](../extension/src/webview/html.ts) and [styles](../extension/media/workspace.css) define the view.
- [Python package](../engine/pyproject.toml) pins dependencies. [Engine installation](../scripts/install-engine.ps1) and [scanner setup](../scripts/scanner-setup.py) prepare the managed tools.
- [Demo instructions](../demo/classroom/README.md) use the [temporary copy script](../demo/new-classroom.ps1). The files are static inputs.
- [Mutation Lab](../benchmark/mutation/README.md) explains ground truth. [Evaluation](evaluation.md) explains denominators and includes reproduction commands.
- Compare [original 0.8.1 evidence and screenshots](evidence/final-0.8.1.md), [contextual remediation](evidence/ai-remediation-context.md) and [classroom verification](evidence/classroom-final.md), [0.8.2 build](evidence/capability-0.8.2.md) and [unseen-code evaluation](evidence/unseen-code-0.8.2.md). The [academic summary](academic-changes-0.8.2.md) connects the changes to the handovers.


## 0.8.4 release closure

| Source | Role |
| --- | --- |
| `engine/src/sentinel_engine/semantic.py` | Bounded expression evaluation, receiver and callable alias resolution, coverage and source-to-sink traces |
| `extension/src/aiScan.ts` | Independent inference and separate guided review requests with validated line references |
| `extension/src/aiEvidence.ts` | Masked code context for scan and assistant requests |
| `extension/src/aiController.ts` | Model selection, consent and provider lifecycle integration |
| `extension/src/ollamaLifecycle.ts` | Signed host startup, listener ownership, model readiness and cleanup |
| `extension/src/aiFix.ts` | Repair context, normalized bounded edits and application eligibility |
| `extension/src/workspaceController.ts` | Standard, AI and Hybrid workflows and recovery |
| `extension/src/report.ts` | Local scanner coverage and distinct AI review export |

[0.8.4 acceptance](evidence/0.8.4-closure.md)
