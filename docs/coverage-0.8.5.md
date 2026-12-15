# Code Sentinel 0.8.5 coverage

Start with **Standard Scan**. Keep each tool’s completion status visible. A quiet result can reflect a missed flow or incomplete analysis.

| Area | Installed observation | Boundary |
|---|---|---|
| Conventional scanning | The eight-file classroom run returned ten records. Bandit, Opengrep and Gitleaks each completed eight files. | Related scanner filters overlap. The rule inventories remain unchanged. |
| Semantic analysis | Seven files complete and one partial. | Dynamic dispatch, guards and unsupported expressions can hide flows. |
| Independent AI | One deserialization observation in each scope on the same YAML input. | Experimental. Small samples and partial responses limit interpretation. |
| Deep Hybrid | Reviewed two conventional observations per scope on this input. | No additional detection here. On the earlier matched holdout Hybrid added four false positives and no labeled detections. |
| Remediation | Four built-in repairs and one reviewer-edited local suggestion cleared their targets on disk. Undo restored the inputs. | Verification covers the reviewed bytes and scanner checks. Runtime compatibility requires separate review. |
| Model management | Real local selection, start, stop, isolated removal and restoration succeeded. | Live model downloads remain unverified. The streaming pull contract used a local test endpoint. |
| Dependencies and external services | Local manifest inventory and CycloneDX export succeeded. | Live advisory lookups and cloud inference remain unverified. |

## Rule and research references

- [Vulnerability coverage matrix](coverage-0.8.2.md), [Bandit checks](bandit-0.8.2.md), [32 Opengrep rules](opengrep-0.8.2.md) and [attribution](third-party.md)
- [0.8.4 semantic coverage](coverage-0.8.4.md) and [historical unseen-code results](evidence/unseen-code-0.8.2.md)
- [Installed measurements](evidence/0.8.5-installed.md) and [action matrix](evidence/0.8.5-installed-actions.csv)
