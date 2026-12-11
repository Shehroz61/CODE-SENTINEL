# CODE SENTINEL demonstration

Open a disposable copy of this folder in VS Code. The Python files are static
fixtures for the scanner. Leave them unexecuted. The value in `demo.env` is
fabricated and belongs to no account.

1. Open the CODE SENTINEL shield. Choose **Overview → Scan project**.
   Expand **Scanner coverage** to see what ran. For setup problems, open
   **Settings → Engine and scanner diagnostics**.
2. In **Findings**, search for `catalog_queries.py`. Expand **Sort, group
   and filter** to group by file.
3. Open **Untrusted input reaches a SQL query**. Expand **Evidence graph**
   and select the source step in `catalog_input.py` or the sink step in
   `catalog_queries.py`. The nearby function with bound parameters is the
   safe comparison. Scan the active sink file and confirm the project still
   shows the cross-file observation.
4. With Gitleaks configured, inspect the fabricated-secret finding. The
   finding shows location and rule metadata. The matching value stays out
   of diagnostics, reports and assistance.
5. Select **Preview fix** for B501 on `tls_wrapper.py` or B506 on
   `yaml_loader.py`. Reject the preview once, then apply it and observe the
   verification scan. Use **History → Undo last applied fix**. The Command
   Palette can also export the remediation receipt.
6. Use **History → Export report** and choose Markdown, JSON or SARIF.
   Keep AI disabled for an offline walkthrough, or select an installed
   model in **Settings** to demonstrate optional assistance.
   Open **Discuss with Assistant** from a finding for a follow-up grounded
   in the trace. The neighboring bound-parameter function can also be
   selected explicitly in the editor to demonstrate redacted syntax review.
7. Suppress a remaining observation with a reason such as
   `Reviewed synthetic demonstration fixture`. Turn on **Include suppressed
   findings** to review it, verify that the report still includes it,
   then restore it from **History → Manage suppressions**.

See [Windows setup](../../docs/user-guide.md#install-on-windows).

## Expected observations

| Location | Observation |
|---|---|
| `catalog_queries.py:7` | `CS-SQL-TAINT`, with the source step in `catalog_input.py`. The parameterized function gives the safe semantic comparison. |
| `tls_wrapper.py:5` | `B501` and an optional Opengrep TLS rule. The guarded single-token fix is eligible. |
| `yaml_loader.py:5` | `B506` and an optional Opengrep YAML rule. The nearby safe loader gives the comparison. |
| `demo.env:2` | Optional `GL-generic-api-key`, with the fabricated value excluded from normalized output. |

Use the exact rule and location to talk through provenance. Tool coverage
and configured options can affect overall counts.
