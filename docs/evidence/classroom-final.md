# Classroom VSIX acceptance

14 December 2026 · Windows · VS Code 1.150.0 · local build from the AI remediation correction at `3548299`

## Installation

The local package is `code-sentinel-0.8.1-classroom.vsix`. It uses the 0.8.1 extension ID and engine contract. Use the filename and hash to distinguish it from earlier builds. The installer was tested in a disposable VS Code profile with a separate extension directory and the existing managed engine. The daily profile, model storage and previously published files were left in place.

| Artifact | SHA-256 |
|---|---|
| Classroom VSIX | `b819865da52d59265300e8417d1fe87100b36910bac7347a9a8f0edd686e2bb4` |
| Embedded engine wheel | `25850555873e508642f77c20b453d1f639aa33c0a55b773b4e8ba2b656063abe` |
| Previous local correction | `ea67f782ba9f0385a49536587277d8a86831b498b15a1fd7e68b2dbb7d70ae6e` |
| Published package | `101618b52006343b996057873bad47a888896557b327654c7ff58a55bf89e502` |

All 33 extension entries matched the isolated installation after excluding VS Code's installation metadata from the manifest. The packaged bundles and media matched the build. The wheel matched the published package byte for byte.

## What changed

- The Assistant answers the selected question, uses previous turns for follow-ups and can return defensive examples. Examples render as text in copyable code blocks. References appear only when used. Finding titles describe the security issue while the technical details preserve original observations.
- Fixes retain their approval, freshness and recovery checks. A long explanatory note no longer rejects valid edits. Incomplete replies can yield display-only code. Manual suggestions stay editable. The built-in password example keeps one salt per record, stores the parameters and demonstrates verification.
- Isolated comparisons match remaining observations to unaffected source lines after insertions or deletions. An ambiguous same-rule observation prevents a resolution claim. A new scanner observation blocks automatic application. A partial comparison cannot produce a verified result.
- Active-file and project scans offer to save unsaved inputs. Changed files invalidate earlier evidence. A cancelled save leaves work in place.

## Regression checks

TypeScript checking, production bundling and VSIX packaging succeeded. All 205 extension tests passed. The webview harness passed at 200, 300, 480 and 780 px, including navigation, filtering, sorting, grouping, guarded actions, rendering of HTML-like model text as literal code and manual editing. The standalone built-in password example produced different salts and digests for two records with the same synthetic password and correctly accepted and rejected the respective test inputs. Neither the vulnerable sample nor the classroom applications were executed.

The final full VS Code Extension Host run passed 31 tests, failed zero and skipped the live PyPI opt-in test. This kept public advisory lookup off. Local diagnostics reported managed engine 0.8.1, Bandit 1.9.4, Opengrep 2.1.0, Gitleaks 8.30.1 and pip-audit 2.10.1 ready. Semantic analyzer version 6 ran with partial coverage on the sample. The host suite covers scan cancellation, suppression, report overwrite protection, approval boundaries, rescan, recovery and deactivation. Its simulated provider tests are separate from the real local model results below.

## Original sample

The installed run compared the rule and line sequence against the published package on the [same 13-finding sample](ai-remediation-context.md). All 13 were addressable by the finding controller. Two were High, five Medium and six Low. Semantic analysis was partial. The previous correction's 13 individual model calls remain separate evidence. This pass repeated representative cases after prompt changes.

The full sample workflow below ran on the installed build immediately before the final TLS advice and explanation adjustment. The final VSIX repeated the sample scan, action checks and finding explanation. Sample SHA-256 was `4741d56e3fad9074306de89723918707f9e11d2260d9760a1de65c962c76419e`.

Real Ollama 0.40.21 with `qwen2.5-coder:1.5b` provided the following responses. Model output was checked for sample credentials before use. No cloud prompts were sent.

| Request | Installed result | Disposition |
|---|---|---|
| General question and follow-up | Explained SQLite binding, then supplied `cursor.execute(query, (username, password))` in a Python block | The generated example included a masked password assignment. It illustrates binding only. Real login code needs password verification against a stored digest. |
| Explain B324 | Both local attempts reached the 400-token response limit | Built-in guidance shown. No AI explanation counted for this action. |
| Review selected MD5 function | Recommended scrypt or Argon2, a unique salt and storage of the cost parameters and digest | The review also overemphasized collisions. Fast offline guessing is the important password-storage risk. |
| SQL fix and patch discussion | Generated `SELECT * FROM users WHERE username=? AND password=?` and `conn.execute(query, (username, password)).fetchone()`. The Assistant explained separation of data from SQL. | Exact diff opened. Simulation incomplete. The model's claim that the change added no risks went beyond the evidence. No save. |
| Password-hash fix | Proposed scrypt with an undefined salt and `.hexdigest()` | Preserved as editable manual text with the bytes-method correction. The separate built-in example passed its own checks. |
| Echo command | Suggested `return user_input` to avoid spawning a shell | Exact diff opened. Simulation incomplete. No save. Consider output formatting before adopting this change. |
| TLS client context | Suggested `return ssl.create_default_context()` | Edited spacing through the proposal editor, invalidated approval, reopened the diff and simulated again. Explicitly approved after the incomplete comparison. Saved bytes matched the diff. Verification unavailable because of partial semantic coverage. Undo restored the original bytes and B323 was observed again. |

No repair on this sample was counted as verified. Single-file simulation does not establish runtime behavior. The previous commit's trust, consent, confidentiality, file containment, freshness, review, approval and undo rules still apply. Pure code removal stays manual. An explicit deletion in a larger replacement is supported. Scanner findings on an edited line that cannot be matched unambiguously require review.

On the final build, B324 Explain hit the local generation limit and the request timed out. The extension displayed built-in guidance. Asking for the cause returned a 241-token local response that mentioned dictionary attacks but was repetitive and incorrectly emphasized collisions. The running model cannot guarantee accurate security advice.

The installed controller found all 13 records. A separate Chromium check replayed the observed rules, lines, severities and built-in fix availability against the installed JS and CSS at all four widths. For each record the first action opened guidance with AI off, then sent the selected ID exactly once with local AI enabled. The tested lines were 4, 5, 10, 11, 29, 34, 39, 43, 47, 51, 55, 64 and 72. These were routing checks, not 13 new model calls. None of these sample observations offered a one-click deterministic edit.

## Classroom walkthrough

The driver reopened the same installed VSIX and isolated profile in a new copy of the classroom folder. It used VS Code commands and the registered view handler. The driver selected confirmation choices programmatically. The browser-based webview checks ran separately.

- AI and public lookup were initially off. Eight static inputs yielded nine rows. The driver opened the steps between entry.py and catalog.py, opened related B608 evidence for lookup.py and completed change-impact analysis. Gitleaks reported GL-generic-api-key in demo.env. There was one component in the exported CycloneDX inventory.
- On transport.py B501 and loader.py B506, each isolated simulation went from one target observation to zero. Declining each preview preserved the source. Explicit approval saved exactly the expected single-token change, the saved-file rescan returned `fixed`, and undo restored the original bytes and finding. The TLS timeout remained unchanged. These are two scanner-confirmed built-in repairs, each undone.
- Cancelling the save prompt for an unsaved change preserved both buffer and disk for file and project scans. Save and scan reflected the new line number. Restoring and saving through the project scan recovered the original line. History then showed nine recurring, zero new and zero potentially resolved. JSON and SARIF each contained nine results. Markdown reported partial coverage.
- With startup already authorized in the isolated profile, the first local question started the stopped Ollama server. The connection test succeeded. Model selection switched to `qwen3:1.7b` and back to `qwen2.5-coder:1.5b`. The existing store also contained `qwen3.5:2b-q4_K_M`. No download or removal was performed.
- An earlier model response recommended disabling TLS verification. The final prompt asks for verification to be enabled. A directly contradictory B501 remedy triggers built-in guidance. Regression tests cover the unsafe answer and the valid replacement of false with true. On the fresh final run the local model explained that “the client cannot confirm the server's identity” and recommended `verify=True` while keeping the timeout.
- For lookup.py the model proposed `return db.execute("SELECT title FROM catalog WHERE title = ?", (title,))`. Editing required a fresh review. The Assistant explained parameter binding but incorrectly claimed an allowlist was added. For labels.py it proposed `return label`. That changes printing and the return type. Both proposals passed isolated security checks. Neither was applied or counted as a saved repair.
- The cross-file response suggested parameter binding in catalog.py. It omitted the existing return statement and indentation. The editable text stayed manual. The project summary reported nine findings including five High, matching the exported counts of five High, three Medium and one Low.
- Cancelling a local request cleared the busy state. A five-second timeout displayed the built-in fallback and cleared the busy state. The final byte comparison matched all nine classroom files.

## Boundaries for the demonstration

Use a disposable copy of `demo/classroom`. Scan the project, open the cross-file SQL trace, then preview and simulate the built-in TLS or YAML change. Approve the reviewed change, wait for its rescan and undo it. For local AI, check the connection and enable the source permissions you intend to use. Use lookup.py to show binding and review the exact diff. Scanner findings and the saved-file result are authoritative for this demonstration. The model's prose can include unsupported claims.

The [prior evidence](ai-remediation-context.md#remaining-limits-and-what-each-protects) describes the provider, source, edit size, file ownership and undo controls. This build accepts longer notes within the overall response budget and explicit deletions as part of a replacement. It keeps the following boundaries.

- AI defaults to off. Provider trust, source permissions, masked values and per-request cloud consent protect source and credentials. A short context and output budget limit work on local hardware. A timeout, malformed response or blocked edit cannot authorize a write. Recoverable suggestions are shown for editing or copying.
- Only a current, bounded edit to one regular workspace Python file can be verified and reversed by this workflow. Linked projects and dependency updates require manual review. Unchanged code, pure deletions, suppression comments, unsafe placeholder use and the known invalid scrypt bytes method cannot establish a useful repair.
- Approval is tied to the exact reviewed diff. Editing invalidates it. Python syntax, source identity and saved bytes are checked. A remaining or moved target or new warning blocks application after simulation. B603 still requires checking executable choice and arguments even with the shell disabled. Skipped or incomplete comparisons require separate informed approval and cannot establish resolution. Undo requires the unchanged saved result and the current in-memory recovery record.
- The sample's semantic coverage was partial because of unresolved branching, control flow and expressions. The classroom report also disclosed partial coverage. A successful target rescan does not establish whole-project security or runtime equivalence.
