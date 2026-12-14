# CODE SENTINEL 0.8.2 capability verification

14 December 2026 · Local Windows x64 candidate from accepted development revision `02615696a5d6a29f6d50a8dd9e1d7aff7c887e6e`

Use [the candidate guide](../capability-0.8.2.md) and [rule inventory](../opengrep-0.8.2.md). This record covers the local candidate. The earlier [0.8.1 results](final-0.8.1.md), [classroom verification](classroom-final.md) and their test totals refer to other builds.

## Workload

The supplied `security_test_project_generator.py` has SHA-256 `a87cf19e224343e30c8a38586df12c2f7849ec1017b0288b47867e7fc37a327d`. It wrote eight files. The three Python files parsed before scanning. Only the generator ran. No generated Python module, command, dependency or service was executed. The scan reports contain rule IDs and locations without values.

The baseline and candidate used CPython 3.14.10, Bandit 1.9.4, Opengrep 2.1.0, Gitleaks 8.30.1 and pip-audit 2.10.1. PyPI lookup stayed off. The baseline used its existing four eligible targets. The candidate inspected all eight. The candidate's semantic analyzer is version 7. The extensions were installed in disposable VS Code 1.150.0 profiles.

## Detection matrix

Bandit confidence and severity come from its report. Gitleaks findings are High severity and Medium confidence because the reported credential can be synthetic or already revoked. Opengrep uses the bundled rule's security severity and Medium confidence. The table lists independent observations before editor correlation so each capability can be checked. B denotes Bandit, OG denotes Opengrep and GL denotes Gitleaks.

| File and seeded indicator | 0.8.1 | 0.8.2 | Review or remediation |
|---|---|---|---|
| App L13 — Literal API key | GL Stripe | GL Stripe and literal assignment | Remove the literal and rotate the key. |
| App L16 — AWS access-key-like value | Missed | Missed | The synthetic value does not meet the AWS rule's required format. Use a supported synthetic shape separately to exercise that rule. |
| App L19 — Database password | B105 Low | B105 Low and GL literal | Move authentication data to a secret store and rotate. |
| App L22 — Signing secret | B105 Low | B105 Low and GL literal | Rotate it and use a strong managed signing key. |
| App L28–29 — Formatted SQL | B608 Medium at construction | B608 Medium at construction and OG SQL High at the call | Keep SQL text static and pass bound parameters. |
| App L36–37 — Concatenated SQL | B608 Medium at construction | B608 Medium at construction and OG SQL High at the call | Bind values through the driver. |
| App L42 — MD5 password hash | B324 High | B324 High and OG MD5 Medium | Use a salted password KDF with stored parameters and verification. |
| App L46 — SHA-1 password hash | B324 High | B324 High and OG SHA-1 Medium | Same password storage workflow as MD5. |
| App L50 — Dynamic evaluation | B307 Medium | B307 Medium and OG eval High | Parse data or use a fixed operation set appropriate to the input. |
| App L54 — Shell command built from input | B602 High | B602 High and OG shell High | Use a trusted executable and validate allowed arguments without a shell. |
| App L58 — Pickle deserialization | B301 Medium | B301 Medium and OG pickle High | Use an appropriate data-only format and validate the schema. |
| App L63–64 — Disabled hostname and certificate checks | Missed | Two OG TLS High observations | Preserve default verification and use the expected CA trust roots. |
| App L73 — Flask debug mode | B201 High | B201 High and OG debug Medium | Preview the built-in edit when its form is supported. |
| App L77 — Token generated with random | B311 Low, High confidence | B311 Low, High confidence | Use a cryptographically secure generator for an actual token. |
| App L82 — Concatenated document path | Missed | OG path Medium | Resolve under a trusted directory and check containment and links. This is a risky pattern without a verified external caller. |
| App L86 — Admin password | B105 Low | B105 Low and GL literal | Revoke or rotate, then remove the literal. |
| Database L2–3 — Hardcoded password declaration | B105 Low on one declaration | GL literal at L2 and B105 Low at L3 | Review both the declaration and use before migrating storage. |
| Database L10–11 — Dynamic SQL | B608 Medium | B608 Medium and OG SQL High | Use parameter binding. |
| Config L2 — Signing secret | B105 Low | B105 Low and GL literal | Rotate and use a suitable secret store. |
| Config L3 — Hardcoded password | B105 Low | B105 Low and GL literal | Remove the source value and rotate it independently. |
| Config L4 — Standalone DEBUG setting | Missed | Missed | The analyzer cannot establish which framework consumes the flag. Verify its use in deployment settings. |
| .env — API secret, password and payment token | Scanned with no match | Three GL dotenv observations | Remove these values from shared files and rotate real credentials. |
| .git-credentials — Credentials in URL | Outside discovery | GL URL password | Clear plaintext storage and use a credential manager. |
| .git/config — Credentials in remote URL | Outside discovery | GL URL password | Replace the remote URL with a credential-free URL. |
| id_rsa — Private-key material | Outside discovery | GL private key | Remove the private key from the workspace and revoke any exposed identity. |
| .gitignore — Control file | Outside discovery | Scanned with no match | Ignore rules do not prevent secret checks inside the selected trusted workspace. |

The generator's seed count refers to its own grouping. This matrix lists related settings and declarations in the same file separately where they need independent review. Import warnings such as B403 or B404 indicate use of a risky library. They do not establish that all callers are unsafe. Findings at query construction and execution stay separate when the available evidence does not identify an unambiguous shared operation.

## Unrelated checks

Positive and negative scanner and semantic cases exercise an unrelated verifying TLS client, an unquoted dotenv assignment using CRLF, Django request-based path flow, explicit HTML trust, URL requests, redirects, evaluation and deserialization. A cross-module file path test compares console input with a fixed filename and checks that a function with no known caller does not acquire an invented source. A blank secret assignment stays clean. The pylock test verifies that conditional and local entries remain outside network queries.

## Installed acceptance

| Mode | Observed result on the supplied project |
|---|---|
| Standard | Eight inputs scanned and 40 finding rows displayed. The engine returned 44 conventional observations before correlation. Semantic coverage was partial on the app's unsupported paths. |
| AI active file | Three source-validated observations on the app. SQL execution at line 37, shell invocation at line 54 and path construction at line 82. Coverage was partial. |
| AI selected files | Reviewed config.py and database.py. Kept a low-confidence observation at the standalone DEBUG assignment in config.py. The framework binding and runtime consequence remain unknown. |
| Deep Hybrid | Conventional results appeared while AI review was still running. The run accepted four AI observations. It attached three to existing MD5, shell and file-path findings and retained DEBUG as a separate AI observation. The combined view had 41 rows. One of three eligible Python files had complete AI coverage. |
| Deep Hybrid with AI off | Conventional findings remained available and the AI stage reported unavailable. |
| Cancellation | A project AI request stopped after cancellation and reported the interrupted coverage. |

These were real Ollama 0.40.21 requests with the already installed `qwen2.5-coder:1.5b`. No cloud request went out. An earlier prompt yielded no validated observations. A later run exposed an inaccurate categorization of a file open. The final build checks both actual line anchors and their compatibility with the proposed category. Application and verification use the scanner and recovery paths. None of these model observations was counted as a verified repair.

The final VSIX installed the engine in a disposable profile from the existing offline wheelhouse. A fresh VS Code process found the managed engine and the native tools again. The classroom run confirmed the two built-in TLS and YAML changes after preview, approval and saved-file rescans. All nine files matched their initial bytes after undo. It also checked trace navigation, change impact and JSON export. All eight supplied generator inputs still matched their original bytes after scan acceptance.

In a separate real-model fix request, the model combined scrypt with `.hexdigest()`. The extension retained editable proposed code and explained that scrypt returns bytes and needs `.hex()`, as well as correct salt handling. The proposal did not reach an applied or verified state.

## Performance and tests

- All 18 raw Bandit observations matched the 0.8.2 engine by rule, line, severity and confidence. The plugin inventory lists 75 installed checks. The Opengrep binary loaded all 32 local rules on the supplied Python file.
- After the test runs finished, three alternating trials on identical four-file inputs gave a median of **3.021 s for 0.8.1** (2.536, 3.072, 3.021) and **3.054 s for 0.8.2** (2.508, 3.054, 4.057). The 0.8.2 median for all eight inputs was **5.403 s** (5.403, 5.399, 5.552). These are elapsed engine times after initialization. The small four-file difference is within run-to-run variation. Under concurrent test load, the eight-file median was 19.596 s. Standard Scan made no AI requests. External scanners still use per-file invocations.
- The full extension suite passed 209 tests. The engine, native scanner and Mutation Lab suites passed 289 tests with one live PyPI test skipped. The four webview widths passed. The historical research totals are separate.
- The full Extension Host suite passed 31 tests with one live PyPI skip in an isolated workspace containing its prescribed corpus, scanner and cross-module fixtures. The earlier full-repository run hit the harness's 420-second limit. The successful rerun kept the same test assertions and checked deactivation, process cleanup, guarded application and exact undo.
- Package checks compared 36 VSIX entries and all 26 wheel entries with the build and RECORD hashes. All first-party engine files and the rule license were verified. No runtime dependencies were added.

## Artifact checksums

| Artifact | SHA-256 |
|---|---|
| `code-sentinel-0.8.2-capability.vsix` | `3d19324164b888c7ddca1f367bb71a8c9f0ecba0cf974d4499c73c60bf44fbc3` |
| `sentinel_engine-0.8.2-py3-none-any.whl` | `b254b4ae717bec006af466adfce0607066dd97f358eb927a62541243a1a68c47` |

The accepted 0.8.1 classroom package and the pending TLS source edit matched their recorded hashes. The 0.8.2 package is local.
