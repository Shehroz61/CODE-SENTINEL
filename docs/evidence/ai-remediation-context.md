# AI remediation correction | Installed acceptance

14 December 2026 · Local correction based on development commit `989dc2d` · VS Code 1.150.0 on Windows

The published 0.8.1 VSIX and the local VSIX were installed in separate disposable profiles. Each scanned the same user-supplied Python source as a single file. The driver compared the ordered rule and line pairs against the published run. It never imported or ran the sample or any generated Python. No detector, severity, scanner status or engine dependency changed.

- Sample SHA-256 `4741d56e3fad9074306de89723918707f9e11d2260d9760a1de65c962c76419e`
- Local VSIX SHA-256 `ea67f782ba9f0385a49536587277d8a86831b498b15a1fd7e68b2dbb7d70ae6e`
- Bundled 0.8.1 wheel SHA-256 `25850555873e508642f77c20b453d1f639aa33c0a55b773b4e8ba2b656063abe`, identical to the published wheel. All 33 extension entries matched installation after excluding VS Code's added manifest metadata. Packaged bundles and media matched the local build.

## Detection and generation

Both scans returned **13 observations**. The corrected installation reported 2 High, 5 Medium and 6 Low. Bandit 1.9.4, Opengrep 2.1.0 and Gitleaks completed. The semantic scanner reported partial coverage because of unresolved module-level conditional or branch-depth paths, unsupported control flow and an unsupported expression. Dependency audit was inapplicable. The API key assignment, file reader and HTML rendering received no separate finding. The two import warnings are separate scanner observations from their uses.

AI started off. In the isolated profile the driver enabled local Ollama, source context and code context, then selected `qwen2.5-coder:1.5b` on loopback with a 90-second timeout. It invoked the installed extension's finding actions through its view handler. The driver checked each outbound context and returned suggestion for the five synthetic credential values or prefixes. It inspected actual VS Code diff tabs and simulated every candidate without saving. The webview controls were exercised separately. Results describe one run, not a guaranteed model success rate.

All 13 requests included the finding line. 8 exact diffs opened and were simulated. 7 were eligible only with unverified approval. No sample repair qualified as verified.

| Rule and line | Severity | Context sent | Model output | Diff | Apply eligibility | Simulation |
|---|---|---|---|---|---|---|
| B404 L4 | low | Yes | Retained text | None | Manual only | Not simulated |
| B403 L5 | low | Yes | Unchanged | None | Manual only | Not simulated |
| B105 L10 | low | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B105 L11 | low | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B608 L29 | medium | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B608 L34 | medium | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B324 L39 | high | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B311 L43 | low | Yes | Unchanged | None | Manual only | Not simulated |
| B605 L47 | high | Yes | Candidate | Opened | Blocked | The candidate introduces B603 at line 47. Review executable selection and arguments using the manual guidance. |
| B307 L51 | medium | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B301 L55 | medium | Yes | Unchanged | None | Manual only | Not simulated |
| B323 L64 | medium | Yes | Candidate | Opened | Unverified only | Partial coverage |
| B105 L72 | low | Yes | Retained text | None | Manual only | Not simulated |

## Application and verification

Only the sample TLS proposal was approved. The driver used the extension's proposal editor to change spacing, checked that the old approval token was invalidated, opened the new diff, ran simulation again and selected **Apply unverified** at the digest confirmation. The saved bytes matched the edited preview. The saved-file rescan reported **verification unavailable** because semantic coverage remained partial. Undo restored the original sample byte for byte and the scanner observed B323 again. All other sample proposals remained unapplied.

After those 13 requests, a separate TLS-only control file received a fresh local model response. The proposed `ssl.create_default_context()` change passed simulation, exact diff approval and the saved-file rescan with a `fixed` result. Undo restored the original bytes and the scanner observed B323 again. The control is excluded from all sample counts.

## Regression results

- TypeScript type checking and local VSIX packaging passed. `npm --prefix extension test` passed 201 tests with zero failures and zero skips. Cases include ordinary security-related identifiers, comparison and assignment masks, continued strings, literal removal, imports, multiline edits, stale source, malformed responses, shifted findings and cross-file aliases. Linked-file tests used a mocked provider. The supplied sample had no linked finding.
- `node extension/test-host/webview.mjs` passed at 200, 300, 480 and 780 px, including editable manual text and blocked approval.
- The focused VS Code host run passed all five checks with no skips. It covered activation, TLS save and undo, project scanning, AI off and explicit provider consent, and edited AI approval with rescan, undo and a disk-change race. The consent and review host tests used mock providers. An earlier filtered run omitted the project scan needed for the summary test. The final run restored that prerequisite without changing assertions.

## Proposed code by finding

These are observed model outputs, including defective and unchanged suggestions. They are retained here for review only. Line markers identify the proposed source replacements.

### B404 · line 4

The JSON fields do not match the requested edit and explanation format. The model kept shell interpretation. The proposal would leave the command injection risk in place.

~~~text
# Line 47
    return subprocess.check_output("echo " + user_input, shell=True)
~~~

### B403 · line 5

The proposed code is unchanged. The model repeated the deserialization call. The import and its consumer still need review.

~~~text
# Line 55
    return pickle.loads(data)
~~~

### B105 · line 10

The runtime lookup removes the assignment literal. Provision the variable and rotate the old value separately. Duplicate credentials elsewhere are unaffected.

~~~text
# Line 10
DB_PASSWORD = os.environ['DB_PASSWORD']
~~~

### B105 · line 11

The runtime lookup needs provisioning and rotation. The environment was not modified.

~~~text
# Line 11
SECRET_KEY = os.environ['SECRET_KEY']
~~~

### B608 · line 29

Both values are passed as bound parameters in the proposed login query. Other plaintext password handling remains out of scope.

~~~text
# Line 29
    query = "SELECT * FROM users WHERE username=? AND password=?"

# Line 30
    return conn.execute(query, (username, password)).fetchone()
~~~

### B608 · line 34

The proposed second argument is a one-element parameter tuple. No database queries were executed.

~~~text
# Line 34
    query = "SELECT * FROM users WHERE username = ?"

# Line 35
    return conn.execute(query, (name,)).fetchall()
~~~

### B324 · line 39

The model generated two different random salts. It returned a salt different from the one used for the digest. This would break later verification. The proposal was deliberately left unapplied.

~~~text
# Line 39
    return hashlib.scrypt(password.encode(), salt=os.urandom(16), n=16384, r=8, p=1).hex(), os.urandom(16).hex()
~~~

### B311 · line 43

The proposed code is unchanged. The request included `generate_token()` and both range bounds. The local model did not change the expression.

~~~text
# Line 43
    return random.randint(100000, 999999)
~~~

### B605 · line 47

The shell flag changed, but the scanner reported a new B603 observation. The proposed call also does not capture standard output, so the original return behavior would change.

~~~text
# Line 47
    return subprocess.run(['echo', user_input], shell=False).stdout
~~~

### B307 · line 51

The proposal omitted the ast import. Literal parsing would not preserve general arithmetic expressions. It was left unapplied.

~~~text
# Line 51
    return ast.literal_eval(expression)
~~~

### B301 · line 55

The proposed code is unchanged. No format migration was proposed. Replacing this operation requires an agreed format from the producer.

~~~text
# Line 55
return pickle.loads(data)
~~~

### B323 · line 64

This was the only sample proposal approved for application, after a whitespace-only edit and fresh diff review.

~~~text
# Line 64
    return ssl.create_default_context()
~~~

### B105 · line 72

Line 72 would reinsert a masked credential into changed code. Replace its placeholder first. The model used a hidden value token as an environment variable name. Expanding it would reintroduce the credential. The original comparison remained masked in the prompt.

~~~text
# Line 72
    return password == os.environ['H1']
~~~

## Remaining limits and what each protects

- **Consent and trust.** AI starts off. Generation needs a trusted workspace, a configured provider, an available chat model and no competing AI operation. Automatic discovery and local endpoints stay on loopback. Externally managed listeners require trust. Cloud use needs HTTPS and approval for each request before credentials or source are sent. Settings changes, cancellation, timeouts and missing or oversized provider responses can stop a request. Transport caps responses at 96 KiB. The OpenAI-compatible output budget is 700 tokens. The existing Ollama budget is 2,048 context tokens and 400 generated tokens, so incomplete JSON can occur.
- **Source permission.** Without source consent the request uses finding, guidance and trace metadata. Code context additionally authorizes Python names, simple SQL templates, selected argument literals and limited numeric constants. Otherwise custom names become aliases. Arbitrary strings, comments, paths, credential-like values and complex interpolations stay masked. This is conservative lexical filtering. A benign literal may be hidden and filtering cannot guarantee discovery of every possible secret. The separate assistant uses a masked syntax shape, up to six lines and 720 characters. It bounds selection processing to 96 KiB, 4,000 lines and 2,000 characters per line to limit accidental disclosure and interactive work.
- **Bounded context.** The request uses up to 3,600 characters, a window of up to 12 lines on either side, the enclosing function where available, up to eight imports and a usage for a flagged import. In rich mode it favors the relevant function or nearby module statements. Shape extraction skips lines over 2,000 characters and files over 12,000 lines. Linked manual requests sample up to three eligible Python files, up to five lines each, with host-bound aliases. These limits bound processing, avoid unrelated disclosure and fit the local model. Missing source falls back to metadata.
- **Current evidence and file ownership.** Stale or suppressed findings need a rescan or restoration. Conflicting scan, fix, setup and recovery operations cannot share a mutation. Automatic changes require one host-selected, regular, unlinked Python file inside the current workspace, up to 512 KiB. Canonical paths and file identity guard against traversal, symlinks, junctions, hard links and replacement. Dirty, closed or changed documents fail the version, saved-byte and hash checks. UTF-8 with optional BOM and consistent LF or CRLF allow exact reversal. Multi-file flows, non-Python files and dependency upgrades stay manual because this path validates and recovers one Python file only. Model paths and commands have no write authority.
- **Edit binding.** A compact reply can replace a statement with multiple lines. Structured edits can change imports, names, literals and function bodies at up to eight distinct ordered locations from the supplied context. Unknown fields, invalid line references, empty replacements, trailing newlines, control characters and oversized edits cannot define an unambiguous bounded patch. Each replacement allows 32 lines, 320 characters per line and 2,400 characters total. The before and after spans each allow 32,768 characters. The structured multi-edit response limits the rationale to 480 characters and each list to three single-line notes of 280 characters. Compact replies and all structured responses have an 8,000-character limit. These bounds keep model data small and validate the expected fields before staging. Display-only fallback retains up to 8,000 sanitized characters. Hidden tokens may be dropped. Unknown, moved or duplicated tokens and reinserting a masked credential into changed code are refused to avoid disclosing or misbinding hidden text. Unchanged code has nothing to apply. Scanner suppression cannot demonstrate a repair. Manual text can be edited and copied but does not authorize a write.
- **Review, verification and undo.** Opening the exact diff and approving its digest are required. Editing invalidates prior review and simulation. The compatible engine must validate Python syntax, even if simulation was skipped. Simulation compares isolated before and after scans outside the workspace. A remaining or moved target, a new observation or invalid candidate syntax blocks application after simulation. Later observations shifted by a multiline edit retain their rule, projected line, column, CWE, message and multiplicity checks. Missing coverage or a skipped comparison can only use explicit unverified approval with syntax validation. A confirmed repair additionally needs a comparable baseline, matching complete scanner versions, unambiguous target disappearance, no regressions and a matching saved-file rescan. This does not establish runtime correctness or credential rotation. Recovery is in memory, single-use, expires after 30 minutes and requires an unchanged post-image to avoid overwriting subsequent work.
