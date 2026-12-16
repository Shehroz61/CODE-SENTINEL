# Changelog

## 0.8.5 · 15 December 2026

- Show line-specific Python syntax errors before approval. Keep built-in previews read-only.
- Keep active-file scans in the selected mode and prevent automatic save checks from mixing scanner observations into independent AI results.
- Clear stale readiness after an interpreter change and retry cancelled local provider checks safely.
- Verify native Windows copy operations, saved-file repair, undo, reports and recovery in the installed extension.

[Installed acceptance](docs/evidence/0.8.5-installed.md) · [Coverage](docs/coverage-0.8.5.md) · [Source verification](docs/evidence/source-verification.md)

The installed checks covered four built-in repairs and one reviewer-edited AI repair with undo. A separate edit remained unverified. These workflow checks give no estimate of recall. [Gate review](docs/evidence/0.8.5-gates.csv)

## 0.8.4

- Separate Hybrid evidence reviews and experimental independent AI coverage.
- Correct supported response-attribute, indirect deserialization and file-path analysis.
- Recover managed Ollama startup and handle temporarily unavailable model lists.
- Preserve contextual proposal editing, validation and guarded recovery.

The semantic checks detected five of five targeted labels with no false positives on that sample. In a separate experiment, Qwen3.5 found three of nine labels and produced nine false positives. [Acceptance and limitations](docs/evidence/0.8.4-closure.md)

## 0.8.2 · 14 December 2026

- Add Standard, independent AI Security and Deep Hybrid scanning. Standard is the default.
- Bundle 32 Python Opengrep rules and extend bounded working-tree secret discovery to eligible text, dotfiles, extensionless files and root Git configuration.
- Expand semantic trace families and add inventory for supported Python lockfiles.
- Label AI observations and correlate unique matches while retaining conventional findings when AI is incomplete.
- Record the unseen-code results and timing separately. Hybrid added four false positives and found the same five labeled issues as Standard on the matched subset.
- See [verified artifacts and limitations](docs/evidence/capability-0.8.2.md) and [independent evaluation](docs/evidence/unseen-code-0.8.2.md).

The project-wide host attempt timed out. The fixture run passed. The sample TLS and YAML edits were saved and undone. The unseen-code SQL suggestion reached simulation without a verified repair.

## 0.8.1 maintenance build · 14 December 2026

[Installed acceptance](docs/evidence/classroom-final.md) · Historical tag `v0.8.1-classroom`

- Keep the 0.8.1 engine and dependency set. The updated VSIX replaces the older extension only in the profile where it is installed.
- Retain ordinary identifiers in authorized context, mask confidential values and preserve editable suggestions when validation prevents application. Improve explanations, follow-ups, copyable examples and password guidance.
- Offer saving before scanning modified inputs. Show clearer finding titles and retain the underlying rule and evidence.
- Account for shifted observations and duplicate rules in AI comparisons. Distinguish simulation, approval, saved-file verification and undo. Explain remaining subprocess warnings.
- Record 205 extension passes and 31 Extension Host passes with one opt-in skip. All four webview widths passed. Built-in TLS and YAML repairs were applied, rescanned and undone in a fresh sample workspace.

## 0.8.1 · 13 December 2026

- Give every finding a visible fix or guidance action. Optional richer context includes ordinary names, selected argument literals and SQL templates. Keep secrets redacted and cloud requests subject to consent.
- Support reviewed single-file AI edits, multiline changes, copying, regeneration, Assistant discussion and manual linked-file diffs. Preserve useful responses as manual guidance when a model misses the edit format.
- Separate unverified approval from scanner verification. Check syntax, reviewed bytes and source freshness. Block known regressions. Re-scan the saved file and guard undo against intervening edits.
- Recover from stale interpreter paths, offer an optional 0.8.0 engine update and reuse installed Ollama models. Include a disposable eight-input sample workspace.
- Overlap Gitleaks with independent Python checks on one file and reuse lexical masks within a document batch. Controlled medians changed from 11.34 to 6.30 seconds for external scanners and 12.12 to 0.74 milliseconds for fix eligibility.
- Replace 203 handwritten declaration lines with development-only Node types. Net production change was +65 lines with no added runtime dependencies.
- [Verification](docs/evidence/final-0.8.1.md) recorded 509 passes, zero failures and two opt-in PyPI skips. The AI YAML and built-in TLS edits were applied and undone. SQL passed simulation. The command suggestion raised B603. Secret, cross-file and unmatched suggestions stayed manual.

## 0.8.0 · 12 December 2026

- Provision and repair managed Windows scanners from unified readiness. Preserve explicit interpreter selection and independent results when a tool is missing.
- Open remediation guidance on every finding. Review, edit and simulate eligible AI proposals before explicit approval. Guard saved bytes, rescan, and offer undo.
- Require companion syntax validation for AI patches while retaining core scanning with compatible older engines.
- Manage installed Ollama startup and models. Verify the publisher, version, cloud-off launch and socket ownership before sending project context without separate service consent. AI remains off by default.
- Document setup concurrency, transitive wheel provenance, concurrent file writes and limits of scanner verification in the [installation guide](INSTALL.md) and [security notes](SECURITY.md).

## 0.7.1

- Managed Windows engine installation, update, and repair from the extension with explicit consent.
- Automatic discovery recovers from stale interpreter paths and preserves custom settings.
- Startup distinguishes an incompatible engine, a settings-write error, and a timed-out handshake.
- The VSIX includes the matching first-party engine wheel. Optional scanners and Ollama remain separately configured.

## 0.7.0

- History keeps possible finding relocations uncertain and reports external advisory changes separately from potential code resolution.
- Python inventory recognizes supported exact declarations with extras and hash locks. Compatible older engines show their version and available capabilities.
- Native Ollama uses a keyed response schema. A local validation failure can retry once within the original time budget. Evidence validation and deterministic fallback remain in place.
- An optional workspace severity threshold summarizes active, suppressed, and stale observations.
- The original package set included the VSIX, companion engine, installation instructions, and checksums.

See [Installation](INSTALL.md) and [Evaluation](docs/evaluation.md) for compatibility and measured results.
