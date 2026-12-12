# Changelog

## 0.8.0 · 12 December 2026

- Provision and repair managed Windows scanners from unified readiness. Preserve explicit interpreter selection and independent results when a tool is missing.
- Open remediation guidance on every finding. Review, edit and simulate eligible AI proposals before explicit approval. Guard saved bytes, rescan, and offer undo.
- Require companion syntax validation for AI patches while retaining core scanning with compatible older engines.
- Manage installed Ollama startup and models. Verify the publisher, version, cloud-off launch and socket ownership before sending project context without separate service consent. AI remains off by default.
- Document setup concurrency, transitive wheel provenance, concurrent file writes and limits of scanner verification in [INSTALL.md](INSTALL.md).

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
- The private GitHub release provides the VSIX, companion engine, installation instructions, and checksums.

See [Installation](docs/installation.md) and [Evaluation](docs/evaluation.md) for compatibility and measured results.
