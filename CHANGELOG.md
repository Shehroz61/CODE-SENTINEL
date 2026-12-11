# Changelog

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
