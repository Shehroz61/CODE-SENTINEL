# Dependency and toolchain versions

The [engine project manifest](../engine/pyproject.toml) defines the runtime pins and optional development dependencies. The [npm lockfile](../extension/package-lock.json) defines the extension toolchain. The separate Windows wheelhouse records and preserves its exact transitive artifacts. See [Third-party components](third-party.md) for the associated notice inventory.

`scripts/setup.ps1 -DryRun` can resolve the supported Windows wheel set and save a redacted report. Keep generated reports out of source control unless they have been reviewed for disclosure.
