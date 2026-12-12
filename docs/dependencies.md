# Runtime dependencies

See the [engine manifest](../engine/pyproject.toml) for direct Python pins and the [npm lockfile](../extension/package-lock.json) for build tooling. Managed setup installs the audit extra. It does not lock every transitive wheel by hash. See [setup guidance](../INSTALL.md) and [third-party notices](third-party.md).

## Managed Windows scanner artifacts

The supported installer target is 64-bit Windows on x64. Offline wheelhouses need the first-party wheel's `[audit]` dependencies for this interpreter, plus these exact native ZIPs if both optional tools must be installed offline. Digests are pinned to the official GitHub release asset metadata.

| Tool | Official archive | SHA-256 |
| --- | --- | --- |
| Opengrep 2.1.0 | [opengrep_windows_x86.zip](https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_windows_x86.zip) | `de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab` |
| Gitleaks 8.30.1 | [gitleaks_8.30.1_windows_x64.zip](https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip) | `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e` |

The Gitleaks pin uses the asset digest because the release checksum file has a reported Windows x64 mismatch. The local ZIP and downloaded ZIP matched the pinned digest. [Upstream discussion](https://github.com/gitleaks/gitleaks/issues/2164)
