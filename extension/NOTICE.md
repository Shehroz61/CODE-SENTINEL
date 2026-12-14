# CODE SENTINEL private release candidate

The project does not declare a public project license or a public repository
URL. Publication and licensing decisions remain with the owner.

Third-party scanners and Python packages are installed separately. Their
upstream licenses apply to those components.

- [Opengrep 2.1.0 release and corresponding source](https://github.com/opengrep/opengrep/releases/tag/v2.1.0) and [GNU LGPL 2.1 license](https://github.com/opengrep/opengrep/blob/v2.1.0/LICENSE). The official Windows archive also contains runtime DLLs. Retain their applicable notices and source or relinking information if redistributing the archive or extracted binaries.
- [Gitleaks 8.30.1 release and source](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) and [MIT license](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE). Setup retains the archive's license and readme.

The VSIX includes setup code and the first-party engine wheel. Native archives are obtained separately from the upstream releases after approval.

The 0.8.2 wheel includes 25 MIT-licensed GitLab Python rules curated from the
Qodana collection at commit `ef50bd41b9200455901676fa816c9597e5b3b3a0`.
Rule patterns and IDs are preserved. Messages and display metadata were
shortened. The full upstream license is included next to the rules in
`sentinel_engine/adapters/opengrep_gitlab_LICENSE.txt`.

[Pinned source and attribution](https://github.com/qodana/opengrep-sast-rules/tree/ef50bd41b9200455901676fa816c9597e5b3b3a0/python)
