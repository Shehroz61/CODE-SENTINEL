# Dependency resolution report redaction

`scripts/setup.ps1 -DryRun` produces the raw resolver report in ignored scratch space and passes it to `scripts/redact_report.py`. The redactor keeps package names, versions, wheel filenames, and Python and platform constraints. It removes profile and cache paths, embedded URL credentials, and environment dumps. It refuses to write a report if a path or credential pattern it cannot classify survives.

Review the resulting file before sharing it. Pattern matching is limited to the shapes handled by the script. The finding parser's [synthetic scan sample](a8-findings-sample.json) is a separate test fixture.
