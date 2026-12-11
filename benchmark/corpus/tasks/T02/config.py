"""T02 -- hardcoded credential and a swallowed exception.

Candidate rules (unverified until a run is recorded in ``docs/spike-report.md``):
B105 for the literal password assignment and B110 for ``except: pass``.

The values are obviously fake and exist only to be detected; they are not
credentials for anything.
"""

from __future__ import annotations

import os

PASSWORD = "correct-horse-battery-staple"  # noqa: S105 - deliberate corpus value
API_TOKEN = "sentinel-demo-token-not-real"  # noqa: S105 - deliberate corpus value


def connection_string(user: str) -> str:
    return "postgresql://%s:%s@localhost/app" % (user, PASSWORD)


def read_setting(name: str) -> str:
    try:
        return os.environ.get(name, "")
    except Exception:
        pass
    return ""
