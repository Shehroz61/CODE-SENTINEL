"""Fake adapters: make the concurrency contract testable without Bandit.

Real Bandit process start-up takes hundreds of milliseconds, which is convenient
but not *deterministic*.  These adapters let a test hold a scan in flight at an
exact moment, so V7a/V7b/V7d and the shutdown cases assert the contract rather
than a timing accident.

They implement the same duck-typed surface the server uses:
``available()``, ``describe()``, ``scan(path) -> (findings, version)``,
``cancel()``.
"""

from __future__ import annotations

import threading
from typing import Optional

from sentinel_engine.adapters.bandit import ScannerUnavailable
from sentinel_engine.findings import Finding, sort_findings

__all__ = [
    "make_finding",
    "FastAdapter",
    "GatedAdapter",
    "UnavailableAdapter",
    "FailingAdapter",
]


def make_finding(**overrides) -> Finding:
    payload = {
        "path": "app.py",
        "ruleId": "B608",
        "ruleName": "hardcoded_sql_expressions",
        "severity": "medium",
        "confidence": "medium",
        "cwe": 89,
        "message": "Possible SQL injection vector through string-based query construction.",
        "line": 4,
        "col": None,
        "lineRange": [4],
    }
    payload.update(overrides)
    return Finding.model_validate(payload)


class FastAdapter:
    """Returns immediately; used for lockstep and lifecycle tests."""

    def __init__(self, findings: Optional[list[Finding]] = None) -> None:
        self._findings = sort_findings(findings or [])
        self.scan_calls = 0

    def available(self) -> bool:
        return True

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def version(self) -> str:
        return "0.0.0"

    def cancel(self) -> None:
        return None

    def scan(self, path: str) -> tuple[list[Finding], str]:
        self.scan_calls += 1
        return list(self._findings), "0.0.0"


class GatedAdapter:
    """Holds the scan in flight until ``release`` is set."""

    def __init__(self, findings: Optional[list[Finding]] = None) -> None:
        self._findings = sort_findings(findings or [])
        self.entered = threading.Event()
        self.release = threading.Event()
        self._cancelled = threading.Event()
        self.scan_calls = 0

    def available(self) -> bool:
        return True

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def version(self) -> str:
        return "0.0.0"

    def cancel(self) -> None:
        self._cancelled.set()
        self.release.set()

    @property
    def cancelled(self) -> bool:
        """True once the server has cancelled the in-flight scan."""
        return self._cancelled.is_set()

    def scan(self, path: str) -> tuple[list[Finding], str]:
        self.scan_calls += 1
        self.entered.set()
        self.release.wait(10.0)
        if self._cancelled.is_set():
            raise ScannerUnavailable("scanner unavailable: cancelled")
        return list(self._findings), "0.0.0"


class UnavailableAdapter:
    """Behaves like an environment without Bandit installed."""

    def available(self) -> bool:
        return False

    def describe(self) -> dict:
        return {"name": "fake", "version": None}

    def version(self):
        return None

    def cancel(self) -> None:
        return None

    def scan(self, path: str):
        raise ScannerUnavailable("scanner unavailable: fake")


class FailingAdapter:
    """Raises during the scan, to exercise CM8 error containment."""

    def available(self) -> bool:
        return True

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def version(self) -> str:
        return "0.0.0"

    def cancel(self) -> None:
        return None

    def scan(self, path: str):
        raise RuntimeError("adapter exploded")
