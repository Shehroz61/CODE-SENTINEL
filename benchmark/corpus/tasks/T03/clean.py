"""T03 -- a file with no expected findings.

This task exists for the empty-result path: ``findings`` must be an empty list,
not null, and repeated scans must produce the same empty list (REC-03/A8d).
"""

from __future__ import annotations


def double(value: int) -> int:
    if value < 0:
        raise ValueError("value must be non-negative")
    return value * 2


def average(values: list[float]) -> float:
    if not values:
        raise ValueError("average of an empty sequence")
    return sum(values) / len(values)
