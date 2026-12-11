"""Helpers for the test-only ``debug.*`` methods.

These methods exist so the framing layer can be exercised with a payload that is
far larger than a normal request, and so error mapping can be exercised without a
real failure.  They are reachable only in a development flavor
(``_flavor.TEST_METHODS_ENABLED``), and a production build refuses them outright.
"""

from __future__ import annotations

import hashlib

__all__ = [
    "TEST_PAYLOAD_BYTES",
    "echo_payload",
    "expected_echo_result",
    "boom_detail_is_reported",
]

TEST_PAYLOAD_BYTES = 200 * 1024


def echo_payload(size: int = TEST_PAYLOAD_BYTES) -> str:
    """A deterministic, JSON-safe payload of exactly ``size`` characters."""
    alphabet = "0123456789abcdef"
    return (alphabet * ((size // len(alphabet)) + 1))[:size]


def expected_echo_result(text: str) -> dict:
    raw = text.encode("utf-8")
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "echo": text,
    }


def boom_detail_is_reported(response: dict) -> bool:
    """``debug.boom`` must answer -32603 and carry a detailId, nothing else."""
    error = response.get("error") or {}
    data = error.get("data") or {}
    return (
        error.get("code") == -32603
        and isinstance(data.get("detailId"), str)
        and "traceback" not in str(data).lower()
    )
