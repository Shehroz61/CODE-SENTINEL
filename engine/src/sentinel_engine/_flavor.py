"""Build flavor: what a shipped package is allowed to do.

The production package ships ``FLAVOR = "production"`` and
``TEST_METHODS_ENABLED = False``.  In that configuration the CLI refuses
``--test-methods`` with exit code **4** before reading or writing any frame, and
:class:`sentinel_engine.server.EngineServer` never registers the ``debug.*``
handlers -- so a production build cannot reach them even if a caller passes the
flag in Python.

A development build regenerates this module with ``FLAVOR = "dev"`` and
``TEST_METHODS_ENABLED = True``.  ``test_release_safeguard.py`` asserts the
values below, so a development switch cannot be committed by accident.
"""

from __future__ import annotations

__all__ = [
    "FLAVOR",
    "TEST_METHODS_ENABLED",
    "TEST_METHODS_REFUSED_MESSAGE",
    "EXIT_TEST_METHODS_IN_PRODUCTION",
    "DEVELOPMENT_FLAVOR",
    "is_production",
    "test_methods_allowed",
]

FLAVOR = "production"
TEST_METHODS_ENABLED = False

TEST_METHODS_REFUSED_MESSAGE = "test methods are unavailable in production builds"
EXIT_TEST_METHODS_IN_PRODUCTION = 4

DEVELOPMENT_FLAVOR = "dev"


def is_production() -> bool:
    return FLAVOR != DEVELOPMENT_FLAVOR


def test_methods_allowed(requested: bool) -> bool:
    """True only for a development build that was built to allow them."""
    return bool(requested) and not is_production() and TEST_METHODS_ENABLED
