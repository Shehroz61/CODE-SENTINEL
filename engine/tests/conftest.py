"""Shared fixtures.

``pyproject.toml`` puts ``src`` on the path for a normal run; the explicit
insertion below keeps the suite importable when it is invoked from the repository
root instead of from ``engine/``.
"""

from __future__ import annotations

import pathlib
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "engine" / "src"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


@pytest.fixture(scope="session")
def repo_root() -> pathlib.Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def corpus_dir() -> pathlib.Path:
    return REPO_ROOT / "benchmark" / "corpus"


@pytest.fixture
def workspace(tmp_path: pathlib.Path) -> pathlib.Path:
    return tmp_path
