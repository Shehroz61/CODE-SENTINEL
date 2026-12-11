"""Command-line entry point: ``python -m sentinel_engine --workspace PATH``.

The test-method gate is checked *before* the stdout guard is installed and before
any frame is read, so a production build refuses ``--test-methods`` with exit code
4 and never serves a frame.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import _flavor, streams
from .server import EngineServer

__all__ = ["main"]


def _parse_args(argv: Optional[Sequence[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sentinel-engine",
        description="CODE SENTINEL analysis sidecar (framed JSON-RPC on stdio)",
    )
    parser.add_argument(
        "--workspace",
        required=True,
        help="root directory every scanned path must stay inside",
    )
    parser.add_argument(
        "--test-methods",
        action="store_true",
        help="enable the test-only debug.* methods (development builds only)",
    )
    parser.add_argument("--history-db", type=Path, help="SQLite path supplied by the trusted extension host")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)

    if args.test_methods and not _flavor.test_methods_allowed(True):
        print(_flavor.TEST_METHODS_REFUSED_MESSAGE, file=sys.stderr)
        return _flavor.EXIT_TEST_METHODS_IN_PRODUCTION

    output = streams.install_stdout_guard()
    server = EngineServer(
        workspace=args.workspace,
        output=output,
        input_fd=0,
        enable_test_methods=args.test_methods,
        history_db=args.history_db,
    )
    return server.serve()


if __name__ == "__main__":
    raise SystemExit(main())
