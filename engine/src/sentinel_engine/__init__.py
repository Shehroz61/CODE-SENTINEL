"""CODE SENTINEL analysis sidecar (M0 integration spike).

The package speaks ``Content-Length``-framed JSON-RPC on stdin/stdout.  See
``docs/02-architecture.md`` for the normative contract: method surface, error
codes, canonical finding schema (REC-04) and concurrency model (REC-02).
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.8.0"
