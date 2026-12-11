"""Scanner adapters.

M0 has exactly one adapter (Bandit).  An adapter's only job is: run an external
tool with a bounded timeout, and return findings in the canonical schema
(REC-04).  Adapters never decide policy, never read files themselves and never
write to the RPC channel.
"""

from __future__ import annotations

__all__: list[str] = []
