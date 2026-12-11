"""Process stream plumbing: keep the JSON-RPC channel clean.

The engine speaks framed JSON-RPC on fd 0 / fd 1.  Any incidental write to
stdout -- a stray ``print`` statement, a warning from an imported library, a
child process inheriting the handle -- would corrupt the channel.  At startup we
therefore duplicate fd 1 into a private handle and point the process' own stdout
at fd 2 (stderr):

    saved = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr

The private handle is exposed only through :class:`RpcOutput`, which writes
bytes with ``os.write`` (no buffering, no text codec).  Nothing else in the
engine may write to it.
"""

from __future__ import annotations

import os
import sys

__all__ = ["RpcOutput", "install_stdout_guard"]


class RpcOutput:
    """The only writer of the RPC channel."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self.closed = False

    @property
    def fileno(self) -> int:
        return self._fd

    def write(self, data: bytes) -> bool:
        """Write one whole frame.  Returns False if the channel is gone."""
        if self.closed or not data:
            return False
        total = 0
        try:
            while total < len(data):
                total += os.write(self._fd, data[total:])
        except OSError:
            # A closed or broken pipe is a normal end of life, not a crash.
            self.closed = True
            return False
        return True

    def latch_closed(self) -> None:
        """Mark the channel closed without closing the descriptor.

        Used when the asynchronous writer cannot prove no thread is inside
        ``os.write``: the descriptor is left to process teardown instead of
        being closed underneath a blocking write.
        """
        self.closed = True

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            os.close(self._fd)
        except OSError:
            pass


def install_stdout_guard() -> RpcOutput:
    """Redirect stdout to stderr and return the private RPC channel."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    return RpcOutput(saved)
