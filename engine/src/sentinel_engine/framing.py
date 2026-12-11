"""Framed transport (LSP-style ``Content-Length``) for the engine side.

Every frame is::

    Content-Length: <bytes>\\r\\n\\r\\n<body: UTF-8 JSON>

This module only decides *where a frame ends*.  Recoverable payload faults (bad
JSON, wrong shape, unknown method) are handled in :mod:`sentinel_engine.protocol`
and counted on the reader thread.

A *fatal* fault means the byte stream can no longer be trusted:

* F1 -- no usable ``Content-Length``: missing, duplicated, non-integer, negative
  -> ``-32002``
* F2 -- ``Content-Length`` above 8 MiB -> ``-32001``
* F3 -- EOF inside a frame, or a partial frame idle for longer than
  ``IDLE_TIMEOUT_S`` -> ``-32002``

The engine answers once and exits with code 3.

The idle timeout applies only to a frame that has already started; waiting for
the *next* request has no timeout, because an idle engine is healthy.

Platform note (pipe readability).  ``select.select`` cannot be used on Windows
anonymous pipes -- it raises ``WinError 10038`` ("not a socket").  :class:`PipeReader`
therefore keeps ``select`` on POSIX and, on Windows only, uses exactly **one**
daemon *pump* thread per pipe: the pump performs the one blocking ``os.read`` the
caller asked for and publishes the result under a condition variable, so the
caller can still wait with a deadline.  The thread count is bounded at one per
pipe, the pump reads nothing the caller did not ask for (no busy loop, no
read-ahead), and it exits at EOF, on a read error, or when ``PipeReader.close()``
is called.

Teardown is asymmetric for the same platform reason.  ``close()`` latches a
closed flag, wakes any caller waiting on the condition and discards a chunk the
caller has not yet taken, so a pump result that completes *after* close is never
published as data.  It does **not** close the descriptor and it does **not** join
the pump: on Windows a thread already blocked in a synchronous ``ReadFile`` on the
pipe cannot be interrupted, and closing the CRT descriptor underneath it does not
reliably cancel that read.  The pump is therefore a daemon thread that may still
be alive when ``close()`` returns and is abandoned at process teardown; the
descriptor stays owned by whoever created it (the server, or the test harness)
and is closed only after the reader has stopped, so no descriptor is closed or
reused while a thread may still be reading it.  Framing decisions stay on the
reader thread; the pump only moves bytes.
"""

from __future__ import annotations

import os
import select
import sys
import threading
import time
from collections import deque
from typing import Optional

__all__ = [
    "FrameFatal",
    "FramedReader",
    "PipeReader",
    "MAX_FRAME_BYTES",
    "MAX_HEADER_BYTES",
    "IDLE_TIMEOUT_S",
    "FRAME_TOO_LARGE",
    "FRAME_MALFORMED",
    "EXIT_FRAMING_ERROR",
]

MAX_FRAME_BYTES = 8 * 1024 * 1024
MAX_HEADER_BYTES = 8 * 1024
IDLE_TIMEOUT_S = 30.0
FRAME_TOO_LARGE = -32001
FRAME_MALFORMED = -32002
EXIT_FRAMING_ERROR = 3

_HEADER_TERMINATOR = b"\r\n\r\n"
_READ_CHUNK = 65536
_IS_WINDOWS = sys.platform == "win32"


class FrameFatal(Exception):
    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


def parse_content_length(header: bytes) -> int:
    """Extract a validated Content-Length from a header block."""
    value: Optional[int] = None
    for line in header.split(b"\r\n"):
        if not line.strip():
            continue
        name, separator, raw = line.partition(b":")
        if not separator or name.strip().lower() != b"content-length":
            continue
        if value is not None:
            raise FrameFatal(FRAME_MALFORMED, "duplicate Content-Length header")
        try:
            value = int(raw.strip())
        except ValueError as exc:
            raise FrameFatal(
                FRAME_MALFORMED, "Content-Length is not an integer"
            ) from exc
    if value is None:
        raise FrameFatal(FRAME_MALFORMED, "missing Content-Length header")
    if value < 0:
        raise FrameFatal(FRAME_MALFORMED, "negative Content-Length")
    return value


class PipeReader:
    """Read one chunk from a pipe, optionally bounded by a deadline.

    ``read(timeout)`` returns the bytes read, ``b""`` at EOF, or ``None`` when
    ``timeout`` seconds passed with nothing to read.  ``OSError`` is propagated
    unchanged (including a handle closed by the other side); the caller decides
    what that means for its own state machine.

    POSIX uses ``select`` on the file descriptor.  Windows uses one pump thread
    (see the module docstring), created on first use and never restarted.
    """

    def __init__(self, fd: int, *, chunk_size: int = _READ_CHUNK) -> None:
        self._fd = fd
        self._chunk_size = chunk_size
        # Windows-only state; unused (and never allocated) elsewhere.
        self._condition = threading.Condition()
        self._chunks: deque[bytes] = deque()
        self._eof = False
        self._error: Optional[BaseException] = None
        self._wanted = False
        self._pump: Optional[threading.Thread] = None
        self._closed = False

    # -- public ------------------------------------------------------------

    def read(self, timeout: Optional[float]) -> Optional[bytes]:
        if self._closed:
            # A stopped reader reports end of input rather than blocking or
            # raising: its caller is shutting down, and EOF is what it needs.
            return b""
        if _IS_WINDOWS:
            return self._read_with_pump(timeout)
        return self._read_with_select(timeout)

    def close(self) -> None:
        """Stop this reader.  Idempotent; never closes the descriptor.

        Wakes any caller waiting on the condition and drops a chunk that has not
        been handed out yet, so nothing can be published after the close.  A pump
        already blocked in a read is *not* waited for (see the module docstring):
        it is a daemon thread and exits as soon as its read returns.  Descriptor
        ownership stays with the caller that created it.
        """
        with self._condition:
            if self._closed:
                return
            self._closed = True
            # No one may ask for another read, and an unobserved chunk must not
            # resurface as if it had been read normally.
            self._wanted = False
            self._chunks.clear()
            self._condition.notify_all()

    @property
    def closed(self) -> bool:
        return self._closed

    # -- POSIX -------------------------------------------------------------

    def _read_with_select(self, timeout: Optional[float]) -> Optional[bytes]:
        if timeout is not None:
            try:
                ready, _, _ = select.select([self._fd], [], [], timeout)
            except (OSError, ValueError) as exc:
                raise OSError("pipe is not selectable: %r" % (exc,)) from exc
            if not ready:
                return None
        return os.read(self._fd, self._chunk_size)

    # -- Windows -----------------------------------------------------------

    def _read_with_pump(self, timeout: Optional[float]) -> Optional[bytes]:
        if self._closed:
            return b""
        self._start_pump()
        deadline: Optional[float] = None
        if timeout is not None:
            deadline = time.monotonic() + timeout

        with self._condition:
            while True:
                if self._closed:
                    self._wanted = False
                    return b""
                if self._error is not None:
                    # Terminal: a failed read leaves the stream unusable, so the
                    # pump is not restarted and the error is reported again.
                    raise OSError(str(self._error))
                if self._chunks:
                    self._wanted = False
                    return self._chunks.popleft()
                if self._eof:
                    self._wanted = False
                    return b""

                # Ask the pump for exactly one blocking read, then wait for it.
                self._wanted = True
                self._condition.notify_all()

                remaining: Optional[float] = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                self._condition.wait(remaining)

    def _start_pump(self) -> None:
        if self._pump is not None or self._closed:
            return
        with self._condition:
            if self._pump is None and not self._closed:
                pump = threading.Thread(
                    target=self._pump_loop, name="sentinel-pipe-pump", daemon=True
                )
                self._pump = pump
                pump.start()

    def _pump_loop(self) -> None:
        try:
            self._pump_until_stopped()
        finally:
            # Never leave the caller waiting on a pump that is gone.  A reader
            # closed on purpose is not an error, so no failure is invented then.
            with self._condition:
                if not self._closed and self._error is None and not self._eof:
                    self._error = OSError("pipe pump stopped")
                self._condition.notify_all()

    def _pump_until_stopped(self) -> None:
        while True:
            with self._condition:
                while (
                    not self._wanted
                    and not self._eof
                    and not self._closed
                    and self._error is None
                ):
                    self._condition.wait()
                self._wanted = False
                if self._closed or self._eof or self._error is not None:
                    return

            try:
                chunk = os.read(self._fd, self._chunk_size)
            except (OSError, ValueError) as exc:
                with self._condition:
                    if self._closed:
                        return
                    self._error = exc
                    self._condition.notify_all()
                return

            with self._condition:
                if self._closed:
                    # The reader stopped while this read was in flight; the bytes
                    # belong to nobody now and must not be published.
                    return
                if chunk:
                    self._chunks.append(chunk)
                else:
                    self._eof = True
                self._condition.notify_all()
            if not chunk:
                return


class FramedReader:
    """Reads whole frames from a blocking file descriptor."""

    def __init__(
        self,
        fd: int,
        *,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        max_header_bytes: int = MAX_HEADER_BYTES,
        idle_timeout_s: float = IDLE_TIMEOUT_S,
        reader: Optional[PipeReader] = None,
    ) -> None:
        self._fd = fd
        self._max_frame_bytes = max_frame_bytes
        self._max_header_bytes = max_header_bytes
        self._idle_timeout_s = idle_timeout_s
        self._reader = reader if reader is not None else PipeReader(fd)
        self._buffer = bytearray()
        self._eof = False

    # -- internals ---------------------------------------------------------

    def _read_more(self, timeout: Optional[float]) -> bool:
        """Read once.  Returns False at EOF; raises FrameFatal on idle timeout."""
        try:
            chunk = self._reader.read(timeout)
        except OSError as exc:
            raise FrameFatal(FRAME_MALFORMED, "unreadable input: %r" % exc) from exc
        if chunk is None:
            raise FrameFatal(
                FRAME_MALFORMED,
                "idle timeout after %gs inside a partial frame" % timeout,
            )
        if not chunk:
            self._eof = True
            return False
        self._buffer.extend(chunk)
        return True

    def _idle_timeout(self) -> Optional[float]:
        # A frame that has begun must not stall; waiting for the next one may.
        return self._idle_timeout_s if self._buffer else None

    # -- public ------------------------------------------------------------

    def read_frame(self) -> Optional[bytes]:
        """Return the next frame body, or None on a clean EOF between frames."""
        while True:
            index = self._buffer.find(_HEADER_TERMINATOR)
            if index >= 0:
                header = bytes(self._buffer[:index])
                del self._buffer[: index + len(_HEADER_TERMINATOR)]
                break
            if len(self._buffer) > self._max_header_bytes:
                raise FrameFatal(
                    FRAME_MALFORMED,
                    "frame header exceeded %d bytes without a terminator"
                    % self._max_header_bytes,
                )
            if not self._read_more(self._idle_timeout()):
                if not self._buffer:
                    return None
                raise FrameFatal(FRAME_MALFORMED, "EOF inside a frame header")

        length = parse_content_length(header)
        if length > self._max_frame_bytes:
            raise FrameFatal(
                FRAME_TOO_LARGE,
                "Content-Length %d exceeds the %d byte ceiling"
                % (length, self._max_frame_bytes),
            )

        while len(self._buffer) < length:
            if not self._read_more(self._idle_timeout_s):
                raise FrameFatal(
                    FRAME_MALFORMED,
                    "EOF inside a frame body (%d of %d bytes)"
                    % (len(self._buffer), length),
                )

        body = bytes(self._buffer[:length])
        del self._buffer[:length]
        return body

    @property
    def at_eof(self) -> bool:
        return self._eof
