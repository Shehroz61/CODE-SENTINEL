"""In-process harness: run the real ``EngineServer`` over real pipe fds.

The server is started on a thread with two pipes, so the tests exercise the
framing, locking and lifecycle code exactly as the sidecar does -- but without
spawning a process, which keeps the suite fast and deterministic.

The harness never installs the stdout guard: that would redirect the test
process' own stdout.  It injects an ``RpcOutput`` over a private pipe instead
(the server accepts any output object).
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Optional

from sentinel_engine import protocol
from sentinel_engine.framing import PipeReader
from sentinel_engine.server import EngineServer
from sentinel_engine.streams import RpcOutput

__all__ = ["EngineHarness", "read_frames", "percentile"]


class EngineHarness:
    def __init__(
        self,
        workspace: str,
        *,
        enable_test_methods: bool = False,
        adapter: Any = None,
        scan_timeout_s: float = 30.0,
        exit_join_s: float = 2.0,
        exit_hard: bool = False,
    ) -> None:
        request_read, self._request_write = os.pipe()
        self._response_read, response_write = os.pipe()

        self.output = RpcOutput(response_write)
        self.server = EngineServer(
            workspace=workspace,
            output=self.output,
            input_fd=request_read,
            enable_test_methods=enable_test_methods,
            scan_timeout_s=scan_timeout_s,
            exit_join_s=exit_join_s,
            adapter=adapter,
            exit_hard=exit_hard,
        )
        self._request_read = request_read
        # Closing a descriptor twice is a use-after-close hazard (the number may
        # have been reused), so ownership of the write end is tracked explicitly.
        self._request_write_closed = False
        # Platform-aware reading: select() on POSIX, one bounded pump thread on
        # Windows, where a pipe descriptor is not selectable (WinError 10038).
        self._reader = PipeReader(self._response_read)
        self.exit_code: Optional[int] = None
        self._buffer = b""
        self._next_id = 1
        self.unmatched: list[dict] = []
        self._thread = threading.Thread(target=self._run, name="engine", daemon=True)
        self._thread.start()

    # -- lifecycle ---------------------------------------------------------

    def _run(self) -> None:
        try:
            self.exit_code = self.server.serve()
        except BaseException as exc:  # surface it in wait(), never silently
            self.exit_code = -1
            self.unmatched.append({"harness_error": repr(exc)})

    def wait_exit(self, timeout: float = 5.0) -> Optional[int]:
        self._thread.join(timeout)
        return self.exit_code

    def close_input(self) -> None:
        """Half-close the request pipe so the engine sees a clean EOF."""
        if self._request_write_closed:
            return
        self._request_write_closed = True
        try:
            os.close(self._request_write)
        except OSError:
            pass

    def close(self) -> None:
        # Stop the reader first: on Windows it may own a pump thread blocked in a
        # read on the response descriptor.  ``PipeReader.close()`` wakes any
        # waiter and refuses a late result; it never closes the fd itself.
        self._reader.close()
        # Only the write end is safe to close here.  The two read descriptors are
        # deliberately left to process teardown: a pump (or the engine's reader
        # thread) may still be blocked in a read on one, and closing a descriptor
        # under a blocked read cannot reliably cancel that read -- the number could
        # then be reused while the stale read still holds it.  The resulting fd
        # leak is bounded by the test process' lifetime.
        if not self._request_write_closed:
            self._request_write_closed = True
            try:
                os.close(self._request_write)
            except OSError:
                pass
        self._thread.join(1.0)

    # -- writing -----------------------------------------------------------

    def send_raw(self, data: bytes) -> None:
        total = 0
        while total < len(data):
            total += os.write(self._request_write, data[total:])

    def send(
        self,
        method: str,
        params: Optional[dict] = None,
        request_id: Optional[int] = None,
    ) -> int:
        if request_id is None:
            request_id = self._next_id
            self._next_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params or {},
        }
        self.send_raw(protocol.encode_frame(payload))
        return request_id

    def send_frame(self, payload: dict) -> int:
        self.send_raw(protocol.encode_frame(payload))
        return int(payload["id"])

    # -- reading -----------------------------------------------------------

    def _read_some(self, timeout: float) -> Optional[bytes]:
        return self._reader.read(timeout) or None

    def read_frame(self, timeout: float = 5.0) -> dict:
        deadline = time.monotonic() + timeout
        while b"\r\n\r\n" not in self._buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no frame header within %.1fs" % timeout)
            chunk = self._read_some(remaining)
            if chunk is None:
                raise TimeoutError("no frame header within %.1fs" % timeout)
            self._buffer += chunk

        header, _, rest = self._buffer.partition(b"\r\n\r\n")
        self._buffer = rest
        length = 0
        for line in header.split(b"\r\n"):
            name, _, raw = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(raw.strip())

        while len(self._buffer) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("incomplete frame body within %.1fs" % timeout)
            chunk = self._read_some(remaining)
            if chunk is None:
                raise TimeoutError("incomplete frame body within %.1fs" % timeout)
            self._buffer += chunk

        body = self._buffer[:length]
        self._buffer = self._buffer[length:]
        return json.loads(body.decode("utf-8"))

    def response_for(self, request_id: int, timeout: float = 5.0) -> dict:
        """Read frames until the response carrying ``request_id`` arrives."""
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no response for id %s" % request_id)
            frame = self.read_frame(remaining)
            if frame.get("id") == request_id:
                return frame
            self.unmatched.append(frame)

    # -- conveniences ------------------------------------------------------

    def initialize(self, timeout: float = 5.0) -> dict:
        return self.response_for(self.send("initialize"), timeout)

    def scan(self, path: str, timeout: float = 30.0) -> dict:
        return self.response_for(
            self.send("scan.file", {"path": path}), timeout
        )

    def ping_once(self) -> float:
        started = time.perf_counter()
        request_id = self.send("ping")
        self.response_for(request_id)
        return (time.perf_counter() - started) * 1000.0


def read_frames(harness: EngineHarness, count: int, timeout: float = 5.0) -> list[dict]:
    return [harness.read_frame(timeout) for _ in range(count)]


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        raise ValueError("percentile of an empty sample")
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return ordered[index]
