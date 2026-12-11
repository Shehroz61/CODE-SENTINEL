"""P2 H2/M1/L2/L4: reader exceptions, unconditional scan completion, shutdown
FIFO acknowledgement and future-exception observation.

Everything here is deterministic: the gated adapter holds a scan at an exact
moment, and the reader exceptions are injected directly into the frame handler.
"""

from __future__ import annotations

import pathlib
from concurrent.futures import Future

import pytest

from support.fake_adapters import FastAdapter, GatedAdapter
from support.harness import EngineHarness


def _python_file(workspace: pathlib.Path) -> pathlib.Path:
    target = workspace / "app.py"
    target.write_text("value = 1\n", encoding="utf-8")
    return target


class _CancellableAdapter(FastAdapter):
    def __init__(self) -> None:
        super().__init__()
        self.cancelled = False

    def cancel(self) -> None:
        self.cancelled = True


@pytest.mark.parametrize("exception_type", [KeyboardInterrupt, SystemExit])
def test_reader_process_control_exception_cleans_up_then_reraises(
    workspace, exception_type
):
    adapter = _CancellableAdapter()
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        def boom(_body):
            raise exception_type()

        harness.server._handle_frame = boom
        harness.send("ping")

        # The harness records a re-raised process-control exception as -1; the
        # point is that bounded cleanup ran before the exception escaped.
        assert harness.wait_exit(3.0) == -1
        assert adapter.cancelled is True
        assert harness.output.closed is True
        assert harness.server._cancelled_event.is_set() is True
        assert harness.server._terminated is True
    finally:
        harness.close()


def test_finish_scan_clears_state_even_when_the_write_raises(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        server = harness.server
        server._scan_inflight = True
        server._scan_done.clear()
        server._pending_shutdown_ids = [77]

        def explode(_payload):
            raise RuntimeError("write exploded")

        server._write = explode

        with pytest.raises(RuntimeError, match="write exploded"):
            server._finish_scan({"jsonrpc": "2.0", "id": 1, "result": None})

        # Finalisation is unconditional.
        assert server._scan_inflight is False
        assert server._scan_done.is_set()
        assert server._pending_shutdown_ids == []
    finally:
        harness.close()


def test_multiple_shutdowns_during_a_scan_are_acked_once_in_fifo_order(workspace):
    _python_file(workspace)
    adapter = GatedAdapter()
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        scan = harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0)

        shutdown_ids = [
            harness.send("shutdown", request_id=200 + index) for index in range(3)
        ]

        adapter.release.set()

        frames = [harness.read_frame(5.0) for _ in range(4)]
        assert [frame["id"] for frame in frames] == [scan] + shutdown_ids
        assert "result" in frames[0]
        assert all(frame["result"] is None for frame in frames[1:])

        # Each request was acknowledged exactly once.
        with pytest.raises(TimeoutError):
            harness.read_frame(0.2)
    finally:
        adapter.release.set()
        harness.close()


def test_future_exception_is_observed_without_a_protocol_frame(workspace, capsys):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        future: Future = Future()
        future.set_exception(RuntimeError("worker vanished"))

        harness.server._on_future_done(future)

        err = capsys.readouterr().err
        assert "[future]" in err
        assert "RuntimeError" in err
        assert "worker vanished" in err
        # Observation is diagnostic only: no scan bookkeeping is invented for a
        # future that was not a cancelled queued scan.
        assert harness.server._scan_inflight is False
        assert harness.server._scan_done.is_set() is False
    finally:
        harness.close()
