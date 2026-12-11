"""P2: deterministic cancellation, bounded drain and termination guarantees.

The adapter tests replace ``subprocess`` with a fake that lets a test hold a
spawn or a communication at an exact moment, so each cancellation window is
exercised deterministically rather than by racing a real child.  The server
tests use the in-process harness and the fake adapters, and assert bookkeeping
and exit codes rather than timing luck.

Cases: cancellation before spawn, during spawn and during communication; the
bounded post-kill drain; adapter and server termination idempotence; an
unexpected reader-thread unwind (``EXIT_INTERNAL``); a worker ``BaseException``;
``KeyboardInterrupt``/``SystemExit`` semantics; cancellation Event publication;
and terminal bookkeeping for a queued scan that never runs.
"""

from __future__ import annotations

import subprocess
import threading
import time
from concurrent.futures import Future

import pytest

from sentinel_engine.adapters import bandit as bandit_module
from sentinel_engine.adapters.bandit import (
    TERMINATED_CONFIRMED,
    TERMINATED_UNCONFIRMED,
    BanditAdapter,
    ScannerUnavailable,
)
from sentinel_engine.server import EXIT_INTERNAL
from support.fake_adapters import FastAdapter
from support.harness import EngineHarness


# -- fakes --------------------------------------------------------------------


class _KillableProcess:
    """``communicate()`` waits until the process is killed, then reports clean."""

    def __init__(self, stdout: bytes = b'{"results": []}') -> None:
        self.returncode = None
        self.kill_calls = 0
        self.communicate_calls = 0
        self._stdout = stdout

    def poll(self):
        return self.returncode

    def kill(self) -> None:
        self.kill_calls += 1
        if self.returncode is None:
            self.returncode = -9

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        if self.returncode is None:
            time.sleep(0.005)
            raise subprocess.TimeoutExpired(cmd=["bandit"], timeout=timeout or 0)
        return self._stdout, b""


class _StubbornProcess:
    """Never exits, never reaps: every ``communicate()`` times out."""

    def __init__(self) -> None:
        self.returncode = None
        self.kill_calls = 0
        self.communicate_calls = 0

    def poll(self):
        return None

    def kill(self) -> None:
        self.kill_calls += 1

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        if timeout:
            time.sleep(timeout)
        raise subprocess.TimeoutExpired(cmd=["bandit"], timeout=timeout or 0)


class _ExplodingProcess:
    """``communicate()`` raises an unexpected error while the child is alive."""

    def __init__(self) -> None:
        self.returncode = None
        self.kill_calls = 0
        self.communicate_calls = 0

    def poll(self):
        return self.returncode

    def kill(self) -> None:
        self.kill_calls += 1
        self.returncode = -9

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        if self.returncode is None:
            raise RuntimeError("pipe failed")
        return b'{"results": []}', b""


class _FakeSubprocess:
    """Stands in for the ``subprocess`` module the adapter imports."""

    DEVNULL = subprocess.DEVNULL
    PIPE = subprocess.PIPE
    STDOUT = subprocess.STDOUT
    TimeoutExpired = subprocess.TimeoutExpired

    def __init__(self, factory) -> None:
        self._factory = factory
        self.popen_calls: list[tuple[list[str], dict]] = []

    def Popen(self, argv, **kwargs):  # noqa: N802 - mirrors the stdlib name
        self.popen_calls.append((list(argv), dict(kwargs)))
        return self._factory(argv, kwargs)


def _adapter(monkeypatch, tmp_path, factory, **kwargs):
    fake = _FakeSubprocess(factory)
    monkeypatch.setattr(bandit_module, "subprocess", fake)
    monkeypatch.setattr(
        bandit_module.importlib.metadata, "version", lambda name: "1.9.4"
    )
    adapter = BanditAdapter(str(tmp_path), **kwargs)
    return adapter, fake


def _scan_in_thread(adapter, path="app.py"):
    result: dict = {}

    def run() -> None:
        try:
            adapter.scan(path)
        except ScannerUnavailable as exc:
            result["error"] = str(exc)
        except BaseException as exc:  # surface unexpected failures to the test
            result["unexpected"] = exc

    thread = threading.Thread(target=run, name="test-scan", daemon=True)
    thread.start()
    return thread, result


def _wait_for(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.001)
    raise AssertionError("condition was not reached within %.1fs" % timeout)


# -- adapter: cancellation before spawn ---------------------------------------


def test_cancel_before_spawn_prevents_popen(monkeypatch, tmp_path):
    def factory(argv, kwargs):
        pytest.fail("Popen must not be called after cancellation")

    adapter, fake = _adapter(monkeypatch, tmp_path, factory)
    adapter.cancel()

    with pytest.raises(ScannerUnavailable) as excinfo:
        adapter.scan("app.py")

    assert "cancelled" in str(excinfo.value)
    assert fake.popen_calls == []
    assert adapter.cancelled is True


# -- adapter: cancellation during spawn ---------------------------------------


def test_cancel_during_spawn_is_observed_once_the_child_is_published(
    monkeypatch, tmp_path
):
    entered = threading.Event()
    release = threading.Event()
    process = _KillableProcess()

    def factory(argv, kwargs):
        entered.set()
        assert release.wait(5.0), "spawn release was never signalled"
        return process

    adapter, fake = _adapter(monkeypatch, tmp_path, factory)
    worker, result = _scan_in_thread(adapter)

    assert entered.wait(2.0), "the spawn never started"

    # cancel() latches before it blocks on the adapter lock.  Wait for the latch
    # so the outcome cannot depend on which thread runs first after release.
    canceller = threading.Thread(target=adapter.cancel, name="test-cancel", daemon=True)
    canceller.start()
    _wait_for(lambda: adapter.cancelled)
    release.set()

    canceller.join(5.0)
    worker.join(5.0)

    assert not worker.is_alive(), "the scan never finished after cancellation"
    assert len(fake.popen_calls) == 1
    assert process.kill_calls >= 1
    assert "cancelled" in result.get("error", "")


# -- adapter: cancellation during communicate ---------------------------------


def test_cancel_during_communicate_stops_the_wait(monkeypatch, tmp_path):
    process = _KillableProcess()
    adapter, _fake = _adapter(monkeypatch, tmp_path, lambda argv, kwargs: process)

    worker, result = _scan_in_thread(adapter)
    _wait_for(lambda: process.communicate_calls >= 1)

    adapter.cancel()
    worker.join(5.0)

    assert not worker.is_alive()
    assert process.kill_calls == 1
    assert "cancelled" in result.get("error", "")


# -- adapter: bounded post-kill drain -----------------------------------------


def test_post_kill_drain_is_bounded(monkeypatch, tmp_path):
    process = _StubbornProcess()
    adapter, _fake = _adapter(
        monkeypatch,
        tmp_path,
        lambda argv, kwargs: process,
        timeout_s=5.0,
    )
    monkeypatch.setattr(bandit_module, "DRAIN_TIMEOUT_S", 0.1)

    worker, result = _scan_in_thread(adapter)
    _wait_for(lambda: process.communicate_calls >= 1)

    started = time.monotonic()
    adapter.cancel()
    worker.join(5.0)
    elapsed = time.monotonic() - started

    assert not worker.is_alive(), "the scan blocked on an unbounded drain"
    assert elapsed < 2.0, "post-kill drain took %.2fs (unbounded?)" % elapsed
    # A stubborn child has no reaped status, so both cancel() and the latch
    # check in the wait loop may issue a kill; only the bound matters here.
    assert process.kill_calls >= 1
    assert "cancelled" in result.get("error", "")
    # The drain was attempted, not skipped.
    assert process.communicate_calls >= 2


# -- adapter: reaping evidence ------------------------------------------------


def test_cancellation_with_an_observed_exit_is_terminated_confirmed(
    monkeypatch, tmp_path
):
    process = _KillableProcess()
    adapter, _fake = _adapter(monkeypatch, tmp_path, lambda argv, kwargs: process)

    worker, result = _scan_in_thread(adapter)
    _wait_for(lambda: process.communicate_calls >= 1)

    adapter.cancel()
    worker.join(5.0)

    assert "cancelled" in result.get("error", "")
    assert adapter.last_termination_outcome == TERMINATED_CONFIRMED


def test_a_drain_timeout_is_recorded_terminated_unconfirmed(monkeypatch, tmp_path):
    process = _StubbornProcess()
    adapter, _fake = _adapter(
        monkeypatch,
        tmp_path,
        lambda argv, kwargs: process,
        timeout_s=5.0,
    )
    monkeypatch.setattr(bandit_module, "DRAIN_TIMEOUT_S", 0.1)

    worker, result = _scan_in_thread(adapter)
    _wait_for(lambda: process.communicate_calls >= 1)

    adapter.cancel()
    worker.join(5.0)

    assert "cancelled" in result.get("error", "")
    # No exit status was ever observed, so reaping must not be claimed.
    assert adapter.last_termination_outcome == TERMINATED_UNCONFIRMED


def test_a_normal_scan_records_confirmed_reaping(monkeypatch, tmp_path):
    process = _KillableProcess()
    process.returncode = 0  # already exited, with an observable status
    adapter, _fake = _adapter(monkeypatch, tmp_path, lambda argv, kwargs: process)

    findings, _version = adapter.scan("app.py")

    assert findings == []
    assert adapter.last_termination_outcome == TERMINATED_CONFIRMED


class _CleanupExplodingProcess:
    """``communicate()`` fails unexpectedly and cleanup also fails."""

    def __init__(self) -> None:
        self.returncode = None
        self.kill_calls = 0
        self.communicate_calls = 0

    def poll(self):
        return self.returncode

    def kill(self) -> None:
        self.kill_calls += 1
        raise RuntimeError("kill failed")

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        raise OSError("original communication failure")


def test_unexpected_communication_error_still_cleans_up_the_child(
    monkeypatch, tmp_path
):
    process = _ExplodingProcess()
    adapter, _fake = _adapter(monkeypatch, tmp_path, lambda argv, kwargs: process)

    with pytest.raises(RuntimeError):
        adapter.scan("app.py")

    assert process.kill_calls == 1, "the child was orphaned by an unexpected unwind"
    # M2: after an unexpected communicate exception the cleanup path must not
    # call communicate() again; poll() is the only evidence it may use.
    assert process.communicate_calls == 1
    assert adapter.last_termination_outcome == TERMINATED_CONFIRMED


def test_scan_timeout_calls_communicate_once_more_for_the_bounded_drain(
    monkeypatch, tmp_path
):
    process = _StubbornProcess()
    adapter, _fake = _adapter(
        monkeypatch,
        tmp_path,
        lambda argv, kwargs: process,
        timeout_s=0.001,
    )
    monkeypatch.setattr(bandit_module, "DRAIN_TIMEOUT_S", 0.01)

    with pytest.raises(ScannerUnavailable) as excinfo:
        adapter.scan("app.py")

    assert "timed out" in str(excinfo.value)
    # One wait that timed out, then exactly one bounded drain attempt.
    assert process.communicate_calls == 2
    assert process.kill_calls >= 1
    assert adapter.last_termination_outcome == TERMINATED_UNCONFIRMED


def test_cleanup_failure_does_not_replace_the_original_exception(
    monkeypatch, tmp_path
):
    process = _CleanupExplodingProcess()
    adapter, _fake = _adapter(monkeypatch, tmp_path, lambda argv, kwargs: process)

    with pytest.raises(OSError, match="original communication failure"):
        adapter.scan("app.py")

    assert process.communicate_calls == 1, "communicate() was retried after failing"
    assert process.kill_calls == 1, "cleanup was not attempted"


# -- adapter: termination idempotence ----------------------------------------


def test_adapter_cancel_is_idempotent(monkeypatch, tmp_path):
    process = _KillableProcess()
    adapter, _fake = _adapter(monkeypatch, tmp_path, lambda argv, kwargs: process)

    worker, result = _scan_in_thread(adapter)
    _wait_for(lambda: process.communicate_calls >= 1)

    adapter.cancel()
    adapter.cancel()
    worker.join(5.0)

    assert process.kill_calls == 1
    assert "cancelled" in result.get("error", "")


# -- server: cancellation Event and termination idempotence ------------------


def test_exit_sets_the_server_cancellation_event(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        assert harness.server._cancelled_event.is_set() is False
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
        assert harness.server._cancelled_event.is_set() is True
    finally:
        harness.close()


def test_server_termination_is_idempotent(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0

        # A second call must be a no-op: no exception, no reopened writer.
        harness.server._terminate()
        assert harness.output.closed is True
        assert harness.server._cancelled_event.is_set() is True
    finally:
        harness.close()


# -- server: unexpected reader-thread unwind ---------------------------------


class _Panic(BaseException):
    """A BaseException that is deliberately not an Exception."""


class _UnwindAdapter:
    def __init__(self) -> None:
        self.cancelled = False

    def available(self) -> bool:
        raise _Panic("reader unwind")

    def version(self) -> str:
        return "0.0.0"

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def cancel(self) -> None:
        self.cancelled = True

    def scan(self, path: str):
        raise AssertionError("a cancelled/unwinding engine must not scan")


def test_unexpected_server_unwind_exits_five_with_one_diagnostic(
    workspace, capsys
):
    (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
    adapter = _UnwindAdapter()
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        harness.send("scan.file", {"path": "app.py"})

        assert harness.wait_exit(3.0) == EXIT_INTERNAL == 5
        assert adapter.cancelled is True, "bounded cleanup never cancelled the adapter"
        assert harness.output.closed is True

        err = capsys.readouterr().err
        diagnostics = [line for line in err.splitlines() if "[internal]" in line]
        assert len(diagnostics) == 1
    finally:
        harness.close()


# -- server: worker BaseException --------------------------------------------


class _BaseErrorAdapter:
    def available(self) -> bool:
        return True

    def version(self) -> str:
        return "0.0.0"

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def cancel(self) -> None:
        return None

    def scan(self, path: str):
        raise _Panic("worker panic")


def test_worker_baseexception_is_answered_and_bookkeeping_completes(workspace):
    (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
    harness = EngineHarness(str(workspace), adapter=_BaseErrorAdapter())
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "app.py"})
        )
        assert response["error"]["code"] == -32603
        assert isinstance(response["error"]["data"]["detailId"], str)

        # The scan reaches a terminal bookkeeping state.  Output is written by
        # the asynchronous writer, so the frame can be visible just before the
        # worker finishes its tail; the completion event is the contract here.
        assert harness.server._scan_done.wait(2.0) is True
        assert harness.server._scan_inflight is False
        assert harness.response_for(harness.send("ping"))["result"]["ok"] is True

        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()


# -- server: SystemExit keeps its meaning but not the hang -------------------


class _SystemExitAdapter:
    def available(self) -> bool:
        return True

    def version(self) -> str:
        return "0.0.0"

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def cancel(self) -> None:
        return None

    def scan(self, path: str):
        raise SystemExit(9)


def test_worker_systemexit_is_preserved_and_bookkeeping_completes(workspace):
    (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
    harness = EngineHarness(str(workspace), adapter=_SystemExitAdapter())
    try:
        harness.initialize()
        harness.send("scan.file", {"path": "app.py"})

        # SystemExit is not converted into an internal error: no response is
        # written, but the worker-done event must still be set.
        assert harness.server._scan_done.wait(2.0) is True
        assert harness.server._scan_inflight is False

        assert harness.response_for(harness.send("ping"))["result"]["ok"] is True
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()


class _KeyboardInterruptAdapter:
    def available(self) -> bool:
        return True

    def version(self) -> str:
        return "0.0.0"

    def describe(self) -> dict:
        return {"name": "fake", "version": "0.0.0"}

    def cancel(self) -> None:
        return None

    def scan(self, path: str):
        raise KeyboardInterrupt()


def test_worker_keyboardinterrupt_is_preserved_and_bookkeeping_completes(workspace):
    (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
    harness = EngineHarness(str(workspace), adapter=_KeyboardInterruptAdapter())
    try:
        harness.initialize()
        harness.send("scan.file", {"path": "app.py"})

        # KeyboardInterrupt is not converted into an internal error: no response
        # is written, but the bookkeeping event must still be signalled.
        assert harness.server._scan_done.wait(2.0) is True
        assert harness.server._scan_inflight is False

        assert harness.response_for(harness.send("ping"))["result"]["ok"] is True
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()


# -- server: a queued scan cancelled at shutdown still finishes --------------


def test_cancelled_queued_scan_reaches_terminal_bookkeeping(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        server = harness.server
        server._scan_inflight = True
        server._scan_done.clear()

        future: Future = Future()
        assert future.cancel() is True
        server._on_future_done(future)

        assert server._scan_inflight is False
        assert server._scan_done.is_set()
    finally:
        harness.close()
