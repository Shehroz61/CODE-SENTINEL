"""P2 H1: the bounded asynchronous output writer.

These tests use fake sinks, so every window is deterministic: a sink that blocks
in ``write`` holds a frame in flight at an exact moment, and a sink that records
shows the wire order.
"""

from __future__ import annotations

import threading
import time

from sentinel_engine.output import (
    COMPLETED,
    FAILED,
    OutputWriter,
)


class _RecordingSink:
    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.closed = False
        self.close_calls = 0

    def write(self, data: bytes) -> bool:
        self.writes.append(data)
        return True

    def close(self) -> None:
        self.close_calls += 1
        self.closed = True


class _BlockingSink(_RecordingSink):
    def __init__(self) -> None:
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def write(self, data: bytes) -> bool:
        self.writes.append(data)
        self.started.set()
        assert self.release.wait(5.0), "test never released the blocked write"
        return True


def _wait_for(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.001)
    raise AssertionError("condition was not reached within %.1fs" % timeout)


def _submit_in_thread(writer: OutputWriter, data: bytes, **kwargs):
    result: dict = {}

    def run() -> None:
        result["ticket"] = writer.submit(data, **kwargs)

    thread = threading.Thread(target=run, name="test-submit", daemon=True)
    thread.start()
    return thread, result


def test_frames_complete_in_fifo_order():
    sink = _RecordingSink()
    writer = OutputWriter(sink)
    try:
        tickets = [writer.submit(data) for data in (b"one", b"two", b"three")]

        assert [ticket.state for ticket in tickets] == [COMPLETED] * 3
        assert sink.writes == [b"one", b"two", b"three"]
    finally:
        writer.poison()


def test_one_pending_plus_one_inflight_is_the_capacity():
    sink = _BlockingSink()
    writer = OutputWriter(sink)
    first_thread, first_result = _submit_in_thread(writer, b"first")
    try:
        assert sink.started.wait(2.0)

        second_thread, second_result = _submit_in_thread(writer, b"second")
        _wait_for(lambda: writer.pending is not None)

        # A third frame cannot be enqueued: the pending slot is occupied, so it
        # times out and fails without poisoning the channel.
        third = writer.submit(b"third", timeout=0.05)
        assert third.state == FAILED
        assert writer.poisoned is False
        assert writer.pending is not None

        sink.release.set()
        first_thread.join(3.0)
        second_thread.join(3.0)

        assert first_result["ticket"].state == COMPLETED
        assert second_result["ticket"].state == COMPLETED
        assert sink.writes == [b"first", b"second"]
    finally:
        sink.release.set()
        writer.poison()


def test_poison_prevents_a_pending_frame_from_starting():
    sink = _BlockingSink()
    writer = OutputWriter(sink)
    first_thread, first_result = _submit_in_thread(writer, b"inflight")
    try:
        assert sink.started.wait(2.0)
        second_thread, second_result = _submit_in_thread(writer, b"pending")
        _wait_for(lambda: writer.pending is not None)

        writer.poison()

        # The pending waiter is released and its frame can never start.
        second_thread.join(2.0)
        assert not second_thread.is_alive()
        assert second_result["ticket"].state == FAILED

        sink.release.set()
        first_thread.join(3.0)

        assert first_result["ticket"].state == FAILED
        assert sink.writes == [b"inflight"]
    finally:
        sink.release.set()
        writer.poison()


def test_a_withdrawn_pending_ticket_never_writes_later():
    sink = _BlockingSink()
    writer = OutputWriter(sink)
    first_thread, _ = _submit_in_thread(writer, b"first")
    try:
        assert sink.started.wait(2.0)

        withdrawn = writer.submit(b"withdrawn", timeout=0.02)
        assert withdrawn.state == FAILED

        sink.release.set()
        first_thread.join(3.0)

        assert sink.writes == [b"first"]
        assert writer.poisoned is False
    finally:
        sink.release.set()
        writer.poison()


def test_poison_releases_waiters_even_while_the_writer_is_blocked():
    sink = _BlockingSink()
    writer = OutputWriter(sink)
    first_thread, first_result = _submit_in_thread(writer, b"inflight")
    try:
        assert sink.started.wait(2.0)
        second_thread, second_result = _submit_in_thread(writer, b"pending")
        _wait_for(lambda: writer.pending is not None)

        started = time.monotonic()
        writer.poison()
        second_thread.join(1.0)
        first_thread.join(1.0)
        elapsed = time.monotonic() - started

        assert not second_thread.is_alive()
        assert not first_thread.is_alive()
        assert second_result["ticket"].state == FAILED
        assert first_result["ticket"].state == FAILED
        assert elapsed < 1.0, "poison waited for the blocked writer"
    finally:
        sink.release.set()
        writer.poison()


def test_close_does_not_close_the_descriptor_under_an_active_write():
    sink = _BlockingSink()
    writer = OutputWriter(sink)
    first_thread, _ = _submit_in_thread(writer, b"inflight")
    try:
        assert sink.started.wait(2.0)

        writer.close()

        # The descriptor may still be inside os.write: it is latched closed
        # logically, never os.close()d underneath the writer.
        assert sink.close_calls == 0
        assert sink.closed is True

        sink.release.set()
        first_thread.join(3.0)
        assert sink.close_calls == 0
    finally:
        sink.release.set()
        writer.poison()


def test_seal_after_writes_one_frame_then_poisons_the_channel():
    sink = _RecordingSink()
    writer = OutputWriter(sink)
    try:
        sealed = writer.submit(b"fatal", seal_after=True)
        assert sealed.state == COMPLETED

        later = writer.submit(b"later")
        assert later.state == FAILED
        assert writer.poisoned is True
        assert sink.writes == [b"fatal"]
    finally:
        writer.poison()
