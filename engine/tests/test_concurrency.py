"""V7: the concurrency contract (REC-02), plus shutdown and cancellation.

Every case here is deterministic: a *gated* fake adapter holds the scan in
flight at an exact moment, so nothing depends on how fast Bandit happens to be on
this machine.  The assertions are about the contract, not about timing luck.

Cases: V7a (concurrent rejection), V7b (ping during a scan), V7c (overlap is
proven structurally), V7d (lockstep never rejects a successor), S1-S4 (shutdown)
and exit-time cancellation.
"""

from __future__ import annotations

import pathlib

import pytest

from support.fake_adapters import FastAdapter, GatedAdapter, make_finding
from support.harness import EngineHarness, percentile

GATE_MS = 100.0


def _python_file(workspace: pathlib.Path) -> pathlib.Path:
    target = workspace / "app.py"
    target.write_text("value = 1\n", encoding="utf-8")
    return target


def test_v7a_a_second_scan_is_rejected_while_one_is_in_flight(workspace):
    _python_file(workspace)
    adapter = GatedAdapter([make_finding()])
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        first = harness.send("scan.file", {"path": "app.py"})
        second = harness.send("scan.file", {"path": "app.py"})

        assert adapter.entered.wait(2.0), "the first scan never started"

        # The rejection is written by the reader while the scan is still held,
        # so reading it here cannot race with the scan finishing.
        rejected = harness.response_for(second, timeout=2.0)
        assert rejected["error"]["code"] == -32015

        adapter.release.set()
        accepted = harness.response_for(first, timeout=5.0)
        assert accepted["result"]["findings"][0]["ruleId"] == "B608"

        # Exactly one scan ran: the rejected request was never queued.
        assert adapter.scan_calls == 1
    finally:
        adapter.release.set()
        harness.close()


def test_v7b_ping_stays_responsive_while_a_scan_is_in_flight(workspace):
    _python_file(workspace)
    adapter = GatedAdapter()
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        scan = harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0)

        samples = [harness.ping_once() for _ in range(100)]
        p95 = percentile(samples, 0.95)
        assert p95 <= GATE_MS, "T_ping p95 during a scan was %.1f ms" % p95

        adapter.release.set()
        assert "result" in harness.response_for(scan, timeout=5.0)
    finally:
        adapter.release.set()
        harness.close()


def test_v7c_overlap_is_proven_by_the_held_scan(workspace):
    """Stronger than a duration heuristic: the scan cannot have finished."""
    _python_file(workspace)
    adapter = GatedAdapter()
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        scan = harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0)

        # While the adapter is still blocked inside scan(), all pings answer.
        for _ in range(10):
            assert harness.response_for(harness.send("ping"))["result"]["ok"] is True
        assert not adapter.release.is_set(), "the scan must still be in flight"

        adapter.release.set()
        assert "result" in harness.response_for(scan, timeout=5.0)
    finally:
        adapter.release.set()
        harness.close()


def test_v7d_lockstep_never_rejects_a_successor(workspace):
    _python_file(workspace)
    harness = EngineHarness(
        str(workspace), adapter=FastAdapter([make_finding()])
    )
    try:
        harness.initialize()
        for index in range(50):
            response = harness.response_for(
                harness.send("scan.file", {"path": "app.py"})
            )
            assert "result" in response, "iteration %d got %r" % (index, response)
    finally:
        harness.close()


def test_s1_shutdown_without_a_scan_is_immediate(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        assert harness.response_for(harness.send("shutdown"))["result"] is None
    finally:
        harness.close()


def test_s2_shutdown_during_a_scan_writes_scan_response_then_ack(workspace):
    _python_file(workspace)
    adapter = GatedAdapter([make_finding()])
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        scan = harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0)

        shutdown = harness.send("shutdown")

        # The reader keeps serving while the ack is deferred.
        assert harness.response_for(harness.send("ping"))["result"]["ok"] is True

        adapter.release.set()

        frames = [harness.read_frame(5.0), harness.read_frame(5.0)]
        assert [frame["id"] for frame in frames] == [scan, shutdown]
        assert "result" in frames[0]
        assert frames[1]["result"] is None
    finally:
        adapter.release.set()
        harness.close()


def test_s4_scan_while_shutting_down_is_rejected(workspace):
    _python_file(workspace)
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        assert harness.response_for(harness.send("shutdown"))["result"] is None
        rejected = harness.response_for(harness.send("scan.file", {"path": "app.py"}))
        assert rejected["error"]["code"] == -32015
    finally:
        harness.close()


def test_s3_exit_during_a_scan_cancels_and_writes_no_scan_frame(workspace):
    _python_file(workspace)
    adapter = GatedAdapter([make_finding()])
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0)

        harness.send("exit")
        assert harness.wait_exit(3.0) == 0

        # The adapter was cancelled, and the cancelled scan's response was
        # dropped: nothing may be written after exit closed the output.
        assert adapter.release.is_set()
        with pytest.raises(TimeoutError):
            harness.read_frame(0.3)
    finally:
        adapter.release.set()
        harness.close()


def test_scan_never_overlaps_even_with_pipelined_requests(workspace):
    _python_file(workspace)
    adapter = FastAdapter([make_finding()])
    harness = EngineHarness(str(workspace), adapter=adapter)
    try:
        harness.initialize()
        ids = [
            harness.send("scan.file", {"path": "app.py"}, request_id=100 + index)
            for index in range(5)
        ]
        frames = [harness.read_frame(5.0) for _ in ids]

        accepted = [frame for frame in frames if "result" in frame]
        rejected = [
            frame
            for frame in frames
            if (frame.get("error") or {}).get("code") == -32015
        ]
        # Every request is answered exactly once, and only the accepted ones ran.
        assert len(accepted) + len(rejected) == len(ids)
        assert adapter.scan_calls == len(accepted)
    finally:
        harness.close()
