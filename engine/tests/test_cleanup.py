"""Cleanup matrix C1-C5: only the engine's own child may ever be terminated.

Each test starts a decoy process and asserts it survives the engine's exit path.
A static guard then checks that no broad process matching exists in the engine at
all -- the project forbids ``pkill`` / ``pgrep -f`` / ``killall`` / image-name
matching, and this is where that prohibition is enforced rather than assumed.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

from support.fake_adapters import FastAdapter, GatedAdapter
from support.harness import EngineHarness

FORBIDDEN = (
    "pk" + "ill",
    "kil" + "lall",
    "pg" + "rep -f",
    "pg" + "rep -f |",
    "task" + "kill /IM",
)


def _decoy() -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(120)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
    process.wait(5)


def test_clean_exit_leaves_unrelated_processes_running(workspace):
    decoy = _decoy()
    try:
        harness = EngineHarness(str(workspace), adapter=FastAdapter())
        harness.initialize()
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
        harness.close()
        assert decoy.poll() is None, "the clean exit path killed an unrelated process"
    finally:
        _stop(decoy)


def test_fatal_framing_leaves_unrelated_processes_running(workspace):
    decoy = _decoy()
    try:
        harness = EngineHarness(str(workspace), adapter=FastAdapter())
        harness.send_raw(b"no-content-length\r\n\r\n")
        assert harness.read_frame(2.0)["error"]["code"] == -32002
        assert harness.wait_exit(2.0) == 3
        harness.close()
        assert decoy.poll() is None
    finally:
        _stop(decoy)


def test_fatal_framing_cancels_the_inflight_scan_and_keeps_the_exit_code(workspace):
    """H2: a framing fault during a scan must not orphan the scanner child.

    The adapter is gated, so the scan is provably still running when the broken
    frame arrives.  The assertions are about ordering as much as about absence:
    the fatal response is emitted, the child is cancelled, the worker is joined
    within the bounded exit policy, the exit code stays 3, nothing (in
    particular no scan response) follows the fatal frame, and an unrelated decoy
    process survives.
    """
    (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
    decoy = _decoy()
    adapter = GatedAdapter()
    try:
        harness = EngineHarness(str(workspace), adapter=adapter)
        harness.initialize()
        harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0), "the scan never started"

        # Fatal class F1 (no usable Content-Length) while the scan is in flight.
        harness.send_raw(b"no-content-length\r\n\r\n")

        fatal = harness.read_frame(2.0)
        assert fatal["id"] is None
        assert fatal["error"]["code"] == -32002

        assert harness.wait_exit(3.0) == 3
        assert adapter.cancelled is True, "the scan child was never cancelled"
        assert adapter.release.is_set(), "cancel did not release the pending scan"

        # No response may follow the fatal one; the engine has closed output by
        # the time wait_exit() returns, so this is deterministic, not a race.
        with pytest.raises(TimeoutError):
            harness.read_frame(0.5)

        harness.close()
        assert decoy.poll() is None, "the fatal framing path killed a decoy"
    finally:
        adapter.release.set()
        _stop(decoy)


def test_cancelled_scan_leaves_unrelated_processes_running(workspace):
    (workspace / "app.py").write_text("value = 1\n", encoding="utf-8")
    decoy = _decoy()
    adapter = GatedAdapter()
    try:
        harness = EngineHarness(str(workspace), adapter=adapter)
        harness.initialize()
        harness.send("scan.file", {"path": "app.py"})
        assert adapter.entered.wait(2.0)
        harness.send("exit")
        assert harness.wait_exit(3.0) == 0
        harness.close()
        assert decoy.poll() is None
    finally:
        adapter.release.set()
        _stop(decoy)


def test_engine_code_contains_no_broad_process_kills(repo_root):
    hits = []
    for path in sorted((repo_root / "engine" / "src").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for needle in FORBIDDEN:
            if needle in text:
                hits.append("%s: %s" % (path.name, needle))
    assert hits == []


def test_adapter_terminates_by_process_handle(repo_root):
    adapter = (
        repo_root
        / "engine"
        / "src"
        / "sentinel_engine"
        / "adapters"
        / "bandit.py"
    ).read_text(encoding="utf-8")
    assert "process.kill()" in adapter
    assert "shell=True" not in adapter
