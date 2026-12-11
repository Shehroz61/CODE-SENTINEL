"""Bandit adapter: one external process per scan, bounded and cancellable.

Rules that matter:

* the tool is invoked with an argument vector (never a shell), so a hostile file
  name cannot inject anything;
* the child is bounded by ``DEFAULT_TIMEOUT_S`` and is terminated **by PID**;
  this module contains no process-name matching of any kind;
* Bandit exits 0 when it is clean and 1 when it reports issues, so both are
  accepted -- anything else (crash, usage error, kill) is a scanner failure;
* a frame that arrived successfully is still not trusted until its JSON report
  parses into the stored shape: empty stdout, malformed JSON, a missing
  ``results`` member or an entry that violates the canonical schema is a
  failure, because a broken report must never become "no findings";
* every failure raises :class:`ScannerUnavailable`, which the server answers
  with ``-32014``.

Cancellation (P2) is a **sticky latch**, not a one-shot kill.  ``cancel()`` sets
a ``threading.Event`` that is never cleared, so a cancellation that arrives
before a spawn prevents that spawn, one that arrives during a spawn is observed
as soon as the child is published, and one that arrives during communication
stops the wait.  The adapter lock is a leaf mutex: it guards ``_process`` and
serialises "check the latch, spawn, publish" into one atomic step, and it is
**never held across** ``communicate()``, ``wait()`` or any blocking cleanup.

The scan deadline is fixed once, at the start of ``scan()``.  Cancellation
polling does not extend it: the remaining time is always measured against that
one deadline, and a short ``communicate()`` timeout is used only so the latch can
be observed between waits.  After a kill the drain is bounded as well, so a child
that ignores termination cannot hold the worker forever.  Issuing ``kill()`` is
not treated as proof of reaping: the bounded drain either reaps the child (its
exit status is then available) or the termination is recorded as
``TERMINATED_UNCONFIRMED``.  The outcome is never inferred from ``kill()``
alone, and the last observed outcome is exposed as ``last_termination_outcome``
for diagnostics and tests.
"""

from __future__ import annotations

import importlib.metadata
import json
import subprocess
import sys
import threading
import time
from typing import Optional

from ..findings import Finding, FindingSchemaError, normalize_bandit_report

__all__ = [
    "BanditAdapter",
    "ScannerUnavailable",
    "DEFAULT_TIMEOUT_S",
    "COMMUNICATE_POLL_S",
    "DRAIN_TIMEOUT_S",
    "SCANNER_NAME",
    "TERMINATED_CONFIRMED",
    "TERMINATED_UNCONFIRMED",
]

SCANNER_NAME = "bandit"
DEFAULT_TIMEOUT_S = 30.0

#: How long a single ``communicate()`` wait runs before the latch is checked
#: again.  Purely a cancellation responsiveness knob; it never extends the scan
#: deadline.
COMMUNICATE_POLL_S = 0.05

#: Ceiling on the post-kill drain.  A child that refuses to be reaped inside this
#: bound does not block the worker or the server's bounded shutdown.
DRAIN_TIMEOUT_S = 1.0

#: Recorded only when the child's exit status was observed: ``communicate()``
#: returned (or ``poll()`` produced a status), which means the process was
#: reaped.  ``kill()`` on its own is never evidence of this.
TERMINATED_CONFIRMED = "TERMINATED_CONFIRMED"

#: Recorded when the bounded post-kill drain expired without the child's exit
#: status.  The child has been asked to die, but reaping is unconfirmed and the
#: engine must not claim otherwise.
TERMINATED_UNCONFIRMED = "TERMINATED_UNCONFIRMED"

#: Bandit's documented successful exit statuses: 0 = no issues, 1 = issues
#: found.  ``2`` and above (including a negative status, which is how Python
#: reports "killed by signal") mean no trustworthy report exists.
SUCCESS_EXIT_CODES = frozenset({0, 1})


class ScannerUnavailable(RuntimeError):
    """The scanner could not produce a trustworthy result for this request."""


class ScannerProcess:
    def __init__(self, workspace: str, *, timeout_s: float = DEFAULT_TIMEOUT_S, name: str = SCANNER_NAME) -> None:
        self._workspace = workspace
        self._name = name
        self._timeout_s = timeout_s
        # Leaf mutex: guards _process only, never held across a blocking call.
        self._lock = threading.Lock()
        self._process: Optional[subprocess.Popen] = None
        # Sticky, thread-safe cancellation latch.  Never cleared.
        self._cancel_event = threading.Event()
        self._version: Optional[str] = None
        self._version_checked = False
        # Last termination outcome (a TERMINATED_* constant), or None if no
        # child has been terminated in this adapter's lifetime.
        self._last_termination_outcome: Optional[str] = None
        # Identity of the child already subjected to a bounded termination
        # attempt, so an exception-aware cleanup does not drain it twice.
        self._terminated_process: Optional[subprocess.Popen] = None
        # Child whose ``communicate()`` raised unexpectedly.  Its pipes may be
        # in an indeterminate state, so cleanup must never call
        # ``communicate()`` on it again; ``poll()`` is the only evidence used.
        self._communicate_failed: Optional[subprocess.Popen] = None

    # -- cancellation ------------------------------------------------------

    @property
    def cancelled(self) -> bool:
        """True once cancellation has been requested; it never goes back."""
        return self._cancel_event.is_set()

    @property
    def last_termination_outcome(self) -> Optional[str]:
        """The most recent ``TERMINATED_*`` outcome, or None before any child."""
        return self._last_termination_outcome

    def _record_termination(self, confirmed: bool) -> None:
        self._last_termination_outcome = (
            TERMINATED_CONFIRMED if confirmed else TERMINATED_UNCONFIRMED
        )

    def cancel(self) -> None:
        """Latch cancellation and terminate the running child, if any.

        Safe to call from any thread and idempotent: the latch is sticky, and a
        child that has already exited is not killed again (the ``poll()`` check
        runs under the lock, but the kill itself happens outside it).
        """
        # Latch first.  If a spawn is currently in progress the latch is already
        # set by the time this call blocks on the lock, and the published child
        # is killed as soon as the spawn section releases it.
        self._cancel_event.set()
        with self._lock:
            process = self._process
        self._terminate_process(process)

    @staticmethod
    def _terminate_process(process: Optional[subprocess.Popen]) -> None:
        # Terminate by handle only.  Never name matching, never shell.
        if process is None:
            return
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                # Already gone; nothing to do.
                pass

    def _spawn(self, argv: list[str], *, stdin=None, cwd=None, env=None) -> subprocess.Popen:
        """Spawn and publish atomically with the latch check.

        Holding the leaf lock across ``Popen`` is what keeps the check and the
        publication serialised, so a concurrent ``cancel()`` can never fall
        between them.  ``Popen`` is the only blocking call taken under the lock,
        and it is bounded by process creation, not by the child's lifetime.
        """
        with self._lock:
            if self._cancel_event.is_set():
                raise ScannerUnavailable(
                    "scanner unavailable: cancelled before start"
                )
            try:
                process = subprocess.Popen(
                    argv,
                    cwd=cwd or self._workspace,
                    stdin=subprocess.DEVNULL if stdin is None else stdin,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                )
            except OSError as exc:
                raise ScannerUnavailable(
                    "scanner unavailable: could not start %s"
                    % self._name
                ) from exc
            self._process = process
            return process

    # -- communication -----------------------------------------------------

    def _communicate(self, process: subprocess.Popen) -> tuple[bytes, bytes]:
        """Collect the child's output inside one fixed deadline.

        Each wait is short so the sticky latch is observed promptly; the total
        budget is the single deadline computed here, never extended.  On
        cancellation or timeout the child is terminated by handle and drained
        within ``DRAIN_TIMEOUT_S`` before the failure is raised.
        """
        deadline = time.monotonic() + self._timeout_s
        while True:
            if self._cancel_event.is_set():
                self._cleanup_quietly(process)
                raise ScannerUnavailable("scanner unavailable: cancelled")

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._cleanup_quietly(process)
                raise ScannerUnavailable(
                    "scanner unavailable: %s timed out after %.0fs"
                    % (self._name, self._timeout_s)
                )

            try:
                stdout, stderr = process.communicate(
                    timeout=min(remaining, COMMUNICATE_POLL_S)
                )
            except subprocess.TimeoutExpired:
                continue
            except BaseException:
                # The pipes are in an unknown state.  Record the child so the
                # cleanup path kills it by handle and probes ``poll()`` only --
                # never ``communicate()`` a second time -- then let the original
                # exception continue.
                self._communicate_failed = process
                raise

            if self._cancel_event.is_set():
                # The child finished in the same instant cancellation was
                # requested; do not hand back a report that must be dropped.
                raise ScannerUnavailable("scanner unavailable: cancelled")
            return stdout, stderr

    def _terminate_and_record(self, process: subprocess.Popen) -> None:
        """Terminate by handle, drain within the bound, then record the outcome.

        At most one bounded attempt is made per child: the cancellation/timeout
        path in ``_communicate`` and the exception-aware path in ``scan`` must
        not each pay ``DRAIN_TIMEOUT_S`` for the same process.
        """
        with self._lock:
            if self._terminated_process is process:
                return
            self._terminated_process = process
            communicate_unusable = self._communicate_failed is process
        self._terminate_process(process)
        self._record_termination(
            self._drain(process, allow_communicate=not communicate_unusable)
        )

    def _cleanup_quietly(self, process: subprocess.Popen) -> None:
        """Terminate on a path that is about to raise its own failure.

        A cleanup failure must not replace the exception the caller is about to
        report (cancellation, timeout, or the original communication error).
        """
        try:
            self._terminate_and_record(process)
        except BaseException:
            pass

    def _ensure_terminated(self, process: subprocess.Popen) -> None:
        """Exception-aware cleanup: never leave a child behind on an unwind.

        Called from ``scan()`` when communication failed for any reason other
        than the cancellation/timeout paths (which already cleaned up).  It is
        idempotent: a child with an observable exit status is not killed again.
        The recorded outcome is based on observable process state only.
        """
        self._terminate_and_record(process)

    @staticmethod
    def _drain(process: subprocess.Popen, *, allow_communicate: bool = True) -> bool:
        """Reap what the killed child has left, but never wait unboundedly.

        ``DRAIN_TIMEOUT_S`` is the ceiling.  Returns True only when the child's
        exit status was observed (``communicate`` returned without raising, or
        ``poll`` reports a status).  A timed-out drain returns False: the child
        has been *asked* to die, and this method does not pretend it was reaped.

        ``allow_communicate=False`` is used after an unexpected ``communicate()``
        exception: the pipes are untrustworthy, so this method never re-enters
        ``communicate()`` and relies on ``poll()`` alone.
        """
        if not allow_communicate:
            return process.poll() is not None
        try:
            process.communicate(timeout=DRAIN_TIMEOUT_S)
        except BaseException:
            # A timeout, a gone handle/pipe or any other unwind: only an
            # observed exit status counts as evidence that the child was reaped.
            return process.poll() is not None
        return process.poll() is not None

    def run(self, argv: list[str], *, stdin=None, cwd=None, env=None) -> tuple[bytes, int]:
        process = self._spawn(argv, stdin=stdin, cwd=cwd, env=env)
        try:
            try:
                stdout, _stderr = self._communicate(process)
            except BaseException:
                # Any unwind -- cancellation, timeout or an unexpected pipe
                # failure -- still owns the child: kill it by handle and drain
                # it within the bound before the original exception continues.
                # A cleanup failure must not replace the original exception.
                try:
                    self._ensure_terminated(process)
                except BaseException:
                    pass
                raise
        finally:
            with self._lock:
                self._process = None

        # ``communicate()`` returned, so the child exited and was reaped: this
        # is the only place normal completion is recorded as confirmed.
        self._record_termination(True)

        return stdout, process.returncode


class BanditAdapter(ScannerProcess):
    # -- identity ----------------------------------------------------------

    def version(self) -> Optional[str]:
        if not self._version_checked:
            self._version_checked = True
            try:
                self._version = importlib.metadata.version(SCANNER_NAME)
            except importlib.metadata.PackageNotFoundError:
                self._version = None
        return self._version

    def available(self) -> bool:
        return self.version() is not None

    def describe(self) -> dict:
        return {"name": SCANNER_NAME, "version": self.version()}

    def scan(self, path: str) -> tuple[list[Finding], str]:
        version = self.version()
        if version is None:
            raise ScannerUnavailable(
                "scanner unavailable: %s is not installed" % SCANNER_NAME
            )
        if self._cancel_event.is_set():
            raise ScannerUnavailable("scanner unavailable: cancelled before start")

        argv = [sys.executable, "-I", "-m", SCANNER_NAME, "-q", "-f", "json", path]
        stdout, returncode = self.run(argv)

        # Exit status first: a crash can still leave readable JSON on stdout, and
        # that partial report must not be treated as an authoritative result.
        if returncode not in SUCCESS_EXIT_CODES:
            raise ScannerUnavailable(
                "scanner unavailable: %s exited with status %s"
                % (SCANNER_NAME, returncode)
            )

        if not stdout.strip():
            raise ScannerUnavailable(
                "scanner unavailable: %s produced no report (exit status %s)"
                % (SCANNER_NAME, returncode)
            )

        try:
            report = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ScannerUnavailable(
                "scanner unavailable: unparsable %s report" % self._name
            ) from exc

        if not isinstance(report, dict):
            raise ScannerUnavailable(
                "scanner unavailable: %s report is not a JSON object" % SCANNER_NAME
            )
        if not isinstance(report.get("results"), list):
            raise ScannerUnavailable(
                "scanner unavailable: %s report has no usable 'results' list"
                % SCANNER_NAME
            )
        if report.get("errors"):
            raise ScannerUnavailable("scanner unavailable: Bandit could not analyse the requested file")

        try:
            findings = normalize_bandit_report(report, workspace=self._workspace)
        except FindingSchemaError as exc:
            raise ScannerUnavailable(
                "scanner unavailable: %s report does not fit the canonical "
                "schema" % self._name
            ) from exc

        return [
            finding.model_copy(update={"message": "Possible hardcoded secret. The matching value is omitted."})
            if finding.ruleId in {"B105", "B106", "B107"} else finding
            for finding in findings
        ], version
