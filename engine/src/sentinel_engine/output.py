"""Bounded asynchronous output writer (P2 H1).

The engine writes frames from two threads: the reader (inline responses) and the
single scan worker.  A synchronous ``os.write`` to a pipe that nobody drains can
block forever, which used to make termination wait on a write.  This module puts
one daemon writer thread between the callers and the descriptor:

* at most **one pending** frame and **one in-flight** frame exist at any time;
* callers keep FIFO order: a frame is written in the order it was submitted;
* ``submit`` waits for its own frame to reach a terminal state, bounded by the
  two-second write deadline (``WRITE_TIMEOUT_S``);
* a ticket that cannot be withdrawn safely at its deadline poisons the channel;
* poison is sticky, fails every pending ticket and prevents any pending ticket
  from starting afterwards;
* the writer lock is never held across ``os.write``, and neither ``poison`` nor
  ``close`` waits for the writer thread, so termination is never held up by a
  blocked write;
* the descriptor is never closed while the writer may still be inside
  ``os.write``.  When that cannot be ruled out the output object is only
  *logically* closed and the descriptor is left to process teardown.

Ticket states are a small atomic model: ``pending`` -> ``started`` ->
``completed`` or ``failed``.  A ticket that fails while still ``pending`` is
never written afterwards; one already inside ``os.write`` cannot be recalled,
which is why that case poisons the channel instead of pretending the frame did
not happen.
"""

from __future__ import annotations

import threading
import time
from typing import Optional

__all__ = [
    "WRITE_TIMEOUT_S",
    "PENDING",
    "STARTED",
    "COMPLETED",
    "FAILED",
    "WriteTicket",
    "OutputWriter",
]

#: Bounded write deadline.  A frame that cannot be written inside this window
#: poisons the channel; keeping the existing two-second bound is deliberate.
WRITE_TIMEOUT_S = 2.0

PENDING = "pending"
STARTED = "started"
COMPLETED = "completed"
FAILED = "failed"


class WriteTicket:
    """One frame's atomic state and completion signal."""

    __slots__ = ("data", "state", "done", "seal")

    def __init__(self, data: bytes, *, seal: bool = False) -> None:
        self.data = data
        self.state = PENDING
        self.done = threading.Event()
        self.seal = seal

    @property
    def succeeded(self) -> bool:
        return self.state == COMPLETED


class OutputWriter:
    def __init__(
        self, sink, *, write_timeout_s: float = WRITE_TIMEOUT_S
    ) -> None:
        self._sink = sink
        self._write_timeout_s = write_timeout_s
        self._cond = threading.Condition(threading.Lock())
        self._pending: Optional[WriteTicket] = None
        self._inflight: Optional[WriteTicket] = None
        self._poisoned = False
        self._sealed = False
        self._closed = False
        self._started = False
        self._stopped = False
        self._thread: Optional[threading.Thread] = None

    # -- introspection (tests and diagnostics) ----------------------------

    @property
    def poisoned(self) -> bool:
        with self._cond:
            return self._poisoned

    @property
    def closed(self) -> bool:
        with self._cond:
            return self._closed

    @property
    def pending(self) -> Optional[WriteTicket]:
        with self._cond:
            return self._pending

    @property
    def inflight(self) -> Optional[WriteTicket]:
        with self._cond:
            return self._inflight

    # -- submission -------------------------------------------------------

    def submit(
        self,
        data: bytes,
        *,
        timeout: Optional[float] = None,
        seal_after: bool = False,
    ) -> WriteTicket:
        """Enqueue one frame and wait for it to reach a terminal state.

        The caller never holds this module's lock across the wait.  If the
        channel is already poisoned or sealed the ticket fails immediately.  A
        ticket waiting for a queue slot has not been enqueued, so timing out
        there is a safe withdrawal.  Once enqueued, a deadline with the ticket
        still ``pending`` withdraws it safely; a deadline after it ``started``
        cannot be withdrawn, so the channel is poisoned.
        """
        ticket = WriteTicket(data, seal=seal_after)
        deadline = time.monotonic() + (
            self._write_timeout_s if timeout is None else timeout
        )

        with self._cond:
            self._start_locked()
            if self._poisoned or self._closed or self._sealed:
                return self._fail_locked(ticket)

            # At most one pending frame: wait for the previous one to be taken
            # by the writer (and thus become in-flight) or to complete.
            while self._pending is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    # Not enqueued, so nothing has to be withdrawn.
                    return self._fail_locked(ticket)
                self._cond.wait(remaining)
                if self._poisoned or self._closed or self._sealed:
                    return self._fail_locked(ticket)

            ticket.state = PENDING
            self._pending = ticket
            if seal_after:
                self._sealed = True
            self._cond.notify_all()

            while ticket.state in (PENDING, STARTED):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if ticket.state == PENDING and self._pending is ticket:
                        # Safe withdrawal: the writer has not taken it.
                        self._pending = None
                        ticket.state = FAILED
                        self._cond.notify_all()
                    else:
                        # A write has started (or ownership moved): it cannot be
                        # withdrawn, so the channel must not be trusted again.
                        self._poison_locked()
                        ticket.state = FAILED
                    ticket.done.set()
                    return ticket
                self._cond.wait(remaining)

            return ticket

    def poison(self) -> None:
        """Stickily fail the channel without waiting for the writer."""
        with self._cond:
            self._poison_locked()

    def close(self) -> None:
        """Poison the channel and close the sink only when it is safe.

        The descriptor is closed only when the writer thread has stopped (or was
        never started) and no frame is in flight.  Otherwise the sink is latched
        closed logically and the descriptor is left to process teardown, because
        closing it under a thread still inside ``os.write`` is exactly the
        use-after-close hazard this writer exists to avoid.
        """
        with self._cond:
            self._closed = True
            self._poison_locked()
            safe = (not self._started) or (
                self._stopped and self._inflight is None
            )
        if safe:
            self._sink.close()
        else:
            self._latch_sink_closed()

    # -- internals --------------------------------------------------------

    def _start_locked(self) -> None:
        if self._started:
            return
        self._started = True
        thread = threading.Thread(
            target=self._run, name="sentinel-writer", daemon=True
        )
        self._thread = thread
        thread.start()

    def _fail_locked(self, ticket: WriteTicket) -> WriteTicket:
        ticket.state = FAILED
        ticket.done.set()
        return ticket

    def _poison_locked(self) -> None:
        self._poisoned = True
        pending = self._pending
        if pending is not None:
            self._pending = None
            pending.state = FAILED
            pending.done.set()
        inflight = self._inflight
        if inflight is not None and inflight.state == STARTED:
            # Already inside the sink; the frame cannot be recalled, but the
            # waiter must be released and nothing may follow it.
            inflight.state = FAILED
            inflight.done.set()
        self._cond.notify_all()

    def _latch_sink_closed(self) -> None:
        latch = getattr(self._sink, "latch_closed", None)
        if latch is not None:
            try:
                latch()
                return
            except Exception:
                pass
        try:
            self._sink.closed = True
        except Exception:
            # A sink that cannot be latched is simply left to teardown.
            pass

    def _run(self) -> None:
        try:
            while True:
                with self._cond:
                    while (
                        self._pending is None
                        and not self._poisoned
                        and not self._closed
                    ):
                        self._cond.wait()
                    if self._pending is None:
                        return
                    ticket = self._pending
                    self._pending = None
                    if self._poisoned or self._closed:
                        ticket.state = FAILED
                        ticket.done.set()
                        self._cond.notify_all()
                        return
                    ticket.state = STARTED
                    self._inflight = ticket

                ok = False
                try:
                    ok = bool(self._sink.write(ticket.data))
                except BaseException:
                    ok = False

                with self._cond:
                    self._inflight = None
                    if self._poisoned or self._closed:
                        ticket.state = FAILED
                    elif ok:
                        ticket.state = COMPLETED
                    else:
                        ticket.state = FAILED
                        self._poison_locked()
                    if ticket.seal and ticket.state == COMPLETED:
                        self._poison_locked()
                    ticket.done.set()
                    self._cond.notify_all()
                    stop = (
                        not ok
                        or ticket.seal
                        or self._poisoned
                        or self._closed
                    )
                if stop:
                    return
        finally:
            with self._cond:
                # No writer remains, so the channel must never be trusted again:
                # a later submit would otherwise wait for a thread that is gone.
                self._stopped = True
                self._poisoned = True
                pending = self._pending
                if pending is not None:
                    self._pending = None
                    pending.state = FAILED
                    pending.done.set()
                self._cond.notify_all()
