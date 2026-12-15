"""The engine: one reader thread and one scan worker (REC-02).

Concurrency contract (see ``docs/02-architecture.md`` §7):

* CM1 -- the reader thread owns stdin framing, lifecycle, ``frames_rejected`` and
  the inline methods; a single ``ThreadPoolExecutor(max_workers=1)`` owns
  ``scan.file``.  No other threads exist.
* CM2 -- inline methods take no ``_scan_lock``, so ``ping`` is never blocked by a
  scan.  Their frame goes through the one output writer (``output.py``).
* CM3' -- at most one Bandit scan executes at a time (single worker thread).  A
  successor scan is accepted only after the previous scan's complete response
  frame has been written; it may then briefly wait in the one-slot executor queue
  while the predecessor finishes its response-handling tail.  Queue depth is
  provably <= 1, because acceptance requires ``_scan_inflight == False`` and that
  flag is cleared only after the frame is written.
* CM4' -- ``_scan_inflight`` is read and written only under ``_scan_lock``;
  there is no lock-free state peek anywhere in a decision path.  The worker holds
  ``_scan_lock`` while it submits its response, so the flag is cleared only after
  the writer completed that frame.
* CM5 -- responses are correlated by ``id``; a scan response may follow responses
  to requests that arrived later.
* CM6 -- one writer: one daemon writer thread owns the descriptor, and frames are
  emitted whole and in FIFO submission order.
* CM8 -- a worker failure is answered, never fatal.

Output (P2 H1).  Every frame is handed to :class:`sentinel_engine.output.
OutputWriter`, which keeps at most one pending and one in-flight frame, writes
from a single daemon thread, and bounds each write by ``WRITE_TIMEOUT_S = 2``.
The writer's lock is never held across ``os.write``.  Submitting a frame waits
for its ticket to reach a terminal state; a ticket still pending at the deadline
is withdrawn safely, while one already started poisons the channel.  The sink's
descriptor is closed only when the writer has stopped and nothing is in flight;
otherwise it is latched closed logically and left to process teardown, so it is
never closed underneath a blocking ``os.write``.

Cancellation: ``exit`` sets ``_cancelled`` and the cancellation event, poisons the
output writer (which fails pending tickets, prevents any pending frame from
starting and releases callers waiting on a blocked write without waiting for the
writer thread), cancels the adapter child through its sticky latch, then runs the
bounded ``_shutdown_worker``.  A frame that had already been submitted before the
poison may still complete; no frame submitted afterwards is ever written.

Termination (P2) is funnelled through one idempotent method, ``_terminate``:
every path -- ``exit``, clean EOF, fatal framing, an unexpected unwind and a
reader-thread ``KeyboardInterrupt``/``SystemExit`` -- goes through it, so no path
can forget a step.  An unexpected reader-thread exception is bounded-cleaned,
reported once on stderr and answered with ``EXIT_INTERNAL = 5``;
``KeyboardInterrupt`` and ``SystemExit`` are re-raised unchanged after cleanup.
A cleanup failure never replaces that original exception.

Fatal framing answers first: the fatal frame is submitted with ``seal_after``, so
the writer writes it after any frame already queued and atomically rejects every
later submission; only then is ``_cancelled`` latched.  Nothing can follow the
fatal response.  The child is then cancelled and the worker brought down under
the same ``EXIT_JOIN_S`` bound, and the process still exits 3.
"""

from __future__ import annotations

import hashlib
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
import warnings
from typing import Any, Callable, Optional

from . import protocol
from .adapters.bandit import BanditAdapter, ScannerUnavailable
from .adapters.suite import ScannerSuite, is_supported
from .native_tools import SetupError, safe_file
from .findings import sort_findings
from .history import access_history
from . import __version__
from .semantic import Analyzer, VERSION as SEMANTIC_VERSION
from .impact import FILE_LIMIT as IMPACT_FILE_LIMIT, inspect_change
from .framing import EXIT_FRAMING_ERROR, FrameFatal, FramedReader
from .output import OutputWriter
from .protocol import Request, RequestError
from .streams import RpcOutput

__all__ = [
    "EngineServer",
    "MAX_SCAN_BYTES",
    "SCAN_TIMEOUT_S",
    "EXIT_JOIN_S",
    "EXIT_OK",
    "EXIT_FRAMING_ERROR",
    "EXIT_TEST_METHODS_IN_PRODUCTION",
    "EXIT_INTERNAL",
]

EXIT_OK = 0
EXIT_TEST_METHODS_IN_PRODUCTION = 4
#: Unexpected internal failure: an exception the engine could not attribute to a
#: recoverable fault.  The process performs bounded cleanup, writes one
#: diagnostic to stderr and exits with this status (P2 exit-code decision).
EXIT_INTERNAL = 5
SCAN_TIMEOUT_S = 30.0
EXIT_JOIN_S = 2.0
MAX_SCAN_BYTES = 512 * 1024


@dataclass(frozen=True)
class _Target:
    path: str
    relative: str
    all_scanners: bool = False
    audit_enabled: bool = False
    impact_files: tuple[str, ...] | None = None
    impact_truncated: bool = False
    validate_syntax: bool = False
    syntax_only: bool = False


def _has_control_characters(value: str) -> bool:
    return any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)


class EngineServer:
    def __init__(
        self,
        *,
        workspace: str,
        output: RpcOutput,
        input_fd: int = 0,
        enable_test_methods: bool = False,
        scan_timeout_s: float = SCAN_TIMEOUT_S,
        exit_join_s: float = EXIT_JOIN_S,
        adapter: Optional[Any] = None,
        exit_hard: bool = True,
        history_db=None,
    ) -> None:
        self._workspace = os.path.realpath(workspace)
        self._history_db = history_db
        self._input_fd = input_fd
        self._output = output
        # One daemon writer thread owns every frame; see ``output.py``.  It is
        # started lazily on the first submission so a server that never writes
        # (tests construct one just to inspect the method surface) leaves no
        # thread behind.
        self._writer = OutputWriter(output)
        self._enable_test_methods = bool(enable_test_methods)
        self._exit_join_s = exit_join_s
        self._scan_timeout_s = scan_timeout_s
        # The CLI may end the process if a child refuses to die.  The in-process
        # test harness sets this to False: a hard exit there would kill pytest.
        self._exit_hard = bool(exit_hard)

        self._scan_lock = threading.Lock()

        self._scan_inflight = False
        self._shutdown_requested = False
        # All accepted shutdown ids are preserved in arrival (FIFO) order and
        # each is acknowledged exactly once by the scan worker.
        self._pending_shutdown_ids: list[int] = []
        self._initialized = False
        self._cancelled = False
        self._output_closed = False

        # Termination funnel state (P2).  ``_terminate_lock`` is a leaf mutex:
        # it is held only long enough to make the funnel idempotent, never while
        # another lock is taken.
        self._terminate_lock = threading.Lock()
        self._terminated = False
        # Thread-safe cancellation event, set before any child/output teardown so
        # the worker can suppress a response that is no longer wanted.
        self._cancelled_event = threading.Event()

        self._detail_counter = 0
        self.frames_rejected = 0

        self._executor: Optional[ThreadPoolExecutor] = None
        self._futures: set = set()
        self._scan_done = threading.Event()

        self._adapter = adapter or BanditAdapter(
            self._workspace, timeout_s=scan_timeout_s
        )
        self._scanners = (
            ScannerSuite(self._workspace, self._adapter, scan_timeout_s)
            if adapter is None else None
        )

    # -- entry point -------------------------------------------------------

    def serve(self) -> int:
        reader = FramedReader(self._input_fd)
        try:
            while True:
                try:
                    body = reader.read_frame()
                except FrameFatal as exc:
                    # Answer the fault, then take the child and the worker down
                    # under the same bounded policy as `exit`.  Skipping this is
                    # what let a fatal frame orphan a running Bandit child and
                    # keep a non-daemon worker (and so the CLI) alive for the rest
                    # of the 30 s scan timeout.  The fatal frame was already
                    # written and the latch set in ``_fatal_framing``.
                    self._fatal_framing(exc)
                    self._terminate(EXIT_FRAMING_ERROR)
                    return EXIT_FRAMING_ERROR
                if body is None:
                    # Transport closed without `exit`: cancel quietly, exit 0.
                    self._terminate()
                    return EXIT_OK
                exit_code = self._handle_frame(body)
                if exit_code is not None:
                    return exit_code
        except (KeyboardInterrupt, SystemExit):
            # Process-control exceptions keep their meaning: they are not
            # converted to an internal failure and no diagnostic is invented.
            # They still get the same bounded termination cleanup, and a
            # cleanup failure must never replace the original exception.
            try:
                self._terminate()
            except BaseException:
                pass
            raise
        except BaseException as exc:
            # Unexpected unwind: bounded cleanup, one diagnostic, documented 5.
            self._unexpected_unwind(exc)
            return EXIT_INTERNAL
        finally:
            self._cancelled = True
            self._cancelled_event.set()

    # -- framing dispatch --------------------------------------------------

    def _handle_frame(self, body: bytes) -> Optional[int]:
        try:
            request = protocol.parse_request(body)
        except RequestError as exc:
            self.frames_rejected += 1
            self._write(
                protocol.error_response(None, exc.code, exc.message, exc.data)
            )
            return None

        if request.method == "exit":
            return self._handle_exit(request)
        if request.method == "shutdown":
            self._handle_shutdown(request)
            return None
        if request.method in {"scan.file", "impact.file"}:
            self._handle_scan(request)
            return None

        handler = self._inline_methods().get(request.method)
        if handler is None:
            self.frames_rejected += 1
            self._write(
                protocol.error_response(
                    request.id,
                    protocol.METHOD_NOT_FOUND,
                    "unknown method: %s" % request.method,
                )
            )
            return None

        try:
            result = handler(request.params)
        except RequestError as exc:
            self._write(
                protocol.error_response(
                    request.id, exc.code, exc.message, exc.data
                )
            )
            return None
        except Exception as exc:  # CM8: never fatal
            detail = self._next_detail_id()
            self._report(detail, exc)
            self._write(
                protocol.error_response(
                    request.id,
                    protocol.INTERNAL_ERROR,
                    "internal error",
                    {"detailId": detail},
                )
            )
            return None

        self._write(protocol.ok_response(request.id, result))
        return None

    def _inline_methods(self) -> dict[str, Callable[[dict], Any]]:
        methods: dict[str, Callable[[dict], Any]] = {
            "initialize": self._on_initialize,
            "initialized": self._on_initialized,
            "ping": self._on_ping,
        }
        if self._history_db is not None:
            methods["history.project"] = self._on_history
        if self._enable_test_methods:
            # Registered only for a development flavor: a production build has no
            # way to reach these handlers.
            methods["debug.echo"] = self._on_debug_echo
            methods["debug.boom"] = self._on_debug_boom
        return methods

    # -- inline handlers ---------------------------------------------------

    def _on_initialize(self, params: dict) -> dict:
        self._initialized = True
        info = {
            "name": "sentinel-engine",
            "engineVersion": __version__,
            "protocolVersion": 1,
            "scanner": self._adapter.describe(),
            "capabilities": {"scanFile": True},
        }
        if self._scanners is not None:
            info["scanners"] = self._scanners.describe()
            info["scanners"].append({"name": "semantic", "version": SEMANTIC_VERSION, "available": True})
            info["capabilities"]["multiScanner"] = True
            info["capabilities"]["changeImpact"] = True
            info["capabilities"]["dependencyInventory"] = True
            info["capabilities"]["perFindingHistory"] = True
            info["capabilities"]["historyEvidence"] = True
            info["capabilities"]["patchSyntaxValidation"] = True
        if self._history_db is not None:
            info["capabilities"]["projectHistory"] = True
        return info

    def _on_history(self, params: dict) -> dict:
        if not self._initialized:
            raise RequestError(protocol.INVALID_REQUEST, "engine not initialized")
        with self._scan_lock:
            if self._scan_inflight or self._shutdown_requested:
                raise RequestError(protocol.SCAN_BUSY, "scan history requires an idle engine")
        scan = params.get("scan")
        suppression = params.get("suppression")
        if scan is not None and not isinstance(scan, dict):
            raise RequestError(protocol.INVALID_PARAMS, "invalid scan metadata")
        if suppression is not None and not isinstance(suppression, dict):
            raise RequestError(protocol.INVALID_PARAMS, "invalid suppression metadata")
        try:
            return access_history(self._history_db, self._workspace, scan, suppression)
        except ValueError as exc:
            raise RequestError(protocol.INVALID_PARAMS, "invalid or unsupported history metadata") from exc

    def _on_initialized(self, params: dict) -> None:
        return None

    def _on_ping(self, params: dict) -> dict:
        # Deliberately lock-free with respect to scan state (CM2): the counter is
        # owned by this thread.
        return {"ok": True, "framesRejected": self.frames_rejected}

    def _on_debug_echo(self, params: dict) -> dict:
        text = params.get("text", "")
        if not isinstance(text, str):
            raise RequestError(
                protocol.INVALID_PARAMS, "params.text must be a string"
            )
        raw = text.encode("utf-8")
        return {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "echo": text,
        }

    def _on_debug_boom(self, params: dict) -> dict:
        raise RequestError(
            protocol.INTERNAL_ERROR,
            "debug.boom",
            {"detailId": self._next_detail_id()},
        )

    # -- scan.file ---------------------------------------------------------

    def _handle_scan(self, request: Request) -> None:
        request_id = request.id

        # V1 -- lifecycle
        if not self._initialized:
            self._write(
                protocol.error_response(
                    request_id,
                    protocol.INVALID_REQUEST,
                    "engine not initialized; send initialize first",
                )
            )
            return

        # V2 -- params
        raw_path = request.params.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            self._write(
                protocol.error_response(
                    request_id,
                    protocol.INVALID_PARAMS,
                    "params.path must be a non-empty string",
                )
            )
            return
        if _has_control_characters(raw_path):
            # A NUL cannot appear in a real path, and every control character is
            # rejected by the filesystem layer in some way (Windows: inconsistent
            # ValueError vs OSError).  Rejecting them here keeps V2 deterministic
            # and keeps path resolution free of those exceptions.
            self._write(
                protocol.error_response(
                    request_id,
                    protocol.INVALID_PARAMS,
                    "params.path must not contain NUL or control characters",
                )
            )
            return

        # V3..V6 -- workspace-scoped target
        impact = request.method == "impact.file"
        all_scanners = not impact and request.params.get("profile") == "all" and self._scanners is not None
        target, error = self._resolve_target(
            request_id, raw_path, all_scanners, request.params.get("dependencyAudit") is True
        )
        if error is not None:
            self._write(error)
            return

        if all_scanners and request.params.get("validateSyntax") is True:
            target = replace(target, validate_syntax=True, syntax_only=request.params.get("syntaxOnly") is True)

        if impact:
            files = request.params.get("files")
            truncated = request.params.get("truncated", False)
            if (not isinstance(files, list) or len(files) > IMPACT_FILE_LIMIT or type(truncated) is not bool
                    or any(not isinstance(file, str) or not 0 < len(file) <= 1024
                           or "\\" in file or ":" in file or _has_control_characters(file)
                           or any(part in {"", ".", ".."} for part in file.split("/"))
                           or not file.lower().endswith(".py") for file in files)):
                self._write(protocol.error_response(request_id, protocol.INVALID_PARAMS,
                                                    "impact requires up to 48 workspace-relative Python paths"))
                return
            target = _Target(target.path, target.relative, impact_files=tuple(dict.fromkeys(files)), impact_truncated=truncated)

        # V7 -- scanner availability
        if not impact and not all_scanners and not self._adapter.available():
            self._write(
                protocol.error_response(
                    request_id,
                    protocol.SCANNER_UNAVAILABLE,
                    "scanner unavailable: %s is not installed"
                    % self._adapter.describe()["name"],
                )
            )
            return

        # V8 -- authoritative accept (CM3'/CM4')
        with self._scan_lock:
            if self._scan_inflight or self._shutdown_requested:
                busy = True
            else:
                self._scan_inflight = True
                busy = False
                self._scan_done.clear()

        if busy:
            self._write(
                protocol.error_response(
                    request_id,
                    protocol.SCAN_BUSY,
                    "a scan is already in flight or the engine is shutting down",
                )
            )
            return

        self._submit(request_id, target)

    def _resolve_target(
        self, request_id: int, raw_path: str, all_scanners: bool = False, audit_enabled: bool = False
    ) -> tuple[Optional[_Target], Optional[dict]]:
        try:
            candidate = raw_path
            if not os.path.isabs(candidate):
                candidate = os.path.join(self._workspace, candidate)
            lexical_path = os.path.normpath(candidate)
            candidate = os.path.realpath(lexical_path)
            inside = self._within_workspace(candidate)
        except (OSError, ValueError):
            # V3 fails closed: without a resolved, contained path there is no
            # target, and an exception here must never escape to the reader
            # thread (CM8).  The message carries no host detail.
            return None, protocol.error_response(
                request_id,
                protocol.SCAN_OUTSIDE_WORKSPACE,
                "path could not be resolved inside the workspace",
            )

        if not inside:
            return None, protocol.error_response(
                request_id,
                protocol.SCAN_OUTSIDE_WORKSPACE,
                "path is outside the workspace",
            )
        if not os.path.isfile(candidate):
            return None, protocol.error_response(
                request_id,
                protocol.SCAN_NOT_A_FILE,
                "path is not a regular file",
            )
        supported = is_supported(candidate) if all_scanners else candidate.lower().endswith(".py")
        if not supported:
            return None, protocol.error_response(
                request_id,
                protocol.SCAN_NOT_PYTHON,
                "file type is outside the scanner scope" if all_scanners else "only .py files are scanned",
            )
        try:
            size = safe_file(Path(lexical_path)).st_size if all_scanners else os.path.getsize(candidate)
        except SetupError:
            return None, protocol.error_response(
                request_id, protocol.SCAN_NOT_PYTHON, "linked paths are outside the scanner scope"
            )
        except OSError:
            return None, protocol.error_response(
                request_id,
                protocol.SCAN_NOT_A_FILE,
                "path could not be read",
            )
        if size > MAX_SCAN_BYTES:
            return None, protocol.error_response(
                request_id,
                protocol.SCAN_TOO_LARGE,
                "file is larger than %d bytes" % MAX_SCAN_BYTES,
            )

        relative = os.path.relpath(candidate, self._workspace).replace("\\", "/")
        if all_scanners and not candidate.lower().endswith(".py"):
            try:
                with open(candidate, "rb") as source:
                    binary = b"\x00" in source.read(MAX_SCAN_BYTES + 1)
            except OSError:
                return None, protocol.error_response(request_id, protocol.SCAN_NOT_A_FILE, "path could not be read")
            if binary:
                return None, protocol.error_response(request_id, protocol.SCAN_NOT_PYTHON, "binary file is outside the scanner scope")
        return _Target(candidate, relative, all_scanners, audit_enabled), None

    def _within_workspace(self, candidate: str) -> bool:
        # ``os.path.normcase`` is the platform-appropriate normal form: on Windows
        # it lower-cases and unifies separators, so a path is not rejected merely
        # for being cased differently from the workspace root; on POSIX it is the
        # identity.  Both sides are already ``realpath``-normalised, so ``..`` and
        # symlinks were resolved before this comparison.
        workspace = os.path.normcase(self._workspace)
        normalised = os.path.normcase(candidate)
        try:
            return os.path.commonpath([workspace, normalised]) == workspace
        except ValueError:
            # Different drives (Windows) or mixed absolute/relative input.
            return False

    def _submit(self, request_id: int, target: _Target) -> None:
        executor = self._executor
        if executor is None:
            executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="sentinel-scan"
            )
            self._executor = executor
        future = executor.submit(self._scan_task, request_id, target)
        self._futures.add(future)
        future.add_done_callback(self._on_future_done)

    def _on_future_done(self, future) -> None:
        self._futures.discard(future)
        if future.cancelled():
            # An accepted scan whose queued task was cancelled at shutdown never
            # entered ``_scan_task``.  It still has to reach a terminal
            # bookkeeping state: clear the in-flight flag and signal completion,
            # or shutdown would wait on a permanently unset event.
            self._finish_scan(None)
            return
        # Observe the worker's exception so a re-raised ``SystemExit`` or
        # ``KeyboardInterrupt`` is not silently dropped (and does not surface as
        # an "exception was never retrieved" warning).  This is diagnostic only:
        # the protocol answer, if any, was already produced by ``_scan_task``.
        try:
            exc = future.exception()
        except BaseException:
            return
        if exc is not None:
            self._report_future_exception(exc)

    def _scan_task(self, request_id: int, target: _Target) -> None:
        try:
            response = self._build_scan_response(request_id, target)
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                # Process control keeps its meaning, but bookkeeping must still
                # happen: no scan may leave the worker-done event unset.
                self._finish_scan(None)
                raise
            # Any other BaseException is an unexpected internal failure of the
            # worker: answer it (CM8) rather than letting the worker die silently.
            detail = self._next_detail_id()
            self._report(detail, exc)
            response = protocol.error_response(
                request_id,
                protocol.INTERNAL_ERROR,
                "internal error",
                {"detailId": detail},
            )

        self._finish_scan(response)

    def _build_scan_response(self, request_id: int, target: _Target) -> dict:
        started = time.perf_counter()
        try:
            if target.impact_files is not None:
                return protocol.ok_response(request_id, inspect_change(
                    self._workspace, target.relative, target.impact_files, target.impact_truncated, self._cancelled_event.is_set
                ))
            if target.syntax_only:
                return protocol.ok_response(request_id, {
                    "path": target.relative, **self._python_syntax(target.path),
                })
            if target.all_scanners and self._scanners is not None:
                findings, coverage, inventory = self._scanners.scan(
                    target.path, target.relative, target.audit_enabled, verify_versions=target.validate_syntax
                )
                semantic_started = time.perf_counter()
                evidence = []
                if target.path.lower().endswith(".py") and not self._cancelled_event.is_set():
                    semantic = Analyzer(self._workspace, self._cancelled_event.is_set)
                    semantic_findings, evidence, status, detail = semantic.run(target.path)
                    findings = sort_findings([*findings, *semantic_findings])
                else:
                    status, detail = "not-applicable", None
                coverage.append({"name": "semantic", "version": SEMANTIC_VERSION, "available": True,
                                 "status": status, "detail": detail,
                                 "durationMs": round((time.perf_counter() - semantic_started) * 1000, 3)})
                return protocol.ok_response(request_id, {
                    "path": target.relative,
                    "scanner": self._adapter.describe(),
                    "scanners": coverage,
                    "durationMs": round((time.perf_counter() - started) * 1000.0, 3),
                    "findings": [finding.model_dump() for finding in findings],
                    "evidence": evidence,
                    **({"dependencyInventory": inventory} if inventory is not None else {}),
                    **(self._python_syntax(target.path) if target.validate_syntax else {}),
                })
            findings, version = self._adapter.scan(target.path)
            scanner = self._adapter.describe()
            return protocol.ok_response(
                request_id,
                {
                    "path": target.relative,
                    "scanner": {"name": scanner["name"], "version": version},
                    "durationMs": round((time.perf_counter() - started) * 1000.0, 3),
                    "findings": [finding.model_dump() for finding in findings],
                },
            )
        except ScannerUnavailable as exc:
            return protocol.error_response(
                request_id, protocol.SCANNER_UNAVAILABLE, str(exc)
            )
        except Exception as exc:  # CM8
            detail = self._next_detail_id()
            self._report(detail, exc)
            return protocol.error_response(
                request_id,
                protocol.INTERNAL_ERROR,
                "internal error",
                {"detailId": detail},
            )

    @staticmethod
    def _python_syntax(path: str) -> dict:
        # Compile for syntax and scope errors without importing or executing the file.
        if not path.lower().endswith(".py"):
            return {"syntaxValid": False}
        try:
            with open(path, "rb") as source:
                data = source.read(512 * 1024 + 1)
            if len(data) > 512 * 1024:
                return {"syntaxValid": False}
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                compile(data, "<candidate>", "exec", dont_inherit=True)
            return {"syntaxValid": True}
        except SyntaxError as error:
            # Neither the offending line's contents nor the exception message is public.
            return {"syntaxValid": False, "syntaxErrorLine": error.lineno}
        except (OSError, ValueError, LookupError, RecursionError):
            return {"syntaxValid": False}

    def _finish_scan(self, response: Optional[dict]) -> None:
        # CM4': the response frame is written *before* the flag is cleared, both
        # inside one critical section, so no reader can accept a successor scan
        # until the frame is on the wire.
        #
        # ``response is None`` means the scan produced no response (a cancelled
        # scan that never ran): bookkeeping and the deferred shutdown ack are
        # still handled.  Findings are never emitted once cancellation has been
        # requested -- the gate in ``_write`` is the hard guarantee, this check
        # makes the intent explicit at the source.
        pending: list[int] = []
        try:
            with self._scan_lock:
                if response is not None and not self._cancelled_event.is_set():
                    self._write(response)
                # Cleared immediately after the frame is on the wire (and still
                # under the lock), so a client that has just received the
                # response never observes a stale in-flight flag.
                self._scan_inflight = False
                pending = self._pending_shutdown_ids
                self._pending_shutdown_ids = []

            # Deferred shutdown acks: scan response first, then every accepted
            # request in arrival order.  When the cancelled scan produced no
            # response the acks are delivered (or dropped by the poisoned gate)
            # rather than lost.
            self._write_shutdown_acks(pending)
        finally:
            # Finalisation is unconditional: whatever happened above (a failed
            # write, a poisoned channel, an unexpected BaseException), the
            # in-flight flag is cleared and the completion event is signalled so
            # shutdown can never wait on an event that was never set.
            with self._scan_lock:
                self._scan_inflight = False
                # A shutdown that arrived between the first grab and this point
                # is still pending; take it so its ack is not stranded.
                late = self._pending_shutdown_ids
                self._pending_shutdown_ids = []
            self._scan_done.set()
            self._write_shutdown_acks(late)

    def _write_shutdown_acks(self, request_ids: list[int]) -> None:
        for request_id in request_ids:
            self._write(protocol.ok_response(request_id, None))

    # -- lifecycle ---------------------------------------------------------

    def _handle_shutdown(self, request: Request) -> None:
        with self._scan_lock:
            self._shutdown_requested = True
            if self._scan_inflight:
                # Answered by the worker once the scan response is written, in
                # the order the requests arrived.  Several shutdowns during one
                # scan are all preserved and each is acknowledged exactly once.
                self._pending_shutdown_ids.append(request.id)
                return
        self._write(protocol.ok_response(request.id, None))

    def _handle_exit(self, request: Request) -> int:
        self._terminate()
        return EXIT_OK

    def _terminate(self, exit_code: int = EXIT_OK) -> None:
        """Centralized, idempotent termination funnel for every exit path.

        Order is the contract: publish cancellation, poison the output writer
        (failing pending frames and releasing blocked submitters without waiting
        for the writer thread), cancel the adapter child through its sticky
        latch, then run the bounded ``_shutdown_worker``.  The writer closes the
        descriptor only when no write can still be active.

        Idempotent: a second call (for example a fatal frame followed by exit)
        does nothing.  No lock is held across a blocking call, and this funnel
        never nests ``_terminate_lock`` with any other lock.
        """
        with self._terminate_lock:
            if self._terminated:
                return
            self._terminated = True

        self._cancelled = True
        self._cancelled_event.set()
        # Poison the writer first: it fails any pending ticket, prevents one
        # from starting, releases callers already waiting on a blocked write,
        # and does all of that without waiting for the writer thread.
        try:
            self._writer.close()
        finally:
            try:
                if self._scanners is None:
                    self._adapter.cancel()
                else:
                    self._scanners.cancel()
            finally:
                # Cleanup is guaranteed even if the adapter's cancel fails, and
                # the original exception (including a process-control one) is
                # not swallowed: it propagates after the bounded teardown below.
                self._output_closed = True
                self._shutdown_worker(exit_code)

    def _unexpected_unwind(self, exc: BaseException) -> None:
        """Handle an exception the reader loop could not attribute.

        The diagnostic is written first so the bounded cleanup's optional hard
        exit cannot swallow it.  Cleanup is itself contained: it must never
        replace the original failure or change the documented status.
        """
        self._report_unexpected(exc)
        try:
            self._terminate(EXIT_INTERNAL)
        except BaseException:
            pass

    @staticmethod
    def _report_unexpected(exc: BaseException) -> None:
        try:
            sys.stderr.write(
                "[internal] %s: %s\n" % (type(exc).__name__, exc)
            )
            sys.stderr.flush()
        except Exception:
            # stderr itself is unavailable; nothing more can be reported.
            pass

    @staticmethod
    def _report_future_exception(exc: BaseException) -> None:
        """Record a worker future's escaped exception without changing output."""
        try:
            sys.stderr.write(
                "[future] %s: %s\n" % (type(exc).__name__, exc)
            )
            sys.stderr.flush()
        except Exception:
            pass

    def _shutdown_worker(self, exit_code: int = EXIT_OK) -> None:
        executor = self._executor
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

        with self._scan_lock:
            inflight = self._scan_inflight

        if inflight and not self._scan_done.wait(self._exit_join_s):
            # Bounded exit: the child has been asked to terminate and the output
            # is closed, so nothing more can be written.  The hard exit keeps the
            # caller's exit code (0 for `exit`, 3 for a fatal framing fault).
            self._writer.close()
            if self._exit_hard:
                os._exit(exit_code)
            return

        self._writer.close()

    # -- writing -----------------------------------------------------------

    def _write(self, payload: dict) -> bool:
        if self._cancelled or self._output_closed:
            return False
        data = protocol.encode_frame(payload)
        ticket = self._writer.submit(data)
        if not ticket.succeeded:
            # A timed-out, poisoned or otherwise failed frame must never be
            # followed by another attempt on the same channel.
            self._output_closed = True
            return False
        return True

    def _fatal_framing(self, exc: FrameFatal) -> None:
        """Answer the fatal fault, then latch cancellation (P2 ordering).

        The ordering is the whole guarantee, so it is spelled out here rather
        than delegated to ``_handle_exit`` (whose latch-first order would drop
        this very response):

        * ``seal_after`` enqueues the fatal frame behind any frame the worker
          already queued, and rejects every later submission atomically;
        * the writer writes the fatal frame before any later frame could start,
          so nothing can follow it;
        * ``_cancelled`` is latched only after the fatal frame completed, so the
          response itself is never dropped.
        """
        frame = protocol.encode_frame(
            protocol.error_response(
                None,
                exc.code,
                "fatal framing error",
                {"reason": exc.reason},
            )
        )
        # ``seal_after`` enqueues the fatal frame and atomically rejects any
        # later submission.  A frame already queued ahead of it is written
        # first; nothing can follow it.  Only then is cancellation latched.
        ticket = self._writer.submit(frame, seal_after=True)
        if not ticket.succeeded:
            self._output_closed = True
        self._cancelled = True
        self._cancelled_event.set()

    # -- diagnostics -------------------------------------------------------

    def _next_detail_id(self) -> str:
        self._detail_counter += 1
        return "d%04d" % self._detail_counter

    @staticmethod
    def _report(detail: str, exc: BaseException) -> None:
        # One line on stderr, correlated by detailId.  Never file contents.
        sys.stderr.write("[%s] %s: %s\n" % (detail, type(exc).__name__, exc))
        sys.stderr.flush()
