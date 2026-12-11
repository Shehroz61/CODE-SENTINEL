"""V1/transport: frame grammar, fatal classes, idle timeout.

These tests drive ``FramedReader`` directly over pipes; no server is involved.
"""

from __future__ import annotations

import os
import sys
import threading
import time

import pytest

from sentinel_engine.framing import (
    FRAME_MALFORMED,
    FRAME_TOO_LARGE,
    FrameFatal,
    FramedReader,
    PipeReader,
    parse_content_length,
)


def frame(body: bytes) -> bytes:
    return b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body


def stop_pipe_reader(pipe: PipeReader, read_fd: int, write_fd: int) -> None:
    """Tear down a pipe whose reader may still own a blocked Windows read.

    Same convention as ``EngineHarness.close()`` (see ``framing.py`` and
    ``docs/02-architecture.md`` §7.1): stop the reader first, then close only the
    *write* end, which is EOF for a pending read and lets the pump thread exit.
    The read end is left to process teardown on Windows, because closing a CRT
    descriptor underneath a blocked ``os.read`` does not reliably cancel it and
    hangs the test.  On POSIX there is no pump, so the read end is safe to close.
    """
    pipe.close()
    if write_fd >= 0:
        try:
            os.close(write_fd)
        except OSError:
            pass
    if sys.platform != "win32":
        os.close(read_fd)


def reader_for(data: bytes, close_write: bool = True, **kwargs) -> tuple[FramedReader, int, int]:
    read_fd, write_fd = os.pipe()
    if data:
        os.write(write_fd, data)
    if close_write:
        os.close(write_fd)
        write_fd = -1
    return FramedReader(read_fd, **kwargs), read_fd, write_fd


def test_reads_one_frame_then_clean_eof():
    body = b'{"jsonrpc":"2.0"}'
    reader, read_fd, _ = reader_for(frame(body))
    try:
        assert reader.read_frame() == body
        assert reader.read_frame() is None
    finally:
        os.close(read_fd)


def test_reads_two_pipelined_frames():
    reader, read_fd, _ = reader_for(frame(b"one") + frame(b"two"))
    try:
        assert reader.read_frame() == b"one"
        assert reader.read_frame() == b"two"
        assert reader.read_frame() is None
    finally:
        os.close(read_fd)


def test_missing_content_length_is_fatal_32002():
    reader, read_fd, _ = reader_for(b"X-Other: 1\r\n\r\n")
    try:
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_MALFORMED
    finally:
        os.close(read_fd)


def test_negative_content_length_is_fatal_32002():
    reader, read_fd, _ = reader_for(b"Content-Length: -1\r\n\r\n")
    try:
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_MALFORMED
    finally:
        os.close(read_fd)


def test_oversized_frame_is_fatal_32001():
    reader, read_fd, _ = reader_for(frame(b"x" * 64), max_frame_bytes=32)
    try:
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_TOO_LARGE
    finally:
        os.close(read_fd)


def test_eof_inside_body_is_fatal_32002():
    data = b"Content-Length: 10\r\n\r\nabc"
    reader, read_fd, _ = reader_for(data)
    try:
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_MALFORMED
        assert "frame body" in excinfo.value.reason
    finally:
        os.close(read_fd)


def test_eof_inside_header_is_fatal_32002():
    reader, read_fd, _ = reader_for(b"Content-Length: 10\r\n")
    try:
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_MALFORMED
    finally:
        os.close(read_fd)


def test_partial_frame_idle_timeout_is_fatal():
    read_fd, write_fd = os.pipe()
    pipe = PipeReader(read_fd)
    reader = FramedReader(read_fd, idle_timeout_s=0.2, reader=pipe)
    try:
        os.write(write_fd, b"Content-Length: 10\r\n\r\nabc")
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_MALFORMED
        assert "idle timeout" in excinfo.value.reason
    finally:
        stop_pipe_reader(pipe, read_fd, write_fd)


def test_header_ceiling_is_fatal():
    reader, read_fd, _ = reader_for(b"A" * 200, max_header_bytes=64)
    try:
        with pytest.raises(FrameFatal) as excinfo:
            reader.read_frame()
        assert excinfo.value.code == FRAME_MALFORMED
        assert "header" in excinfo.value.reason
    finally:
        os.close(read_fd)


def test_parse_content_length_rejects_duplicates_and_junk():
    with pytest.raises(FrameFatal):
        parse_content_length(b"Content-Length: 1\r\nContent-Length: 2")
    with pytest.raises(FrameFatal):
        parse_content_length(b"Content-Length: many")
    with pytest.raises(FrameFatal):
        parse_content_length(b"Content-Type: text/plain")


def test_content_length_header_is_case_and_space_tolerant():
    assert parse_content_length(b"content-length:  12  ") == 12


# -- PipeReader: the Windows defect (select() on a pipe raises WinError 10038) --


def test_pipe_reader_times_out_without_consuming_pending_data():
    read_fd, write_fd = os.pipe()
    reader = PipeReader(read_fd)
    try:
        assert reader.read(0.05) is None
        os.write(write_fd, b"abc")
        assert reader.read(2.0) == b"abc"
    finally:
        stop_pipe_reader(reader, read_fd, write_fd)


def test_pipe_reader_reports_eof_repeatedly():
    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    reader = PipeReader(read_fd)
    try:
        assert reader.read(2.0) == b""
        assert reader.read(2.0) == b""
    finally:
        os.close(read_fd)


def test_frame_fragmented_into_tiny_reads_is_reassembled():
    """Every read after the first is a second read on the same pipe.

    That is exactly the case that fails on Windows when the read path relies on
    ``select`` for a pipe descriptor, so this test is the regression guard for it
    on both platforms.
    """
    body = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}'
    read_fd, write_fd = os.pipe()
    os.write(write_fd, frame(body))
    os.close(write_fd)
    reader = FramedReader(read_fd, reader=PipeReader(read_fd, chunk_size=7))
    try:
        assert reader.read_frame() == body
        assert reader.read_frame() is None
    finally:
        os.close(read_fd)


# -- PipeReader teardown (M1) -------------------------------------------------
#
# ``close()`` exists so a stopping reader can be told to stop without anyone
# joining a pump that is blocked in a Windows pipe read.  It never closes the
# descriptor: ownership stays with whoever created it.

WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32",
    reason="only Windows runs a pump thread; on POSIX the reader reads inline",
)


def test_pipe_reader_close_is_idempotent_and_reports_eof():
    read_fd, write_fd = os.pipe()
    reader = PipeReader(read_fd)
    try:
        reader.close()
        reader.close()
        assert reader.closed is True
        # A stopped reader answers EOF instead of blocking, and it left the
        # descriptor alone: writing to the other end still works.
        assert reader.read(0.05) == b""
        os.write(write_fd, b"late")
        assert reader.read(0.05) == b""
    finally:
        os.close(read_fd)
        os.close(write_fd)


@WINDOWS_ONLY
def test_pipe_reader_close_wakes_a_waiting_caller():
    read_fd, write_fd = os.pipe()
    reader = PipeReader(read_fd)
    result: dict = {}

    def wait() -> None:
        result["chunk"] = reader.read(30.0)

    waiter = threading.Thread(target=wait, name="test-waiter", daemon=True)
    try:
        waiter.start()
        # Let the pump ask for its blocking read before the close, so close() has
        # a genuine waiter to wake and a pending read to abandon.
        time.sleep(0.2)
        started = time.monotonic()
        reader.close()
        waiter.join(5.0)
        assert not waiter.is_alive(), "close() did not wake the waiting caller"
        assert result["chunk"] == b""
        assert time.monotonic() - started < 5.0
    finally:
        # Release the abandoned pump before its descriptor goes away: it may
        # still be blocked in the read it started before the close.
        try:
            os.write(write_fd, b"x")
        except OSError:
            pass
        os.close(write_fd)
        os.close(read_fd)


@WINDOWS_ONLY
def test_a_pump_result_arriving_after_close_is_not_published():
    read_fd, write_fd = os.pipe()
    reader = PipeReader(read_fd)
    try:
        # Starts the pump, then times out with the pump's read still outstanding.
        assert reader.read(0.05) is None
        reader.close()
        os.write(write_fd, b"late-bytes")
        # The outstanding read completes *after* the close; the chunk must be
        # discarded rather than queued, and a later read must not hand it out.
        time.sleep(0.2)
        assert reader.read(0.05) == b""
        assert len(reader._chunks) == 0
    finally:
        os.close(write_fd)
        os.close(read_fd)
