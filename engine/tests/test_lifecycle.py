"""V3: lifecycle, exit codes, and the recoverable/fatal split."""

from __future__ import annotations

import pathlib

from sentinel_engine import protocol
from support.fake_adapters import FastAdapter
from support.harness import EngineHarness


def _workspace_file(workspace: pathlib.Path) -> pathlib.Path:
    target = workspace / "app.py"
    target.write_text("value = 1\n", encoding="utf-8")
    return target


def test_happy_path_handshake_then_exit_zero(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        init = harness.initialize()
        assert init["result"]["protocolVersion"] == 1
        assert init["result"]["capabilities"] == {"scanFile": True}
        assert init["result"]["scanner"]["name"] == "fake"

        harness.response_for(harness.send("initialized"))
        assert harness.response_for(harness.send("shutdown"))["result"] is None
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()


def test_clean_eof_without_exit_is_zero(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        harness.close_input()
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()


def test_missing_content_length_answers_then_exits_three(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.send_raw(b"X-Not-A-Frame: 1\r\n\r\n")
        response = harness.read_frame(2.0)
        assert response["error"]["code"] == -32002
        assert response["id"] is None
        assert harness.wait_exit(2.0) == 3
    finally:
        harness.close()


def test_oversized_frame_answers_then_exits_three(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.send_raw(b"Content-Length: 99999999\r\n\r\n")
        response = harness.read_frame(2.0)
        assert response["error"]["code"] == -32001
        assert harness.wait_exit(2.0) == 3
    finally:
        harness.close()


def test_scan_before_initialize_is_invalid_request(workspace):
    _workspace_file(workspace)
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        response = harness.response_for(harness.send("scan.file", {"path": "app.py"}))
        assert response["error"]["code"] == -32600
        # A lifecycle rejection is not a framing fault.
        assert harness.response_for(harness.send("ping"))["result"]["framesRejected"] == 0
    finally:
        harness.close()


def test_recoverable_faults_are_counted_and_engine_keeps_serving(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()

        # The declared length must match the body exactly, otherwise the leftover
        # bytes would be read as the next frame's header.
        harness.send_raw(b"Content-Length: 8\r\n\r\nnot-json")
        assert harness.read_frame(2.0)["error"]["code"] == -32700

        unknown = harness.response_for(harness.send("does.not.exist"))
        assert unknown["error"]["code"] == -32601

        # These faults are detected before a Request exists, so the error frame
        # carries ``id: null`` and cannot be correlated with the request id: read
        # it directly instead of waiting for ``response_for``.
        harness.send_frame({"jsonrpc": "1.0", "id": 77, "method": "ping"})
        bad_version = harness.read_frame(2.0)
        assert bad_version["error"]["code"] == -32600
        assert bad_version["id"] is None

        harness.send_frame({"jsonrpc": "2.0", "id": 78})
        missing_method = harness.read_frame(2.0)
        assert missing_method["error"]["code"] == -32600
        assert missing_method["id"] is None

        assert harness.response_for(harness.send("ping"))["result"]["framesRejected"] == 4

        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()


def test_non_integer_id_is_rejected(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        # ``send_frame`` returns ``int(id)``, which a deliberately invalid id
        # cannot satisfy; write the bytes directly.
        harness.send_raw(
            protocol.encode_frame(
                {"jsonrpc": "2.0", "id": "abc", "method": "ping"}
            )
        )
        # The response cannot be correlated by id, so it carries id null.
        response = harness.read_frame(2.0)
        assert response["error"]["code"] == -32600
        assert response["id"] is None
    finally:
        harness.close()


def test_shutdown_without_a_scan_is_immediate(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        assert harness.response_for(harness.send("shutdown"))["result"] is None
        harness.send("exit")
        assert harness.wait_exit(2.0) == 0
    finally:
        harness.close()
