"""V4: the method surface, and the test-only methods staying out of production."""

from __future__ import annotations

from support.fake_adapters import FastAdapter
from support.harness import EngineHarness
from support.test_methods import (
    TEST_PAYLOAD_BYTES,
    boom_detail_is_reported,
    echo_payload,
    expected_echo_result,
)


def test_production_build_has_no_debug_methods(workspace):
    harness = EngineHarness(
        str(workspace), adapter=FastAdapter(), enable_test_methods=False
    )
    try:
        harness.initialize()
        response = harness.response_for(harness.send("debug.echo", {"text": "hi"}))
        assert response["error"]["code"] == -32601
        assert response["error"]["message"].startswith("unknown method")

        # A rejected unknown method is a framing-level fault and is counted.
        assert harness.response_for(harness.send("ping"))["result"]["framesRejected"] == 1
    finally:
        harness.close()


def test_development_build_echoes_a_large_payload(workspace):
    harness = EngineHarness(
        str(workspace), adapter=FastAdapter(), enable_test_methods=True
    )
    try:
        harness.initialize()
        payload = echo_payload()
        assert len(payload) == TEST_PAYLOAD_BYTES

        response = harness.response_for(
            harness.send("debug.echo", {"text": payload}), timeout=10.0
        )
        assert response["result"] == expected_echo_result(payload)
    finally:
        harness.close()


def test_debug_boom_reports_a_detail_id_only(workspace):
    harness = EngineHarness(
        str(workspace), adapter=FastAdapter(), enable_test_methods=True
    )
    try:
        harness.initialize()
        response = harness.response_for(harness.send("debug.boom"))
        assert boom_detail_is_reported(response)
    finally:
        harness.close()


def test_debug_echo_rejects_a_non_string_payload(workspace):
    harness = EngineHarness(
        str(workspace), adapter=FastAdapter(), enable_test_methods=True
    )
    try:
        harness.initialize()
        response = harness.response_for(harness.send("debug.echo", {"text": 5}))
        assert response["error"]["code"] == -32602
    finally:
        harness.close()
