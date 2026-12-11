"""Timing gates.

``T_handshake`` (initialize request -> response) and ``T_ping`` (100 round trips)
are gated at p95 <= 100 ms with zero failures.  ``T_startup`` and
``T_scan_single_file`` are reported only and are not asserted here, because a
single measurement on one machine cannot carry a threshold.

The measured numbers belong in ``docs/spike-report.md``; this file only enforces
the gates.
"""

from __future__ import annotations

import time

from support.fake_adapters import FastAdapter
from support.harness import EngineHarness, percentile

HANDSHAKE_SAMPLES = 20
PING_TRIPS = 100
GATE_MS = 100.0


def test_handshake_p95_within_gate(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        samples = []
        for _ in range(HANDSHAKE_SAMPLES):
            started = time.perf_counter()
            harness.initialize()
            samples.append((time.perf_counter() - started) * 1000.0)

        p95 = percentile(samples, 0.95)
        assert p95 <= GATE_MS, "T_handshake p95 was %.1f ms" % p95
    finally:
        harness.close()


def test_one_hundred_ping_trips_within_gate(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        samples = [harness.ping_once() for _ in range(PING_TRIPS)]
        assert len(samples) == PING_TRIPS

        p95 = percentile(samples, 0.95)
        assert p95 <= GATE_MS, "T_ping p95 was %.1f ms" % p95
    finally:
        harness.close()
