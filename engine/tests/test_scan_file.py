"""``scan.file``: validation order V1-V8, envelope, canonical findings."""

from __future__ import annotations

import importlib.metadata
import pathlib

import pytest

from sentinel_engine.adapters.bandit import BanditAdapter
from sentinel_engine.findings import FINDING_FIELDS, Finding, sort_findings
from support.fake_adapters import (
    FailingAdapter,
    FastAdapter,
    UnavailableAdapter,
    make_finding,
)
from support.harness import EngineHarness


def _write(workspace: pathlib.Path, name: str, text: str) -> pathlib.Path:
    target = workspace / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def test_optional_patch_syntax_validation_compiles_without_running(workspace, monkeypatch):
    target = _write(workspace, "candidate.py", "raise RuntimeError('must not run')\n")
    harness = EngineHarness(str(workspace))
    try:
        monkeypatch.setattr(harness.server._scanners, "scan", lambda *_args, **_kwargs: ([], [], None))
        harness.initialize()
        params = {"path": target.name, "profile": "all", "validateSyntax": True}
        assert harness.response_for(harness.send("scan.file", params))["result"]["syntaxValid"] is True
        target.write_text("return 1\n", encoding="utf-8")
        assert harness.response_for(harness.send("scan.file", params))["result"]["syntaxValid"] is False
        target.write_text("# header\ncd 'private example'\n", encoding="utf-8")
        result = harness.response_for(harness.send("scan.file", {**params, "syntaxOnly": True}))["result"]
        assert result == {"path": target.name, "syntaxValid": False, "syntaxErrorLine": 2}
    finally:
        harness.close()


def test_result_envelope_and_canonical_findings(workspace):
    _write(workspace, "app.py", "value = 1\n")
    harness = EngineHarness(
        str(workspace), adapter=FastAdapter([make_finding(), make_finding(line=9, ruleId="B105")])
    )
    try:
        harness.initialize()
        result = harness.scan("app.py")["result"]

        assert set(result) == {"path", "scanner", "durationMs", "findings"}
        assert result["path"] == "app.py"
        assert result["scanner"] == {"name": "fake", "version": "0.0.0"}
        assert isinstance(result["durationMs"], (int, float))

        for payload in result["findings"]:
            assert tuple(payload) == FINDING_FIELDS
            Finding.model_validate(payload)  # no extra keys, no missing keys

        ordered = sort_findings(Finding.model_validate(p) for p in result["findings"])
        assert [p["ruleId"] for p in result["findings"]] == [f.ruleId for f in ordered]
        # The approved order is lexicographic over the schema fields, so
        # ``ruleId`` decides first: B105 sorts before B608, whatever the line.
        assert [p["ruleId"] for p in result["findings"]] == ["B105", "B608"]
        assert [p["line"] for p in result["findings"]] == [9, 4]
    finally:
        harness.close()


@pytest.mark.parametrize("params", [{"path": ""}, {"path": 5}, {}])
def test_v2_invalid_params(workspace, params):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        response = harness.response_for(harness.send("scan.file", params))
        assert response["error"]["code"] == -32602
    finally:
        harness.close()


def test_v3_path_outside_workspace(workspace):
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "../outside.py"})
        )
        assert response["error"]["code"] == -32010
    finally:
        harness.close()


def test_v4_missing_file_and_directory(workspace):
    (workspace / "src").mkdir()
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        missing = harness.response_for(
            harness.send("scan.file", {"path": "absent.py"})
        )
        assert missing["error"]["code"] == -32011

        directory = harness.response_for(
            harness.send("scan.file", {"path": "src"})
        )
        assert directory["error"]["code"] == -32011
    finally:
        harness.close()


def test_v5_not_python(workspace):
    _write(workspace, "notes.txt", "hello\n")
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "notes.txt"})
        )
        assert response["error"]["code"] == -32012
    finally:
        harness.close()


def test_v6_file_too_large(workspace):
    big = workspace / "big.py"
    big.write_text("#" * (512 * 1024 + 1), encoding="utf-8")
    harness = EngineHarness(str(workspace), adapter=FastAdapter())
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "big.py"})
        )
        assert response["error"]["code"] == -32013
    finally:
        harness.close()


def test_v7_scanner_unavailable(workspace):
    _write(workspace, "app.py", "value = 1\n")
    harness = EngineHarness(str(workspace), adapter=UnavailableAdapter())
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "app.py"})
        )
        assert response["error"]["code"] == -32014
    finally:
        harness.close()


def test_adapter_failure_is_contained(workspace):
    _write(workspace, "app.py", "value = 1\n")
    harness = EngineHarness(str(workspace), adapter=FailingAdapter())
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "app.py"})
        )
        assert response["error"]["code"] == -32603
        assert isinstance(response["error"]["data"]["detailId"], str)
        # The engine is still alive (CM8).
        assert harness.response_for(harness.send("ping"))["result"]["ok"] is True
    finally:
        harness.close()


def _bandit_installed() -> bool:
    try:
        importlib.metadata.version("bandit")
        return True
    except importlib.metadata.PackageNotFoundError:
        return False


@pytest.mark.skipif(not _bandit_installed(), reason="bandit is not installed")
def test_real_bandit_scan_is_schema_valid(corpus_dir):
    harness = EngineHarness(
        str(corpus_dir), adapter=BanditAdapter(str(corpus_dir))
    )
    try:
        harness.initialize()
        response = harness.scan("tasks/T01/app.py", timeout=60.0)
        result = response["result"]

        assert result["path"] == "tasks/T01/app.py"
        assert result["scanner"]["name"] == "bandit"
        assert isinstance(result["scanner"]["version"], str)

        for payload in result["findings"]:
            assert tuple(payload) == FINDING_FIELDS
            Finding.model_validate(payload)
            assert payload["path"] == "tasks/T01/app.py"

        ordered = sort_findings(Finding.model_validate(p) for p in result["findings"])
        assert [p["ruleId"] for p in result["findings"]] == [f.ruleId for f in ordered]
    finally:
        harness.close()
