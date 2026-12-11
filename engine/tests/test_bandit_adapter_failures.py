"""The Bandit adapter must never turn a failure into "no findings".

Audit defect: the adapter ignored the child's exit status and parsed empty stdout
as ``{}``, so a crashed scan produced an authoritative empty result.  Bandit's
documented statuses are 0 (clean) and 1 (issues); everything else is a failure,
and a report that does not parse into the stored shape is a failure too.

No process is spawned here: ``subprocess.Popen`` is replaced with a fake that
returns a chosen status and stdout, which is the only part of the adapter the
defect lives in.
"""

from __future__ import annotations

import json

import pytest

from sentinel_engine.adapters import bandit as bandit_module
from sentinel_engine.adapters.bandit import BanditAdapter, ScannerUnavailable

RESULT = {
    "filename": "app.py",
    "test_id": "B608",
    "test_name": "hardcoded_sql_expressions",
    "issue_text": "Possible SQL injection vector.",
    "issue_severity": "MEDIUM",
    "issue_confidence": "LOW",
    "issue_cwe": {"id": 89},
    "line_number": 4,
    "line_range": [4],
    "col_offset": -1,
    "end_col_offset": 0,
}


class _FakeProcess:
    def __init__(self, status, stdout=b"", stderr=b"") -> None:
        self.returncode = None
        self._final_status = status
        self._stdout = stdout
        self._stderr = stderr
        self.killed = False

    def communicate(self, timeout=None):
        self.returncode = self._final_status
        return self._stdout, self._stderr

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class _FakeSubprocess:
    DEVNULL = -3
    PIPE = -1

    def __init__(self, process) -> None:
        self._process = process

    def Popen(self, *args, **kwargs):  # noqa: N802 - mirrors the stdlib name
        return self._process


def adapter_with(monkeypatch, tmp_path, *, status, stdout=b""):
    process = _FakeProcess(status, stdout)
    monkeypatch.setattr(bandit_module, "subprocess", _FakeSubprocess(process))
    monkeypatch.setattr(
        bandit_module.importlib.metadata, "version", lambda name: "1.9.4"
    )
    return BanditAdapter(str(tmp_path)), process


def test_exit_zero_with_an_empty_report_is_a_clean_result(monkeypatch, tmp_path):
    adapter, _ = adapter_with(
        monkeypatch, tmp_path, status=0, stdout=b'{"results": []}'
    )
    findings, version = adapter.scan("app.py")
    assert findings == []
    assert version == "1.9.4"


def test_exit_one_with_findings_is_a_successful_scan(monkeypatch, tmp_path):
    report = json.dumps({"results": [RESULT]}).encode("utf-8")
    adapter, _ = adapter_with(monkeypatch, tmp_path, status=1, stdout=report)
    findings, _version = adapter.scan("app.py")
    assert [finding.ruleId for finding in findings] == ["B608"]
    assert findings[0].col is None


@pytest.mark.parametrize("status", [2, 3, 127, -9])
def test_unexpected_exit_status_is_a_scanner_failure(monkeypatch, tmp_path, status):
    report = json.dumps({"results": []}).encode("utf-8")
    adapter, _ = adapter_with(monkeypatch, tmp_path, status=status, stdout=report)
    with pytest.raises(ScannerUnavailable):
        adapter.scan("app.py")


def test_empty_stdout_is_a_scanner_failure(monkeypatch, tmp_path):
    adapter, _ = adapter_with(monkeypatch, tmp_path, status=0, stdout=b"")
    with pytest.raises(ScannerUnavailable):
        adapter.scan("app.py")


@pytest.mark.parametrize(
    "stdout",
    [
        b"not json at all",
        b"[]",
        b"{}",
        b'{"results": null}',
        b'{"results": "none"}',
        b'{"results": [{"test_id": "B608"}]}',
    ],
)
def test_useless_report_is_a_scanner_failure(monkeypatch, tmp_path, stdout):
    adapter, _ = adapter_with(monkeypatch, tmp_path, status=0, stdout=stdout)
    with pytest.raises(ScannerUnavailable):
        adapter.scan("app.py")
