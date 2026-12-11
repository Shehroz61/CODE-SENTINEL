import sqlite3

import pytest

from sentinel_engine.history import access_history


def scan(phase, *fingerprints, coverage="a"):
    return {
        "phase": phase, "finishedAt": "2026-12-10T00:00:00.000Z", "coverage": coverage * 64,
        "findings": [{"fingerprint": item * 64, "path": "model.py", "line": 1, "ruleId": "B608",
                      "priority": 46, "message": "raw value deliberately excluded"} for item in fingerprints],
    }


def test_history_reopens_scopes_and_compares_only_complete_coverage(tmp_path):
    db = tmp_path / "storage" / "findings.sqlite3"
    first = access_history(db, "workspace A", scan("completed", "b", "c"))["comparison"]
    assert first["new"] == 2 and first["potentiallyResolved"] is None
    partial = access_history(db, "workspace A", scan("partial", "c"))["comparison"]
    assert partial["recurring"] == 1 and partial["potentiallyResolved"] is None
    cancelled = access_history(db, "workspace A", scan("cancelled"))["comparison"]
    assert cancelled["potentiallyResolved"] is None
    distinct = scan("completed", "c", "d")
    distinct["findings"][1].update(line=8, ruleId="B506")
    last = access_history(db, "workspace A", distinct)["comparison"]
    assert [last[key] for key in ("baselineId", "findingCount", "new", "recurring", "potentiallyResolved")] == [1, 2, 1, 1, 1]
    assert last["newFingerprints"] == ["d" * 64]
    assert last["recurringFingerprints"] == ["c" * 64]
    assert last["potentiallyResolvedFindings"] == [
        {"fingerprint": "b" * 64, "path": "model.py", "line": 1, "ruleId": "B608"}
    ]
    different = access_history(db, "workspace A", scan("completed", "d", coverage="b"))["comparison"]
    assert different["baselineId"] is None and different["potentiallyResolved"] is None
    assert len(access_history(db, "workspace A", None)["recent"]) == 5
    assert access_history(db, "workspace B", None)["recent"] == []
    assert b"raw value deliberately excluded" not in db.read_bytes()
    with sqlite3.connect(db) as connection:
        assert connection.execute("SELECT path, rule_id FROM observations LIMIT 1").fetchone() == ("model.py", "B608")


def test_history_refuses_non_relative_paths_before_creating_database(tmp_path):
    db = tmp_path / "findings.sqlite3"
    item = scan("completed", "b")
    item["findings"][0]["path"] = "../outside.py"
    with pytest.raises(ValueError):
        access_history(db, "workspace", item)
    assert not db.exists()


def test_partial_history_can_identify_recurring_findings_without_resolution(tmp_path):
    db = tmp_path / "findings.sqlite3"
    access_history(db, "workspace", scan("partial", "b", "c"))
    current = access_history(db, "workspace", scan("partial", "c"))["comparison"]
    assert current["baselineId"] == 1 and current["recurring"] == 1
    assert current["potentiallyResolvedFindings"] is None
    complete = access_history(db, "workspace", scan("completed", "c", "d"))["comparison"]
    assert complete["baselineId"] == 2 and complete["recurring"] == 1
    assert complete["potentiallyResolvedFindings"] is None


def test_suppression_survives_reopen_and_preserves_observations(tmp_path):
    db = tmp_path / "findings.sqlite3"
    fingerprint = "b" * 64
    item = {"action": "suppress", "fingerprint": fingerprint, "path": "model.py", "line": 1,
            "ruleId": "B608", "reason": "  Deliberate static lab example  "}
    original = access_history(db, "workspace", scan("completed", "b"))["comparison"]
    assert original["suppressed"] == 0
    saved = access_history(db, "workspace", None, item)["suppressions"]
    assert len(saved) == 1 and saved[0]["reason"] == "Deliberate static lab example"
    assert access_history(db, "different workspace", None)["suppressions"] == []
    observed = access_history(db, "workspace", scan("completed", "b"))["comparison"]
    assert (observed["findingCount"], observed["recurring"], observed["suppressed"]) == (1, 1, 1)
    assert observed["potentiallyResolved"] == 0
    absent = access_history(db, "workspace", scan("completed"))["comparison"]
    assert (absent["potentiallyResolved"], absent["suppressedNotObserved"]) == (0, 1)
    assert access_history(db, "workspace", None, {"action": "restore", "fingerprint": fingerprint})["suppressions"] == []
    recent = access_history(db, "workspace", None)["recent"]
    assert recent[1]["suppressed"] == 1


@pytest.mark.parametrize(("phase", "file_coverage", "resolved", "unobserved"), [
    ("partial", {"model.py": {"bandit": "1.9.4"}}, 1, 1),
    ("partial", {"model.py": {"bandit": "1.9.5"}}, None, 2),
    ("partial", {"model.py": {"semantic": "6"}}, 0, 2),
    ("partial", {"model.py": {"semantic": "6"}, "source.py": {"semantic": "6"}}, 1, 1),
    ("cancelled", {"model.py": {"bandit": "1.9.4"}}, None, 2),
    ("failed", {"model.py": {"bandit": "1.9.4"}}, None, 2),
])
def test_history_requires_each_finding_scanner_and_trace_paths(tmp_path, phase, file_coverage, resolved, unobserved):
    db = tmp_path / "findings.sqlite3"
    base = scan("partial", "b", "c")
    base["fileCoverage"] = {"model.py": {"bandit": "1.9.4", "semantic": "6"}, "source.py": {"semantic": "6"}}
    base["findings"][1].update(ruleId="CS-SQL-TAINT", tracePaths=["source.py", "model.py"])
    access_history(db, "workspace", base)
    current = scan(phase)
    current["fileCoverage"] = file_coverage
    result = access_history(db, "workspace", current)["comparison"]
    assert (result["potentiallyResolved"], result["unobserved"]) == (resolved, unobserved)


@pytest.mark.parametrize(("before_key", "after_key", "resolved", "moved"), [
    ("a", "a", 0, 1), ("a", "f", 1, 0), (None, "f", 0, 1), ("a", None, 0, 1),
])
def test_history_keeps_possible_moves_uncertain(tmp_path, before_key, after_key, resolved, moved):
    db = tmp_path / "findings.sqlite3"
    for fingerprint, line, key in (("b", 1, before_key), ("c", 9, after_key)):
        item = scan("partial", fingerprint)
        item["fileCoverage"] = {"model.py": {"bandit": "1.9.4"}}
        item["findings"][0]["line"] = line
        if key is not None:
            item["findings"][0]["evidenceKey"] = key * 64
        result = access_history(db, "workspace", item)["comparison"]
    assert (result["recurring"], result["potentiallyResolved"], result["unobserved"], result["possiblyMoved"]) == (0, resolved, moved, moved)


def test_history_accounts_for_possible_moves_between_fully_scanned_files(tmp_path):
    db = tmp_path / "findings.sqlite3"
    coverage = {path: {"bandit": "1.9.4"} for path in ("model.py", "service.py")}
    before, after = scan("completed", "b"), scan("completed", "c")
    before["fileCoverage"] = after["fileCoverage"] = coverage
    before["findings"][0].update(evidenceKey="a" * 64)
    after["findings"][0].update(evidenceKey="a" * 64, path="service.py", line=6)
    access_history(db, "workspace", before)
    result = access_history(db, "workspace", after)["comparison"]
    assert (result["potentiallyResolved"], result["possiblyMoved"], result["unobserved"]) == (0, 1, 1)


@pytest.mark.parametrize(("after_manifest", "changed"), [("e", 0), ("f", 1), (None, 0)])
def test_external_advisory_absence_is_never_code_resolution(tmp_path, after_manifest, changed):
    db = tmp_path / "findings.sqlite3"
    before = scan("completed", "b")
    before["findings"][0].update(ruleId="PA-CVE-2025-1234", path="requirements.txt")
    coverage = {"requirements.txt": {"pip-audit": "2.10.1"}}
    before.update(fileCoverage=coverage, manifestDeclarations={"requirements.txt": "e" * 64})
    access_history(db, "workspace", before)
    after = scan("completed")
    after["fileCoverage"] = coverage
    if after_manifest:
        after["manifestDeclarations"] = {"requirements.txt": after_manifest * 64}
    result = access_history(db, "workspace", after)["comparison"]
    assert (result["potentiallyResolved"], result["advisoriesNotObserved"], result["advisoriesWithChangedDeclarations"]) == (0, 1, changed)


@pytest.mark.parametrize("reason", [" ", "x" * 241, "two\nlines"])
def test_invalid_suppression_does_not_create_database(tmp_path, reason):
    db = tmp_path / "findings.sqlite3"
    with pytest.raises(ValueError):
        access_history(db, "workspace", None, {
            "action": "suppress", "fingerprint": "a" * 64, "path": "model.py", "line": 1,
            "ruleId": "B608", "reason": reason,
        })
    assert not db.exists()
