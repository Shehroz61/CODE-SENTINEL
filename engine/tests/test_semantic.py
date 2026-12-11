import json
from pathlib import Path

import pytest

from sentinel_engine.semantic import Analyzer
from support.harness import EngineHarness


CORPUS = Path(__file__).resolve().parents[2] / "benchmark/intelligence"
PROVENANCE = CORPUS.with_name("receiver-provenance")
CASES = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_labeled_static_fixture(case):
    seen = set()
    incomplete = False
    legacy_interface = case["id"] in {"sql-local", "sql-bound", "sql-cross", "sql-cross-safe"}
    for relative in case["files"]:
        findings, evidence, status, detail = Analyzer(str(CORPUS), lambda: False).run(str(CORPUS / relative))
        if legacy_interface and status == "partial":
            incomplete = True
        else:
            assert (status, detail) == ("complete", None)
        seen.update(finding.cwe for finding in findings)
        for finding, entry in zip(findings, evidence, strict=True):
            assert [finding.path, finding.line] == case["sink"]
            assert entry["trace"][0]["kind"] == "source"
            assert entry["trace"][-1] == {"kind": "sink", "path": finding.path, "line": finding.line}
            if relative.endswith("/entry.py"):
                assert entry["trace"][0]["path"] != finding.path
                assert any(step["kind"] == "argument" for step in entry["trace"])
                if case["cwe"] == 89:
                    assert any(step["kind"] == "return" for step in entry["trace"])
    if legacy_interface:
        # These archived fixtures label a cursor contract supplied by the
        # caller. Their isolated source provides no typed receiver evidence.
        assert not seen and incomplete
    else:
        assert seen == ({case["cwe"]} if case["expected"] else set())


def test_cycles_unsupported_calls_and_cancellation_are_bounded(tmp_path):
    source = tmp_path / "model.py"
    source.write_text("def recursive(value):\n    return recursive(value)\n"
                      "def entry():\n    recursive(input())\n    unknown(input())\n", encoding="utf-8")
    results, _, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(source))
    assert not results and status == "partial"
    assert "cycle" in detail and "unresolved call" in detail
    assert Analyzer(str(tmp_path), lambda: True).run(str(source))[2] == "partial"


def test_semantic_findings_cross_the_rpc_boundary():
    harness = EngineHarness(str(PROVENANCE))
    try:
        harness.initialize()
        response = harness.response_for(harness.send("scan.file", {
            "path": "entry.py", "profile": "all",
        }), timeout=30)
        result = response["result"]
        assert any(finding["path"] == "storage.py" and finding["ruleId"] == "CS-SQL-TAINT"
                   for finding in result["findings"])
        assert any(scanner["name"] == "semantic" and scanner["status"] == "complete" for scanner in result["scanners"])
        assert result["evidence"][0]["trace"][0]["path"] == "entry.py"
    finally:
        harness.close()


@pytest.mark.parametrize(("body", "severity", "coverage"), [
    ("factory = sqlite3.connect\n    conn = factory(':memory:')\n    other = conn.cursor()\n"
     "    dispatch = other.execute\n    dispatch(input())", "medium", "complete"),
    ("sqlite3.connect(':memory:').cursor().execute('SELECT title WHERE id = ?', (input(),))", None, "complete"),
    ("cursor.execute(input())", None, "partial"),
    ("sqlite3.connect(':memory:', factory=cursor).execute(input())", None, "partial"),
])
def test_sql_receiver_is_inferred_from_origin_and_aliases(tmp_path, body, severity, coverage):
    file = tmp_path / "receiver.py"
    file.write_text(f"import sqlite3\ndef check(cursor):\n    {body}\n", encoding="utf-8")
    findings, _, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == coverage
    assert [(finding.ruleId, finding.confidence) for finding in findings] == ([("CS-SQL-TAINT", severity)] if severity else [])
    if coverage == "partial":
        assert "unresolved SQL receiver type" in detail


def test_explicit_sqlite_annotation_is_low_confidence(tmp_path):
    file = tmp_path / "receiver.py"
    file.write_text("from sqlite3 import Cursor as Channel\ndef get(sink: Channel):\n    sink.execute(input())\n", encoding="utf-8")
    findings, _, status, _ = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "complete"
    assert [(finding.ruleId, finding.confidence) for finding in findings] == [("CS-SQL-TAINT", "low")]


@pytest.mark.parametrize("name", ["cur", "cursor"])
def test_unrelated_execute_object_name_never_implies_sql(tmp_path, name):
    file = tmp_path / "formatter.py"
    file.write_text("import sqlite3\n"
                    "class DisplayTask:\n    def execute(self, text):\n        return text.upper()\n"
                    f"def entry():\n    {name} = DisplayTask()\n    return {name}.execute(input())\n", encoding="utf-8")
    findings, evidence, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert not findings and not evidence
    assert status == "partial" and "unresolved SQL receiver type" in detail


def test_unsupported_tainted_receiver_is_explicit(tmp_path):
    file = tmp_path / "model.py"
    file.write_text("def entry():\n    input().custom_conversion()\n", encoding="utf-8")
    _, _, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "partial" and "unresolved call" in detail


@pytest.mark.parametrize(("name", "detected", "coverage"), [
    ("conditional_sql.py", True, "complete"),
    ("joined_sql.py", True, "complete"),
    ("early_return_safe.py", False, "complete"),
    ("call_guard_sql.py", False, "partial"),
])
def test_conditionals_follow_separate_paths(name, detected, coverage):
    holdout = CORPUS.with_name("intelligence-holdout")
    findings, evidence, status, detail = Analyzer(str(holdout), lambda: False).run(str(holdout / name))
    assert status == coverage
    assert bool(findings) == detected
    if detected:
        assert evidence[0]["trace"][0]["kind"] == "source"
        assert evidence[0]["trace"][-1]["kind"] == "sink"
    if coverage == "partial":
        assert "unsupported conditional guard" in detail


def test_constant_guards_and_branch_budget(tmp_path):
    file = tmp_path / "conditionals.py"
    file.write_text("def sample():\n    if False:\n        cursor.execute(input())\n", encoding="utf-8")
    findings, _, status, _ = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert not findings and status == "complete"
    file.write_text("def sample(flag):\n" + "".join(
        "    " * depth + "if flag:\n" for depth in range(1, 8)
    ) + "    " * 8 + "pass\n", encoding="utf-8")
    _, _, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "partial" and "branch depth limit" in detail


@pytest.mark.parametrize(("source", "expected", "coverage"), [
    ("import sqlite3\n"
     "connection = sqlite3.connect(':memory:')\n"
     "query = 'SELECT title FROM books WHERE title = '\n"
     "query += input()\n"
     "connection.execute(query)\n", 89, "complete"),
    ("import subprocess\n"
     "command = input()\n"
     "command += ' --version'\n"
     "subprocess.run(command, shell=True)\n", 78, "complete"),
    ("import sqlite3\n"
     "connection = sqlite3.connect(':memory:')\n"
     "query = 'SELECT title FROM books'\n"
     "query += ' WHERE title = ?'\n"
     "connection.execute(query, (input(),))\n", None, "complete"),
    ("import sqlite3\n"
     "connection = sqlite3.connect(':memory:')\n"
     "query = input()\n"
     "query *= 0\n"
     "connection.execute(query)\n", None, "partial"),
    ("def entry(obj):\n"
     "    obj.query += input()\n", None, "partial"),
])
def test_augmented_text_assignment(tmp_path, source, expected, coverage):
    file = tmp_path / "augmented.py"
    file.write_text(source, encoding="utf-8")
    findings, evidence, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == coverage
    if expected:
        assert [finding.cwe for finding in findings] == [expected]
        trace = evidence[0]["trace"]
        assert trace[0]["kind"] == "source" and trace[-1]["kind"] == "sink"
        line = next(index for index, text in enumerate(source.splitlines(), 1) if "+=" in text)
        assert {"kind": "assignment", "path": file.name, "line": line} in trace
    else:
        assert not findings and not evidence
    if coverage == "partial":
        assert "unsupported augmented assignment" in detail


@pytest.mark.parametrize(("query", "expected", "coverage"), [
    ("''.join(['SELECT title FROM books WHERE title = ', input()])", True, "complete"),
    ("input().join(('SELECT title FROM books', ' LIMIT 1'))", True, "complete"),
    ("input().join(['SELECT title FROM books'])", False, "complete"),
    ("''.join(('SELECT title FROM books', ' WHERE title = ?')), (input(),)", False, "complete"),
    ("''.join([42, input()])", False, "partial"),
    ("''.join(parts)", False, "partial"),
])
def test_text_join_only_propagates_supported_fragments(tmp_path, query, expected, coverage):
    source = tmp_path / "assemble.py"
    source.write_text("import sqlite3\n"
                      "def query_titles(parts):\n"
                      "    connection = sqlite3.connect(':memory:')\n"
                      f"    connection.execute({query})\n", encoding="utf-8")
    findings, evidence, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(source))
    assert status == coverage
    assert [finding.ruleId for finding in findings] == (["CS-SQL-TAINT"] if expected else [])
    if expected:
        assert evidence[0]["trace"][0]["kind"] == "source"
        assert evidence[0]["trace"][-1]["kind"] == "sink"
    if coverage == "partial":
        assert "unsupported text join input" in detail
@pytest.mark.parametrize("block", [
    "with context as resource:\n        pass",
    "for item in values:\n        pass",
    "while running:\n        break",
    "try:\n        observe()\n    except ValueError:\n        pass",
])
def test_opaque_blocks_keep_independent_later_evidence(tmp_path, block):
    file = tmp_path / "review.py"
    file.write_text("import sqlite3\ndef check(context, values, running):\n"
                    "    title = input()\n    " + block + "\n"
                    "    sqlite3.connect(':memory:').execute(title)\n", encoding="utf-8")
    findings, evidence, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "partial" and "unsupported control flow" in detail
    assert [item.ruleId for item in findings] == ["CS-SQL-TAINT"]
    assert evidence[0]["trace"][0]["line"] == 3


@pytest.mark.parametrize("block", [
    "for title in values:\n        pass",
    "with context as title:\n        pass",
    "try:\n        title = 'fixed'\n    except ValueError:\n        pass",
    "while True:\n        pass",
    "with context:\n        return",
])
def test_opaque_blocks_invalidate_values_or_stop_uncertain_continuation(tmp_path, block):
    file = tmp_path / "review.py"
    file.write_text("import sqlite3\ndef check(context, values):\n"
                    "    title = input()\n    " + block + "\n"
                    "    sqlite3.connect(':memory:').execute(title)\n", encoding="utf-8")
    findings, evidence, status, _ = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "partial" and not findings and not evidence


@pytest.mark.parametrize(("manager", "detected"), [("open_db(':memory:')", True), ("factory()", False)])
def test_sqlite_context_receiver_requires_real_connection_provenance(tmp_path, manager, detected):
    file = tmp_path / "context.py"
    file.write_text("from sqlite3 import connect as open_db\ndef entry(factory):\n"
                    f"    with {manager} as handle:\n"
                    "        endpoint = handle.cursor()\n        dispatch = endpoint.execute\n"
                    "        dispatch(input())\n", encoding="utf-8")
    findings, evidence, status, _ = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "partial"
    assert bool(findings) is detected
    if detected:
        assert evidence[0]["trace"][-1]["line"] == 6


def test_opaque_module_rebinding_does_not_leave_a_stale_sqlite_import(tmp_path):
    file = tmp_path / "context.py"
    file.write_text("import sqlite3\ntry:\n    sqlite3 = custom_provider\nexcept ValueError:\n    pass\n"
                    "def entry():\n    sqlite3.connect(':memory:').execute(input())\n", encoding="utf-8")
    findings, _, status, _ = Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert status == "partial" and not findings
