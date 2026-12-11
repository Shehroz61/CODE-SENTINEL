from sentinel_engine import protocol
from sentinel_engine.impact import FILE_LIMIT, inspect_change
from support.harness import EngineHarness


def test_reverse_imports_keep_direct_and_transitive_relationships(tmp_path):
    files = {
        "target.py": "def load(value):\n    return value\n",
        "worker.py": "from target import load as read\n\n"
                     "def run(value):\n    return read(value)\n\n"
                     "def shadow(read):\n    return read('local')\n",
        "entry.py": "import worker as jobs\n\ndef entry():\n    return jobs.run('safe')\n",
        "unrelated.py": "def run():\n    return 0\n",
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    result = inspect_change(str(tmp_path), "target.py", list(files), False, lambda: False)
    assert result == {
        "path": "target.py", "filesInspected": 4, "filesSkipped": 0, "limited": False,
        "relationships": [
            {"path": "worker.py", "imports": "target.py", "line": 1, "hops": 1,
             "callers": [{"function": "run", "line": 4}]},
            {"path": "entry.py", "imports": "worker.py", "line": 1, "hops": 2,
             "callers": [{"function": "entry", "line": 4}]},
        ],
    }


def test_impact_reports_limits_for_uncertain_bindings_skips_depth_and_cancellation(tmp_path):
    files = {
        "target.py": "pass\n", "a.py": "from target import *\nimport target\n",
        "b.py": "import a\n", "c.py": "import b\n", "d.py": "import c\n",
        "invalid.py": "def broken(\n",
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    result = inspect_change(str(tmp_path), "target.py", list(files), False, lambda: False)
    assert result["limited"] and result["filesSkipped"] == 1
    assert [edge["path"] for edge in result["relationships"]] == ["a.py", "b.py", "c.py"]
    assert inspect_change(str(tmp_path), "target.py", list(files), False, lambda: True)["limited"]
    assert inspect_change(str(tmp_path), "target.py", ["target.py"], True, lambda: False)["limited"]


def test_impact_rpc_shares_target_validation_and_bounds_candidate_paths(tmp_path):
    (tmp_path / "target.py").write_text("pass\n", encoding="utf-8")
    engine = EngineHarness(str(tmp_path))
    try:
        engine.initialize()
        for files in [["../other.py"], ["tree/thing.py:meta"], ["target.py"] * (FILE_LIMIT + 1)]:
            response = engine.response_for(engine.send("impact.file", {"path": "target.py", "files": files}))
            assert response["error"]["code"] == protocol.INVALID_PARAMS
        response = engine.response_for(engine.send("impact.file", {"path": "target.py", "files": ["target.py"]}))
        assert response["result"]["filesInspected"] == 1
        assert response["result"]["relationships"] == []
    finally:
        engine.close()
