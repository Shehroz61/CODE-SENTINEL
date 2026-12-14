from pathlib import Path

import pytest

from sentinel_engine.adapters.bandit import BanditAdapter
from sentinel_engine.adapters.suite import ScannerSuite
from sentinel_engine.dependencies import read_manifest
from sentinel_engine.semantic import Analyzer


@pytest.mark.parametrize(("source", "rule"), [
    ("import requests\nrequests.get(input(), timeout=5)\n", "CS-HTTP-TAINT"),
    ("from urllib.request import urlopen as fetch\nprint(fetch(input()).headers)\n", "CS-HTTP-TAINT"),
    ("from markupsafe import Markup\nMarkup(input())\n", "CS-HTML-TAINT"),
    ("from flask import redirect\nredirect(input())\n", "CS-REDIRECT-TAINT"),
    ("import pickle\npickle.loads(input())\n", "CS-DESERIALIZATION-TAINT"),
    ("from pickle import loads as decode\nparser = decode\nparser(input().encode())\n", "CS-DESERIALIZATION-TAINT"),
    ("from yaml import load as parse, Loader as ObjectLoader\nparse(Loader=ObjectLoader, stream=input())\n", "CS-DESERIALIZATION-TAINT"),
    ("from pathlib import Path as Location\nLocation(input()).read_bytes()\n", "CS-PATH-TAINT"),
    ("from pathlib import Path\nbase = Path('documents')\n(base / input()).read_text()\n", "CS-PATH-TAINT"),
    ("eval(input())\n", "CS-CODE-TAINT"),
    ("from django.http import HttpRequest\ndef document(request: HttpRequest):\n    return open(request.GET.get('name'))\n", "CS-PATH-TAINT"),
])
def test_semantic_sinks_retain_actual_source_trace(tmp_path, source, rule):
    target = tmp_path / "source.py"
    target.write_text(source, encoding="utf-8")
    hits, evidence, _, _ = Analyzer(str(tmp_path), lambda: False).run(str(target))
    assert [item.ruleId for item in hits] == [rule]
    assert evidence[0]["trace"][0]["kind"] == "source"
    assert evidence[0]["trace"][-1]["kind"] == "sink"


def test_file_flow_across_modules_and_no_warning_for_unknown_callers(tmp_path):
    sink = tmp_path / "storage.py"
    sink.write_text("def read_document(name):\n    return open(name)\n", encoding="utf-8")
    entry = tmp_path / "entry.py"
    entry.write_text("from storage import read_document\nread_document(input())\n", encoding="utf-8")
    analyzer = lambda file: Analyzer(str(tmp_path), lambda: False).run(str(file))
    assert not analyzer(sink)[0]
    hits, evidence, _, _ = analyzer(entry)
    assert [item.ruleId for item in hits] == ["CS-PATH-TAINT"]
    assert [evidence[0]["trace"][0]["path"], hits[0].path] == ["entry.py", "storage.py"]
    entry.write_text("from storage import read_document\nread_document('public.txt')\n", encoding="utf-8")
    assert not analyzer(entry)[0]


@pytest.mark.parametrize("source", [
    "import yaml\nread_document = yaml.load\nread_document(input(), Loader=yaml.SafeLoader)\n",
    "from pathlib import Path\nfiles = {'welcome': Path('welcome.txt'), 'notes': Path('notes.txt')}\nfiles[input()].read_bytes()\n",
    "from urllib.request import urlopen as fetch\nprint(fetch('https://example.invalid').headers)\n",
    "from yaml import safe_load as parse\nparse(input())\n",
    "from json import loads as parse\nparse(input())\n",
])
def test_recognized_safe_call_shapes(tmp_path, source):
    target = tmp_path / "safe.py"
    target.write_text(source, encoding="utf-8")
    hits, _, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(target))
    assert hits == []
    assert status == "complete", detail


def test_data_only_parse_preserves_external_values_for_later_sinks(tmp_path):
    target = tmp_path / "records.py"
    target.write_text("from json import loads\nrecord = loads(input())\nopen(record['document'])\n", encoding="utf-8")
    hits, _, status, detail = Analyzer(str(tmp_path), lambda: False).run(str(target))
    assert [item.ruleId for item in hits] == ["CS-PATH-TAINT"]
    assert status == "complete", detail


def test_pylock_inventory_keeps_direct_and_conditional_packages_out_of_audit(tmp_path):
    target = tmp_path / "pylock.dev.toml"
    target.write_text("""lock-version = "1.0"

[[packages]]
name = "Example_Pkg"
version = "2.3"

[[packages]]
name = "local-only"
version = "4.0"
directory = { path = "private-folder" }

[[packages]]
name = "conditional"
version = "1.1"
marker = "sys_platform == 'win32'"
""", encoding="utf-8")
    manifest = read_manifest(str(target))
    assert manifest.pins == {("example-pkg", "2.3"): 1}
    assert manifest.audit_skipped == 2
    assert len(manifest.declarations) == 3
    assert "private-folder" not in repr(manifest)


def test_native_opengrep_positive_and_safe_alternatives(tmp_path):
    suite = ScannerSuite(str(tmp_path), BanditAdapter(str(tmp_path)), 20)
    if not suite.tools["opengrep"]:
        pytest.skip("native Opengrep not configured")
    flagged = tmp_path / "client.py"
    flagged.write_text("import requests\nrequests.get('https://example.invalid', timeout=5, verify=False)\n",
                       encoding="utf-8")
    safe = tmp_path / "safe.py"
    safe.write_text("import requests\nrequests.get('https://example.invalid', timeout=5, verify=True)\n",
                    encoding="utf-8")
    assert any(hit.cwe == 295 for hit in suite._opengrep(str(flagged), flagged.name)[0])
    assert suite._opengrep(str(safe), safe.name)[0] == []


def test_native_gitleaks_detects_env_literal_without_returning_it(tmp_path):
    suite = ScannerSuite(str(tmp_path), BanditAdapter(str(tmp_path)), 20)
    if not suite.tools["gitleaks"]:
        pytest.skip("native Gitleaks not configured")
    dotenv = tmp_path / ".env.test"
    value = "Synthetic_Example_46"
    dotenv.write_bytes(("DATABASE_PASSWORD=" + value + "\r\n").encode())
    findings = suite._gitleaks(str(dotenv), dotenv.name)
    assert any(hit.ruleId == "GL-sentinel-dotenv-credential" for hit in findings)
    assert value not in repr(findings)
    dotenv.write_text("DATABASE_PASSWORD=\n", encoding="utf-8")
    assert suite._gitleaks(str(dotenv), dotenv.name) == []
