"""Scanner composition, validated dependency input, and secret redaction."""

import json
import os
from pathlib import Path

import pytest

from sentinel_engine.adapters.bandit import BanditAdapter, ScannerUnavailable
from sentinel_engine.adapters.suite import ScannerSuite, read_pins
from sentinel_engine.dependencies import read_manifest
from support.harness import EngineHarness


ROOT = Path(__file__).resolve().parents[2]


def status_by_name(coverage):
    return {scanner["name"]: scanner["status"] for scanner in coverage}


def test_requirements_never_forward_includes_urls_options_or_ranges(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "# header\nRequests==2.19.1 # comment\n-r other.txt\n"
        "--index-url https://example.invalid/simple\n"
        "demo @ https://example.invalid/archive.zip\nstar==2.*\nrange>=1\n",
        encoding="utf-8",
    )
    assert read_pins(str(requirements)) == ({("requests", "2.19.1"): 2}, 5)


def test_pep621_reads_only_static_pins(tmp_path):
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(
        '[project]\ndependencies = ["example[http, tests]==1.2", "another>=2"]\n'
        '[project.optional-dependencies]\nextra = ["demo==3.4"]\n',
        encoding="utf-8",
    )
    assert read_pins(str(manifest)) == ({("example", "1.2"): 1}, 2)
    inventory = read_manifest(str(manifest))
    assert [(item["name"], item["version"], item["optional"]) for item in inventory.declarations] == [
        ("example", "1.2", False), ("another", None, False), ("demo", "3.4", True),
    ]


def test_hash_locked_requirements_keep_line_numbers_and_send_only_validated_pins(tmp_path):
    manifest = tmp_path / "requirements-lock.txt"
    digest = "a" * 64
    continued = " \\" + "\n"
    manifest.write_text(
        "Example[http, tls]==1.2" + continued + "    --hash=sha256:" + digest + continued +
        "    --hash sha256:" + digest + "\n"
        "conditional[extras]==2.0; python_version > '3.0' --hash=sha256:" + digest + "\n"
        "wrong==1.0 --hash=sha256:short\n"
        "mixed==1.0 --hash=sha256:" + digest + " --index-url https://example.invalid/simple\n"
        "bad[broken,]==1.0\n" + "stopped==1.0" + continued,
        encoding="utf-8",
    )
    result = read_manifest(str(manifest))
    assert result.pins == {("example", "1.2"): 1}
    assert result.omitted == 4 and result.audit_skipped == 5
    assert [(item["name"], item["version"], item["line"], item["conditional"]) for item in result.declarations] == [
        ("example", "1.2", 1, False), ("conditional", "2.0", 4, True),
    ]


def test_inventory_discards_unlabeled_urls_paths_and_options(tmp_path):
    source = tmp_path / "requirements-dev.txt"
    source.write_text("-r ../private.txt\n--index-url https://user:fixture@example.invalid/simple\n"
                      "../private.whl\nlocal.whl\nhttps://example.invalid/hidden.tar.gz\n"
                      "Requires_One==1.2; python_version > '3.0'\n"
                      "requires-two @ https://example.invalid/hidden.tar.gz\n"
                      "requires-three~=2.0\nrequires-four==2.1\n", encoding="utf-8")
    result = read_manifest(str(source))
    assert [(item["name"], item["version"], item["conditional"]) for item in result.declarations] == [
        ("requires-one", "1.2", True), ("requires-two", None, False), ("requires-three", None, False),
        ("requires-four", "2.1", False),
    ]
    assert result.omitted == 5
    assert result.pins == {("requires-four", "2.1"): 9}
    assert "example.invalid" not in repr(result)


def test_failed_tools_leave_bandit_findings_and_explicit_status(corpus_dir, monkeypatch):
    suite = ScannerSuite(str(corpus_dir), BanditAdapter(str(corpus_dir)), 10)
    suite.tools = {"opengrep": "injected", "gitleaks": None}

    def fail(*_args, **_kwargs):
        raise ScannerUnavailable("child output containing a fabricated secret")

    monkeypatch.setattr(suite, "_opengrep", fail)
    findings, coverage, inventory = suite.scan(str(corpus_dir / "tasks/T01/app.py"), "tasks/T01/app.py", False)
    assert inventory is None
    assert any(item.ruleId == "B608" for item in findings)
    assert status_by_name(coverage) == {
        "bandit": "complete", "opengrep": "failed", "gitleaks": "unavailable", "pip-audit": "not-applicable",
    }
    assert "fabricated secret" not in repr(coverage)


def test_gitleaks_drops_raw_fields_and_deduplicates(tmp_path, monkeypatch):
    target = tmp_path / "settings.env"
    target.write_text("demo", encoding="utf-8")
    suite = ScannerSuite(str(tmp_path), BanditAdapter(str(tmp_path)), 10)
    suite.tools["gitleaks"] = "injected"
    raw = {"RuleID": "generic-api-key", "StartLine": 2, "Secret": "RAW-FABRICATED-VALUE",
           "Match": "RAW-FABRICATED-VALUE", "Description": "RAW-FABRICATED-VALUE"}
    monkeypatch.setattr(suite, "_report", lambda *_args, **_kwargs: [raw, raw])
    findings, coverage, _ = suite.scan(str(target), "settings.env", False)
    assert status_by_name(coverage)["gitleaks"] == "complete"
    assert [item.ruleId for item in findings] == ["GL-generic-api-key"]
    assert "RAW-FABRICATED-VALUE" not in json.dumps([item.model_dump() for item in findings])


@pytest.mark.parametrize("output, version", [(b"8.30.1\n", "8.30.1"), (b"untrusted output", None)])
def test_patch_verification_reports_gitleaks_version_without_changing_findings(tmp_path, monkeypatch, output, version):
    target = tmp_path / "candidate.env"
    target.write_text("VALUE=1\n", encoding="utf-8")
    suite = ScannerSuite(str(tmp_path), BanditAdapter(str(tmp_path)), 10)
    suite.tools.update(opengrep=None, gitleaks="injected")
    monkeypatch.setattr(suite, "_report", lambda *_args, **_kwargs: [{"RuleID": "fixture", "StartLine": 1}])

    def check_version(args, *, cwd):
        assert args == ["injected", "version"]
        return output, 0

    monkeypatch.setattr(suite.processes["gitleaks"], "run", check_version)
    findings, coverage, _ = suite.scan(str(target), target.name, False, verify_versions=True)
    gitleaks = next(entry for entry in coverage if entry["name"] == "gitleaks")
    assert gitleaks["status"] == "complete"
    assert gitleaks["version"] == version
    assert [item.ruleId for item in findings if item.ruleId.startswith("GL-")] == ["GL-fixture"]


def test_audit_opt_in_and_partial_advisory_result(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements-dev.txt"
    requirements.write_text("requests==2.19.1\n-r other.txt\nmissing==1.0\n", encoding="utf-8")
    suite = ScannerSuite(str(tmp_path), BanditAdapter(str(tmp_path)), 10)
    suite.tools["gitleaks"] = None
    suite.pip_version = "injected"

    def report(name, args, **_kwargs):
        assert name == "pip-audit"
        assert "--no-deps" in args and "--disable-pip" in args
        assert Path(args[-1]).read_text(encoding="ascii") == "requests==2.19.1\nmissing==1.0\n"
        return {"dependencies": [
            {"name": "requests", "version": "2.19.1", "vulns": [{"id": "PYSEC-2018-28"}]},
            {"name": "missing", "skip_reason": "public lookup unavailable"},
        ]}

    monkeypatch.setattr(suite, "_report", report)
    assert status_by_name(suite.scan(str(requirements), requirements.name, False)[1])["pip-audit"] == "disabled"
    findings, coverage, inventory = suite.scan(str(requirements), requirements.name, True)
    assert status_by_name(coverage)["pip-audit"] == "partial"
    assert inventory["advisoryCoverage"] == "partial"
    assert inventory["audited"][0]["name"] == "requests"
    assert [(item.ruleId, item.line) for item in findings] == [("PA-PYSEC-2018-28", 1)]


@pytest.mark.skipif(not os.environ.get("SENTINEL_OPENGREP"), reason="set SENTINEL_OPENGREP for real binary coverage")
def test_opengrep_real_clean_fixture_reports_complete_coverage():
    suite = ScannerSuite(str(ROOT), BanditAdapter(str(ROOT)), 20)
    clean = ROOT / "benchmark/corpus/tasks/T03/clean.py"
    assert suite._opengrep(str(clean), clean.name)[0:2] == ([], False)


@pytest.mark.skipif(not os.environ.get("SENTINEL_GITLEAKS"), reason="set SENTINEL_GITLEAKS for real binary coverage")
def test_gitleaks_real_detection_and_clean_fixture():
    suite = ScannerSuite(str(ROOT), BanditAdapter(str(ROOT)), 20)
    fixtures = ROOT / "benchmark/scanners"
    source = fixtures / "synthetic.env"
    findings = suite._gitleaks(str(source), source.name)
    assert findings and all(finding.ruleId.startswith("GL-") for finding in findings)
    value = source.read_text(encoding="utf-8").split('"')[1]
    assert value not in repr(findings)
    assert suite._gitleaks(str(fixtures / "clean.env"), "clean.env") == []


@pytest.mark.skipif(os.environ.get("SENTINEL_LIVE_AUDIT") != "1", reason="explicit opt-in for PyPI test")
def test_real_pip_audit_over_rpc():
    harness = EngineHarness(str(ROOT / "benchmark/scanners"))
    try:
        harness.initialize()
        response = harness.response_for(
            harness.send("scan.file", {"path": "requirements-audit.txt", "profile": "all", "dependencyAudit": True}),
            timeout=45.0,
        )
        result = response["result"]
        assert status_by_name(result["scanners"])["pip-audit"] == "complete"
        assert any(item["ruleId"].startswith("PA-") for item in result["findings"])
        empty = harness.response_for(
            harness.send("scan.file", {"path": "requirements-empty.txt", "profile": "all", "dependencyAudit": True})
        )["result"]
        assert status_by_name(empty["scanners"])["pip-audit"] == "complete"
        assert not any(item["ruleId"].startswith("PA-") for item in empty["findings"])
    finally:
        harness.close()
