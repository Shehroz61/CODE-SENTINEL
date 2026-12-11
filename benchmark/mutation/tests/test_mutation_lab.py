"""Targeted tests for deterministic generation, labels and metric rules."""

from __future__ import annotations

import ast
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from cases import BASES, SECURITY_TRANSFORMS  # noqa: E402
from generate import DEFAULT_MANIFEST, generate_cases, serialized_manifest  # noqa: E402
from metrics import confusion  # noqa: E402
import evaluate as evaluator  # noqa: E402
from evaluate import BANDIT_RULES, combine, sink_line  # noqa: E402


def test_generation_is_deterministic():
    first = [case.manifest_entry() for case in generate_cases()]
    second = [case.manifest_entry() for case in generate_cases()]
    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_manifest_is_reproducible():
    assert DEFAULT_MANIFEST.is_file(), "run generate.py before the tests"
    assert DEFAULT_MANIFEST.read_text(encoding="utf-8") == serialized_manifest()


def test_every_generated_source_parses():
    for case in generate_cases():
        for path, source in case.files.items():
            ast.parse(source, filename=f"{case.id}/{path}")
        if case.sink:
            assert sink_line(case) > 0


def test_case_ids_and_sources_are_distinct():
    cases = generate_cases()
    ids = [case.id for case in cases]
    assert len(ids) == len(set(ids))
    signatures = {(case.base, tuple(sorted(case.files.items()))) for case in cases}
    assert len(signatures) == len(cases)


def test_expected_outcome_and_security_label_are_consistent():
    bases = {base.id: base for base in BASES}
    for case in generate_cases():
        base = bases[case.base]
        changed = bool(set(case.transformations) & SECURITY_TRANSFORMS)
        assert case.category == base.category
        assert case.cwe == base.cwe
        if case.security_behavior == "changed":
            assert changed
            assert case.expected is not base.expected
        else:
            assert not changed
            assert case.expected is base.expected


def test_every_mutation_is_exercised():
    used = {name for case in generate_cases() for name in case.transformations}
    assert {
        "rename",
        "chain",
        "alias",
        "string_style",
        "indirection",
        "conditional",
        "parameterize",
        "unparameterize",
        "deshellify",
        "shellify",
    } <= used


def test_parameterize_and_deshellify_turn_a_vulnerability_into_safe_code():
    by_id = {case.id: case for case in generate_cases()}
    for name in ("sql-concat--security", "cmd-shell--security", "cmd-cross--security"):
        assert by_id[name].expected is False
        assert by_id[name].security_behavior == "changed"
    for name in ("sql-bound--security", "cmd-argv--security"):
        assert by_id[name].expected is True
        assert by_id[name].security_behavior == "changed"


def test_metric_calculation():
    observations = [
        {"expected": True, "detected": True, "coverage": "complete"},
        {"expected": True, "detected": False, "coverage": "complete"},
        {"expected": False, "detected": True, "coverage": "complete"},
        {"expected": False, "detected": False, "coverage": "complete"},
        {"expected": True, "detected": True, "coverage": "partial"},
        {"expected": False, "detected": False, "coverage": "partial"},
        {"expected": False, "detected": False, "coverage": "unavailable"},
        {"expected": False, "detected": False, "coverage": "not-applicable"},
    ]
    metrics = confusion(observations)
    assert (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]) == (2, 1, 1, 1)
    assert metrics["partial"] == 2
    assert metrics["unavailable"] == 1
    assert metrics["notApplicable"] == 1
    assert metrics["unresolvedNegative"] == 2
    assert metrics["compared"] == 5
    assert metrics["precision"] == pytest.approx(2 / 3)
    assert metrics["recall"] == pytest.approx(2 / 3)
    assert metrics["f1"] == pytest.approx(2 / 3)


def test_partial_negative_is_not_a_true_negative():
    metrics = confusion([
        {"expected": False, "detected": False, "coverage": "partial"},
        {"expected": True, "detected": False, "coverage": "partial"},
    ])
    assert metrics["tn"] == 0
    assert metrics["fn"] == 1
    assert metrics["partial"] == 2
    assert metrics["compared"] == 1


def test_conservative_recall_keeps_applicable_unavailable_positives():
    observations = [
        {"expected": True, "detected": False, "coverage": "unavailable"},
        {"expected": False, "detected": False, "coverage": "not-applicable"},
        {"expected": True, "detected": True, "coverage": "partial"},
        {"expected": True, "detected": True, "coverage": "complete"},
    ]
    pessimistic = confusion(observations)
    conditioned = confusion(observations, conditioned=True)
    assert (pessimistic["compared"], pessimistic["positiveCases"], pessimistic["recall"]) == (3, 3, 2 / 3)
    assert (conditioned["compared"], conditioned["positiveCases"], conditioned["recall"]) == (1, 1, 1)


def test_sink_localization_ignores_matching_text_and_requires_unique_syntax():
    case = next(case for case in generate_cases() if case.id == "sql-concat")
    edited = replace(case, files={"app.py": 'description = "cursor.execute("\n# cursor.execute(\nhandle.execute(\n  query)\n'})
    assert sink_line(edited) == 3
    with pytest.raises(ValueError, match="unambiguous"):
        sink_line(replace(edited, files={"app.py": edited.files["app.py"] + "handle.execute(query)\n"}))


def test_rule_allowlists_and_partial_aggregation_do_not_credit_unrelated_observations():
    assert "B108" not in BANDIT_RULES[798]
    assert not {"B404", "B603", "B607"} & BANDIT_RULES[78]
    available = {"coverage": "complete", "detected": False, "localized": False, "findings": 0, "durationMs": 1}
    missing = {**available, "coverage": "unavailable"}
    assert combine({"bandit": available, "semantic": missing})["coverage"] == "partial"
    assert combine({"bandit": available, "semantic": {**missing, "coverage": "not-applicable"}})["coverage"] == "complete"


def test_security_flips_change_the_labeled_operation_shape():
    cases = generate_cases()
    by_id = {case.id: case for case in cases}
    for variant in cases:
        if variant.security_behavior != "changed":
            continue
        base = by_id[variant.base]
        nodes = []
        for case in (base, variant):
            line = sink_line(case)
            nodes.append(next(node for node in ast.walk(ast.parse(case.files[case.sink[0]]))
                              if isinstance(node, ast.Call) and node.lineno == line and ast.unparse(node.func).endswith(
                                  case.sink[1].removesuffix("("))))
        before, after = nodes
        if variant.cwe == 89:
            assert (len(before.args), len(after.args)) == ((2, 1) if variant.expected else (1, 2))
            safe = before if variant.expected else after
            assert isinstance(safe.args[0], ast.Constant) and "?" in safe.args[0].value
        elif variant.cwe == 78:
            for node, vulnerable in ((before, base.expected), (after, variant.expected)):
                shell = next(keyword.value for keyword in node.keywords if keyword.arg == "shell")
                assert shell.value is vulnerable
                if not vulnerable:
                    assert isinstance(node.args[0], (ast.List, ast.Tuple)) and isinstance(node.args[0].elts[0], ast.Constant)


def test_evaluation_owns_only_its_new_scratch_directory(tmp_path, monkeypatch):
    root = tmp_path / "scratch"
    root.mkdir()
    keep = root / "existing.txt"
    keep.write_text("keep this file", encoding="utf-8")
    created = []

    def simulate(run, timeout):
        assert run != root and run.parent == root
        assert keep.read_text(encoding="utf-8") == "keep this file"
        created.append(run)
        (run / "generated.py").write_text("pass\n", encoding="utf-8")
        return {"ok": True}

    monkeypatch.setattr(evaluator, "_evaluate", simulate)
    assert evaluator.evaluate(root, 1) == {"ok": True}
    assert created and not created[0].exists()
    assert list(root.iterdir()) == [keep]

    for unsafe in (evaluator.REPO_ROOT, evaluator.REPO_ROOT.parent, keep, root / ".." / "different", root / ".git"):
        with pytest.raises(ValueError, match="scratch"):
            evaluator.safe_workspace(unsafe)
    assert keep.read_text(encoding="utf-8") == "keep this file"


def test_generated_variants_are_a_minority_share_of_cases():
    cases = generate_cases()
    assert len(cases) > len(BASES)
    # Guards against benchmark inflation: each base keeps a bounded variant set.
    largest = max(
        sum(1 for case in cases if case.base == base.id) for base in BASES
    )
    assert largest <= 5
