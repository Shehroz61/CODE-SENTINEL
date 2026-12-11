"""REC-04: the canonical schema, its null rules, its sort order, determinism.

The Bandit-shaped input below mirrors the real keys: ``as_dict()`` always emits
``col_offset`` and ``end_col_offset`` (defaults ``-1`` and ``0``), and
``issue_cwe`` is ``{}`` when unset.  The null rules exist so the engine never
publishes a guessed column or a fabricated CWE.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentinel_engine.findings import (
    FINDING_FIELDS,
    SORT_FIELDS,
    Finding,
    FindingSchemaError,
    normalize_bandit_report,
    normalize_bandit_result,
    sort_findings,
)

RAW = {
    "filename": "app.py",
    "test_name": "hardcoded_sql_expressions",
    "test_id": "B608",
    "issue_severity": "MEDIUM",
    "issue_confidence": "LOW",
    "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
    "issue_text": "Possible SQL injection vector through string-based query construction.\n",
    "line_number": 4,
    "line_range": [4],
    "col_offset": -1,
    "end_col_offset": 0,
}


def raw(**overrides) -> dict:
    payload = dict(RAW)
    payload.update(overrides)
    return payload


def test_negative_column_sentinel_becomes_null():
    finding = normalize_bandit_result(raw(), workspace=".")
    assert finding.col is None
    assert finding.cwe == 89
    assert finding.severity == "medium"
    assert finding.confidence == "low"


def test_real_column_is_kept():
    assert normalize_bandit_result(raw(col_offset=7), workspace=".").col == 7


def test_end_col_offset_is_never_published():
    finding = normalize_bandit_result(raw(end_col_offset=12), workspace=".")
    payload = finding.model_dump()
    assert set(payload) == set(FINDING_FIELDS)
    assert "endCol" not in payload
    assert "endLine" not in payload


def test_unset_cwe_maps_to_null():
    assert normalize_bandit_result(raw(issue_cwe={}), workspace=".").cwe is None
    assert normalize_bandit_result(raw(issue_cwe={"id": 0}), workspace=".").cwe is None
    assert normalize_bandit_result(raw(issue_cwe=None), workspace=".").cwe is None


def test_message_whitespace_is_collapsed():
    finding = normalize_bandit_result(
        raw(issue_text="  Possible\n SQL "), workspace="."
    )
    assert finding.message == "Possible SQL"


def test_line_range_is_sorted_and_deduplicated():
    finding = normalize_bandit_result(raw(line_range=[5, 4, 5]), workspace=".")
    assert finding.lineRange == [4, 5]


def test_empty_line_range_is_allowed():
    assert normalize_bandit_result(raw(line_range=[]), workspace=".").lineRange == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"line_number": 0},
        {"line_number": None},
        {"test_id": ""},
        {"issue_text": "   "},
        {"issue_severity": "SEVERE"},
        {"issue_confidence": "MAYBE"},
        {"filename": ""},
    ],
)
def test_schema_violations_are_errors_not_guesses(overrides):
    with pytest.raises(FindingSchemaError):
        normalize_bandit_result(raw(**overrides), workspace=".")


def test_extra_keys_are_rejected():
    payload = normalize_bandit_result(raw(), workspace=".").model_dump()
    payload["unexpected"] = 1
    with pytest.raises(ValidationError):
        Finding.model_validate(payload)


def test_sort_order_is_total_and_null_sorts_last():
    with_column = normalize_bandit_result(raw(line_number=1, col_offset=5), workspace=".")
    without_column = normalize_bandit_result(
        raw(line_number=1, col_offset=-1), workspace="."
    )
    later_line = normalize_bandit_result(raw(line_number=2, col_offset=-1), workspace=".")

    ordered = sort_findings([without_column, later_line, with_column])
    assert [finding.line for finding in ordered] == [1, 1, 2]
    assert ordered[0].col == 5
    assert ordered[1].col is None


def test_report_is_sorted_and_reproducible():
    report = {
        "results": [
            raw(line_number=9),
            raw(line_number=3),
            raw(test_id="B105", test_name="hardcoded_password_string", line_number=3),
        ]
    }
    first = normalize_bandit_report(report, workspace=".")
    for _ in range(3):
        again = normalize_bandit_report(report, workspace=".")
        assert [f.model_dump() for f in again] == [f.model_dump() for f in first]

    assert [(f.line, f.ruleId) for f in first] == [
        (3, "B105"),
        (3, "B608"),
        (9, "B608"),
    ]


def test_schema_field_list_is_pinned():
    assert FINDING_FIELDS == (
        "path",
        "ruleId",
        "ruleName",
        "severity",
        "confidence",
        "cwe",
        "message",
        "line",
        "col",
        "lineRange",
    )
    assert SORT_FIELDS == FINDING_FIELDS
