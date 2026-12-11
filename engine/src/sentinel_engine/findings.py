"""Canonical normalized finding schema (REC-04).

This module is the single source of truth.  ``docs/02-architecture.md`` section 6
mirrors it, ``extension/src/findings.ts`` mirrors it, and
``engine/tests/test_schema_doc_sync.py`` fails if the document and the model drift
apart.

Two Bandit facts drive the null rules.  They were read from Bandit's source
(``bandit/core/issue.py``, ``bandit/formatters/json.py``) rather than guessed:

* ``Issue.as_dict()`` always emits ``col_offset`` and ``end_col_offset``, with
  defaults ``-1`` and ``0``.  ``-1`` is a sentinel for "no column", and ``0`` is
  indistinguishable from a genuine column zero -- which is why no end column is
  published at all.  ``col_offset < 0`` therefore maps to ``null``.
* ``issue_cwe`` is ``{}`` when unset (and ``0`` in the older path), so ``cwe`` is
  ``null`` rather than a fabricated CWE number.

Unknown values are always ``null``: never omitted, never ``0``/``-1``/``"unknown"``.
"""

from __future__ import annotations

import os
from typing import Any, Iterable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "Severity",
    "SEVERITY_MAP",
    "Finding",
    "FindingSchemaError",
    "FINDING_FIELDS",
    "SORT_FIELDS",
    "sort_key",
    "sort_findings",
    "normalize_bandit_result",
    "normalize_bandit_report",
]

Severity = Literal["low", "medium", "high", "undefined"]

SEVERITY_MAP = {
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "UNDEFINED": "undefined",
}


class FindingSchemaError(ValueError):
    """A scanner report cannot be expressed in the canonical schema."""


class Finding(BaseModel):
    """One normalized finding.  Every key is always present."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    ruleId: str
    ruleName: str
    severity: Severity
    confidence: Severity
    cwe: Optional[int] = None
    message: str = Field(min_length=1)
    line: int = Field(ge=1)
    col: Optional[int] = Field(default=None, ge=0)
    lineRange: list[int] = Field(default_factory=list)


FINDING_FIELDS: tuple[str, ...] = tuple(Finding.model_fields)

#: The sort order is the declaration order above; ``null`` sorts last.
SORT_FIELDS: tuple[str, ...] = (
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


def sort_key(finding: Finding) -> tuple:
    """Total order over schema fields, with ``null`` greater than any value."""
    return (
        finding.path,
        finding.ruleId,
        finding.ruleName,
        finding.severity,
        finding.confidence,
        (finding.cwe is None, finding.cwe if finding.cwe is not None else 0),
        finding.message,
        finding.line,
        (finding.col is None, finding.col if finding.col is not None else 0),
        tuple(finding.lineRange),
    )


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Deterministically order findings.  Ties can only be identical findings."""
    return sorted(findings, key=sort_key)


def _collapse_whitespace(value: Any) -> str:
    return " ".join(str(value).split())


def _relative_path(filename: Any, workspace: str) -> str:
    if not isinstance(filename, str) or not filename:
        raise FindingSchemaError("bandit result has no filename")
    absolute = (
        filename if os.path.isabs(filename) else os.path.join(workspace, filename)
    )
    relative = os.path.relpath(
        os.path.normpath(absolute), os.path.normpath(workspace)
    )
    return relative.replace("\\", "/")


def _cwe_id(raw: Any) -> Optional[int]:
    if not isinstance(raw, dict):
        return None
    identifier = raw.get("id")
    if isinstance(identifier, bool) or not isinstance(identifier, int):
        return None
    return identifier if identifier > 0 else None


def _column(raw: Any) -> Optional[int]:
    """Bandit's ``-1`` means "no column"; negative values carry no information."""
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    return raw if raw >= 0 else None


def _severity(raw: Any, field_name: str) -> Severity:
    value = SEVERITY_MAP.get(str(raw).upper())
    if value is None:
        raise FindingSchemaError("unrecognised %s: %r" % (field_name, raw))
    return value  # type: ignore[return-value]


def normalize_bandit_result(raw: Any, *, workspace: str) -> Finding:
    """Map one Bandit JSON result into the canonical schema."""
    if not isinstance(raw, dict):
        raise FindingSchemaError("bandit result is not an object")

    message = _collapse_whitespace(raw.get("issue_text", ""))
    if not message:
        raise FindingSchemaError("bandit result has no issue_text")

    line_number = raw.get("line_number")
    if (
        isinstance(line_number, bool)
        or not isinstance(line_number, int)
        or line_number < 1
    ):
        # A finding without a usable line is a schema violation; the engine does
        # not repair it by guessing line 1.
        raise FindingSchemaError("bandit result has no usable line_number")

    rule_id = raw.get("test_id")
    if not isinstance(rule_id, str) or not rule_id:
        raise FindingSchemaError("bandit result has no test_id")

    raw_range = raw.get("line_range") or []
    line_range = sorted(
        {
            value
            for value in raw_range
            if isinstance(value, int) and not isinstance(value, bool) and value >= 1
        }
    )

    # Built as a mapping, in schema declaration order, so the wire shape and the
    # model cannot drift apart through keyword spelling.
    payload = {
        "path": _relative_path(raw.get("filename"), workspace),
        "ruleId": rule_id,
        "ruleName": str(raw.get("test_name") or ""),
        "severity": _severity(
            raw.get("issue_severity", "UNDEFINED"), "issue_severity"
        ),
        "confidence": _severity(
            raw.get("issue_confidence", "UNDEFINED"), "issue_confidence"
        ),
        "cwe": _cwe_id(raw.get("issue_cwe")),
        "message": message,
        "line": line_number,
        "col": _column(raw.get("col_offset")),
        "lineRange": line_range,
    }
    return Finding.model_validate(payload)


def normalize_bandit_report(report: Any, *, workspace: str) -> list[Finding]:
    """Normalize a whole Bandit JSON report and return it sorted."""
    if not isinstance(report, dict):
        raise FindingSchemaError("bandit report is not an object")
    results = report.get("results", [])
    if results is None:
        results = []
    if not isinstance(results, list):
        raise FindingSchemaError("bandit report has a non-list 'results' member")
    return sort_findings(
        normalize_bandit_result(item, workspace=workspace) for item in results
    )
