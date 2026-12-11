"""Documentation drift guard (REC-04).

The schema is stated three times: in the model, in the documentation and in the
extension.  This test makes the first two impossible to drift apart quietly: the
field names are read back out of ``docs/02-architecture.md`` section 6.1 and
compared with the model's own field list, in order.
"""

from __future__ import annotations

import re

from sentinel_engine.findings import FINDING_FIELDS, SORT_FIELDS

_FIELD_ROW = re.compile(r"^\|\s*`([A-Za-z][A-Za-z0-9]*)`\s*\|")


def _section(doc_text: str, start: str, end: str) -> str:
    return doc_text.split(start, 1)[1].split(end, 1)[0]


def test_documented_fields_match_the_model(repo_root):
    text = (repo_root / "docs" / "02-architecture.md").read_text(encoding="utf-8")
    section = _section(text, "### 6.1", "### 6.2")

    documented = [
        match.group(1)
        for line in section.splitlines()
        if (match := _FIELD_ROW.match(line))
    ]

    assert documented == list(FINDING_FIELDS), (
        "docs/02-architecture.md section 6.1 and "
        "engine/src/sentinel_engine/findings.py disagree"
    )


def test_sort_order_is_the_declaration_order(repo_root):
    assert list(SORT_FIELDS) == list(FINDING_FIELDS)


def test_sort_section_mentions_every_field(repo_root):
    text = (repo_root / "docs" / "02-architecture.md").read_text(encoding="utf-8")
    section = _section(text, "### 6.4", "This order is *required*")
    for field in FINDING_FIELDS:
        assert field in section, "section 6.4 does not mention %r" % field


def test_null_rule_is_documented(repo_root):
    text = (repo_root / "docs" / "02-architecture.md").read_text(encoding="utf-8")
    section = _section(text, "### 6.3", "### 6.4")
    assert "null" in section
    assert "never omitted" in section
