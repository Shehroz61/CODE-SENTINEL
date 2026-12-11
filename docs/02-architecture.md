# Normalized finding contract

For the current component design, see [Architecture](architecture.md). The headings below match the documented contract checks in the engine tests.

### 6.1 Fields — every key is always present

| Field | JSON type | Bandit source | Rule |
|---|---|---|---|
| `path` | string | `filename` | workspace-relative, `/` separators |
| `ruleId` | string | `test_id` | e.g. `"B608"` |
| `ruleName` | string | `test_name` | may be `""` |
| `severity` | `"low" \| "medium" \| "high" \| "undefined"` | `issue_severity` | lower-cased; `undefined` retained because Bandit tracks it |
| `confidence` | same enum | `issue_confidence` | lower-cased |
| `cwe` | number \| null | `issue_cwe.id` | `{}` or `0` → `null`; never fabricated |
| `message` | string | `issue_text` | all whitespace runs collapsed to one space, trimmed, non-empty |
| `line` | integer ≥ 1 | `line_number` | `0`/missing is a schema violation, not repaired |
| `col` | integer ≥ 0 \| null | `col_offset` | `< 0` → `null` (Bandit's `-1` sentinel) |
| `lineRange` | integer[] | `line_range` | `[]` allowed; ascending; de-duplicated |

### 6.2 Excluded fields, and why

- `endLine`, `endCol` — **not exposed**. Bandit's `Issue.as_dict()` always emits
  `end_col_offset` with a default of `0`, which is indistinguishable from a real
  column 0; publishing it would be invention.
- `col_offset` is likewise always emitted, but with the sentinel `-1`, so it maps
  to `null` rather than being dropped (`null` is a first-class "unknown" here).
- `code`, `more_info`, `generated_at`, `metrics` — not findings. `generated_at`
  is a timestamp and must never enter the determinism comparison.
- Any duration, timestamp, `detailId` or absolute host path.

### 6.3 Null representation

Required keys are always present; an unknown value is `null`, never omitted, never
`0`, `-1`, `""` or `"unknown"`. This keeps the shape identical across findings so
sorting and deep comparison are well defined.

### 6.4 Deterministic total order

Lexicographic over declaration order —
`path, ruleId, ruleName, severity, confidence, cwe, message, line, col, lineRange`
— with strings compared by Unicode code point, integers ascending, arrays
lexicographically, and **`null` greater than any non-null value**.

The comparator is total on the schema, so a tie can only occur between findings
identical in every field, and the sorted array is therefore unique for a given
multiset of findings.

This order is *required*, not cosmetic: Bandit's JSON formatter sorts `results` by
`filename` only, so it supplies no usable intra-file order.
