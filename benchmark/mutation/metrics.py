"""Report complete-coverage and conservative scores over the same labeled cases."""

from collections import Counter
from typing import Iterable


def _divide(numerator: int, denominator: int) -> float | None:
    return None if denominator == 0 else numerator / denominator


def confusion(observations: Iterable[dict], *, conditioned: bool = False) -> dict:
    matrix = Counter()
    coverage_counts = Counter()
    positive_cases = unresolved_negative = 0
    for observation in observations:
        state = observation["coverage"]
        if state not in {"complete", "partial", "unavailable", "not-applicable"}:
            raise ValueError("unexpected coverage state")
        coverage_counts[state] += 1
        if state == "not-applicable" or (conditioned and state != "complete"):
            continue
        expected = observation["expected"]
        detected = state in {"complete", "partial"} and observation["detected"]
        if expected:
            positive_cases += 1
            matrix["tp" if detected else "fn"] += 1
        elif detected:
            matrix["fp"] += 1
        elif state == "complete":
            matrix["tn"] += 1
        else:
            unresolved_negative += 1
    tp, fp, tn, fn = (matrix[key] for key in ("tp", "fp", "tn", "fn"))
    return {
        "cases": sum(coverage_counts.values()), "compared": tp + fp + tn + fn,
        "positiveCases": positive_cases, "unresolvedNegative": unresolved_negative,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "complete": coverage_counts["complete"], "partial": coverage_counts["partial"],
        "unavailable": coverage_counts["unavailable"], "notApplicable": coverage_counts["not-applicable"],
        "precision": _divide(tp, tp + fp), "recall": _divide(tp, positive_cases),
        "f1": _divide(2 * tp, 2 * tp + fp + fn),
    }
