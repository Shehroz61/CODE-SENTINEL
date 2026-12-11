"""Evaluate individual scanners and combined detection on the Mutation Lab.

Run this script with the project's engine interpreter (created by
``scripts/setup.ps1``), because the semantic analyzer needs ``pydantic`` and the
Bandit adapter needs the pinned ``bandit`` package.  Scanners that are not
installed are reported as unavailable; their cases are excluded from the
confusion matrix instead of being scored as true negatives.

The script never imports or runs a fixture program.  It writes the generated
sources below ``benchmark/mutation/.generated`` (git-ignored), scans them, and
writes a machine-readable and a readable report.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata
import json
import platform
import re
import shutil
import tempfile
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
ENGINE_SRC = REPO_ROOT / "engine" / "src"
if __package__ in (None, ""):
    sys.path.insert(0, str(HERE))
if str(ENGINE_SRC) not in sys.path:
    sys.path.insert(0, str(ENGINE_SRC))

from cases import SECURITY_TRANSFORMS  # noqa: E402
from generate import (  # noqa: E402
    DEFAULT_MANIFEST,
    build_manifest,
    generate_cases,
    serialized_manifest,
)
from metrics import confusion  # noqa: E402

SCANNERS = ("bandit", "semantic", "combined")
SEMANTIC_CWES = frozenset({89, 78})
BANDIT_RULES = {
    89: frozenset({"B608"}),
    78: frozenset({"B602", "B604", "B605"}),
    798: frozenset({"B105", "B106", "B107"}),
    295: frozenset({"B501"}),
}
SEMANTIC_RULES = {89: "CS-SQL-TAINT", 78: "CS-COMMAND-TAINT"}
DEFAULT_JSON = REPO_ROOT / ".verify" / "mutation-lab" / "updated.json"
DEFAULT_MARKDOWN = REPO_ROOT / ".verify" / "mutation-lab" / "updated.md"
DEFAULT_WORKSPACE = DEFAULT_JSON.parent

LIMITATIONS = [
    "The corpus is synthetic and small. It measures detection behaviour on the listed patterns, not real-world prevalence.",
    "Semantic analysis supports CWE-89 and CWE-78 only. Cases in other categories are not scored for it and are reported as not applicable.",
    "Generated variants come from a fixed mutation profile set. They are reproducible, not exhaustive.",
    "A case-level unit is one program and one CWE. Multi-file findings are combined by path, rule and line.",
    "Bandit findings are filtered to the rules that express the case CWE; unrelated Bandit rules are not scored.",
    "No fixture program is executed. Dynamic behaviour and runtime reachability are out of scope.",
    "Only Bandit and semantic are scored. Opengrep and Gitleaks are outside the lab protocol even when installed. Advisory lookup is not applicable.",
]


# -- scanner setup ----------------------------------------------------------


def load_semantic():
    try:
        from sentinel_engine.semantic import VERSION, Analyzer

        return Analyzer, VERSION, None
    except Exception as exc:  # pragma: no cover - depends on the environment
        return None, None, f"{type(exc).__name__}: {exc}"


def bandit_version():
    try:
        return importlib.metadata.version("bandit")
    except importlib.metadata.PackageNotFoundError:
        return None


def scanner_status():
    analyzer, semantic_version, semantic_error = load_semantic()
    bandit = bandit_version()
    status = {
        "bandit": {
            "available": bandit is not None,
            "version": bandit,
            "reason": None if bandit is not None else "The bandit package is not installed in this interpreter.",
            "supportedCwes": sorted(BANDIT_RULES),
        },
        "semantic": {
            "available": analyzer is not None,
            "version": semantic_version,
            "reason": semantic_error,
            "supportedCwes": sorted(SEMANTIC_CWES),
        },
        "opengrep": {
            "available": shutil.which("opengrep") is not None,
            "version": None,
            "reason": None if shutil.which("opengrep") else "The opengrep binary is not on PATH.",
            "supportedCwes": [295],
        },
        "gitleaks": {
            "available": shutil.which("gitleaks") is not None,
            "version": None,
            "reason": None if shutil.which("gitleaks") else "The gitleaks binary is not on PATH.",
            "supportedCwes": [798],
        },
        "pip-audit": {
            "available": False,
            "version": None,
            "reason": "No dependency manifest is part of a mutation case, so advisory lookup is not applicable.",
            "supportedCwes": [],
        },
    }
    return status, analyzer


# -- observations -----------------------------------------------------------


def _unavailable(detail: str, duration_ms: float = 0.0) -> dict:
    return {
        "coverage": "unavailable",
        "detected": False,
        "localized": False,
        "findings": 0,
        "durationMs": round(duration_ms, 3),
        "detail": detail,
    }


def _not_applicable() -> dict:
    return {
        "coverage": "not-applicable",
        "detected": False,
        "localized": False,
        "findings": 0,
        "durationMs": 0.0,
        "detail": None,
    }


def sink_line(case) -> int | None:
    """Resolve one labeled call from syntax. Incidental strings cannot localize a finding."""
    if case.sink is None:
        return None
    path, marker = case.sink
    source = case.files[path]
    name = marker.removesuffix("(")
    lines = [node.lineno for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.Call) and (ast.unparse(node.func).endswith(name) if name.startswith(".")
                                                else ast.unparse(node.func) == name)]
    if len(lines) != 1:
        raise ValueError(f"{case.id}: expected one unambiguous ground-truth call at {case.sink}")
    return lines[0]


def semantic_observation(case, root: Path, analyzer, anchor: int | None) -> dict:
    started = time.perf_counter()
    coverage = "complete"
    details: list[str] = []
    found = set()
    read = 0
    for relative in case.files:
        try:
            findings, _evidence, status, detail = analyzer(str(root), lambda: False).run(
                str(root / relative)
            )
        except Exception as exc:  # pragma: no cover - defensive
            coverage = "partial"
            details.append(f"semantic error: {type(exc).__name__}")
            continue
        read += 1
        if status != "complete":
            coverage = "partial"
            if detail:
                details.append(detail)
        for finding in findings:
            if finding.cwe == case.cwe and finding.ruleId == SEMANTIC_RULES[case.cwe] and finding.path in case.files:
                found.add((finding.path, finding.line, finding.ruleId))
    duration = (time.perf_counter() - started) * 1000
    if not read:
        return _unavailable("; ".join(dict.fromkeys(details)), duration)
    localized = anchor is not None and any(path == case.sink[0] and line == anchor for path, line, _rule in found)
    return {
        "coverage": coverage,
        "detected": bool(found),
        "localized": localized,
        "findings": len(found),
        "durationMs": round(duration, 3),
        "detail": "; ".join(dict.fromkeys(details)) or None,
    }


def bandit_observation(case, root: Path, anchor: int | None, timeout: float) -> dict:
    from sentinel_engine.adapters.bandit import BanditAdapter, ScannerUnavailable

    started = time.perf_counter()
    rules = BANDIT_RULES.get(case.cwe, frozenset())
    found = set()
    attempted = 0
    adapter = BanditAdapter(str(root), timeout_s=timeout)
    for relative in case.files:
        try:
            findings, _ = adapter.scan(str(root / relative))
        except (OSError, ScannerUnavailable):
            continue
        attempted += 1
        found.update((item.path, item.line, item.ruleId) for item in findings
                     if item.path == relative and item.ruleId in rules)
    duration = (time.perf_counter() - started) * 1000
    if not attempted:
        return _unavailable("Bandit returned no usable case-file scans.", duration)
    complete = attempted == len(case.files)
    return {
        "coverage": "complete" if complete else "partial",
        "detected": bool(found),
        "localized": anchor is not None and any(path == case.sink[0] and line == anchor for path, line, _rule in found),
        "findings": len(found),
        "durationMs": round(duration, 3),
        "detail": None if complete else "At least one case file could not be scanned by Bandit.",
    }


def combine(observations: dict[str, dict]) -> dict:
    applicable = [
        name
        for name in ("bandit", "semantic")
        if observations[name]["coverage"] != "not-applicable"
    ]
    available = [name for name in applicable if observations[name]["coverage"] != "unavailable"]
    if not available:
        return _unavailable("no applicable scanner was available")
    coverage = (
        "partial"
        if any(observations[name]["coverage"] != "complete" for name in applicable)
        else "complete"
    )
    detected = any(observations[name]["detected"] for name in available)
    return {
        "coverage": coverage,
        "detected": detected,
        "localized": any(observations[name]["localized"] for name in available),
        "findings": sum(observations[name]["findings"] for name in available),
        "durationMs": round(sum(observations[name]["durationMs"] for name in available), 3),
        "detail": None
        if coverage == "complete"
        else "At least one applicable scanner did not complete.",
    }


# -- report ----------------------------------------------------------------


def _metric_rows(cases: list[dict], *, localized: bool = False, conditioned: bool = False) -> dict:
    rows = {}
    selected = [case for case in cases if case["sink"] is not None] if localized else cases
    for name in SCANNERS:
        rows[name] = confusion(
            ({
                "expected": case["expected"],
                "detected": case["observations"][name]["localized" if localized else "detected"],
                "coverage": case["observations"][name]["coverage"],
            } for case in selected), conditioned=conditioned,
        )
    return rows


def _metric_modes(cases: list[dict]) -> dict:
    return {name: {
        "overall": _metric_rows(cases, conditioned=conditioned),
        "sinkLocalization": _metric_rows(cases, localized=True, conditioned=conditioned),
    } for name, conditioned in (("coverageConditioned", True), ("conservative", False))}


def consistency(cases: list[dict]) -> dict:
    groups: dict[str, list[dict]] = {}
    for case in cases:
        groups.setdefault(case["base"], []).append(case)
    related = {}
    for name in SCANNERS:
        stable = total = 0
        candidates = 0
        unstable = []
        for base, group in groups.items():
            # Changing the security behaviour is the point of the security
            # transforms, so only preserved variants belong in a stability
            # comparison.
            considered = [case for case in group if case["securityBehavior"] == "preserved"]
            if len(considered) < 2:
                continue
            candidates += 1
            if any(case["observations"][name]["coverage"] != "complete" for case in considered):
                continue
            total += 1
            outcomes = {case["id"]: case["observations"][name]["detected"] for case in considered}
            if len(set(outcomes.values())) == 1:
                stable += 1
            else:
                unstable.append({"base": base, "outcomes": outcomes})
        related[name] = {"stableGroups": stable, "evaluatedGroups": total, "candidateGroups": candidates, "unstable": unstable}

    preserved = {}
    families = {}
    by_id = {case["id"]: case for case in cases}
    for name in SCANNERS:
        stable = total = candidates = 0
        changes = []
        profiles = {}
        for case in cases:
            if not case["transformations"] or case["securityBehavior"] != "preserved":
                continue
            candidates += 1
            base = by_id[case["base"]]
            observation = case["observations"][name]
            base_observation = base["observations"][name]
            profile = case["id"].partition("--")[2]
            tally = profiles.setdefault(profile, {"candidateVariants": 0, "evaluated": 0, "stable": 0})
            tally["candidateVariants"] += 1
            if observation["coverage"] != "complete" or base_observation["coverage"] != "complete":
                continue
            total += 1
            tally["evaluated"] += 1
            if observation["detected"] == base_observation["detected"]:
                stable += 1
                tally["stable"] += 1
            else:
                changes.append(
                    {
                        "variant": case["id"],
                        "baseDetection": base_observation["detected"],
                        "variantDetection": observation["detected"],
                    }
                )
        preserved[name] = {"stable": stable, "evaluated": total, "candidateVariants": candidates, "changes": changes}
        families[name] = profiles
    return {"relatedMutationGroups": related, "preservedVariants": preserved, "preservedProfiles": families}


def detection_gaps(cases: list[dict]) -> list[dict]:
    gaps = []
    for case in cases:
        for name in SCANNERS:
            observation = case["observations"][name]
            if observation["coverage"] in ("unavailable", "not-applicable"):
                continue
            if case["expected"] and not observation["detected"]:
                gaps.append(
                    {
                        "kind": "missed-vulnerability",
                        "scanner": name,
                        "case": case["id"],
                        "base": case["base"],
                        "category": case["category"],
                        "coverage": observation["coverage"],
                        "detail": observation["detail"],
                    }
                )
            elif not case["expected"] and observation["detected"]:
                gaps.append(
                    {
                        "kind": "false-positive",
                        "scanner": name,
                        "case": case["id"],
                        "base": case["base"],
                        "category": case["category"],
                        "coverage": observation["coverage"],
                        "detail": observation["detail"],
                    }
                )
            elif (
                case["sink"] is not None
                and case["expected"]
                and observation["detected"]
                and not observation["localized"]
            ):
                gaps.append(
                    {
                        "kind": "detected-but-not-localized",
                        "scanner": name,
                        "case": case["id"],
                        "base": case["base"],
                        "category": case["category"],
                        "coverage": observation["coverage"],
                        "detail": "The finding is in the case but not on the labeled sink line.",
                    }
                )
    order = {"missed-vulnerability": 0, "false-positive": 1, "detected-but-not-localized": 2}
    return sorted(gaps, key=lambda gap: (order[gap["kind"]], gap["scanner"], gap["category"], gap["case"]))


def safe_workspace(workspace: Path) -> Path:
    absolute = workspace.absolute()
    resolved = absolute.resolve()
    roots = (REPO_ROOT / ".verify", HERE / ".generated", Path(tempfile.gettempdir()).resolve())
    allowed = resolved == HERE / ".generated" or any(resolved != root and resolved.is_relative_to(root) for root in roots)
    protected = any(part.lower() in {".git", ".codex", ".aws", ".agents"} for part in resolved.parts)
    if ".." in absolute.parts or resolved != absolute or not allowed or protected:
        raise ValueError("choose a scratch subdirectory under .verify or the system temporary directory, without symlinks")
    if resolved.exists() and not resolved.is_dir():
        raise ValueError("the scratch destination must be a directory")
    return resolved


def evaluate(workspace: Path, timeout: float) -> dict:
    root = safe_workspace(workspace)
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="static-cases-", dir=safe_workspace(root)) as run:
        return _evaluate(Path(run), timeout)


def _evaluate(workspace: Path, timeout: float) -> dict:
    manifest_text = serialized_manifest()
    if not DEFAULT_MANIFEST.is_file() or DEFAULT_MANIFEST.read_text(encoding="utf-8") != manifest_text:
        raise SystemExit("the committed ground-truth manifest is missing or differs from the generator")
    status, analyzer = scanner_status()
    cases = generate_cases()

    results = []
    wall_started = time.perf_counter()
    for case in cases:
        root = workspace / case.id
        anchor = sink_line(case)
        for relative, source in case.files.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(source, encoding="utf-8", newline="\n")

        observations = {}
        if status["bandit"]["available"]:
            observations["bandit"] = bandit_observation(case, root, anchor, timeout)
        else:
            observations["bandit"] = _unavailable(status["bandit"]["reason"])
        if status["semantic"]["available"] and case.cwe in SEMANTIC_CWES:
            observations["semantic"] = semantic_observation(case, root, analyzer, anchor)
        elif case.cwe in SEMANTIC_CWES:
            observations["semantic"] = _unavailable(status["semantic"]["reason"])
        else:
            observations["semantic"] = _not_applicable()
        observations["combined"] = combine(observations)

        results.append(
            {
                "id": case.id,
                "base": case.base,
                "category": case.category,
                "cwe": case.cwe,
                "expected": case.expected,
                "securityBehavior": case.security_behavior,
                "transformations": list(case.transformations),
                "files": sorted(case.files),
                "sink": {"path": case.sink[0], "marker": case.sink[1], "line": anchor} if case.sink else None,
                "observations": observations,
            }
        )

    wall_ms = (time.perf_counter() - wall_started) * 1000
    categories = sorted({case["category"] for case in results})
    by_category = {
        category: {
            "cases": sum(1 for case in results if case["category"] == category),
            "metrics": _metric_modes([case for case in results if case["category"] == category]),
        }
        for category in categories
    }
    runtime = {
        "wallMs": round(wall_ms, 3),
        "perScannerMs": {
            name: round(sum(case["observations"][name]["durationMs"] for case in results), 3)
            for name in SCANNERS
        },
    }
    manifest = build_manifest()
    blockers = [
        f"{name}: {details['reason']}"
        for name, details in status.items()
        if not details["available"] and details["reason"]
    ]
    report = {
        "schemaVersion": 2,
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "corpus": "benchmark/mutation",
        "unit": "one generated program and one CWE",
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
        },
        "scanners": status,
        "lab": {
            "independentBases": manifest["independentBases"],
            "caseCount": manifest["caseCount"],
            "generatedVariants": manifest["generatedVariants"],
            "preservedVariants": manifest["preservedVariants"],
            "securityChangedVariants": manifest["securityChangedVariants"],
            "manifestSha256": hashlib.sha256(manifest_text.encode("utf-8")).hexdigest(),
        },
        "metrics": {
            **_metric_modes(results),
            "byCategory": by_category,
        },
        "consistency": consistency(results),
        "runtime": runtime,
        "blockers": blockers,
        "limitations": LIMITATIONS,
        "cases": results,
        "gaps": detection_gaps(results),
    }
    return report


# -- readable report -------------------------------------------------------


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _metrics_table(metrics: dict) -> list[str]:
    lines = [
        "| Scanner | Cases | Compared | TP | FP | TN | FN | Complete | Partial | Unavailable | Not applicable | Indeterminate negatives | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, row in metrics.items():
        lines.append(
            "| {name} | {cases} | {compared} | {tp} | {fp} | {tn} | {fn} | {complete} | {partial} | {unavailable} | {notApplicable} | {unresolvedNegative} | "
            "{precision} | {recall} | {f1} |".format(
                name=name,
                **{key: value for key, value in row.items() if key not in {"precision", "recall", "f1"}},
                precision=_percent(row["precision"]),
                recall=_percent(row["recall"]),
                f1=_percent(row["f1"]),
            )
        )
    return lines


def render_markdown(report: dict) -> str:
    lines = [
        "# Mutation Lab — detection evaluation",
        "",
        f"Generated {report['generatedAt']} from `{report['corpus']}`.",
        f"Unit: {report['unit']}.",
        *([f"Engine {report['source']['engineVersion']}, source commit `{report['source']['commit']}`."]
          if "source" in report else []),
        "",
        "## Scope",
        "",
        f"- Independent base cases: **{report['lab']['independentBases']}**.",
        f"- Generated cases including bases: **{report['lab']['caseCount']}**.",
        f"- Preserved-security variants: **{report['lab']['preservedVariants']}**; "
        f"explicitly security-changing variants: **{report['lab']['securityChangedVariants']}**.",
        f"- Manifest SHA-256: `{report['lab']['manifestSha256']}`.",
        "",
        "## Scanner availability",
        "",
        "| Scanner | Available | Version | Note |",
        "|---|---|---|---|",
    ]
    for name, details in report["scanners"].items():
        lines.append(
            f"| {name} | {'yes' if details['available'] else 'no'} | "
            f"{details['version'] or 'n/a'} | {details['reason'] or ''} |"
        )
    for key, title in (("coverageConditioned", "Complete coverage only"), ("conservative", "Conservative")):
        lines += ["", f"## {title}", ""]
        lines += _metrics_table(report["metrics"][key]["overall"])
        lines += ["", "### Labeled sink localization", ""]
        lines += _metrics_table(report["metrics"][key]["sinkLocalization"])
    lines += ["", "## Per-category metrics", ""]
    for category, details in report["metrics"]["byCategory"].items():
        lines += [f"### {category} ({details['cases']} cases)", ""]
        lines += _metrics_table(details["metrics"]["conservative"]["overall"])
        lines.append("")
    lines += ["## Detection consistency across mutations", ""]
    for name, details in report["consistency"]["relatedMutationGroups"].items():
        lines.append(
            f"- **{name}**: {details['stableGroups']}/{details['evaluatedGroups']} related "
            f"fully covered mutation groups gave one detection outcome out of {details['candidateGroups']} groups."
        )
    for name, details in report["consistency"]["preservedVariants"].items():
        lines.append(
            f"- **{name}**: {details['stable']}/{details['evaluated']} security-preserving "
            f"fully covered variants kept the base detection outcome out of {details['candidateVariants']} variants."
        )
    lines += ["", "| Scanner | Profile | Stable | Comparable | Candidates |", "|---|---|---:|---:|---:|"]
    for name, families in report["consistency"]["preservedProfiles"].items():
        for profile, counts in families.items():
            lines.append(f"| {name} | {profile} | {counts['stable']} | {counts['evaluated']} | {counts['candidateVariants']} |")
    lines += ["", "## Runtime", ""]
    lines.append(f"- Wall clock: {report['runtime']['wallMs']:.0f} ms.")
    for name, duration in report["runtime"]["perScannerMs"].items():
        lines.append(f"- {name}: {duration:.0f} ms.")
    lines += ["", "## Detection gaps", ""]
    if report["gaps"]:
        lines += ["| Kind | Scanner | Case | Category | Coverage |", "|---|---|---|---|---|"]
        for gap in report["gaps"]:
            lines.append(
                f"| {gap['kind']} | {gap['scanner']} | {gap['case']} | "
                f"{gap['category']} | {gap['coverage']} |"
            )
    else:
        lines.append("No gaps were observed for the available scanners.")
    lines += ["", "## Blockers", ""]
    lines += [f"- {blocker}" for blocker in report["blockers"]] or ["- None."]
    lines += ["", "## Limitations", ""]
    lines += [f"- {item}" for item in report["limitations"]]
    lines += [
        "",
        "## Reproduction",
        "",
        "```bash",
        "python -m venv .sentinel/venv",
        "powershell -NoProfile -ExecutionPolicy Bypass -File scripts/setup.ps1",
        ".sentinel/venv/Scripts/python.exe benchmark/mutation/generate.py --check",
        ".sentinel/venv/Scripts/python.exe benchmark/mutation/evaluate.py",
        ".sentinel/venv/Scripts/python.exe -m pytest benchmark/mutation/tests -q",
        "```",
        "",
        "Every case is synthetic. No fixture program is executed.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate scanners on the Mutation Lab.")
    parser.add_argument("--json", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--markdown", type=Path, default=DEFAULT_MARKDOWN)
    parser.add_argument("--workspace", type=Path, default=DEFAULT_WORKSPACE)
    parser.add_argument("--source-commit", help="Git commit of the engine source under evaluation.")
    parser.add_argument("--timeout", type=float, default=60.0,
                        help="Per-file Bandit timeout in seconds.")
    arguments = parser.parse_args(argv)

    archives = {(REPO_ROOT / "docs" / "evidence" / name).resolve() for name in (
        "mutation-lab.json", "mutation-lab.md", "mutation-lab-findings.md", "mutation-lab-rerun.md", "correctness-coverage.md",
    )}
    if {arguments.json.resolve(), arguments.markdown.resolve()} & archives or arguments.json.resolve() == arguments.markdown.resolve():
        parser.error("choose distinct output files outside the archived Freebuff reports")
    if not 0 < arguments.timeout <= 60:
        parser.error("timeout must be greater than zero and at most 60 seconds")
    if arguments.source_commit and not re.fullmatch(r"[0-9a-f]{7,40}", arguments.source_commit):
        parser.error("source commit must be a Git commit in hexadecimal")

    try:
        report = evaluate(arguments.workspace, arguments.timeout)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    if arguments.source_commit:
        from sentinel_engine import __version__

        report["source"] = {"engineVersion": __version__, "commit": arguments.source_commit}
    arguments.json.parent.mkdir(parents=True, exist_ok=True)
    arguments.json.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    arguments.markdown.write_text(
        render_markdown(report), encoding="utf-8", newline="\n"
    )
    print(
        json.dumps(
            {
                "cases": report["lab"]["caseCount"],
                "conservative": report["metrics"]["conservative"]["overall"],
                "coverageConditioned": report["metrics"]["coverageConditioned"]["overall"],
                "runtimeMs": report["runtime"]["wallMs"],
                "gaps": len(report["gaps"]),
                "blockers": report["blockers"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
