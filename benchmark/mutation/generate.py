"""Deterministic case generator and ground-truth manifest builder.

Generation is pure: the same base sources and mutation order always produce the
same bytes, with no randomness, timestamps or machine-dependent paths.  The
committed ``manifest.json`` records the expected label, the security-behaviour
label, the applied transformations and a SHA-256 of every generated file.  The
evaluator regenerates the cases in memory and re-checks those hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from cases import BASES, SECURITY_TRANSFORMS, BaseCase  # noqa: E402
from mutations import SECURITY_MUTATIONS, apply_mutations  # noqa: E402

HERE = Path(__file__).resolve().parent
DEFAULT_MANIFEST = HERE / "manifest.json"
SCHEMA_VERSION = 1

#: Ordered mutation profiles.  A profile is skipped when none of its mutations
#: actually change the program, so a profile never produces a duplicate case.
PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("renamed", ("rename",)),
    ("aliased", ("chain", "alias", "string_style")),
    ("indirected", ("indirection", "conditional")),
)

SECURITY_PROFILE = "security"


@dataclass(frozen=True)
class GeneratedCase:
    id: str
    base: str
    category: str
    cwe: int
    expected: bool
    security_behavior: str
    transformations: tuple[str, ...]
    files: dict[str, str]
    sink: tuple[str, str] | None

    def manifest_entry(self) -> dict:
        return {
            "id": self.id,
            "base": self.base,
            "category": self.category,
            "cwe": self.cwe,
            "expected": self.expected,
            "securityBehavior": self.security_behavior,
            "transformations": list(self.transformations),
            "sink": (
                {"path": self.sink[0], "marker": self.sink[1]}
                if self.sink is not None
                else None
            ),
            "files": {
                path: {
                    "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                    "bytes": len(source.encode("utf-8")),
                }
                for path, source in sorted(self.files.items())
            },
        }


def _base_case(base: BaseCase) -> GeneratedCase:
    return GeneratedCase(
        id=base.id,
        base=base.id,
        category=base.category,
        cwe=base.cwe,
        expected=base.expected,
        security_behavior="preserved",
        transformations=(),
        files=dict(base.files),
        sink=base.sink,
    )


def _variant(base: BaseCase, profile: str, transformations: tuple[str, ...]) -> GeneratedCase | None:
    files, applied = apply_mutations(dict(base.files), list(transformations))
    if not applied or files == dict(base.files):
        return None
    changed = any(name in SECURITY_TRANSFORMS for name in applied)
    return GeneratedCase(
        id=f"{base.id}--{profile}",
        base=base.id,
        category=base.category,
        cwe=base.cwe,
        expected=(not base.expected) if changed else base.expected,
        security_behavior="changed" if changed else "preserved",
        transformations=tuple(applied),
        files=files,
        sink=base.sink,
    )


def generate_cases() -> list[GeneratedCase]:
    """Return every base case and variant in a stable order."""
    cases: list[GeneratedCase] = []
    seen_ids: set[str] = set()
    for base in BASES:
        base_case = _base_case(base)
        cases.append(base_case)
        seen_ids.add(base_case.id)
        profile_results: list[GeneratedCase] = []
        signatures = {tuple(sorted((path, source) for path, source in base_case.files.items()))}
        for profile, transformations in PROFILES:
            variant = _variant(base, profile, transformations)
            if variant is not None:
                profile_results.append(variant)
        if base.security_transform is not None:
            security = _variant(base, SECURITY_PROFILE, (base.security_transform,))
            if security is not None:
                profile_results.append(security)
        for variant in profile_results:
            signature = tuple(sorted(variant.files.items()))
            if variant.id in seen_ids or signature in signatures:
                continue
            seen_ids.add(variant.id)
            signatures.add(signature)
            cases.append(variant)
    return cases


def build_manifest() -> dict:
    cases = generate_cases()
    security_variants = sum(1 for case in cases if case.security_behavior == "changed")
    return {
        "schemaVersion": SCHEMA_VERSION,
        "generator": "benchmark/mutation/generate.py",
        "method": (
            "Each case is one independent base program or one AST-derived variant. "
            "A case-level unit is one program and one CWE; multi-file cases are "
            "scanned file by file and their findings are combined."
        ),
        "independentBases": len(BASES),
        "caseCount": len(cases),
        "generatedVariants": len(cases) - len(BASES),
        "securityChangedVariants": security_variants,
        "preservedVariants": len(cases) - len(BASES) - security_variants,
        "mutationProfiles": [
            {"name": name, "transformations": list(transformations)}
            for name, transformations in PROFILES
        ] + [{"name": SECURITY_PROFILE, "transformations": sorted(SECURITY_MUTATIONS)}],
        "bases": [
            {
                "id": base.id,
                "category": base.category,
                "cwe": base.cwe,
                "expected": base.expected,
                "securityTransform": base.security_transform,
                "notes": base.notes,
            }
            for base in BASES
        ],
        "cases": [case.manifest_entry() for case in cases],
    }


def serialized_manifest() -> str:
    return json.dumps(build_manifest(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the mutation-lab ground truth.")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--check", action="store_true",
                        help="Verify the committed manifest instead of writing it.")
    parser.add_argument("--write-sources", type=Path,
                        help="Write every generated source below this directory.")
    arguments = parser.parse_args(argv)
    text = serialized_manifest()

    if arguments.check:
        if not arguments.manifest.is_file():
            print(f"manifest missing: {arguments.manifest}", file=sys.stderr)
            return 1
        if arguments.manifest.read_text(encoding="utf-8") != text:
            print(f"manifest is stale: {arguments.manifest}", file=sys.stderr)
            return 1
        print(f"manifest is reproducible: {arguments.manifest}")
        return 0

    arguments.manifest.parent.mkdir(parents=True, exist_ok=True)
    arguments.manifest.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {arguments.manifest} ({build_manifest()['caseCount']} cases)")

    if arguments.write_sources is not None:
        for case in generate_cases():
            root = arguments.write_sources / case.id
            for relative, source in case.files.items():
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8", newline="\n")
        print(f"wrote sources below {arguments.write_sources}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
