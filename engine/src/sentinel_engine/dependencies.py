"""Bounded static declarations for supported Python manifests, with strict audit pins."""

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import tomllib

REQUIREMENTS = re.compile(r"requirements(?:[._-][\w.-]+)?\.txt\Z", re.ASCII)
PYLOCK = re.compile(r"pylock(?:\.[a-z0-9_-]+)?\.toml\Z", re.ASCII)
NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?"
DECLARED = re.compile(rf"({NAME})(?:\s*\[\s*{NAME}(?:\s*,\s*{NAME})*\s*\])?\s*", re.ASCII)
SPECIFIER = re.compile(r"(===|==|!=|~=|<=|>=|<|>)\s*([A-Za-z0-9!+.*_-]+)\Z", re.ASCII)
DIRECT = re.compile(r"@\s*\S+\Z")
HASH_START = re.compile(r"\s+--hash(?:=|\s+)")
HASH_OPTIONS = re.compile(r"(?:\s+--hash(?:=|\s+)(?:sha256:[0-9a-fA-F]{64}|sha384:[0-9a-fA-F]{96}|sha512:[0-9a-fA-F]{128}))+\Z")
VERSION = re.compile(r"(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?"
                     r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\Z", re.ASCII | re.IGNORECASE)
ADVISORY_ID = re.compile(r"(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|PYSEC-\d{4}-\d+|OSV-[a-zA-Z0-9-]+)\Z")
MAX_DECLARATIONS = 512
MAX_MANIFEST_BYTES = 512 * 1024


def is_manifest(path: str) -> bool:
    name = Path(path).name.lower()
    return name == "pyproject.toml" or bool(REQUIREMENTS.fullmatch(name) or PYLOCK.fullmatch(name))


def package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_lines(text: str):
    start = 0
    parts = []
    for line, raw in enumerate(text.splitlines(), 1):
        value = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].strip()
        if not value:
            continue
        if not parts:
            start = line
        if value.endswith("\\"):
            parts.append(value[:-1].rstrip())
            continue
        yield start, " ".join([*parts, value])
        parts.clear()
    if parts:
        yield start, None  # Unterminated continuation.


def parse_declaration(value: str, requirements: bool) -> tuple[str, str | None, bool] | None:
    hash_start = HASH_START.search(value)
    if hash_start:
        if not requirements or not HASH_OPTIONS.fullmatch(value[hash_start.start():]):
            return None
        value = value[:hash_start.start()]
    match = DECLARED.match(value)
    if not match:
        return None
    suffix = value[match.end():]
    if not suffix and match[1].lower().endswith((".whl", ".tar.gz", ".zip")):
        return None
    requirement, marker, condition = suffix.partition(";")
    if marker and (not condition.strip() or re.search(r"(?:^|\s)--", condition)):
        return None
    requirement = requirement.strip()
    version = None
    if requirement and not DIRECT.fullmatch(requirement):
        if requirement.startswith("(") and requirement.endswith(")"):
            requirement = requirement[1:-1]
        specifiers = [SPECIFIER.fullmatch(part.strip()) for part in requirement.split(",")]
        if not all(specifiers):
            return None
        if len(specifiers) == 1 and specifiers[0][1] == "==":
            candidate = specifiers[0][2]
            if len(candidate) <= 128 and VERSION.fullmatch(candidate):
                version = candidate
    if hash_start and not version:
        return None
    return package_name(match[1]), version, bool(marker)


@dataclass
class Manifest:
    sha256: str
    declarations: list[dict]
    omitted: int
    pins: dict[tuple[str, str], int]
    audit_skipped: int


def read_manifest(path: str) -> Manifest:
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest exceeds byte limit")
    text = data.decode("utf-8-sig")
    omitted = audit_skipped = 0
    entries = []
    name = Path(path).name.lower()
    if PYLOCK.fullmatch(name):
        lock = tomllib.loads(text)
        packages = lock.get("packages", [])
        if lock.get("lock-version") != "1.0" or not isinstance(packages, list):
            return Manifest(hashlib.sha256(data).hexdigest(), [], 1, {}, 1)
        for package in packages[:MAX_DECLARATIONS]:
            if (not isinstance(package, dict) or not isinstance(package.get("name"), str)
                    or not isinstance(package.get("version"), str)):
                omitted += 1
                audit_skipped += 1
                continue
            pins = (package["name"], package["version"])
            if not re.fullmatch(NAME, pins[0]) or not VERSION.fullmatch(pins[1]) or len(pins[1]) > 128:
                omitted += 1
                audit_skipped += 1
                continue
            # Conditional, direct-source and non-default-index entries are inventory only.
            optional = any(field in package for field in ("marker", "vcs", "directory", "archive", "index", "tool"))
            audit_skipped += int(optional)
            entries.append((None, "==".join(pins), optional))
        omitted += max(0, len(packages) - MAX_DECLARATIONS)
        audit_skipped += max(0, len(packages) - MAX_DECLARATIONS)
    elif name == "pyproject.toml":
        project = tomllib.loads(text).get("project")
        if not isinstance(project, dict):
            return Manifest(hashlib.sha256(data).hexdigest(), [], 1, {}, 1)
        dynamic = project.get("dynamic", [])
        if not isinstance(dynamic, list):
            omitted += 1
            audit_skipped += 1
        elif "dependencies" in dynamic or "optional-dependencies" in dynamic:
            omitted += 1
            audit_skipped += int("dependencies" in dynamic)
        declarations = project.get("dependencies", [])
        if isinstance(declarations, list):
            entries.extend((None, declaration, False) for declaration in declarations[:MAX_DECLARATIONS])
            omitted += max(0, len(declarations) - MAX_DECLARATIONS)
            audit_skipped += max(0, len(declarations) - MAX_DECLARATIONS)
        else:
            omitted += 1
            audit_skipped += 1
        optional = project.get("optional-dependencies", {})
        audit_skipped += int(bool(optional))
        if isinstance(optional, dict):
            for group in optional.values():
                if not isinstance(group, list):
                    omitted += 1
                    continue
                available = MAX_DECLARATIONS - len(entries)
                entries.extend((None, declaration, True) for declaration in group[:available])
                omitted += max(0, len(group) - available)
        else:
            omitted += 1
    else:
        for line, value in requirement_lines(text):
            if len(entries) < MAX_DECLARATIONS:
                entries.append((line, value, False))
            else:
                omitted += 1
                audit_skipped += 1

    pins = {}
    inventory = []
    for line, declaration, optional in entries:
        value = declaration.strip() if isinstance(declaration, str) else ""
        parsed = parse_declaration(value, requirements=line is not None)
        if parsed is None:
            omitted += 1
            audit_skipped += int(not optional)
            continue
        name, version, conditional = parsed
        # Markers affect applicability; the exact version is still declared.
        # Advisory input is deliberately stricter than the inventory grammar.
        if not optional and version and not conditional:
            pins.setdefault((name, version), line or 1)
        elif not optional:
            audit_skipped += 1
        inventory.append({"name": name, "version": version, "line": line, "optional": optional, "conditional": conditional})
    return Manifest(hashlib.sha256(data).hexdigest(), inventory, omitted, pins, audit_skipped)


def read_pins(path: str) -> tuple[dict[tuple[str, str], int], int]:
    manifest = read_manifest(path)
    return manifest.pins, manifest.audit_skipped
