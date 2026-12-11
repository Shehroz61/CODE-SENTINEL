"""Redact a ``pip --dry-run --report`` JSON document before sharing it.

Rules are specified in ``docs/evidence/redaction-notes.md``:

* absolute paths (Windows, POSIX, UNC) collapse to ``<path>/<basename>``, which
  removes user names and cache locations while keeping wheel filenames readable;
* a *profile directory* is the exception: its last component is the user name, so
  ``C:\\Users\\<name>``, ``/home/<name>`` and ``/Users/<name>`` collapse to
  ``<path>`` with no basename -- keeping one would keep the account name;
* the same two rules apply to a profile path embedded in surrounding text, not
  only to a value that is nothing but a path;
* a ``file://`` URL is a path in disguise and collapses the same way -- it is
  handled *before* the generic "leave other URLs alone" rule, because
  ``file:///C:/Users/<name>/...`` exposes a profile directory just as clearly as
  the bare path does;
* UNC and authority-qualified spellings are the same profile directory, so
  ``\\\\fileserver\\Users\\<name>``, ``file://fileserver/Users/<name>``,
  ``file://host/C:/Users/<name>`` and ``//home/<name>`` also collapse to
  ``<path>`` -- at the start of a value or embedded in prose;
* credentials embedded in an index URL collapse to ``<redacted>``;
* the ``environment`` object is dropped entirely;
* the output is deterministic (sorted keys, fixed indentation), so re-running the
  redactor on the same input produces an identical file;
* the redactor fails closed: if any pattern it cannot classify survives, it
  writes nothing and exits non-zero, so a report holding a profile path can never
  be mistaken for a redacted one.  Values are never printed.

The script touches no network and never modifies its input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Tuple

DROP_KEYS = frozenset({"environment"})

CREDENTIAL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@")
#: A file URL carries a filesystem path, so it is collapsed before the generic
#: URL exemption below can return it unchanged.
FILE_URL = re.compile(r"^file://", re.IGNORECASE)
URL_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
WINDOWS_PATH = re.compile(r"^[A-Za-z]:[\\/]")
UNC_PATH = re.compile(r"^\\\\")
POSIX_PATH = re.compile(r"^/")

#: One path component: anything that is not a separator, whitespace, or a
#: character that would end a path inside prose or JSON-ish text.
_COMPONENT = r"[^\\/\s\"'<>|,;()\[\]]"

#: One or more leading components, each followed by a separator: a UNC server or
#: share (``fileserver\\``, ``fileserver\\share\\``), a file-URL authority
#: (``host/``), or any other prefix in front of a profile root.
_AUTHORITY = r"(?:" + _COMPONENT + r"+[\\/]+)+"

#: A profile root, optionally behind a ``file://`` scheme and/or an authority.
#: The drive-qualified and POSIX alternatives come first, so an authority can
#: never swallow the real root.  ``/{0,2}`` absorbs the extra slash of
#: ``file:///C:/Users/<name>``, whose path part begins ``/C:/``.
_PROFILE_ROOT = (
    r"(?:file://)?"
    r"(?:"
    r"(?:" + _AUTHORITY + r")?/{0,2}(?:[A-Za-z]:[\\/]+Users|/{1,2}(?:home|Users))"
    r"|(?:\\\\|//)" + _AUTHORITY + r"Users"
    r"|" + _AUTHORITY + r"Users"
    r")"
)

#: One path component inside a profile tail.  An apostrophe is legal in an
#: account name (``o'brien``) but is not in ``_COMPONENT`` -- it has to end a
#: component inside prose -- so it is re-admitted here, after the first
#: character.  Without this the name was cut at the apostrophe and the fragment
#: after it survived as prose.
_TAIL_COMPONENT = (
    _COMPONENT + r"+(?:['\u2019]" + _COMPONENT + r"*)?"
)

#: The user name and everything after it.  Each component is one *or more*
#: characters (``_COMPONENT`` is a single-character class, so it must be
#: quantified here).  A match whose ``tail`` has a single component is a
#: *directory*, and its last component must never be emitted as a basename.
_PROFILE_TAIL = (
    r"(?P<tail>" + _TAIL_COMPONENT + r"(?:[\\/]+" + _TAIL_COMPONENT + r")*)"
)

#: A trailing separator belongs to the path, not to the following prose.
_TRAILING_SEPARATORS = r"[\\/]*"

#: A profile root followed by the user name, anchored: a value that is a path in
#: its own right.  Used with ``.match``; the caller checks that only separators
#: follow the match.
PROFILE_PATH_START = re.compile(
    r"^" + _PROFILE_ROOT + r"[\\/]+" + _PROFILE_TAIL + _TRAILING_SEPARATORS,
    re.IGNORECASE,
)

#: The same shape, unanchored: a profile path embedded in surrounding text.
PROFILE_PATH = re.compile(
    _PROFILE_ROOT + r"[\\/]+" + _PROFILE_TAIL + _TRAILING_SEPARATORS,
    re.IGNORECASE,
)

#: Patterns that must not survive redaction.  Their presence means the redactor
#: did not understand something, which is a failure, not a warning.
UNCLASSIFIED: Tuple[re.Pattern, ...] = (
    # A Windows profile root, in either separator style.  The user name is
    # optional: a root that survived without one is still a residual profile
    # path (a partially rewritten value).
    re.compile(r"[A-Za-z]:[\\/]+Users(?:[\\/]|$)", re.IGNORECASE),
    # Any ``\\Users`` or ``/Users`` component, whatever the prefix notation is:
    # ``\\\\host\\Users\\<name>``, ``host/Users/<name>``,
    # ``\\\\?\\UNC\\host\\Users\\<name>``, ``file://host/Users/<name>``.  This is
    # deliberately prefix-agnostic and does not require a trailing name, so it
    # remains the backstop for a host-qualified form the redactor did not
    # rewrite, however much of it was rewritten.
    re.compile(r"[\\/]Users(?:[\\/]|$)", re.IGNORECASE),
    # A POSIX profile root: ``/home`` or ``/Users``, with one or two leading
    # separators, at the start of a value or inside prose.  Again the name is
    # optional so a partially redacted directory is still caught.
    re.compile(
        r"(?:^|[\s\"'(\[=:,])/{1,2}(?:home|Users)(?:[/\\]|$)", re.IGNORECASE
    ),
    # Every file URL is rewritten, so one left over is by definition unclassified.
    re.compile(r"\bfile://", re.IGNORECASE),
    # Credentials that survived redaction.
    re.compile(r"://[^/\s]+:[^@\s]+@"),
)


class Counter(dict):
    def bump(self, key: str) -> None:
        self[key] = self.get(key, 0) + 1

    def __missing__(self, key: str) -> int:
        # A count that was never bumped is zero, not an error: callers read
        # ``counter["file_urls"]`` even when a value was a bare path.
        return 0


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _components(tail: str) -> list[str]:
    return [part for part in re.split(r"[\\/]+", tail) if part]


def _is_profile_directory(tail: str) -> bool:
    """True when only the user name follows the profile root."""
    return len(_components(tail)) <= 1


def _collapse_path(path: str) -> str:
    """Collapse an absolute path, keeping only a filename basename.

    A profile *directory* keeps nothing: its last component is the account name,
    so ``<path>/<name>`` would leak exactly what the rule exists to remove.  The
    same holds for the UNC, authority-qualified and ``file://``-authority
    spellings, which name the same directory.
    """
    match = PROFILE_PATH_START.match(path)
    if match is not None:
        remainder = path[match.end() :].strip("\\/")
        if not remainder:
            # Only separators follow, so the value ends at the user name: it is
            # a directory, not a file inside one.
            if _is_profile_directory(match.group("tail")):
                return "<path>"
        elif not re.search(r"[\\/]", remainder):
            # The value ends inside the name component itself: the component
            # stopped at a character ``_COMPONENT`` excludes but an account name
            # may contain (a space, a comma), and no separator follows.  The
            # remainder is part of the name, so nothing of it may be emitted as
            # a "basename".
            return "<path>"

    basename = _basename(path)
    if not basename or basename in (".", ".."):
        return "<path>"
    return "<path>/" + basename


def _redact_profile_paths(text: str, counter: Counter) -> str:
    """Collapse profile paths that appear inside surrounding text."""

    def replace(match: re.Match) -> str:
        counter.bump("paths")
        tail = match.group("tail")
        if _is_profile_directory(tail):
            return "<path>"
        return "<path>/" + _basename(tail)

    return PROFILE_PATH.sub(replace, text)


def redact_string(text: str, counter: Counter) -> str:
    redacted, substitutions = CREDENTIAL.subn(lambda m: m.group(1) + "<redacted>@", text)
    if substitutions:
        counter.bump("credentials")

    file_url = FILE_URL.match(redacted)
    if file_url is not None:
        # ``file:///C:/Users/<name>/...`` exposes exactly the profile path a bare
        # ``C:\\\\Users\\\\<name>\\\\...`` does.  The scheme is dropped too: a surviving
        # ``file://`` is then unclassified, which is how a missed case is caught.
        counter.bump("file_urls")
        return _collapse_path(redacted[file_url.end() :])

    if URL_PREFIX.match(redacted):
        return redacted

    if (
        WINDOWS_PATH.match(redacted)
        or UNC_PATH.match(redacted)
        or POSIX_PATH.match(redacted)
    ):
        counter.bump("paths")
        return _collapse_path(redacted)

    # Not a bare path, so look for a profile path inside the text.  A directory
    # rather than a file lives here too: ``see /home/alice`` leaks a user name
    # exactly as loudly as a full path does.
    return _redact_profile_paths(redacted, counter)


def redact_tree(value: Any, counter: Counter) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if key in DROP_KEYS:
                counter.bump("dropped_objects")
                continue
            result[redact_string(str(key), counter)] = redact_tree(item, counter)
        return result
    if isinstance(value, list):
        return [redact_tree(item, counter) for item in value]
    if isinstance(value, str):
        return redact_string(value, counter)
    return value


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def _profile_account_names(value: Any) -> set[str]:
    """The account names that follow a profile root in ``value``.

    A name is the first component of a profile path's tail, so it is exactly the
    text that must not survive redaction.  The set is used by the fail-closed
    check for a *partial* rewrite such as ``<path>/<name>``, where the profile
    root is gone but the account name was emitted as a "basename".
    """
    names: set[str] = set()
    for text in _strings(value):
        for match in PROFILE_PATH.finditer(text):
            parts = _components(match.group("tail"))
            if parts:
                names.add(parts[0])
    return names


def _account_name_patterns(account_names: Iterable[str]) -> Tuple[re.Pattern, ...]:
    """A name counts as leaked only when it is a whole path component.

    Requiring a separator (or the end of the text) before the name keeps the
    check from refusing prose that merely contains the same word, while still
    catching ``<path>/<name>`` and any other surviving path component.
    """
    return tuple(
        re.compile(
            r"(?<=[\\/])" + re.escape(name) + r"(?=[\\/\s\"'<>|,;()\[\]]|$)",
            re.IGNORECASE,
        )
        for name in account_names
        if name
    )


def count_unclassified(value: Any, account_names: Iterable[str] = ()) -> int:
    """Count strings that still disclose a profile path or account name.

    ``account_names`` is optional so the historical one-argument call is
    unchanged; ``main`` passes the names it extracted from the raw report, which
    lets the check see a partially redacted ``<path>/<name>`` that no structural
    pattern could recognise on its own.
    """
    name_patterns = _account_name_patterns(account_names)
    hits = 0
    for text in _strings(value):
        if any(pattern.search(text) for pattern in UNCLASSIFIED):
            hits += 1
        elif any(pattern.search(text) for pattern in name_patterns):
            hits += 1
    return hits


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Redact a pip --dry-run report (see docs/evidence/redaction-notes.md)"
    )
    parser.add_argument("report", type=Path, help="path to the raw report JSON")
    parser.add_argument("--out", type=Path, required=True, help="path to write the redacted JSON")
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        text = args.report.read_bytes().decode("utf-8")
    except OSError as exc:
        print("cannot read the report: %s" % exc, file=sys.stderr)
        return 3
    except UnicodeDecodeError:
        print("refusing to redact non-UTF-8 input", file=sys.stderr)
        return 3

    try:
        document = json.loads(text)
    except ValueError as exc:
        print("report is not valid JSON: %s" % exc, file=sys.stderr)
        return 3

    counter = Counter()
    # The names to protect are read from the raw report: after redaction a
    # partially rewritten path no longer has a profile root, so the structural
    # patterns alone cannot tell ``<path>/<name>`` from ``<path>/<wheel>.whl``.
    account_names = _profile_account_names(document)
    redacted = redact_tree(document, counter)

    # Fail closed *before* writing: an artefact that still carries a profile path
    # or the account name must not be produced at all, so nothing downstream can
    # mistake it for a redacted report.  The count is printed; no value ever is.
    leftovers = count_unclassified(redacted, account_names)
    if leftovers:
        print(
            "refusing to write the redacted report: %d unclassified pattern(s) "
            "remain in the input" % leftovers,
            file=sys.stderr,
        )
        return 2

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(redacted, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    print(
        "redacted: %d path(s), %d file URL(s), %d credential(s), %d dropped object(s)"
        % (
            counter.get("paths", 0),
            counter.get("file_urls", 0),
            counter.get("credentials", 0),
            counter.get("dropped_objects", 0),
        )
    )
    print("no unclassified patterns remain")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
