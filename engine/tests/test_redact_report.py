"""Regression tests for ``scripts/redact_report.py``.

Four audit defects are covered: a ``file://`` URL was returned unchanged by the
generic URL exemption (leaking ``C:/Users/<name>/...``); the script reported
success while an unclassified profile path was still in the output; a
*directory-shaped* profile path (``C:\\Users\\<name>``, ``/home/<name>``) collapsed
to ``<path>/<name>``, which preserved the user name as a "basename" and then
passed the leak check; and the UNC, authority-qualified and double-slash
spellings of that same directory (``\\\\host\\Users\\<name>``,
``file://host/C:/Users/<name>``, ``//home/<name>``) still collapsed to
``<path>/<name>`` and were invisible to the leak check.

The script is loaded by path because it is not part of the ``sentinel_engine``
package.  It is pure text processing: no network, no subprocess.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "redact_report.py"


def _load():
    spec = importlib.util.spec_from_file_location("redact_report_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


redactor = _load()


def test_file_url_is_collapsed_before_the_generic_url_exemption():
    counter = redactor.Counter()
    assert (
        redactor.redact_string(
            "file:///C:/Users/alice/project/dist/wheel.whl", counter
        )
        == "<path>/wheel.whl"
    )
    assert counter["file_urls"] == 1


def test_file_url_with_a_posix_path_is_collapsed_too():
    counter = redactor.Counter()
    assert (
        redactor.redact_string("file:///home/alice/.cache/pip/x.whl", counter)
        == "<path>/x.whl"
    )


# -- M3: a profile *directory* must never keep a basename --------------------


def test_windows_profile_directory_collapses_without_a_basename():
    counter = redactor.Counter()
    assert redactor.redact_string(r"C:\Users\alice", counter) == "<path>"
    assert redactor.redact_string("C:/Users/alice", counter) == "<path>"
    # A trailing separator is still directory-shaped.
    assert redactor.redact_string("C:\\Users\\alice\\", counter) == "<path>"
    assert counter["paths"] == 3


def test_windows_profile_directory_as_a_file_url_collapses_too():
    counter = redactor.Counter()
    assert redactor.redact_string("file:///C:/Users/alice", counter) == "<path>"
    assert counter["file_urls"] == 1


def test_posix_profile_directories_collapse_without_a_basename():
    counter = redactor.Counter()
    assert redactor.redact_string("/home/alice", counter) == "<path>"
    assert redactor.redact_string("/Users/alice", counter) == "<path>"
    assert counter["paths"] == 2


def test_a_profile_file_inside_a_profile_directory_keeps_only_its_filename():
    counter = redactor.Counter()
    assert (
        redactor.redact_string(r"C:\Users\alice\project\a.whl", counter)
        == "<path>/a.whl"
    )
    assert redactor.redact_string("/home/alice/.cache/x.whl", counter) == "<path>/x.whl"


def test_profile_directories_embedded_in_surrounding_text_are_redacted():
    counter = redactor.Counter()
    assert (
        redactor.redact_string("cache lives in /home/alice today", counter)
        == "cache lives in <path> today"
    )
    assert (
        redactor.redact_string("see C:\\Users\\alice and more", counter)
        == "see <path> and more"
    )
    assert redactor.redact_string("also /Users/alice here", counter) == "also <path> here"
    assert counter["paths"] == 3


# -- existing behaviour, unchanged -----------------------------------------


def test_bare_paths_collapse_and_credentials_are_replaced():
    counter = redactor.Counter()
    assert (
        redactor.redact_string(
            r"C:\Users\alice\AppData\Local\pip\cache\a.whl", counter
        )
        == "<path>/a.whl"
    )
    assert (
        redactor.redact_string(
            "https://user:token@example.test/simple/index", counter
        )
        == "https://<redacted>@example.test/simple/index"
    )


def test_a_normal_url_is_still_left_alone():
    counter = redactor.Counter()
    assert (
        redactor.redact_string("https://pypi.org/simple/", counter)
        == "https://pypi.org/simple/"
    )


def test_profile_paths_in_either_separator_style_are_unclassified():
    assert redactor.count_unclassified({"a": r"C:\Users\alice\x.py"}) == 1
    assert redactor.count_unclassified({"a": "C:/Users/alice/x.py"}) == 1
    assert redactor.count_unclassified({"a": "/home/alice/.cache/x.whl"}) == 1
    assert redactor.count_unclassified({"a": "file:///C:/Users/alice/x"}) == 1
    assert redactor.count_unclassified({"a": "<path>/x.whl"}) == 0


def test_directory_shaped_profile_paths_are_unclassified():
    """The leak M3 described: no trailing separator, so the old check missed it."""
    assert redactor.count_unclassified({"a": r"C:\Users\alice"}) == 1
    assert redactor.count_unclassified({"a": "C:/Users/alice"}) == 1
    assert redactor.count_unclassified({"a": "/home/alice"}) == 1
    assert redactor.count_unclassified({"a": "/Users/alice"}) == 1
    assert redactor.count_unclassified({"a": "cache at /home/alice here"}) == 1
    assert redactor.count_unclassified({"a": "<path>"}) == 0


def test_main_writes_a_redacted_report(tmp_path):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    report.write_text(
        json.dumps(
            {
                "archive": r"C:\Users\alice\pip\PyYAML-6.0.4-cp314-cp314-win_amd64.whl",
                "download": "file:///C:/Users/alice/pip/x.whl",
                "environment": {"markers": "anything"},
            }
        ),
        encoding="utf-8",
    )

    assert redactor.main([str(report), "--out", str(out)]) == 0

    written = json.loads(out.read_text(encoding="utf-8"))
    assert written == {
        "archive": "<path>/PyYAML-6.0.4-cp314-cp314-win_amd64.whl",
        "download": "<path>/x.whl",
    }
    assert "Users" not in out.read_text(encoding="utf-8")


def test_main_redacts_directory_shaped_profile_paths(tmp_path):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    report.write_text(
        json.dumps(
            {
                "profile": r"C:\Users\alice",
                "home": "/home/alice",
                "users": "/Users/alice",
                "url": "file:///C:/Users/alice",
                "note": "resolved under /home/alice here",
            }
        ),
        encoding="utf-8",
    )

    assert redactor.main([str(report), "--out", str(out)]) == 0

    text = out.read_text(encoding="utf-8")
    assert json.loads(text) == {
        "profile": "<path>",
        "home": "<path>",
        "users": "<path>",
        "url": "<path>",
        "note": "resolved under <path> here",
    }
    assert "alice" not in text


# -- M3 (final): UNC, authority-qualified and double-slash spellings ---------

#: The same profile directory, spelled the ways the audit named.  Every one is a
#: directory: none may keep the user name as a "basename".
UNC_AND_AUTHORITY_FORMS = (
    r"\\fileserver\Users\alice",
    r"\\host\Users\alice",
    "file://fileserver/Users/alice",
    "file://host/C:/Users/alice",
    "//home/alice",
    "//Users/alice",
)

TRAILING_SEPARATOR_FORMS = (
    "\\\\fileserver\\Users\\alice\\",
    "\\\\host\\Users\\alice\\",
    "file://fileserver/Users/alice/",
    "file://host/C:/Users/alice/",
    "//home/alice/",
    "//Users/alice/",
)


def test_unc_and_authority_profile_directories_collapse_without_a_basename():
    for value in UNC_AND_AUTHORITY_FORMS:
        counter = redactor.Counter()
        assert redactor.redact_string(value, counter) == "<path>", value
        assert counter["paths"] + counter["file_urls"] == 1, value


def test_trailing_separators_do_not_turn_a_profile_directory_into_a_basename():
    for value in TRAILING_SEPARATOR_FORMS:
        assert redactor.redact_string(value, redactor.Counter()) == "<path>", value


def test_unc_and_authority_profile_directories_embedded_in_prose_are_redacted():
    cases = (
        (r"shared from \\fileserver\Users\alice today", "shared from <path> today"),
        (r"copied to \\host\Users\alice yesterday", "copied to <path> yesterday"),
        ("opened file://fileserver/Users/alice just now", "opened <path> just now"),
        ("opened file://host/C:/Users/alice just now", "opened <path> just now"),
        ("mounted //home/alice earlier", "mounted <path> earlier"),
        ("mounted //Users/alice earlier", "mounted <path> earlier"),
    )
    for value, expected in cases:
        assert redactor.redact_string(value, redactor.Counter()) == expected, value


def test_no_unc_or_authority_form_keeps_the_username():
    for value in UNC_AND_AUTHORITY_FORMS + TRAILING_SEPARATOR_FORMS:
        redacted = redactor.redact_string(value, redactor.Counter())
        assert "alice" not in redacted, value
        assert redacted == "<path>", value


def test_unc_and_authority_profile_paths_are_unclassified():
    for value in UNC_AND_AUTHORITY_FORMS:
        assert redactor.count_unclassified({"a": value}) == 1, value
    # A share path is the same directory with one more component in front.
    assert redactor.count_unclassified({"a": r"\\host\share\Users\alice"}) == 1
    assert redactor.count_unclassified({"a": "<path>"}) == 0


def test_main_redacts_unc_and_authority_forms(tmp_path):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    report.write_text(
        json.dumps(
            {
                "unc": r"\\fileserver\Users\alice",
                "share": "file://host/C:/Users/alice",
                "doubleslash": "//home/alice",
                "archive": r"\\fileserver\share\PyYAML-6.0.4-cp314-cp314-win_amd64.whl",
                "note": r"resolved under \\host\Users\alice here",
            }
        ),
        encoding="utf-8",
    )

    assert redactor.main([str(report), "--out", str(out)]) == 0

    text = out.read_text(encoding="utf-8")
    assert json.loads(text) == {
        "unc": "<path>",
        "share": "<path>",
        "doubleslash": "<path>",
        # An ordinary UNC file keeps its useful basename.
        "archive": "<path>/PyYAML-6.0.4-cp314-cp314-win_amd64.whl",
        "note": "resolved under <path> here",
    }
    assert "alice" not in text


def test_main_refuses_when_a_host_qualified_profile_path_survives(tmp_path):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    # A URL value is returned unchanged by design, so this host-qualified profile
    # path genuinely survives redaction; the fail-closed check must stop the run
    # rather than let an artefact carrying the user name be written.
    report.write_text(
        json.dumps({"index": "https://fileserver/Users/alice/simple"}), encoding="utf-8"
    )

    assert redactor.main([str(report), "--out", str(out)]) == 2
    assert not out.exists()


def test_main_refuses_to_write_when_a_pattern_survives(tmp_path):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    # A ``file://`` URL embedded in prose is not rewritten (only a whole-value
    # URL is), so it is exactly the case the redactor cannot classify and it must
    # stop the run instead of emitting the artefact.
    report.write_text(
        json.dumps({"note": "see file:///C:/x.whl for details"}), encoding="utf-8"
    )

    assert redactor.main([str(report), "--out", str(out)]) == 2
    assert not out.exists()


# -- B1 regression: multi-character user names and partial-rewrite leaks ----


def test_a_long_user_name_is_removed_from_every_directory_spelling():
    """The B1 defect: only the first character of the name was parsed as the tail."""
    name = "alexandra.test-user_42"
    forms = (
        r"C:\Users" + "\\" + name,
        "C:/Users/" + name,
        "/home/" + name,
        "/Users/" + name,
        "file:///C:/Users/" + name,
        r"\\fileserver\Users" + "\\" + name,
        "file://fileserver/Users/" + name,
        "file://host/C:/Users/" + name,
        "//home/" + name,
        "//Users/" + name,
        r"\\host\share\Users" + "\\" + name,
    )
    for value in forms:
        redacted = redactor.redact_string(value, redactor.Counter())
        assert redacted == "<path>", value
        assert name not in redacted, value


def test_profile_directories_with_trailing_separators_in_prose_are_redacted():
    cases = (
        ("cache at /home/alice/ today", "cache at <path> today"),
        (r"see C:\Users\alice\ and more", "see <path> and more"),
        ("mounted //Users/alice/ earlier", "mounted <path> earlier"),
        (r"shared from \\host\Users\alice\ today", "shared from <path> today"),
    )
    for value, expected in cases:
        assert redactor.redact_string(value, redactor.Counter()) == expected, value


def test_unrelated_paths_and_prose_are_left_alone():
    assert (
        redactor.redact_string("see /home/alice and /var/cache too", redactor.Counter())
        == "see <path> and /var/cache too"
    )
    assert (
        redactor.redact_string("a /home/alice/x.whl and /opt/tool/y.whl",
                               redactor.Counter())
        == "a <path>/x.whl and /opt/tool/y.whl"
    )


def test_residual_profile_roots_without_a_name_are_unclassified():
    """A partially rewritten profile root must still stop the run."""
    for value in (r"C:\Users", "C:/Users", "/home", "/Users", "//Users", r"\host\Users"):
        assert redactor.count_unclassified({"a": value}) == 1, value
    assert redactor.count_unclassified({"a": "<path>"}) == 0


def test_a_partially_redacted_profile_path_keeps_the_name_as_a_leak():
    names = {"alice"}
    assert redactor.count_unclassified({"a": "<path>/alice"}, names) == 1
    assert redactor.count_unclassified({"a": "cache at <path>/alice here"}, names) == 1
    # Redacting a directory *to* a component is the exact M3 failure mode; a
    # wheel filename that merely looks like a component is not the account name.
    assert redactor.count_unclassified({"a": "<path>/a.whl"}, names) == 0
    assert redactor.count_unclassified({"a": "<path>/alice.txt"}, names) == 0
    # The historical one-argument call keeps its structural-only meaning.
    assert redactor.count_unclassified({"a": "<path>/alice"}) == 0


# -- B1 closure: names with whitespace, commas and apostrophes ---------------

#: An account name is not always a single unbroken word.  These spellings are the
#: profile directory of a real Windows or POSIX account whose name contains a
#: space, and every one of them is a directory: no fragment of the name may
#: survive as a "basename".
WHITESPACE_NAME_FORMS = (
    r"C:\Users\John Smith",
    "C:/Users/John Smith",
    "/home/John Smith",
    "/Users/John Smith",
    r"\\host\Users\John Smith",
    r"\\host\share\Users\John Smith",
    "file:///C:/Users/John Smith",
)


def test_a_profile_name_with_whitespace_keeps_no_fragment():
    for value in WHITESPACE_NAME_FORMS:
        redacted = redactor.redact_string(value, redactor.Counter())
        assert redacted == "<path>", value
        assert "Smith" not in redacted and "John" not in redacted, value


def test_a_percent_encoded_whitespace_name_keeps_no_fragment():
    # ``pip --report`` writes paths as URLs, so a real report spells the space as
    # ``%20``.  Both the name itself and a file beneath it must collapse.
    counter = redactor.Counter()
    assert redactor.redact_string("file:///C:/Users/John%20Smith", counter) == "<path>"
    assert (
        redactor.redact_string(
            "file:///C:/Users/John%20Smith/project/a.whl", counter
        )
        == "<path>/a.whl"
    )


def test_a_whitespace_name_inside_a_profile_keeps_only_its_filename():
    assert (
        redactor.redact_string(r"C:\Users\John Smith\project\a.whl", redactor.Counter())
        == "<path>/a.whl"
    )


def test_an_apostrophe_name_is_removed_from_every_spelling():
    directories = (
        r"C:\Users\o'brien",
        "/home/o'brien",
        "/Users/o'brien",
        r"\\host\Users\o'brien",
        "file://host/C:/Users/o'brien",
    )
    for value in directories:
        redacted = redactor.redact_string(value, redactor.Counter())
        assert redacted == "<path>", value
        assert "brien" not in redacted, value
    # In prose the name must not be cut at the apostrophe and left as text.
    assert (
        redactor.redact_string("see /home/o'brien today", redactor.Counter())
        == "see <path> today"
    )
    assert (
        redactor.redact_string(r"C:\Users\o'brien\project\a.whl", redactor.Counter())
        == "<path>/a.whl"
    )


def test_a_name_with_a_comma_keeps_no_fragment():
    for value in (r"C:\Users\smith, jr", "/home/smith, jr"):
        redacted = redactor.redact_string(value, redactor.Counter())
        assert redacted == "<path>", value
        assert "smith" not in redacted.lower(), value


def test_main_redacts_profile_names_that_are_not_single_words(tmp_path):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    report.write_text(
        json.dumps(
            {
                "spaced": r"C:\Users\John Smith",
                "spaced_file": r"C:\Users\John Smith\project\a.whl",
                "apostrophe": "/home/o'brien",
                "apostrophe_prose": "see /home/o'brien today",
                "comma": r"C:\Users\smith, jr",
            }
        ),
        encoding="utf-8",
    )

    assert redactor.main([str(report), "--out", str(out)]) == 0

    text = out.read_text(encoding="utf-8")
    assert json.loads(text) == {
        "spaced": "<path>",
        "spaced_file": "<path>/a.whl",
        "apostrophe": "<path>",
        "apostrophe_prose": "see <path> today",
        "comma": "<path>",
    }
    for fragment in ("John", "Smith", "brien", "smith"):
        assert fragment not in text, fragment


def test_main_refuses_a_partial_rewrite_that_keeps_the_account_name(
    tmp_path, monkeypatch
):
    report = tmp_path / "report.json"
    out = tmp_path / "out.json"
    report.write_text(json.dumps({"profile": r"C:\Users\alice"}), encoding="utf-8")

    # Simulate a regression that drops the profile root but keeps the name as a
    # "basename"; the fail-closed check must see the name and write nothing.
    monkeypatch.setattr(redactor, "_collapse_path", lambda path: "<path>/alice")

    assert redactor.main([str(report), "--out", str(out)]) == 2
    assert not out.exists()
