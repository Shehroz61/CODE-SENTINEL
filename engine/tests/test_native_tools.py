from __future__ import annotations

import hashlib
import io
import os
import stat
import struct
import time
import urllib.error
from types import SimpleNamespace
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from sentinel_engine import native_tools as tools


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def executable() -> bytes:
    # Minimal fixture for the PE header check. Tests stub version execution.
    header = bytearray(64)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 64)
    return bytes(header) + b"PE\0\0\x64\x86"


def release_archive(directory: Path, name: str, *, filename: str | None = None, symlink: bool = False):
    binary = executable()
    path = directory / f"{name}.zip"
    entry = zipfile.ZipInfo(filename or f"{name}.exe")
    if symlink:
        entry.create_system = 3
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(entry, binary)
    contents = path.read_bytes()
    return tools.Release(
        "1.2.3", f"https://github.com/example/example/releases/download/v1/{name}.zip",
        len(contents), sha(contents), {f"{name}.exe": (len(binary), sha(binary))},
    )


@pytest.fixture
def environment(tmp_path, monkeypatch):
    home = tmp_path / "private"
    project = tmp_path / "project"
    wheelhouse = tmp_path / "wheelhouse"
    project.mkdir()
    wheelhouse.mkdir()
    monkeypatch.setenv("SENTINEL_ENGINE_HOME", str(home))
    monkeypatch.delenv("SENTINEL_SCAN_ROOTS", raising=False)
    monkeypatch.delenv("SENTINEL_OPENGREP", raising=False)
    monkeypatch.delenv("SENTINEL_GITLEAKS", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(tools, "supported", lambda: True)
    monkeypatch.setattr(tools, "scanner_version", lambda *_: "1.2.3")
    if os.name != "nt":
        from contextlib import nullcontext
        monkeypatch.setattr(tools, "setup_lock", lambda _home: nullcontext())
    for name in ("opengrep", "gitleaks"):
        monkeypatch.setitem(tools.RELEASES, name, release_archive(wheelhouse, name))
    return home, (project,), wheelhouse


def test_install_skip_and_repair_survive_unrelated_workspace(environment, tmp_path):
    _, roots, wheelhouse = environment
    assert tools.status("opengrep", roots)["state"] == "missing"
    check = tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    assert check["state"] == "ready" and check["version"] == "1.2.3"
    first, source, _ = tools.discover("opengrep", roots)
    assert first and source == "managed"
    assert tools.discover("opengrep", (tmp_path / "another-project",))[0] == first
    assert tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)["state"] == "ready"
    assert tools.discover("opengrep", roots)[0] == first
    assert tools.install("opengrep", roots, repair=True, wheelhouse=wheelhouse)["state"] == "ready"
    current, _, _ = tools.discover("opengrep", roots)
    assert current != first and first.is_file()


def test_explicit_path_precedes_verified_managed_and_does_not_fall_back(environment, tmp_path, monkeypatch):
    _, roots, wheelhouse = environment
    tools.install("gitleaks", roots, repair=False, wheelhouse=wheelhouse)
    explicit = tmp_path / "gitleaks.exe"
    explicit.write_bytes(executable())
    monkeypatch.setenv("SENTINEL_GITLEAKS", str(explicit))
    assert tools.discover("gitleaks", roots) == (explicit, "explicit", None)
    assert tools.install("gitleaks", roots, repair=True, wheelhouse=wheelhouse)["source"] == "explicit"
    monkeypatch.setenv("SENTINEL_GITLEAKS", str(roots[0] / "gitleaks.exe"))
    (roots[0] / "gitleaks.exe").write_bytes(executable())
    file, source, issue = tools.discover("gitleaks", roots)
    assert file is None and source == "explicit" and issue


def test_managed_precedes_trusted_path_and_workspace_path_is_ignored(environment, tmp_path, monkeypatch):
    _, roots, wheelhouse = environment
    system = tmp_path / "system"
    system.mkdir()
    filename = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    (system / filename).write_bytes(executable())
    (roots[0] / filename).write_bytes(executable())
    monkeypatch.setenv("PATH", os.pathsep.join((".", str(roots[0]), str(system))))
    assert tools.discover("gitleaks", roots) == (system / filename, "system", None)
    tools.install("gitleaks", roots, repair=False, wheelhouse=wheelhouse)
    assert tools.discover("gitleaks", roots)[1] == "system"  # Compatible existing tool is reused.
    tools.install("gitleaks", roots, repair=True, wheelhouse=wheelhouse)
    assert tools.discover("gitleaks", roots)[1] == "managed"


def test_archive_failure_preserves_working_slot_and_can_recover_other_tool(environment):
    _, roots, wheelhouse = environment
    archive = wheelhouse / "gitleaks.zip"
    contents = archive.read_bytes()
    tools.install("gitleaks", roots, repair=False, wheelhouse=wheelhouse)
    first, _, _ = tools.discover("gitleaks", roots)
    archive.write_bytes(contents[:-1] + bytes([contents[-1] ^ 1]))
    with pytest.raises(tools.SetupError, match="SHA-256"):
        tools.install("gitleaks", roots, repair=True, wheelhouse=wheelhouse)
    assert tools.discover("gitleaks", roots)[0] == first
    assert tools.status("opengrep", roots)["state"] == "missing"
    assert tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)["state"] == "ready"


@pytest.mark.parametrize(("filename", "symlink"), [
    ("../gitleaks.exe", False), ("/gitleaks.exe", False), ("gitleaks.exe:stream", False),
    ("gitleaks.exe", True), ("unexpected.exe", False),
])
def test_extraction_rejects_unexpected_entries_even_after_archive_hash_check(tmp_path, filename, symlink):
    release = release_archive(tmp_path, "gitleaks", filename=filename, symlink=symlink)
    slot = tmp_path / "slot"
    slot.mkdir()
    with pytest.raises(tools.SetupError):
        tools.extract_archive(tmp_path / "gitleaks.zip", slot, release, time.monotonic() + 10)
    assert not list(slot.iterdir())


def test_corrupt_zip_with_matching_hash_still_cannot_extract(tmp_path):
    archive = tmp_path / "broken.zip"
    data = b"broken archive"
    archive.write_bytes(data)
    release = replace(tools.RELEASES["gitleaks"], archive_size=len(data), archive_hash=sha(data))
    with pytest.raises(zipfile.BadZipFile):
        tools.extract_archive(archive, tmp_path, release, time.monotonic() + 10)


def test_download_failure_and_redirects_fail_closed(tmp_path, monkeypatch):
    class Broken:
        def open(self, *_args, **_kwargs):
            raise urllib.error.URLError("simulated connection failure")

    monkeypatch.setattr(tools.urllib.request, "build_opener", lambda *_: Broken())
    destination = tmp_path / "download.zip"
    with pytest.raises(tools.SetupError, match="Could not retrieve"):
        tools.fetch_archive(tools.RELEASES["gitleaks"], destination, None, time.monotonic() + 10)
    assert not destination.exists()
    redirect = tools.ReleaseRedirect()
    for target in ("http://github.com/file", "https://github.com.example.com/file", "https://token@github.com/file"):
        with pytest.raises(tools.SetupError, match="redirected"):
            redirect.redirect_request(None, None, 302, "", {}, target)
    assert tools.trusted_url("https://release-assets.githubusercontent.com/release")


def test_deadline_and_oversize_stream(tmp_path):
    output = io.BytesIO()
    with pytest.raises(tools.SetupError, match="timed out"):
        tools.copy_verified(io.BytesIO(b"test"), output, 4, sha(b"test"), time.monotonic() - 1)
    with pytest.raises(tools.SetupError, match="exceeded"):
        tools.copy_verified(io.BytesIO(b"tests"), output, 4, sha(b"test"), time.monotonic() + 10)
    assert output.getvalue() == b""


def test_cancelled_repair_keeps_current_and_removes_unpublished_slot(environment, monkeypatch):
    home, roots, wheelhouse = environment
    tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    first, _, _ = tools.discover("opengrep", roots)

    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(tools, "extract_archive", interrupted)
    with pytest.raises(KeyboardInterrupt):
        tools.install("opengrep", roots, repair=True, wheelhouse=wheelhouse)
    assert tools.discover("opengrep", roots)[0] == first
    assert list((home / "tools" / "opengrep").glob("tool-*")) == [first.parent]


def test_incompatible_platform_and_untrusted_home_do_not_stage(environment, monkeypatch):
    home, roots, wheelhouse = environment
    monkeypatch.setattr(tools, "supported", lambda: False)
    with pytest.raises(tools.SetupError, match="64-bit Windows"):
        tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    assert not home.exists()
    monkeypatch.setattr(tools, "supported", lambda: True)
    monkeypatch.setenv("SENTINEL_ENGINE_HOME", str(roots[0] / "new-home"))
    with pytest.raises(tools.SetupError, match="outside all open workspaces"):
        tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    assert not (roots[0] / "new-home").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows byte lock")
def test_overlapping_installs_serialize_and_recover(environment):
    home, roots, wheelhouse = environment
    target = home / "tools" / "opengrep"
    target.mkdir(parents=True)
    with tools.setup_lock(target):
        with pytest.raises(tools.SetupError, match="Another window"):
            tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    assert tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)["state"] == "ready"


def test_managed_paths_reject_a_non_symlink_reparse_point(tmp_path, monkeypatch):
    managed = tmp_path / "managed"
    managed.mkdir()
    original = Path.lstat

    def with_reparse_flag(candidate):
        if candidate == managed:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(candidate)

    concrete = type(managed)
    monkeypatch.setattr(concrete, "lstat", with_reparse_flag)
    with pytest.raises(tools.SetupError, match="reparse points"):
        tools.safe_components(managed)


def test_wrong_version_leaves_the_last_verified_slot_selected(environment, monkeypatch):
    home, roots, wheelhouse = environment
    tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    marker = home / "tools" / "opengrep" / "active.txt"
    first = marker.read_bytes()
    monkeypatch.setattr(tools, "scanner_version", lambda *_: "1.2.4")
    with pytest.raises(tools.SetupError, match="did not report the pinned version"):
        tools.install("opengrep", roots, repair=True, wheelhouse=wheelhouse)
    assert marker.read_bytes() == first


def test_marker_traversal_and_tampered_slot_fail_discovery(environment):
    home, roots, wheelhouse = environment
    tools.install("opengrep", roots, repair=False, wheelhouse=wheelhouse)
    tool, _, _ = tools.discover("opengrep", roots)
    tool.write_bytes(executable()[:-1] + b"X")
    assert tools.discover("opengrep", roots)[0] is None
    (home / "tools" / "opengrep" / "active.txt").write_text("../elsewhere", encoding="ascii")
    assert tools.discover("opengrep", roots)[0] is None
