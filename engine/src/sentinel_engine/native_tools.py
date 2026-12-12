"""Discovery and opt-in installation of first-party-pinned upstream scanner binaries.

The VSIX stages this module beside its standalone setup script. Scan workers
only call discover(); no import or discovery can start a download.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

CHUNK = 256 * 1024
SLOT = re.compile(r"tool-[a-z0-9_]{8}\Z")
VERSION = re.compile(rb"\d{1,4}\.\d{1,4}\.\d{1,4}\Z")
ASSET_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}


@dataclass(frozen=True)
class Release:
    version: str
    url: str
    archive_size: int
    archive_hash: str
    files: dict[str, tuple[int, str]]


RELEASES = {
    "opengrep": Release(
        "2.1.0",
        "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_windows_x86.zip",
        44150190, "de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab",
        {
            "opengrep.exe": (204674378, "fae553cdfd1badcb30a480ec5c47e3e14355744167bff4303dc45ab436253e7a"),
            "libgcc_s_seh-1.dll": (113664, "645763b1b6f52c6a755444dfb781e6a606e1fda3061b2a3d9806780bb3dc54b4"),
            "libgmp-10.dll": (654867, "c188e570157c109181e6788c2837fcead79747a7b10209cd82ebf5365787f508"),
            "libpcre2-8-0.dll": (713747, "563cb7436d6eba69b18080557bacaa5f620789a3b7a528a6eb2f8fad485e3dea"),
            "libstdc++-6.dll": (2159616, "6244b77e3635c735ec7d463dcd748beef08a7e6facfa6e47e5463f388fa3b178"),
            "libwinpthread-1.dll": (57875, "fe0259c7c8bf875cce79dc63f7af2c350138e77e60c51cb44d35aaee4d45e3ee"),
            "libzstd-1.dll": (729117, "1838f5de8eeac170af6901addf319c69fa70fad341b4a7b2fc73189bbbfa317b"),
        },
    ),
    "gitleaks": Release(
        "8.30.1",
        "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
        8438883, "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
        {
            "gitleaks.exe": (22575104, "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c"),
            "LICENSE": (1069, "e3884b252b3bfc045e55be43a34d1e80da070bc6f804ac95bf4660e97d62ebc6"),
            "README.md": (29998, "022fd4d9fb53a8e7eb6b6e49875052e571f784bafab387deb484e28f8a1ea38b"),
        },
    ),
}


class SetupError(Exception):
    """A fixed diagnostic safe to display in the setup UI."""


def supported() -> bool:
    return os.name == "nt" and platform.machine().lower() in {"amd64", "x86_64"} and struct.calcsize("P") == 8


def workspace_roots() -> tuple[Path, ...]:
    try:
        roots = json.loads(os.environ.get("SENTINEL_SCAN_ROOTS", "[]"))
        if isinstance(roots, list):
            return tuple(Path(root) for root in roots if isinstance(root, str) and Path(root).is_absolute())
    except (ValueError, OSError):
        pass
    return ()


def local_absolute(candidate: Path) -> bool:
    return candidate.is_absolute() and not str(candidate).startswith(("\\\\", "//"))


def outside(candidate: Path, roots: tuple[Path, ...]) -> bool:
    if not local_absolute(candidate) or ".." in candidate.parts:
        return False
    resolved = candidate.resolve()
    return all(not candidate.is_relative_to(root) and not resolved.is_relative_to(root.resolve()) for root in roots)


def safe_components(candidate: Path, *, missing: bool = False) -> None:
    for component in (*reversed(candidate.parents), candidate):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if missing:
                continue
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise SetupError("Managed setup paths cannot contain links or reparse points.")


def safe_file(file: Path) -> os.stat_result:
    safe_components(file)
    info = file.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SetupError("A managed file is not a regular, unlinked file.")
    return info


def home_for(name: str, roots: tuple[Path, ...]) -> Path | None:
    value = os.environ.get("SENTINEL_ENGINE_HOME")
    local = os.environ.get("LOCALAPPDATA")
    if not value and not local:
        return None
    home = (Path(value) if value else Path(local) / "CodeSentinel" / "engine") / "tools" / name
    return home if outside(home, roots) else None


def file_hash(file: Path, expected_size: int) -> str:
    if safe_file(file).st_size != expected_size:
        raise SetupError("A managed file has an unexpected size.")
    with file.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def windows_x64(file: Path) -> bool:
    with file.open("rb") as source:
        header = source.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            return False
        offset = struct.unpack_from("<I", header, 60)[0]
        if not 64 <= offset <= 65536:
            return False
        source.seek(offset)
        return source.read(6) == b"PE\0\0\x64\x86"


def validate_slot(slot: Path, release: Release) -> None:
    safe_components(slot)
    if set(os.listdir(slot)) != set(release.files):
        raise SetupError("The scanner installation contains unexpected files.")
    for name, (length, digest) in release.files.items():
        if file_hash(slot / name, length) != digest:
            raise SetupError("A scanner file failed its pinned integrity check.")


def discover(name: str, roots: tuple[Path, ...]) -> tuple[Path | None, str | None, str | None]:
    extension = ".exe" if os.name == "nt" else ""

    def external(candidate: Path) -> Path | None:
        if (outside(candidate, roots) and candidate.is_file()
                and (os.name != "nt" or candidate.resolve().suffix.lower() == ".exe")):
            return candidate.resolve()
        return None

    explicit = os.environ.get("SENTINEL_" + name.upper())
    if explicit:
        try:
            candidate = external(Path(explicit))
        except (OSError, ValueError):
            candidate = None
        return (candidate, "explicit", None if candidate else
                "Check the explicit scanner path. It must be a local executable outside the workspace.")

    issue = None
    if supported():
        home = None
        try:
            home = home_for(name, roots)
            if home:
                marker = home / "active.txt"
                if safe_file(marker).st_size > 32:
                    raise SetupError("The managed scanner selection is invalid.")
                slot_name = marker.read_text(encoding="ascii").strip()
                if not SLOT.fullmatch(slot_name):
                    raise SetupError("The managed scanner selection is invalid.")
                slot = home / slot_name
                validate_slot(slot, RELEASES[name])
                return slot / (name + extension), "managed", None
        except FileNotFoundError:
            if home and (home / "active.txt").exists():
                issue = "Part of the managed scanner is missing. Use Repair to install a fresh copy."
        except (OSError, ValueError, SetupError):
            issue = "The managed scanner could not be verified. Use Repair to install a fresh copy."

    # Inspect only absolute PATH directories. Windows executable discovery must
    # not insert the current directory or consider scripts via PATHEXT.
    for entry in os.get_exec_path()[:128]:
        directory = Path(entry.strip('"'))
        if not local_absolute(directory):
            continue
        try:
            candidate = external(directory / (name + extension))
            if candidate:
                return candidate, "system", None
        except (OSError, ValueError):
            continue
    return None, None, issue


def scanner_version(name: str, executable: Path) -> str | None:
    args = (str(executable), "--version" if name == "opengrep" else "version")
    try:
        with subprocess.Popen(
            args, cwd=executable.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ) as child:
            # Read a bounded response in a daemon thread so timeouts also cover a
            # child that keeps stdout open without writing.
            from threading import Thread
            reply = []
            reader = Thread(target=lambda: reply.append(child.stdout.read(1025)), daemon=True)
            reader.start()
            try:
                child.wait(timeout=8)
                reader.join(timeout=0.25)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                return None
            output = reply[0].strip() if reply and len(reply[0]) <= 1024 else b""
            return output.decode("ascii") if child.returncode == 0 and VERSION.fullmatch(output) else None
    except (OSError, ValueError):
        return None


def status(name: str, roots: tuple[Path, ...]) -> dict:
    file, source, issue = discover(name, roots)
    version = scanner_version(name, file) if file else None
    if file and not version:
        issue = "The selected executable did not report a version. Check or repair this scanner."
    state = "ready" if version else "failed" if issue else "missing" if supported() else "unavailable"
    detail = issue or ("Managed setup supports 64-bit Windows on x64." if state == "unavailable" else None)
    return {"name": name, "state": state, "version": version, "source": source, "detail": detail}


def trusted_url(url: str) -> bool:
    try:
        target = urllib.parse.urlsplit(url)
        return (target.scheme == "https" and target.hostname in ASSET_HOSTS and target.port in {None, 443}
                and target.username is None and target.password is None)
    except ValueError:
        return False


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4
    max_repeats = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not trusted_url(newurl):
            raise SetupError("The download redirected outside the trusted HTTPS release hosts.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def copy_verified(source, output, length: int, digest: str, deadline: float) -> None:
    remaining = length
    sha = hashlib.sha256()
    while time.monotonic() < deadline:
        chunk = source.read1(min(CHUNK, remaining + 1))
        if not chunk:
            if remaining or sha.hexdigest() != digest:
                raise SetupError("The scanner archive or file failed its pinned SHA-256 check.")
            return
        if len(chunk) > remaining:
            raise SetupError("A scanner download or archive entry exceeded its expected size.")
        remaining -= len(chunk)
        sha.update(chunk)
        output.write(chunk)
    raise SetupError("Scanner setup timed out. Check the connection or use a verified offline archive.")


def fetch_archive(release: Release, archive: Path, local_archive: Path | None, deadline: float) -> None:
    try:
        if local_archive:
            safe_file(local_archive)
            source = local_archive.open("rb")
        else:
            if not trusted_url(release.url):
                raise SetupError("The scanner release URL is not on a trusted HTTPS host.")
            opener = urllib.request.build_opener(ReleaseRedirect())
            source = opener.open(urllib.request.Request(release.url, headers={"User-Agent": "Code-Sentinel-Setup"}), timeout=12)
    except (OSError, urllib.error.URLError):
        raise SetupError("Could not retrieve the scanner archive. Check GitHub connectivity or the approved wheelhouse.") from None
    with source, archive.open("xb") as output:
        copy_verified(source, output, release.archive_size, release.archive_hash, deadline)


def extract_archive(archive: Path, slot: Path, release: Release, deadline: float) -> None:
    if file_hash(archive, release.archive_size) != release.archive_hash:
        raise SetupError("The scanner archive failed its pinned SHA-256 check.")
    with zipfile.ZipFile(archive) as package:
        entries = package.infolist()
        if len(entries) != len(release.files) or {item.orig_filename for item in entries} != set(release.files):
            raise SetupError("The scanner archive has unexpected names or paths.")
        for item in entries:
            size, digest = release.files[item.orig_filename]
            mode = (item.external_attr >> 16) & 0xffff
            dos = item.external_attr & 0xffff
            if (item.is_dir() or stat.S_IFMT(mode) not in {0, stat.S_IFREG} or dos & 0x410
                    or item.flag_bits & 1 or item.file_size != size):
                raise SetupError("The scanner archive has a link, non-file entry, or unexpected size.")
            with package.open(item) as source, (slot / item.orig_filename).open("xb") as output:
                copy_verified(source, output, size, digest, deadline)


@contextlib.contextmanager
def setup_lock(home: Path):
    # Keep the lock file; Windows releases its byte lock if setup is cancelled
    # or the extension host exits. File existence alone is never the lock.
    import msvcrt
    marker = home / ".setup.lock"
    safe_components(marker, missing=True)
    with marker.open("a+b") as lock:
        safe_file(marker)
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise SetupError("Another window is setting up this scanner. Recheck when it finishes.") from None
        yield


def install(name: str, roots: tuple[Path, ...], *, repair: bool, wheelhouse: Path | None) -> dict:
    if not supported():
        raise SetupError("Managed scanner setup supports 64-bit Windows on x64.")
    release = RELEASES[name]
    if os.environ.get("SENTINEL_" + name.upper()):
        return status(name, roots)
    home = home_for(name, roots)
    if not home:
        raise SetupError("The managed scanner location must be local and outside all open workspaces.")
    safe_components(home, missing=True)
    home.mkdir(parents=True, exist_ok=True)
    safe_components(home)
    with setup_lock(home):
        current = status(name, roots)
        if current["state"] == "ready" and not repair:
            return current
        local_archive = None
        if wheelhouse:
            if not outside(wheelhouse, roots) or not wheelhouse.is_dir():
                raise SetupError("The approved offline wheelhouse must be outside all open workspaces.")
            local_archive = wheelhouse / release.url.rsplit("/", 1)[-1]
        marker = home / "active.txt"
        safe_components(marker, missing=True)
        if marker.exists():
            safe_file(marker)
        slot = Path(tempfile.mkdtemp(prefix="tool-", dir=home))
        pending = slot / ".active"
        active = False
        try:
            deadline = time.monotonic() + 140
            archive = slot / ".download.zip"
            fetch_archive(release, archive, local_archive, deadline)
            extract_archive(archive, slot, release, deadline)
            archive.unlink()
            validate_slot(slot, release)
            executable = slot / (name + ".exe")
            if not windows_x64(executable):
                raise SetupError("The archive did not contain the expected Windows x64 executable.")
            version = scanner_version(name, executable)
            if version != release.version:
                raise SetupError("The staged executable did not report the pinned version. Existing tools were preserved.")
            if not outside(slot, roots):
                raise SetupError("The scanner installation location changed during setup.")
            safe_components(marker, missing=True)
            with pending.open("x", encoding="ascii") as receipt:
                receipt.write(slot.name)
            pending.replace(marker)
            active = True
            return {"name": name, "state": "ready", "source": "managed", "version": version, "detail": None}
        finally:
            if not active:
                shutil.rmtree(slot, ignore_errors=True)
