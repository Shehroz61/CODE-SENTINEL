"""V2: the RPC channel is the only writer.

``install_stdout_guard()`` mutates the *process* stdout, so the suite never calls
it (that would redirect pytest's own output).  Instead these tests check the
output object behaviour and statically enforce that the guard is installed in
exactly one place and that nothing writes to ``sys.stdout`` on purpose.
"""

from __future__ import annotations

import os

from sentinel_engine.streams import RpcOutput


def test_output_writes_bytes_and_close_is_idempotent():
    read_fd, write_fd = os.pipe()
    output = RpcOutput(write_fd)
    try:
        assert output.write(b"hello") is True
        assert os.read(read_fd, 16) == b"hello"

        output.close()
        output.close()  # idempotent
        assert output.write(b"after-close") is False
        assert output.closed is True
    finally:
        os.close(read_fd)


def test_broken_channel_reports_failure_instead_of_raising():
    read_fd, write_fd = os.pipe()
    os.close(read_fd)  # no reader left
    output = RpcOutput(write_fd)
    assert output.write(b"nobody-listening") is False
    assert output.closed is True


def test_guard_is_installed_in_exactly_one_place(repo_root):
    callers = []
    for path in sorted((repo_root / "engine" / "src").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "install_stdout_guard(" in text and path.name != "streams.py":
            callers.append(path.name)
    assert callers == ["__main__.py"]


def test_nothing_writes_to_sys_stdout(repo_root):
    offenders = []
    for path in sorted((repo_root / "engine" / "src").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "sys.stdout" in text and path.name != "streams.py":
            offenders.append(path.name)
    assert offenders == []


def test_every_print_goes_to_stderr(repo_root):
    offenders = []
    for path in sorted((repo_root / "engine" / "src").rglob("*.py")):
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if "print(" in line and "file=sys.stderr" not in line:
                # A print spanning several lines is checked by its call site.
                offenders.append("%s:%d" % (path.name, number))
    assert offenders == []
