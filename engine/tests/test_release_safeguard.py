"""Release safeguard: a development switch must never ship.

This is the test that catches the classic accident -- a development build with
``debug.*`` enabled being packaged as the product.
"""

from __future__ import annotations

import os

from sentinel_engine import _flavor
from sentinel_engine.__main__ import main
from sentinel_engine.server import EngineServer
from sentinel_engine.streams import RpcOutput
from support.fake_adapters import FastAdapter


def test_shipped_flavor_is_production():
    assert _flavor.FLAVOR == "production"
    assert _flavor.TEST_METHODS_ENABLED is False
    assert _flavor.is_production() is True
    assert _flavor.test_methods_allowed(True) is False
    assert _flavor.test_methods_allowed(False) is False


def test_cli_refuses_test_methods_with_exit_four(workspace, capsys):
    exit_code = main(["--workspace", str(workspace), "--test-methods"])
    assert exit_code == _flavor.EXIT_TEST_METHODS_IN_PRODUCTION == 4

    captured = capsys.readouterr()
    assert "test methods are unavailable in production builds" in captured.err
    assert captured.out == ""


def test_production_server_registers_no_debug_handlers(workspace):
    read_fd, write_fd = os.pipe()
    try:
        server = EngineServer(
            workspace=str(workspace), output=RpcOutput(write_fd), adapter=FastAdapter()
        )
        methods = server._inline_methods()  # noqa: SLF001 - the surface is the point
        assert "debug.echo" not in methods
        assert "debug.boom" not in methods
        assert set(methods) == {"initialize", "initialized", "ping"}
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_development_flavor_would_register_them(workspace):
    read_fd, write_fd = os.pipe()
    try:
        server = EngineServer(
            workspace=str(workspace),
            output=RpcOutput(write_fd),
            enable_test_methods=True,
            adapter=FastAdapter(),
        )
        methods = server._inline_methods()  # noqa: SLF001
        assert {"debug.echo", "debug.boom"} <= set(methods)
    finally:
        os.close(read_fd)
        os.close(write_fd)
