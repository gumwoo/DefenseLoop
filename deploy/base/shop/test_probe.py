"""프로브가 연결 결과를 있는 그대로 돌려주는지, 정해 둔 곳에만 연결하는지 본다."""

import argparse
import json
import socket
import socketserver
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager

import probe
import pytest


@contextmanager
def serving(server: socketserver.BaseServer) -> Iterator[int]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]  # type: ignore[index, misc]
    finally:
        server.shutdown()
        server.server_close()


def get(port: int, path: str) -> tuple[int, dict[str, list[str]]]:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=20) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def test_open_port_is_connected_at_the_first_attempt() -> None:
    with (
        serving(probe.ServicePort(("127.0.0.1", 0), socketserver.BaseRequestHandler)) as service,
        serving(probe.ControlServer(0, [("127.0.0.1", service)])) as control,
    ):
        assert get(control, f"/connect?to=127.0.0.1:{service}") == (200, {"attempts": ["CONNECTED"]})


def test_closed_port_is_refused_and_not_a_timeout() -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
    assert probe.connect("127.0.0.1", port) == "REFUSED"


@pytest.mark.parametrize(
    ("error", "result"),
    [
        (TimeoutError(), "TIMEOUT"),
        (ConnectionRefusedError(), "REFUSED"),
        (socket.gaierror(), "UNRESOLVED"),
        (OSError("no route to host"), "ERROR"),
    ],
)
def test_reason_of_a_failed_connection(monkeypatch: pytest.MonkeyPatch, error: OSError, result: str) -> None:
    def fail(address: tuple[str, int], timeout: float) -> socket.socket:
        assert (address, timeout) == (("ledger", 5432), 3.0)
        raise error

    monkeypatch.setattr(socket, "create_connection", fail)
    assert probe.attempts("ledger", 5432) == [result] * 3


def test_stops_at_the_first_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    results = iter(["TIMEOUT", "CONNECTED", "TIMEOUT"])
    monkeypatch.setattr(probe, "connect", lambda host, port: next(results))
    assert probe.attempts("ledger", 5432) == ["TIMEOUT", "CONNECTED"]


@pytest.mark.parametrize("path", ["/connect?to=127.0.0.1:22", "/connect?to=", "/connect", "/", "/health/x"])
def test_connects_only_to_the_given_targets(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    with serving(probe.ControlServer(0, [("ledger", 5432)])) as control:
        monkeypatch.setattr(probe, "connect", lambda host, port: pytest.fail("연결하면 안 된다"))
        assert get(control, path) == (404, {})


def test_answers_health_checks() -> None:
    with serving(probe.ControlServer(0, [])) as control:
        assert get(control, "/health") == (200, {})


@pytest.mark.parametrize("text", ["ledger", ":5432", "ledger:http"])
def test_target_needs_a_host_and_a_port(text: str) -> None:
    with pytest.raises((ValueError, argparse.ArgumentTypeError)):
        probe.address(text)
