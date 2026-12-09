"""CORS for the JSON API — ``tests/test_server.py`` runs the server with no
allow-list; this module starts a second instance with
``YALELINK_API_CORS_ORIGINS`` set, so the browser path of ``web-bridge/`` is
exercised: preflight, the ``Access-Control-Allow-Origin`` echo, and the
refusal of origins that are not on the list.
"""

from __future__ import annotations

import importlib
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

TOKEN = "cors-token-xyz"
ALLOWED = "https://me.github.io"
ALLOWED_PORT = "http://127.0.0.1:4173"
DENIED = "https://evil.example"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _req(method: str, url: str, headers: dict[str, str] | None = None) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), {k.lower(): v for k, v in e.headers.items()}


@pytest.fixture(scope="module")
def cors_server(tmp_path_factory):
    work = tmp_path_factory.mktemp("yalelink-cors")
    key_file = work / "key"
    key_file.write_text("EF58FCCE6B9A0000\n")
    env = {
        # Keep a developer's real ``.env`` out of this run: the module is
        # reloaded below and would otherwise pick up its token and dialect.
        "YALELINK_ENV_FILE": str(work / "no-such.env"),
        "YALELINK_ADDRESS": "00:00:00:00:00:00",
        "YALELINK_KEY_FILE": str(key_file),
        "YALELINK_TOKEN": TOKEN,
        "YALELINK_BIND": "127.0.0.1",
        "YALELINK_DRY_RUN": "1",
        "YALELINK_RATE_LIMIT": "0.5",
        "YALELINK_API_CORS_ORIGINS": f"{ALLOWED}, {ALLOWED_PORT}",
        "YALELINK_PORT": str(_free_port()),
    }
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        import yale_server

        yale_server = importlib.reload(yale_server)

        def _run() -> None:
            try:
                import asyncio

                asyncio.run(yale_server.serve())
            except (KeyboardInterrupt, SystemExit):
                pass
            except Exception:  # noqa: BLE001 - server thread; surfaced by the tests
                pass

        threading.Thread(target=_run, daemon=True).start()
        base = f"http://127.0.0.1:{env['YALELINK_PORT']}"
        for _ in range(100):
            try:
                urllib.request.urlopen(base, timeout=0.2)
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("server did not start")
        yield base
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_preflight_is_answered_for_an_allowed_origin(cors_server):
    status, _, headers = _req(
        "OPTIONS",
        f"{cors_server}/api/unlock",
        {"Origin": ALLOWED, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization"},
    )
    assert status == 204
    assert headers["access-control-allow-origin"] == ALLOWED
    assert "POST" in headers["access-control-allow-methods"]
    assert "authorization" in headers["access-control-allow-headers"].lower()
    assert headers["vary"] == "Origin"


def test_preflight_is_refused_for_an_unknown_origin(cors_server):
    status, _, headers = _req("OPTIONS", f"{cors_server}/api/unlock", {"Origin": DENIED})
    assert status == 403
    assert "access-control-allow-origin" not in headers


def test_preflight_without_an_origin_is_refused(cors_server):
    status, _, _ = _req("OPTIONS", f"{cors_server}/api/unlock")
    assert status == 403


def test_actual_request_echoes_the_allowed_origin(cors_server):
    status, body, headers = _req("GET", f"{cors_server}/api/health", {"Origin": ALLOWED})
    assert status == 200
    assert json.loads(body)["ok"] is True
    assert headers["access-control-allow-origin"] == ALLOWED
    assert headers["vary"] == "Origin"


def test_allowed_origin_with_a_trailing_slash(cors_server):
    status, _, headers = _req("GET", f"{cors_server}/api/health", {"Origin": ALLOWED + "/"})
    assert headers["access-control-allow-origin"] in (ALLOWED, ALLOWED + "/")


def test_a_second_listed_origin_works(cors_server):
    status, _, headers = _req("GET", f"{cors_server}/api/health", {"Origin": ALLOWED_PORT})
    assert headers["access-control-allow-origin"] == ALLOWED_PORT


def test_a_denied_origin_gets_no_cors_header(cors_server):
    status, body, headers = _req("GET", f"{cors_server}/api/health", {"Origin": DENIED})
    assert status == 200  # the request itself is fine; the browser just will not expose it
    assert json.loads(body)["ok"] is True
    assert "access-control-allow-origin" not in headers
    assert headers["vary"] == "Origin"


def test_a_subdomain_is_not_implicitly_allowed(cors_server):
    status, _, headers = _req("GET", f"{cors_server}/api/health", {"Origin": "https://sub.me.github.io"})
    assert "access-control-allow-origin" not in headers


def test_authorized_api_call_carries_cors_headers(cors_server):
    status, body, headers = _req(
        "GET", f"{cors_server}/api/status", {"Origin": ALLOWED, "Authorization": f"Bearer {TOKEN}"}
    )
    assert status == 200
    assert json.loads(body)["ok"] is True
    assert headers["access-control-allow-origin"] == ALLOWED


def test_wildcard_is_refused_at_startup(monkeypatch):
    """``*`` would let any web page drive the API with a stolen token."""
    import yale_server

    with pytest.raises(SystemExit) as exc:
        yale_server._parse_cors_origins("https://a.example, *")
    assert exc.value.code == 2


def test_cors_list_normalises_whitespace_and_slashes(monkeypatch):
    import yale_server

    got = yale_server._parse_cors_origins(" https://a.example/ ,https://b.example,,")
    assert got == frozenset({"https://a.example", "https://b.example"})
