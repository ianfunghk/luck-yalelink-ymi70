"""End-to-end run of ``yale_server.py`` as a real child process — dry-run only.

``tests/test_server.sh`` was the only check that the *CLI entry point* really
starts: the environment is read at import time, ``serve()`` wires the asyncio
loop to the HTTP thread, and only a process boundary proves that.  It needs
bash and curl, so it never ran on Windows.  This module repeats its 17 checks
against ``python -B yale_server.py`` with an ephemeral port and a temporary
key file, using nothing but the standard library and pytest, so CI can run it
on Linux and Windows alike.

No Bluetooth, no lock: ``YALELINK_DRY_RUN=1`` short-circuits every unlock.
Run it by hand with ``python -m pytest tests/test_server_process.py -q``.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TOKEN = "test-token-pytest"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}
# Unlock rate limit (seconds) used for this run; every "window has expired" wait
# below sleeps a little longer than this.
RATE_LIMIT_S = 1.0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _env(key_file: Path, port: int) -> dict[str, str]:
    """The variables ``tests/test_server.sh`` exports, for a child process.

    ``YALELINK_ENV_FILE`` points at a file that does not exist on purpose:
    without it the child would read a developer's real ``.env`` in the repo
    root, and the "refuses to start" tests would then run against that
    file's token, address and dialect instead of the environment built here.
    The dotenv test below overrides this with its own file.
    """
    return {
        **os.environ,
        "YALELINK_ENV_FILE": str(key_file.parent / "no-such.env"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "YALELINK_ADDRESS": "00:00:00:00:00:00",
        "YALELINK_KEY_FILE": str(key_file),
        "YALELINK_TOKEN": TOKEN,
        "YALELINK_PORT": str(port),
        "YALELINK_BIND": "127.0.0.1",
        "YALELINK_DRY_RUN": "1",
        "YALELINK_RATE_LIMIT": str(RATE_LIMIT_S),
    }


def _popen(env: dict[str, str]) -> subprocess.Popen:
    return subprocess.Popen(  # noqa: S603 - fixed argv: our own interpreter and script
        [sys.executable, "-B", "yale_server.py"],
        cwd=REPO,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _request(method: str, url: str, data: str | None = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, method=method, data=data.encode() if data is not None else None, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """Start the real server in dry-run mode on a free port; yield its base URL."""
    port = _free_port()
    key_file = tmp_path_factory.mktemp("yalelink-server-process") / "test-key"
    key_file.write_text("EF58FCCE6B9A0000\n")
    proc = _popen(_env(key_file, port))
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(200):
            if proc.poll() is not None:
                pytest.fail(f"server exited with code {proc.returncode}:\n{proc.stdout.read()}", pytrace=False)
            try:
                urllib.request.urlopen(base, timeout=0.2)
            except urllib.error.HTTPError:
                break  # 401: it is up and answering
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("server did not start listening within 10 s")
        yield base
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_server_process_end_to_end(server: str) -> None:
    """The 17 checks of ``tests/test_server.sh``, against the spawned process."""
    checks: list[tuple[str, object, object]] = []

    def check(name: str, expected: object, actual: object) -> None:
        checks.append((name, expected, actual))

    def unlock_status(headers: dict[str, str] | None = None, data: str = "") -> int:
        return _request("POST", f"{server}/unlock", data=data, headers=headers)[0]

    # -- auth -------------------------------------------------------------------
    check("root without token -> 401", 401, _request("GET", f"{server}/")[0])
    check("unlock without token -> 401", 401, unlock_status())
    check("wrong token -> 401", 401, unlock_status({"Authorization": "Bearer nope"}))
    check("root with token -> 200", 200, _request("GET", f"{server}/", headers=HEADERS)[0])

    # -- browser form flow (token in a hidden field) ----------------------------
    status, page = _request("GET", f"{server}/?token={TOKEN}")
    check("page with token -> 200", 200, status)
    check("page embeds the token in both forms", 2, page.count(f'name=token value="{TOKEN}"'))
    check("form unlock with hidden token -> 200", 200, unlock_status(data=f"token={TOKEN}"))
    check("form unlock without token -> 401", 401, unlock_status(data="token="))
    time.sleep(RATE_LIMIT_S + 0.2)  # let the rate-limit window expire

    # -- admin unlock (dry-run) -------------------------------------------------
    check("unlock with token -> 200", 200, unlock_status(HEADERS))
    check("immediate second unlock -> 429 rate limited", 429, unlock_status(HEADERS))
    time.sleep(RATE_LIMIT_S + 0.2)
    check("after rate window -> 200", 200, unlock_status(HEADERS))

    # -- guest links ------------------------------------------------------------
    status, body = _request("POST", f"{server}/guest", data="ttl=5&label=test", headers=HEADERS)
    check("guest link created -> 200", 200, status)
    found = re.search(r"href='([^']+)'", body)
    link = found.group(1) if found else ""
    check("guest link points at this server", True, link.startswith(f"{server}/g/"))
    time.sleep(RATE_LIMIT_S + 0.2)
    check("guest link first use -> 200", 200, _request("GET", link)[0])
    check("guest link second use -> 410 gone", 410, _request("GET", link)[0])
    check("bogus guest code -> 410", 410, _request("GET", f"{server}/g/bogus")[0])
    check("guest creation without token -> 401", 401, _request("POST", f"{server}/guest", data="ttl=5")[0])

    # -- status -----------------------------------------------------------------
    check("status with token -> 200", 200, _request("GET", f"{server}/status", headers=HEADERS)[0])
    check("status without token -> 401", 401, _request("GET", f"{server}/status")[0])
    _status, body = _request("GET", f"{server}/status", headers=HEADERS)
    kinds = [ev["kind"] for ev in json.loads(body)["events"]]
    check(
        "audit log: form unlock, 2 admin unlocks, guest link, guest unlock recorded",
        ["unlock", "unlock", "unlock", "guest_created", "unlock"],
        kinds,
    )

    failed = [f"  {name}: want {expected!r}, got {actual!r}" for name, expected, actual in checks if expected != actual]
    assert not failed, "server end-to-end checks failed:\n" + "\n".join(failed)


def _run_to_exit(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv: our own interpreter and script
        [sys.executable, "-B", "yale_server.py"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def test_server_refuses_to_start_without_a_token(tmp_path: Path) -> None:
    """Exit code 2 and a hint on stderr instead of an unauthenticated listener."""
    env = _env(tmp_path / "unused-key", _free_port())
    env.pop("YALELINK_TOKEN")
    proc = _run_to_exit(env)
    assert proc.returncode == 2, proc.stdout
    assert "YALELINK_TOKEN not set" in proc.stderr


def test_server_refuses_to_start_with_the_placeholder_token(tmp_path: Path) -> None:
    """``change-me`` is the example value; it must never be served with.

    It is public (it ships in ``.env.example`` and the README), so a server that
    accepted it would be open to anyone who has read the docs.  The key file is
    written so the earlier "key file not found" check passes and this exit
    code can only come from the token.
    """
    key_file = tmp_path / "key"
    key_file.write_text("EF58FCCE6B9A0000\n", encoding="utf-8")
    env = _env(key_file, _free_port())
    env["YALELINK_TOKEN"] = "change-me"
    proc = _run_to_exit(env)
    assert proc.returncode == 2, proc.stdout
    assert "change-me" in proc.stderr
    assert "YALELINK_TOKEN" in proc.stderr


def test_server_refuses_to_start_without_the_key_file(tmp_path: Path) -> None:
    """A missing key file is a start-up error (exit 2), never an empty key."""
    env = _env(tmp_path / "missing-key", _free_port())
    proc = _run_to_exit(env)
    assert proc.returncode == 2, proc.stdout
    assert "Key file" in proc.stderr and "not found" in proc.stderr


def test_secure_dialect_starts_and_serves_the_api(tmp_path: Path) -> None:
    """``YALELINK_DIALECT=secure`` + a 64-hex SKr file: the server starts and the
    JSON API answers.  Dry-run, so the synthetic SKr is never used on a radio."""
    skr_file = tmp_path / "skr"
    skr_file.write_text("00" * 32 + "\n", encoding="utf-8")  # synthetic, all-zero
    env = _env(tmp_path / "unused-key", _free_port())
    env.update({"YALELINK_DIALECT": "secure", "YALELINK_SKR_FILE": str(skr_file)})
    proc = _popen(env)
    base = f"http://127.0.0.1:{env['YALELINK_PORT']}"
    try:
        for _ in range(200):
            if proc.poll() is not None:
                pytest.fail(f"server exited with code {proc.returncode}:\n{proc.stdout.read()}", pytrace=False)
            try:
                urllib.request.urlopen(base, timeout=0.2)
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("server did not start listening within 10 s")

        status, body = _request("GET", f"{base}/api/health")
        assert status == 200
        assert json.loads(body) == {"ok": True, "server": "yalelink-bridge", "version": 1, "key_mode": "server"}

        status, body = _request("GET", f"{base}/api/status", headers=HEADERS)
        assert status == 200
        assert json.loads(body) == {"ok": True, "locked": None, "dry_run": True}

        status, body = _request("POST", f"{base}/api/unlock", data="", headers=HEADERS)
        assert status == 200
        assert json.loads(body) == {"ok": True, "locked": False, "dry_run": True}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_server_refuses_client_key_mode(tmp_path: Path) -> None:
    """``YALELINK_KEY_MODE=client`` is not implemented: exit 2 with a hint."""
    env = _env(tmp_path / "unused-key", _free_port())
    env["YALELINK_KEY_MODE"] = "client"
    proc = _run_to_exit(env)
    assert proc.returncode == 2, proc.stdout
    assert "not implemented" in proc.stderr


def test_server_refuses_a_wildcard_cors_origin(tmp_path: Path) -> None:
    env = _env(tmp_path / "unused-key", _free_port())
    env["YALELINK_API_CORS_ORIGINS"] = "*"
    proc = _run_to_exit(env)
    assert proc.returncode == 2, proc.stdout
    assert "*" in proc.stderr and "not allowed" in proc.stderr


def test_server_reads_a_dotenv_file(tmp_path: Path) -> None:
    """Settings in ``.env`` are honoured when the environment does not carry them.

    The token is put *only* in the file; the server must start (it refuses to
    without a token) and that token must be the one the API accepts.
    """
    env_file = tmp_path / "test.env"
    token_from_file = "token-only-in-dotenv-file"
    env_file.write_text(
        "# comment\n"
        f"YALELINK_TOKEN={token_from_file}\n"
        "export YALELINK_DRY_RUN=1   # trailing comment\n"
        "YALELINK_RATE_LIMIT='0.5'\n",
        encoding="utf-8",
    )
    port = _free_port()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    # Nothing from the normal fixture: the file has to supply the token.
    env.pop("YALELINK_TOKEN", None)
    env.update(
        {
            "YALELINK_ADDRESS": "00:00:00:00:00:00",
            "YALELINK_KEY_FILE": str(tmp_path / "key"),
            "YALELINK_BIND": "127.0.0.1",
            "YALELINK_PORT": str(port),
            "YALELINK_ENV_FILE": str(env_file),
        }
    )
    (tmp_path / "key").write_text("EF58FCCE6B9A0000\n", encoding="utf-8")
    proc = _popen(env)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(200):
            if proc.poll() is not None:
                pytest.fail(f"server exited with code {proc.returncode}:\n{proc.stdout.read()}", pytrace=False)
            try:
                urllib.request.urlopen(base, timeout=0.2)
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("server did not start listening within 10 s")

        # The token from the file works; the one from the other tests does not.
        good = {"Authorization": f"Bearer {token_from_file}"}
        status, _ = _request("GET", f"{base}/api/status", headers=good)
        assert status == 200
        status, _ = _request("GET", f"{base}/api/status", headers=HEADERS)
        assert status == 401
        # ``YALELINK_DRY_RUN`` from the file (quoted/exported forms parsed).
        status, body = _request("POST", f"{base}/api/unlock", data="", headers=good)
        assert status == 200
        assert json.loads(body)["dry_run"] is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
