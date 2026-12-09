"""HTTP tests for ``yale_server.py`` — no Bluetooth, no lock, dry-run only.

The bug these pin down: ``GET /?token=…`` rendered the Unlock / Create-guest
forms, but neither form carried the token, so every browser click returned 401.
"""

from __future__ import annotations

import importlib
import asyncio
import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """Start the real server module in dry-run mode on a free port."""
    work = tmp_path_factory.mktemp("yalelink-server")
    key_file = work / "key"
    key_file.write_text("EF58FCCE6B9A0000\n")

    import os

    env = {
        # Keep a developer's real ``.env`` out of this run: the module is
        # reloaded below and would otherwise pick up its token and dialect.
        "YALELINK_ENV_FILE": str(work / "no-such.env"),
        "YALELINK_ADDRESS": "00:00:00:00:00:00",
        "YALELINK_KEY_FILE": str(key_file),
        "YALELINK_TOKEN": "test-token-123",
        "YALELINK_BIND": "127.0.0.1",
        "YALELINK_DRY_RUN": "1",
        # Generous unlock rate limit: two loopback requests must fit inside one
        # window even on a slow CI runner (see test_guest_link_survives_...).
        "YALELINK_RATE_LIMIT": "1.0",
    }
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    port = _free_port()
    os.environ["YALELINK_PORT"] = str(port)

    import yale_server

    yale_server = importlib.reload(yale_server)  # pick up the env above

    def _run() -> None:
        try:
            import asyncio

            asyncio.run(yale_server.serve())
        except (KeyboardInterrupt, SystemExit):
            pass
        except Exception:  # noqa: BLE001 - server thread; surfaced by the tests
            pass

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base, timeout=0.2)
        except urllib.error.HTTPError:
            break  # 401 means it is up and answering
        except OSError:
            time.sleep(0.05)
    else:
        pytest.fail("server did not start")

    yield base

    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _get(url: str, headers: dict | None = None) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def _get_headers(url: str, headers: dict | None = None) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), {k.lower(): v for k, v in e.headers.items()}


def _options(url: str, headers: dict | None = None) -> tuple[int, dict[str, str]]:
    """``OPTIONS`` is not in ``urllib``'s default method list, so use a low-level request."""
    req = urllib.request.Request(url, headers=headers or {}, method="OPTIONS")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}


def _post(url: str, data: str = "", headers: dict | None = None) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        data=data.encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_root_requires_token(server):
    status, _ = _get(f"{server}/")
    assert status == 401


def test_forms_carry_the_token(server):
    """The rendered page must embed the admin token so the buttons work."""
    status, body = _get(f"{server}/?token=test-token-123")
    assert status == 200
    assert body.count('name=token value="test-token-123"') == 2


def test_form_post_unlock_with_hidden_token(server):
    """Clicking Unlock posts the hidden field and must not 401."""
    status, _ = _post(f"{server}/unlock", "token=test-token-123")
    assert status in (200, 429)


def test_form_post_guest_with_hidden_token(server):
    status, body = _post(f"{server}/guest", "token=test-token-123&ttl=5&label=test")
    assert status == 200
    assert "/g/" in body


def test_form_post_without_token_is_rejected(server):
    status, _ = _post(f"{server}/unlock")
    assert status == 401


def test_guest_label_is_escaped(server):
    """A crafted label must not become markup in the guest page or audit log."""
    status, body = _post(
        f"{server}/guest", "token=test-token-123&ttl=5&label=%3Cscript%3Ealert(1)%3C/script%3E"
    )
    assert status == 200
    assert "<script>" not in body


def test_guest_ttl_default_comes_from_the_setting(server):
    """With no ``ttl`` in the form, the link lives for ``YALELINK_GUEST_TTL`` seconds.

    The setting was read at start-up but never used: the handler fell back to
    a hard-coded 15 minutes whatever it said.
    """
    import yale_server as ys

    old = ys.GUEST_TTL_S
    ys.GUEST_TTL_S = 3 * 60  # three minutes, not the old hard-coded 15
    try:
        status, body = _post(f"{server}/guest", "token=test-token-123&label=no-ttl")
    finally:
        ys.GUEST_TTL_S = old
    assert status == 200
    assert "expires in 3 min" in body


def test_security_headers_present(server):
    req = urllib.request.Request(f"{server}/?token=test-token-123")
    with urllib.request.urlopen(req, timeout=5) as r:
        headers = {k.lower(): v for k, v in r.headers.items()}
    assert headers.get("referrer-policy") == "no-referrer"
    assert headers.get("x-frame-options") == "DENY"
    assert "default-src 'none'" in headers.get("content-security-policy", "")


def test_oversized_body_is_rejected(server):
    status, _ = _post(f"{server}/unlock", "token=test-token-123&pad=" + "x" * (64 * 1024))
    assert status == 413


def test_forged_host_is_not_echoed(server):
    """A bogus Host header must not land in the guest link (reflected XSS)."""
    status, body = _post(
        f"{server}/guest",
        "token=test-token-123&ttl=5&label=x",
        headers={"Host": "evil.example'><script>alert(1)</script>"},
    )
    assert status == 200
    assert "<script>" not in body


def test_guest_link_survives_a_rate_limited_attempt(server):
    """A guest who is told "retry in Ns" must still hold a working link.

    Before this the code was consumed *before* the unlock ran, so a 429 (or a
    lock that was asleep) burned the single-use link and the visitor at the
    door had to call for a new one.  The link is now spent only by a
    successful unlock.
    """
    # Fixture sets YALELINK_RATE_LIMIT=1 s.
    _status, body = _post(f"{server}/guest", "token=test-token-123&ttl=5&label=retry")
    link = body.split("href='", 1)[1].split("'", 1)[0]

    # Start from a fresh rate window (an earlier test may have unlocked moments
    # ago), then spend it with an admin unlock so the guest is limited.
    time.sleep(1.1)
    admin = _post(f"{server}/unlock", "token=test-token-123")
    assert admin[0] == 200
    status, body = _get(link)
    assert status == 429, body
    assert "rate limited" in body

    # After the window the SAME link works …
    time.sleep(1.1)
    status, body = _get(link)
    assert status == 200, body
    assert "Door unlocked" in body
    # … and only now is it spent.
    status, _ = _get(link)
    assert status == 410


def test_guest_link_state_helpers():
    """peek/consume are the primitives behind the refund; pin their contract."""
    import asyncio

    import yale_server as ys

    # ``asyncio.Lock()`` must be created inside a running loop on py3.9.
    async def build():
        return ys.ServerState(lock_address="", product_key="", admin_token="t")

    st = asyncio.run(build())
    gc = st.new_guest(60, "x")
    assert st.peek_guest(gc.code) is gc
    assert st.peek_guest("nope") is None
    # peek does not spend
    assert st.peek_guest(gc.code) is gc
    assert st.consume_guest(gc.code) is True
    assert st.consume_guest(gc.code) is False
    assert st.peek_guest(gc.code) is None
    # expired codes are dropped on peek
    gc2 = st.new_guest(-1, "old")
    assert st.peek_guest(gc2.code) is None
    assert gc2.code not in st.guests


def test_guest_link_double_tap_opens_the_door_once():
    """Two requests on the same link must not both reach the lock.

    Before ``unlock_guest`` the handler peeked the code, ran the unlock, and
    only then consumed it.  Two taps that both passed the peek queued on the
    BLE lock and each ran a full session, so a single-use link could open the
    door twice.  The check and the spend now happen under the same lock.
    """
    import asyncio

    import yale_server as ys

    async def run():
        st = ys.ServerState(lock_address="", product_key="", admin_token="t")
        st.dry_run = False
        calls: list[str] = []

        async def fake_unlock(who, *, dry_run=None):
            calls.append(who)
            await asyncio.sleep(0.05)  # long enough for a second tap to queue
            return True, "unlocked", 200

        st._unlock_locked = fake_unlock  # type: ignore[method-assign]
        gc = st.new_guest(60, "x")
        results = await asyncio.gather(st.unlock_guest(gc.code, who="a"), st.unlock_guest(gc.code, who="b"))
        return calls, results, gc.code in st.guests

    calls, results, still_there = asyncio.run(run())
    assert len(calls) == 1, f"the lock must be driven exactly once, got {calls}"
    assert sorted(r[2] for r in results) == [200, 410], results
    assert still_there is False


def test_guest_link_is_kept_when_the_unlock_fails():
    """A failed attempt (rate limited, lock asleep) must not spend the link."""
    import asyncio

    import yale_server as ys

    async def run():
        st = ys.ServerState(lock_address="", product_key="", admin_token="t")

        async def fake_unlock(who, *, dry_run=None):
            return False, "rate limited; retry in 3s", 429

        st._unlock_locked = fake_unlock  # type: ignore[method-assign]
        gc = st.new_guest(60, "x")
        ok, msg, status = await st.unlock_guest(gc.code, who="a")
        return ok, msg, status, st.peek_guest(gc.code) is not None

    ok, msg, status, kept = asyncio.run(run())
    assert (ok, status) == (False, 429)
    assert "rate limited" in msg
    assert kept is True


def test_ble_wait_is_bounded(server):
    """A BLE coroutine that never returns must not pin the handler thread.

    ``_run`` blocks on ``run_coroutine_threadsafe(...).result()``; with no
    timeout a hung lock would hold the thread (and ``ble_lock``) forever.
    Patch the bound down to a few ms and hand it a sleeper.
    """
    import yale_server as ys

    old = ys.BLE_REQUEST_TIMEOUT
    ys.BLE_REQUEST_TIMEOUT = 0.05
    try:
        # ``server`` fixture guarantees LOOP is running.
        assert ys.LOOP is not None

        async def hang():
            await __import__("asyncio").sleep(30)

        h = ys.Handler.__new__(ys.Handler)  # bypass socket setup; _run needs no socket
        ok, msg, status = h._run(hang())
    finally:
        ys.BLE_REQUEST_TIMEOUT = old
    assert ok is False
    assert status == 504
    assert "still busy" in msg

    # M1: the abandoned coroutine is cancelled, not left running on the loop
    # for its full 30 s, holding whatever it holds (a BLE client and its
    # radio link, a place in ``ble_lock``).  ``asyncio.all_tasks`` must run on
    # the loop's own thread, so ask the loop rather than reading it from here.
    def abandoned_still_running() -> bool:
        async def check() -> bool:
            return any("hang" in repr(t.get_coro()) for t in asyncio.all_tasks() if t is not asyncio.current_task())

        return asyncio.run_coroutine_threadsafe(check(), ys.LOOP).result(2)

    deadline = time.monotonic() + 2.0
    while abandoned_still_running():
        assert time.monotonic() < deadline, "the abandoned coroutine is still running"
        time.sleep(0.01)


# --------------------------------------------------------------------------
# JSON API (web-bridge) — dry-run, so these only pin the HTTP contract.
# The BLE behaviour behind it is covered by tests/test_server_api.py.
# --------------------------------------------------------------------------
AUTH = {"Authorization": "Bearer test-token-123"}


def test_api_health_needs_no_token(server):
    status, body = _get(f"{server}/api/health")
    assert status == 200
    data = json.loads(body)
    assert data["ok"] is True
    assert data["server"] == "yalelink-bridge"
    assert data["key_mode"] == "server"
    assert "token" not in body.lower()


def test_non_ascii_token_is_a_401_not_a_500(server):
    """A ``Bearer`` header that is not ASCII must be rejected, not crash the handler.

    ``hmac.compare_digest`` only accepts equal-type ASCII-only strings; a
    non-ASCII header used to raise ``TypeError`` inside ``_token_ok`` and turn
    into a 500 by way of the generic exception handler.
    """
    status, body = _get(f"{server}/api/status", headers={"Authorization": "Bearer t\u00f6ken"})
    assert status == 401, body
    # Nothing leaked: a rejection looks the same whatever the header held.
    assert "Traceback" not in body


def test_api_status_requires_the_bearer_header(server):
    status, body = _get(f"{server}/api/status")
    assert status == 401
    assert json.loads(body)["ok"] is False


def test_api_rejects_a_form_token(server):
    """The JSON API is header-only; the form/hidden-field path is not for it."""
    status, body = _post(f"{server}/api/unlock", "token=test-token-123")
    assert status == 401


def test_api_rejects_the_token_in_the_query_string(server):
    """The JSON API is header-only: a token in a URL would end up in history/logs."""
    status, _ = _get(f"{server}/api/status?token=test-token-123")
    assert status == 401


def test_api_status_in_dry_run(server):
    status, body = _get(f"{server}/api/status", AUTH)
    assert status == 200
    data = json.loads(body)
    assert data == {"ok": True, "locked": None, "dry_run": True}


def test_api_unlock_and_lock_in_dry_run(server):
    time.sleep(1.1)  # clear the rate window an earlier test may have used
    status, body = _post(f"{server}/api/unlock", "", AUTH)
    assert status == 200
    assert json.loads(body) == {"ok": True, "locked": False, "dry_run": True}
    # ``lock`` shares the limiter with unlock, so an immediate second call is 429.
    status, body = _post(f"{server}/api/lock", "", AUTH)
    assert status == 429
    data = json.loads(body)
    assert data["ok"] is False
    assert "rate limited" in data["error"]
    time.sleep(1.1)
    status, body = _post(f"{server}/api/lock", "", AUTH)
    assert status == 200
    assert json.loads(body) == {"ok": True, "locked": True, "dry_run": True}


def test_api_unlock_requires_the_bearer_header(server):
    status, body = _post(f"{server}/api/unlock")
    assert status == 401
    assert json.loads(body)["ok"] is False


def test_api_rejects_an_oversized_body(server):
    status, body = _post(f"{server}/api/unlock", "x" * (64 * 1024 + 1), AUTH)
    assert status == 413
    assert json.loads(body)["ok"] is False


def test_api_responses_are_json_and_not_cached(server):
    status, body, headers = _get_headers(f"{server}/api/health")
    assert headers["content-type"].startswith("application/json")
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"


def test_api_health_does_not_echo_a_token(server):
    """A bearer token on the public health route must not be reflected anywhere."""
    status, body = _get(f"{server}/api/health", AUTH)
    assert status == 200
    assert "test-token-123" not in body
