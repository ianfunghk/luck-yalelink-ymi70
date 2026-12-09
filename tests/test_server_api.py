"""The BLE behaviour behind the JSON API (``/api/status``, ``/api/unlock``,
``/api/lock``) against the in-process fake lock — **not** dry-run.

``tests/test_server.py`` pins the HTTP contract with ``YALELINK_DRY_RUN=1``.
Here the server's ``ServerState`` is driven directly (no HTTP) with
``YaleSecureClient`` replaced by a client wired to ``FakeLock`` / ``FakeBleak``
from ``tests/test_secure_client_sim.py``, so the lock/unlock/status logic
that the bridge app relies on is tested end to end without hardware.
"""

from __future__ import annotations

import asyncio
import time

import pytest

import yale_server as ys
from tests import test_secure_client_sim as sim

SKR = bytes(range(32))  # synthetic, same as the sim tests
TOKEN = "api-token"
LOCAL_BD = "0BADCAFE1234"  # synthetic phone address (tests/conftest.py)
LOCK_ADDRESS = "AA:BB:CC:DD:EE:FF"  # synthetic (tests/conftest.py allowlist)


class Rig:
    """One fake door: every BLE session gets a fresh ``FakeLock`` that shares the bolt.

    The fake reproduces the real YMI70's behaviour of rotating its ephemeral key
    on a second handshake, so a single ``FakeLock`` cannot serve two sessions.
    Each session therefore gets its own instance; ``locked`` is shared so
    status → unlock → status → lock reads as one story.
    """

    def __init__(self, monkeypatch, *, dry_run: bool = False) -> None:
        self.locked = True
        self.jam = False
        self.clients: list = []
        self.locks: list[sim.FakeLock] = []

        rig = self

        def factory(address, *, skr, controller_address, **kw):
            from yalelink import secure_client as sc

            lock = sim.FakeLock(registration=False, skr=SKR)
            lock.locked = rig.locked
            lock.jam = rig.jam
            fake = sim.FakeBleak(lock)
            _char, svc = sim._make_char()
            fake.services = [svc]
            client = sc.YaleSecureClient(
                address, skr=skr, controller_address=controller_address, client_factory=lambda d: fake, **kw
            )
            fake._client_ref = client
            fake._rig_lock = lock  # type: ignore[attr-defined]
            client._find_char = lambda c: _char  # type: ignore[attr-defined]

            # The real lock answers the pre-auth frame with its beacon.  Deliver
            # it a tick after the link is up, i.e. while the client waits on
            # ``_ready`` — the same timing the sim tests use.
            original_connect = fake.connect

            async def connect_then_beacon(*a, **kw_):
                await original_connect(*a, **kw_)
                loop = asyncio.get_running_loop()
                loop.call_later(0.01, lock.beacon, client)

            fake.connect = connect_then_beacon  # type: ignore[method-assign]
            rig.clients.append(client)
            rig.locks.append(lock)
            return client

        monkeypatch.setattr(ys, "YaleSecureClient", factory)
        monkeypatch.setattr(ys, "ADDRESS", LOCK_ADDRESS)
        monkeypatch.setattr(ys, "controller_address", lambda: LOCAL_BD)
        sc = sim.sc
        monkeypatch.setattr(
            sc.YaleSecureClient,
            "find_device",
            lambda self, timeout=10.0, registration=False: asyncio.sleep(0, result=object()),
        )
        self.monkeypatch = monkeypatch
        self.state = ys.ServerState(
            lock_address=LOCK_ADDRESS,
            product_key="",
            admin_token=TOKEN,
            skr=SKR,
            dialect="secure",
            dry_run=dry_run,
        )

    def sync(self) -> None:
        """Copy every fake lock's bolt back into the shared state."""
        for lock in self.locks:
            if not lock.jam:
                self.locked = lock.locked


@pytest.fixture
def rig(monkeypatch) -> Rig:
    r = Rig(monkeypatch)
    # Fast motor: settle/poll at zero, the fake bolt moves at once.
    original = sim.sc.YaleSecureClient.set_lock_state

    async def fast(self, locked, *, settle=2.5, timeout=12.0, poll_interval=1.0):
        return await original(self, locked, settle=0, poll_interval=0, timeout=timeout)

    monkeypatch.setattr(sim.sc.YaleSecureClient, "set_lock_state", fast)
    return r


@pytest.mark.asyncio
async def test_status_unlock_status_lock_round_trip(rig: Rig):
    state = rig.state
    locked, msg, status = await state.lock_state()
    assert (locked, msg, status) == (True, "ok", 200)
    rig.sync()

    result, msg, status = await state.set_state(False)
    rig.sync()
    assert (result, msg, status) == (False, "ok", 200), (result, msg, status)
    assert rig.locked is False

    locked, msg, status = await state.lock_state()
    rig.sync()
    assert (locked, msg, status) == (False, "ok", 200)

    state.last_unlock = 0.0  # clear the limiter between the two commands
    result, msg, status = await state.set_state(True)
    rig.sync()
    assert (result, msg, status) == (True, "ok", 200), (result, msg, status)
    assert rig.locked is True

    kinds = [ev["kind"] for ev in state.events]
    assert kinds == ["status", "unlock", "status", "lock"]


@pytest.mark.asyncio
async def test_a_jammed_bolt_is_a_502(rig: Rig):
    rig.jam = True
    result, msg, status = await rig.state.set_state(False)
    assert result is None
    assert status == 502
    assert "did not move" in msg
    assert rig.state.events[-1]["kind"] == "unlock_failed"


@pytest.mark.asyncio
async def test_rejected_authentication_is_a_502(rig: Rig, monkeypatch):
    """Wrong SKr → never claim success, and never spend more than one attempt.

    A real lock answers our mis-encrypted public key with NACK 04 (→ ``HandshakeRejected``).
    The in-process fake cannot decrypt it either and simply goes quiet, so the
    client times out; either way the API must answer 502 and log a failure.
    """
    monkeypatch.setattr(sim.sc, "HANDSHAKE_TIMEOUT", 0.3)
    rig.state.skr = bytes(32)  # different from the key the lock holds

    result, msg, status = await rig.state.set_state(False)
    assert result is None
    assert status == 502
    assert msg.startswith("lock error:")
    assert rig.state.events[-1]["kind"] == "unlock_failed"


@pytest.mark.asyncio
async def test_a_failed_attempt_also_starts_the_rate_window(rig: Rig):
    """A rejected handshake counts toward the limiter, like a successful one.

    Before this ``last_unlock`` was stamped only on success, so a lock that
    rejected the key could be re-tried with no limit — and every rejected
    handshake feeds the lock's 3-minute lockout.
    """
    rig.state.skr = bytes(32)  # wrong key: every attempt fails
    sessions_before = len(rig.clients)
    result, msg, status = await rig.state.set_state(False)
    assert status == 502
    # The window is the module default (20 s) and we are well inside it.
    result, msg, status = await rig.state.set_state(False)
    assert status == 429, (result, msg, status)
    assert "rate limited" in msg
    # Exactly one BLE session was opened: the second attempt never reached the lock.
    assert len(rig.clients) == sessions_before + 1


@pytest.mark.asyncio
async def test_rate_limit_applies_to_lock_and_unlock(rig: Rig, monkeypatch):
    monkeypatch.setattr(ys, "RATE_LIMIT_S", 1000.0)
    rig.state.last_unlock = time.time()
    for locked in (False, True):
        result, msg, status = await rig.state.set_state(locked)
        assert status == 429
        assert "rate limited" in msg
    # status is read-only and unaffected
    locked_, msg, status = await rig.state.lock_state()
    assert status == 200


@pytest.mark.asyncio
async def test_dry_run_never_touches_the_lock(monkeypatch):
    r = Rig(monkeypatch, dry_run=True)
    assert await r.state.lock_state() == (None, "dry-run", 200)
    assert await r.state.set_state(False) == (False, "dry-run", 200)
    r.state.last_unlock = 0.0
    assert await r.state.set_state(True) == (True, "dry-run", 200)
    assert r.clients == []  # no BLE client was ever built
    assert r.locks == []


@pytest.mark.asyncio
async def test_legacy_dialect_only_unlocks(rig: Rig, monkeypatch):
    state = rig.state
    state.dialect = "legacy"
    state.skr = None
    called: list[str] = []

    async def fake_legacy(who):
        called.append(who)
        return True, "unlocked", 200

    monkeypatch.setattr(state, "_unlock_legacy", fake_legacy)
    result, msg, status = await state.set_state(True)
    assert status == 501
    assert "not supported" in msg
    result, msg, status = await state.set_state(False)
    assert (result, msg, status) == (False, "ok", 200)
    assert called == ["bridge"]


def test_health_payload_is_constant():
    assert ys.API_SERVER_NAME == "yalelink-bridge"
    assert ys.API_VERSION == 1
    assert ys.KEY_MODE in ("server", "client")
