# yaleLink — local Bluetooth control for Yale iRevo locks (YMI70)

A replacement for the retired **Yale Link** app (shuts down 31 Dec 2026) so you
can keep operating your lock from your own devices. It talks to the lock
directly over Bluetooth Low Energy — no vendor cloud, no account.

> Only operate locks you own. The key-recovery tooling exists so an owner can
> keep using their own lock after the vendor app disappears.

> **Unofficial project.** This is an independent, community-maintained tool. It
> is not affiliated with, endorsed by, or supported by Yale, iRevo or ASSA
> ABLOY. *Yale* and *iRevo* are trademarks of their respective owners. The
> protocol details were recovered by reverse engineering the vendor app solely
> to interoperate with locks their owners already have; no vendor code is
> included in this repository.

**只想盡快開始？** 睇 [QUICKSTART.md](QUICKSTART.md)（繁體中文逐步指令指南，YMI70 內置藍牙）。

**網頁 app（唔使 build）**：<https://ianfunghk.github.io/luck-yalelink-ymi70/> — 由 GitHub Actions 自動 build 同發佈兩個網頁 app（`web-direct/` 桌面直接經藍牙、`web-bridge/` 手機經你自己嘅 bridge）。

## Status at a glance

| Capability | State |
|---|---|
| Scan for the lock, connect, dump GATT + Device Information | **working** (verified on a YMI70) |
| Documented iRevo "BLEPACK2" protocol (legacy plug-in module): auth, unlock, lock, status | **implemented + unit-tested** (incl. published known-answer) |
| Key recovery from a captured challenge/response (`0x72`) | **implemented + tested** |
| Android HCI snoop-log parser (`btsnoop` / Qualcomm `.cfa`) | **implemented**, verified on a real 1.3 MB capture |
| **YMI70 built-in "BLE_Main" secure dialect** | **recovered from the vendor app (Yale Link 2.8.0) and implemented** — Curve25519 ECDH + PBKDF2 + AES-128-ECB envelope; every captured frame passes the checksum; full handshake simulated against a fake lock |
| Remote-unlock web server (token auth, one-time guest links, rate limit, audit log) | **implemented, 17/17 integration tests pass**, both dialects |
| Web app in `web-direct/` (`yalelink-web-direct`, installable PWA, Web Bluetooth from desktop Chrome/Edge; **Android 12+ not supported**): register · unlock · lock · status · encrypted backup | **implemented**, same secure dialect, pinned by the same known-answer vectors as the Python client |
| Web app in `web-bridge/` (`yalelink-web-bridge`, installable PWA for **any phone browser**, incl. iOS Safari and Android 12+): unlock · lock · status through `yale_server.py` over HTTPS/Tailscale — JSON API + CORS + `.env` on the server | **implemented**, server-key mode only (the `SKr` stays on the bridge) |

### Two dialects — which one is your lock?

```
legacy  — iRevo "Bluetooth Pack" plug-in module.  FFE1/FFE2/FFE3, plaintext
          0x72 challenge, static 6-byte productInfo key.  (--dialect legacy, default)
secure  — YMI70 with the BUILT-IN Bluetooth module ("BLE_Main", name iRe_PK).
          Service 687affe0-ec41-482e-87d9-d05230C28F42, one characteristic,
          20-byte frames: Curve25519 ECDH → PBKDF2 → AES-128-ECB around the
          legacy protocol.  (--dialect secure)   See BLE_MAIN_PROTOCOL.md.
```

`scan` tells you which one a given lock speaks. YMI70 locks are **secure**.

## Layout

```
yalelink/protocol.py      Legacy iRevo frame build/parse, XOR checksum, 0x72 auth math, key recovery
yalelink/secure.py        BLE_Main secure envelope: FrameModelSecure, AES-128-ECB, Curve25519, PBKDF2
yalelink/client.py        Legacy BLE session state machine (bleak: CoreBluetooth, WinRT or BlueZ)
yalelink/secure_client.py BLE_Main session: normal-mode handshake (EKr/EKc) + registration mode
yale_unlock.py            CLI: scan · info · register · register-secure · status · unlock · lock
yale_server.py            Remote-unlock HTTP server (stdlib only, both dialects): HTML routes +
                          JSON API for web-bridge/ (Bearer token, CORS allow-list, .env config)
yalelink/dotenv.py        Stdlib .env reader used by yale_server.py (no new dependency)
.env.example              Every YALELINK_* setting with a comment; copy to .env
web-direct/               Installable web app "yalelink-web-direct" (PWA): same secure dialect over
                          Web Bluetooth from a desktop browser, no Python needed there — see
                          web-direct/README.md. (Android 12+ cannot see the lock.)
web-bridge/               Installable web app "yalelink-web-bridge" (PWA): unlock / lock / status
                          on any phone through yale_server.py — the browser only relays, the
                          key stays on the bridge. See web-bridge/README.md.
tools/parse_hci_log.py    Android btsnoop_hci.log / .cfa → ATT frames + auto key recovery
tools/extract_packets.py  snoop log → clean 20-byte BLE_Main packets, both directions
tools/check_repo_hygiene.py  CI guard: fails on a real MAC, SKr, DIAG dump or key
tests/                    pytest unit tests + fake-lock handshake simulation + server tests (incl. the server as a real process, `tests/test_server_process.py`)
com.yalelink.server.plist launchd service template
BLE_MAIN_PROTOCOL.md      Secure protocol write-up (from Yale Link 2.8.0)
PROTOCOL_NOTES.md         Legacy dialect, observed values, security notes
```

There is deliberately no vendor binary, decompiled source or capture log in
this repository. Analysis artefacts stay in a local scratch directory you
create yourself (see `CONTRIBUTING.md`); nothing here needs them to build, test
or run.

## Requirements

* Python 3.10 or newer.
* macOS, Windows 10/11 or Linux for the Bluetooth side. The client talks to the
  radio through [`bleak`](https://github.com/hbldh/bleak), which uses
  CoreBluetooth on macOS, WinRT on Windows (pip installs its `winrt-*`
  packages automatically) and BlueZ on Linux.
* No hardware is needed for the test suite — it runs headless on all three.

## Setup

```bash
cd luck-yalelink-ymi70   # wherever you cloned this repo
python3 -m venv .venv
./.venv/bin/pip install -r requirements-dev.txt   # runtime + test tooling
export PYTHONDONTWRITEBYTECODE=1        # macOS system Python caches outside the sandbox otherwise
./.venv/bin/python -m pytest tests/ -q  # all tests, no hardware
./.venv/bin/python tools/check_repo_hygiene.py  # no real identifiers or secrets
```

On Windows (PowerShell) the same steps are:

```powershell
cd luck-yalelink-ymi70                  # wherever you cloned this repo
python -m venv .venv                     # Python 3.10+ from python.org ("python" must not open the Microsoft Store)
.\.venv\Scripts\python -m pip install -r requirements-dev.txt   # runtime + test tooling
$env:PYTHONDONTWRITEBYTECODE = "1"      # this session only; `setx PYTHONDONTWRITEBYTECODE 1` makes it permanent
.\.venv\Scripts\python -m pytest tests/ -q              # all tests, no hardware
.\.venv\Scripts\python tools\check_repo_hygiene.py
```

Elsewhere in this README, read `./.venv/bin/python <script>` as
`.\.venv\Scripts\python <script>` and `export NAME=value` as `$env:NAME = "value"`.

Or install it as a package (adds a `yale-unlock` command):

```bash
pip install -e ".[dev]"
```

Bluetooth: on macOS, System Settings → Bluetooth **On**; the first BLE call
from a terminal may trigger a macOS Bluetooth permission prompt — allow it.
On Windows, Settings → Bluetooth & devices → Bluetooth **On**.

### Windows notes

* **Lock address.** `scan` prints `address=` exactly as bleak reports it on that
  platform: a CoreBluetooth UUID on macOS, a Bluetooth MAC address on Windows.
  Pass it verbatim to `--address` or `YALELINK_ADDRESS`.
* **Config directory.** Same layout as on macOS: `%USERPROFILE%\.config\yalelink\`
  holds `skr`, `key` and `phone_address`. Windows has no POSIX `0600`; the files
  are protected by your user-profile permissions, and the tool says so instead
  of reporting a mode it did not set.
* **Phone address.** The `system_profiler` lookup is macOS-only and is skipped
  on Windows; the tool generates and persists a random phone address, exactly
  as it does on macOS when `system_profiler` reports nothing.
* **Server at start-up.** There is no launchd on Windows; see "Remote unlock for
  guests" for running `yale_server.py` from a terminal or Task Scheduler.
* **Validation status.** The whole test suite, including the server run as a real
  process, passes on Windows, but the Bluetooth path against a real lock has
  only been verified on macOS. Go through `scan` → `register-secure` →
  `unlock --dry-run` first, and report `-v` output with every address redacted.

## Everyday use — YMI70 with built-in Bluetooth (secure dialect)

```bash
# 1. Find the lock and confirm it is the BLE_Main dialect
./.venv/bin/python yale_unlock.py scan
#    iRe_PK  address=<UUID> …  BLE_Main advt : bd=… mode=10 (NORMAL)

# 2. ONE TIME: register this machine as a phone.
#    Put the lock in REGISTRATION mode first (hold its registration / "R"
#    button until it beeps — the same "add phone" mode the Yale Link app used;
#    `scan` then shows mode=12). Then:
./.venv/bin/python yale_unlock.py register-secure --address <UUID>
#    → generates a Curve25519 key pair, runs the ECDH + 0x72/0x70/0x73
#      handshake, and saves the long-term key to ~/.config/yalelink/skr
#      (owner-only permissions; see "Windows notes" above).
#    The lock now has a credential slot for this machine, exactly as it did
#    for your Android phone. Existing phones keep working.
#    It also freezes the phone address it presented to
#    ~/.config/yalelink/phone_address (owner-only permissions). The lock keys
#    your slot on that address, so keep the two files together — losing it
#    means re-registering.

# 3. Unlock / lock / status (SKr from step 2)
./.venv/bin/python yale_unlock.py unlock --dialect secure --address <UUID>
./.venv/bin/python yale_unlock.py lock   --dialect secure --address <UUID>
./.venv/bin/python yale_unlock.py status --dialect secure --address <UUID>
./.venv/bin/python yale_unlock.py unlock --dialect secure --dry-run   # frames only, writes nothing
```

Set `YALELINK_ADDRESS=<UUID>` and `YALELINK_DIALECT=secure` in your shell to
skip the flags. The handshake is a fresh Curve25519 exchange every session;
`SKr` never leaves this machine and only its PBKDF2 derivative ever touches the
radio, encrypted.

## Everyday use — legacy plug-in module

```bash
./.venv/bin/python yale_unlock.py scan
./.venv/bin/python yale_unlock.py info --address <UUID>
./.venv/bin/python yale_unlock.py status --address <UUID>
./.venv/bin/python yale_unlock.py unlock --address <UUID>
./.venv/bin/python yale_unlock.py unlock --dry-run      # prints frames, writes nothing
```

## Getting the key

The lock authenticates the phone with a static 6-byte **productInfo** key that
is burned in at the factory and handed to the app at pairing time. Options:

1. **From an Android HCI snoop log** (most reliable, works for the owner):
   Developer options → *Bluetooth HCI snoop log* ON → toggle Bluetooth → open
   Yale Link → unlock → pull `/data/misc/bluetooth/logs/btsnoop_hci.log` (or
   from `adb bugreport`). Then:
   ```bash
   ./.venv/bin/python tools/parse_hci_log.py btsnoop_hci.log
   # … "0x72 authentication pairs found … -> product key = XXXXXXXXXXXX0000"
   ./.venv/bin/python yale_unlock.py recover-key --challenge <24hex> --response <24hex> --save
   ```
   The key is written to `~/.config/yalelink/key` (owner-only permissions). Never commit it.
2. **From the lock in registration mode** (owner, lock must be put into
   "add phone" mode on the keypad):
   ```bash
   ./.venv/bin/python yale_unlock.py register --address <UUID>
   ```

Both paths apply to the **legacy** dialect only. For the **secure** dialect
there is no static key to recover: the long-term `SKr` is the Curve25519
shared secret of *your* registration session, so `register-secure` is the only
(and correct) way to obtain it.

## How the BLE_Main protocol was recovered (summary)

1. Captured the official Android app unlocking the lock with an HCI snoop log
   (`adb bugreport` → `FS/data/misc/bluetooth/logs/hci_snoop*.cfa`).
   `tools/extract_packets.py` turned it into 50 clean 20-byte packets.
2. Analysed the protocol implementation in the **Yale Link 2.8.0** app. The
   envelope lives in `FrameModelSecure`, `SecurityModel` and
   `SecureProtocolUtils`; the inner frame format in `NProtocol` / `FrameModel`.
3. Ported it to `yalelink/secure.py` + `secure_client.py` and verified:
   * XOR checksum + 20-byte layout on **every captured frame** (the 29 that
     exercise the envelope are pinned as fixtures in `tests/test_secure.py`)
   * AES-128 known answer, RFC 7748 X25519 vector, vendor-compatible PBKDF2
   * full normal-mode handshake + unlock + lock, and the registration flow,
     against an in-process fake lock that re-implements the lock's state machine.

The full write-up, frame diagrams and the captured session are in
[BLE_MAIN_PROTOCOL.md](BLE_MAIN_PROTOCOL.md).

> **Verified on hardware (macOS).** `register-secure` and `unlock` have both been run
> successfully against a real YMI70 (firmware 48). Other lock models or firmware
> versions may behave differently; if one does, the `-v` log says whether the
> lock rejected our public key (`02`), could not decrypt a frame (`NACK 04`) or
> refused the authentication proof.

## Remote unlock for guests

Run the server on a machine (macOS, Windows or Linux) that stays within
Bluetooth range of the door, and expose it **only** through Tailscale or an
authenticated HTTPS tunnel — never plain port-forwarding.

Every setting can come from the environment **or from a `.env` file** next to
`yale_server.py` (copy [.env.example](.env.example); a value already in the
environment wins, so launchd / Task Scheduler definitions keep working):

```bash
cp .env.example .env        # then fill in YALELINK_TOKEN, YALELINK_ADDRESS, …
./.venv/bin/python yale_server.py    # http://127.0.0.1:8787
```

or the environment-only way:

```bash
export YALELINK_ADDRESS=<UUID>
export YALELINK_DIALECT=secure      # YMI70 built-in Bluetooth (omit for legacy module)
export YALELINK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
export YALELINK_DRY_RUN=1            # 1 = log only; set 0 to really unlock
./.venv/bin/python yale_server.py    # http://127.0.0.1:8787
```

* `GET /` — tiny web page: **Unlock** button + **Create guest link** (needs token;
  the page embeds it in a hidden form field, so the buttons work after reload)
* `POST /unlock` — with `Authorization: Bearer <token>` (works from iOS Shortcuts)
* `POST /guest` — `ttl=<minutes>&label=<who>` → single-use link `/g/<code>`
* `GET /status` — last 50 events (audit log)

**JSON API** (used by `web-bridge/`; token **only** as `Authorization: Bearer`,
never in a query string; see [web-bridge/README.md](web-bridge/README.md#api)):

| Method | Path | Needs token | Returns |
|---|---|---|---|
| `GET` | `/api/health` | no | `{"ok":true,"server":"yalelink-bridge","version":1,"key_mode":"server"}` |
| `GET` | `/api/status` | yes | `{"ok":true,"locked":true\|false}` |
| `POST` | `/api/unlock` | yes | `{"ok":true,"locked":false}` · `429` rate limited · `502` bolt did not move |
| `POST` | `/api/lock` | yes | `{"ok":true,"locked":true}` |

A browser on another origin may call these only if that origin is listed in
`YALELINK_API_CORS_ORIGINS` (comma-separated; empty = no CORS; `*` is refused).
`YALELINK_KEY_MODE=server` (default) keeps the `SKr` on this machine;
`client` (key on the phone) is not implemented and the server refuses to start.

> **About the `?token=` URL.** The admin token may be passed as a query string
> (`/?token=…`) so the web page can be opened in a browser. That URL stays in
> the browser history and in any screenshot or synced tab of the device that
> opened it. Open it only on devices you trust, prefer the
> `Authorization: Bearer` header for anything automated (Shortcuts, scripts),
> and regenerate `YALELINK_TOKEN` if the URL ever reached a device you do not
> control.

Defaults: rate limit 1 unlock / 20 s (`YALELINK_RATE_LIMIT`), guest TTL 15 min,
bind `127.0.0.1` (`YALELINK_BIND`). All BLE work is serialised — the lock
accepts one client at a time and reports "all-bad" otherwise. One HTTP request
waits at most `YALELINK_BLE_TIMEOUT` seconds (default 240) on the Bluetooth
path before answering 504, so a hung lock cannot pin a handler thread forever.

A guest link is spent only by a **successful** unlock. If the visitor's tap is
rate limited (429) or the lock was asleep, the link stays valid until its TTL
and they can simply tap again.

Run it as a service on macOS: copy [com.yalelink.server.plist](com.yalelink.server.plist)
to `~/Library/LaunchAgents/`, fill in the three placeholders, then
`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.yalelink.server.plist`.
There is no service script for Windows or Linux yet: there, set the same
variables in the session (`$env:YALELINK_TOKEN = "..."` in PowerShell), run
`yale_server.py` from a terminal, or register it with Task Scheduler / a user
systemd unit yourself.

Run the integration tests (dry-run, no lock needed):

```bash
./.venv/bin/python -m pytest tests/test_server_process.py -q   # process-level checks, any OS (also part of `pytest tests/`)
./tests/test_server.sh                              # the same checks as a bash + curl script (macOS/Linux)
```

## Web app — open the door from a desktop browser (`web-direct/`, `yalelink-web-direct`)

`web-direct/` is an installable web app (a PWA) that speaks to the lock **directly
over Bluetooth from the browser** using Web Bluetooth. It needs no Python on
that computer, no other machine left running, no vendor cloud and no account:
the browser itself is the client. It implements the same `secure` (BLE_Main)
dialect as `yale_unlock.py` and is pinned by the same known-answer vectors, so
the two can be cross-checked. It is a separate thing from the remote-unlock
server above — that one keeps a machine within Bluetooth range and relays HTTP
requests to the lock; this one puts the client on the computer you are using.

> **Android 12+ is not supported.** On Android 12 and newer, Chrome's Bluetooth
> scan filters the lock's advertisement out, so `iRe_PK…` never appears in the
> device chooser. This is an OS/browser limitation a web page cannot bypass
> (see [web-direct/README.md](web-direct/README.md#platform-support)). Use the
> remote-unlock server with a Mac/PC within range instead — from a phone,
> through the *bridge* web app in the next section.

Full details (privacy, non-goals, development) are in [web-direct/README.md](web-direct/README.md).

**Requirements**

* Chrome or Edge on a **desktop** (macOS, Windows, Linux). Web Bluetooth does
  not exist in Safari (so not on iOS) or Firefox. **Android 12+ does not work**
  — see the note above; Android 11 or older is untested.
* The app must be served over **HTTPS or `localhost`** — Web Bluetooth only
  runs in a secure context, so opening `index.html` as a `file://` URL will
  not work.
* A lock with the **built-in** Bluetooth module (advertised as `iRe_PK…`).
  The older plug-in Bluetooth pack is not supported by the web app.
* The build step needs Node.js and npm on a computer; the phone only needs the
  browser.

**Try it — already hosted**

The app is built and published by GitHub Actions on every push to `main`:
**<https://ianfunghk.github.io/luck-yalelink-ymi70/web-direct/>**. Open that URL
in desktop Chrome or Edge and continue at *Install it on the computer* below —
no Node.js, no build.

**Build and serve it yourself**

`web-direct/dist/` is a build artefact and is deliberately not in the repository, so
build it yourself first:

```bash
cd web-direct
npm install
npm run build                          # type-check + PWA build → web-direct/dist/
npx vite preview --host 127.0.0.1      # quick try on this computer: http://127.0.0.1:4173
```

To use it from another computer, publish the whole `web-direct/dist/` folder to any
static **HTTPS** host (GitHub Pages, a folder served by `tailscale serve`, any
web space you control). The build uses relative paths, so it works from any
sub-path without a rebuild. Do not serve it over plain HTTP: the browser will
report that Web Bluetooth is unavailable.

**Install it on the computer**

1. Open the HTTPS URL (or `http://127.0.0.1:4173`) in Chrome or Edge.
2. Choose **Install app** on the page (the button appears when the browser
   offers installation) or **Install app** from the browser menu.
3. Start the app from the desktop / launcher. The service worker has cached
   the whole app, so it runs offline — nothing is downloaded at run time.

**Set up this computer — two ways**

**A. Register from the app** (the lock must be in registration mode): put the
lock in registration mode the same way as for `register-secure` — hold its
registration button until it beeps — then open the app → **Register** → follow
the steps → pick the lock (`iRe_PK…`) in the browser's own device chooser. The
lock issues a fresh key, which is saved in the browser's IndexedDB. Existing
phones keep working.

**B. Import the key from the Python CLI** (if you already ran
`register-secure` on a Mac): copy the 64-hex `SKr` from
`~/.config/yalelink/skr` and the 12-hex phone address from
`~/.config/yalelink/phone_address`, then open the app → **Import** → paste
both → **Save key**. The address must be the one the lock was registered
with — the lock uses it to find your credential slot.

**Everyday use**

Open the app → **Connect** (the first time, the browser asks for the lock) →
**Unlock** / **Lock** / **Refresh status**. The **Phones** screen asks the lock
which phones it remembers and marks your own slot — the same reliable check
as `yale_unlock.py phones`. If the link drops (the lock went out of range or
another device connected), click **Connect** again.

**Back up the key.** The key lives only in the browser's IndexedDB, so
clearing the browser's data means re-registering the lock. **Settings** →
**Create encrypted backup** exports the key and phone address, encrypted with
a passphrase you choose; **Restore** reads it back on another browser.

> The same rules apply as for the Python client: never publish your `SKr`,
> phone address or a `-v` / HCI capture log, and only operate locks you own.

## Web app — open the door from a phone through your bridge (`web-bridge/`, `yalelink-web-bridge`)

`web-bridge/` is an installable web app (PWA) for **any phone browser** — iOS
Safari, Android Chrome (including Android 12+), desktop — that does **not**
talk Bluetooth itself. It sends Unlock / Lock / Status to `yale_server.py` on a
Mac/PC within range (the "bridge") over HTTPS or a Tailscale name, and that
machine does the radio work. It is the answer to the Android 12+ limitation of
`web-direct/` and to "there is no Web Bluetooth on iOS": the phone only needs a
browser and a network path to the bridge.

* You type the bridge's endpoint and the admin token once; both are kept in the
  browser's `localStorage`. **The token opens the door** — treat it like a key.
* 繁體中文 / English, switchable in Settings. Installed as a PWA it starts with
  no network at all; only the API calls need one.
* The long-term `SKr` never leaves the bridge (`YALELINK_KEY_MODE=server`, the
  only mode today). The app has no registration and no key handling.

**Requirements**

* A bridge running `yale_server.py` from this repository with the JSON API
  (`/api/health`, `/api/status`, `/api/unlock`, `/api/lock`) — see
  *Remote unlock for guests* above — reachable over HTTPS or Tailscale.
* This app's origin listed in `YALELINK_API_CORS_ORIGINS` on the server (the
  browser will otherwise refuse the call; the app shows the exact line to add).
* The build step needs Node.js and npm; the phone only needs the browser.

**Try it — already hosted**

`yalelink-web-bridge` is built and published by GitHub Actions on every push to
`main`: **<https://ianfunghk.github.io/luck-yalelink-ymi70/web-bridge/>**. To
use the hosted copy, put its origin in the server's `.env`:

```
YALELINK_API_CORS_ORIGINS=https://ianfunghk.github.io
```

restart the server, open the app → **Settings** → endpoint + token → **Test
connection** → **Save** → **Install**.

**Build and serve it yourself**

```bash
cd web-bridge
npm install
npm run build                          # type-check + PWA build → web-bridge/dist/
npx vite preview --host 127.0.0.1 --port 4173   # quick try on this computer
```

Host `web-bridge/dist/` on any static HTTPS origin (GitHub Pages, a folder
behind `tailscale serve`), put that origin into `YALELINK_API_CORS_ORIGINS`,
restart the server, open the app → **Settings** → endpoint + token → **Test
connection** → **Save** → **Install**.

Full details (API table, privacy, security notes, development) are in
[web-bridge/README.md](web-bridge/README.md).

## Tests

```bash
./.venv/bin/python -m pytest tests/ -q                 # protocol, secure envelope, fake-lock handshake simulation, HTTP server + JSON API, server as a real process
./.venv/bin/python tests/make_sample_btsnoop.py        # HCI parser end-to-end
./tests/test_server.sh                                  # server integration as a bash + curl script; the pytest run above covers Windows
python tools/check_repo_hygiene.py                      # no real MAC / SKr / DIAG dump / key
cd web-direct && npm run test                           # web app: known-answer vectors + fake-lock handshake, no hardware
cd web-bridge && npm run test                           # bridge web app: API client (stubbed fetch), settings, i18n
```

## Credits

* Protocol reference: [LoyieKing/ha-yale-irevo](https://github.com/LoyieKing/ha-yale-irevo) (`PROTOCOL.md`, MIT) — reverse-engineered from `com.irevo.blepack` and `com.yale.blen`.
* Auth weakness / known-answer pair: CVE-2019-17627 write-up by PwnMonkeyLab.
* BLE: [bleak](https://github.com/hbldh/bleak) — CoreBluetooth on macOS, WinRT on Windows, BlueZ on Linux.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Two rules matter more than usual here:
never commit anything that identifies a real lock, phone or machine (no MACs,
no `SKr`, no captures, no `-v` logs), and never operate a lock you do not own.
`python tools/check_repo_hygiene.py` enforces the first in CI.

## Security

See [SECURITY.md](SECURITY.md) for how to report a problem and for the two
rules that keep your lock safe: never publish your `SKr` / `phone_address`, and
never publish `-v` or `--log-file` output.

## License

[MIT](LICENSE).

