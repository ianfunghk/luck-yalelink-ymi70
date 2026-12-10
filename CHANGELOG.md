# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **GitHub Pages deployment** (`.github/workflows/pages.yml`) — on every push to
  `main`, GitHub Actions builds both web apps and publishes them, so neither
  has to be built by hand any more: the landing page at
  `https://ianfunghk.github.io/luck-yalelink-ymi70/`,
  `yalelink-web-direct` at `…/web-direct/` and `yalelink-web-bridge` at
  `…/web-bridge/`. `dist/` stays out of the repository; the workflow runs the
  Vitest suites before publishing and stages the two build outputs under their
  folder names. To use the hosted bridge app, the server's
  `YALELINK_API_CORS_ORIGINS` must include `https://ianfunghk.github.io`.
- **`yalelink-web-bridge` (`web-bridge/`)** — an installable web app (PWA) for
  **any phone browser** (iOS Safari, Android Chrome incl. 12+, desktop) that
  unlocks, locks and reads the status of a lock **through `yale_server.py`**
  over HTTPS or a Tailscale name. The browser never talks Bluetooth: it sends
  the admin token as `Authorization: Bearer` to the server's new JSON API and
  the Mac/PC within range does the radio work. Endpoint + token are kept in
  `localStorage`; 繁體中文 / English; service worker pre-caches the app shell;
  "Test connection" calls `/api/health` so a wrong URL, a wrong token and a
  CORS block are told apart. No runtime dependencies (Vite + TypeScript +
  `vite-plugin-pwa` + Vitest only). See `web-bridge/README.md`.
- **JSON API in `yale_server.py`** for the bridge app: `GET /api/health`
  (no token — `{"ok":true,"server":"yalelink-bridge","version":1,"key_mode":…}`),
  `GET /api/status`, `POST /api/unlock`, `POST /api/lock` (Bearer token
  **header only**, never a query string; `401` / `429` with `retry in Ns` /
  `502` bolt did not move / `504` unreachable / `501` lock on legacy module).
  Dry-run answers `{"ok":true,"dry_run":true}` without touching the radio.
  The BLE work behind it is shared with the HTML routes through
  `ServerState._secure_session()` and serialised on the same `ble_lock`.
- **CORS for the JSON API** — `YALELINK_API_CORS_ORIGINS` is a comma-separated
  allow-list of origins; `OPTIONS` preflight and `Access-Control-Allow-Origin`
  are only answered for a listed origin (always with `Vary: Origin`), any
  other origin gets `403` / no header, and `*` is refused at start-up.
- **`.env` support for `yale_server.py`** — a stdlib-only reader
  (`yalelink/dotenv.py`: `#` comments, single/double quotes, `export `
  prefix, no interpolation) loaded at import time from `$YALELINK_ENV_FILE`
  or `<repo>/.env`. A value already in the environment always wins, so
  launchd / Task Scheduler definitions and the test fixtures are unaffected.
  `.env.example` documents every `YALELINK_*` setting.
- **`YALELINK_KEY_MODE`** — `server` (default: the `SKr` stays on this
  machine, `web-bridge/` only sends commands) or `client` (key on the phone;
  **not implemented**, the server refuses to start with exit 2 and a hint).
- Tests: `tests/test_dotenv.py`, `tests/test_server_cors.py` (second server
  instance with an allow-list), `tests/test_server_api.py` (the BLE logic
  behind the API against the in-process fake lock, not dry-run), JSON-API
  cases in `tests/test_server.py`, and secure-dialect / `client`-mode /
  wildcard-CORS / `.env`-only start-up cases in `tests/test_server_process.py`.
- **Windows support.** `tests/test_server_process.py` repeats the checks of
  `tests/test_server.sh` (bash + curl) as a pytest module that starts
  `yale_server.py` as a real process on any OS, plus start-up refusal
  checks. CI now runs the test suite, the hygiene check, the HCI parser and
  the server test on `windows-latest` as well. Windows setup and notes are in
  `README.md`, PowerShell equivalents of the development commands in
  `CONTRIBUTING.md`, `.gitattributes` keeps checkouts LF (so `*.sh` stays
  runnable under Git Bash/WSL), and `pyproject.toml` declares the
  `Operating System :: Microsoft :: Windows` classifier.
- `tools/check_repo_hygiene.py` — CI guard that fails if a real lock/phone MAC,
  a machine-specific path, an `SKr`-shaped blob, a `DIAG` dump or a private key
  reaches a tracked file.
- `tests/test_server.py` — HTTP tests for the remote-unlock server, including
  the browser form flow, HTML escaping and security headers.
- `pyproject.toml` with packaging metadata, pytest/ruff configuration and a
  `yale-unlock` console script; `requirements-dev.txt` for tooling.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.editorconfig`, issue and PR
  templates.

### Changed

- The web app is renamed **`yalelink-web-direct`** (was `yalelink-web`, in `web/`)
  and now lives in `web-direct/`, to distinguish it from the Mac/PC
  *bridge* variant, which now exists as **`yalelink-web-bridge` in
  `web-bridge/`** (see Added).
  The IndexedDB database name and the service-worker cache name are
  deliberately unchanged, so saved keys and installed apps keep working.
- **Android 12+ is now documented as unsupported** for the web app. From
  Android 12 on, Chrome declares `BLUETOOTH_SCAN` with `neverForLocation`,
  which makes Android filter the lock's advertisement out of the device
  chooser — the lock never appears. This is an OS/browser limitation a web
  page cannot bypass (crbug 1296054 / 1324831). The web app targets desktop
  Chrome/Edge; use the remote-unlock server for Android 12+ phones.
- The code no longer assumes macOS. `yalelink/localaddr.py` runs the
  `system_profiler` lookup only on macOS (on Windows and Linux it used to
  spawn a binary that does not exist) and applies `chmod 0600` only on POSIX
  systems, instead of reporting "mode 0600" on Windows where no such mode
  was set. CLI messages say "this machine" instead of "this Mac", and
  `tools/check_repo_hygiene.py` also detects Windows home paths
  (`C:\Users\<name>`).
- Minimum supported Python is now 3.10 (3.9 reached end-of-life in October
  2025). CI tests 3.10 and 3.13.
- The web UI carries the admin token in a hidden form field, so the **Unlock
  door** and **Create guest link** buttons work from the browser instead of
  returning 401. This was a real bug: the page rendered, but every form post
  was unauthenticated.
- `requirements.txt` now lists runtime dependencies only; the previously
  declared but unused `capstone` dependency is gone.
- CI runs with least-privilege permissions and gains `hygiene` and `lint` jobs.
- `normalize_hex` rejects stray non-hex characters instead of silently
  deleting them; separators (`:`, `-`, `_`, whitespace) are still stripped.
  A typo in `--challenge` now fails loudly.
- `YaleSecureClient.forget_phone_address` is renamed to
  `phone_address_is_known`: it only ever *reported* whether the lock holds the
  slot, it never deleted anything.

### Fixed

- **A guest link could open the door more than once.** The link's code was
  checked when the request arrived and spent only after the unlock finished,
  so two quick taps on the same link could both pass the check and each run a
  full unlock. The code is now checked *and* spent under the Bluetooth lock
  (`ServerState.unlock_guest`), so the second tap is answered with `410`
  without touching the lock. A failed attempt still keeps the link.
- **The server could connect to the wrong lock.** With an address configured,
  `scan`/`unlock`/`register-secure` matched *any* nearby lock that was
  advertising in the right mode, so a neighbour's lock in range could be
  connected to instead of the configured one (and a rejected handshake counts
  toward that lock's 3-minute lockout). The configured address now has to match;
  when another lock was seen instead, the error names its address and reminds
  that `YALELINK_ADDRESS` must be exactly what `scan` prints on this machine.
- **Failed unlock attempts now count toward the rate limit.** `last_unlock`
  was stamped only on success, so a lock that rejected the key (or timed out)
  could be retried with no limit, feeding the lock's lockout on every try. Every
  attempt that reaches the radio now opens the rate window; status reads stay
  unlimited.
- **`.env` permissions.** On POSIX, a group/other-readable `.env` (the usual
  result of `cp .env.example .env`) is tightened to `0600` when it is loaded,
  with a one-line notice, like the key files already were.
- **A non-ASCII bearer token answered 500** (an unhandled `TypeError` from
  `hmac.compare_digest`); it is now a normal `401`.
- **The server refuses to start with the placeholder token** `change-me`
  (exit 2 with a hint), which is public in `.env.example` and the README.
- **A BLE request that exceeded its timeout kept running.** The abandoned
  coroutine stayed on the event loop holding a BLE client and its radio link
  until it finished on its own; it is now cancelled, and both clients' `disconnect()`
  is cancellation-safe so the link is still closed.
- **`YALELINK_GUEST_TTL` was read but never used**: a guest link always
  defaulted to 15 minutes. The setting (seconds) is now the default when the
  form sends no `ttl`, and is documented in `.env.example`.
- **Bridge app (`web-bridge`)**: a jammed bolt (`502` "the bolt did not move")
  was reported as "the lock did not respond — is the bridge in range?", which
  is wrong for a jam. It now has its own message (`err.jam`, English and 繁體中文).
  The service worker now serves the pre-cached app shell only and no longer
  stores other same-origin pages (guest links, API answers) in its cache.
- **Web Bluetooth app (`web-direct`)**: event listeners on the Bluetooth
  device and characteristic were never removed on `disconnect()` (a fresh
  anonymous function was passed to `removeEventListener`), so they piled up on
  every reconnect and each notification was handled once per past connection.
  The backup passphrase minimum is now 8 characters (was 4). Backups made
  under the old minimum can still be imported.
- **Tests no longer depend on a developer's real `.env`.** `yale_server` loads
  `<repo>/.env` when it is imported, so whichever test module was imported
  first leaked the real token, address and dialect into the rest of the run,
  including into the child processes the server tests start. The test run now
  points the settings reader at a file that does not exist.
- On Windows, a rejected oversized request body (413) could reach the client
  as an aborted connection (`WinError 10053`) instead of the 413: the server
  closed while the unread body was still in flight. It now half-closes and
  discards what is still arriving for up to 1 s before closing (nothing read
  is kept), so the status line arrives on every platform.
- Reflected XSS in the guest-unlock and guest-link pages: every interpolated
  value is HTML-escaped and the `Host` header is validated before it is echoed
  into a link.
- Security headers added (`Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY`, `Content-Security-Policy`), so the admin token in
  the query string cannot leak through a `Referer`.
- Request bodies are capped at 64 KiB (413 instead of unbounded reads).
- Removed the dead `YALELINK_ALLOW_REMOTE` knob, which implied a network guard
  that did not exist.
- **CI never ran on the `debug` branch** (the active development branch): the
  workflow only triggered on `main`/`master`. It now also runs on push to
  `debug`.
- `zip(..., strict=True)` in the secure client's PT_05 diagnostic raised
  `TypeError` on Python 3.9/3.10 venvs (the keyword is 3.10+ and was
  unreachable on the dev machine's 3.9). The decrypt loop no longer needs it.
- The server's BLE wait is bounded (`YALELINK_BLE_TIMEOUT`, default 240 s →
  504) so a hung lock cannot pin an HTTP handler thread forever. The timeout
  catches `concurrent.futures.TimeoutError`, which is a different class from
  the builtin `TimeoutError` before Python 3.11.
- **Guest links survive a failed attempt.** The code used to be consumed
  *before* the unlock ran, so a rate-limited (429) or asleep lock burned the
  single-use link and the visitor had to request a new one. It is now spent
  only by a successful unlock.
- Fragment reassembly: a fragment count that changes mid-message, a fragment
  number outside `1..total`, or a zero total now raises and answers NACK 06
  instead of silently splicing two transmissions; a duplicate fragment keeps
  the first copy rather than overwriting.
- Two concurrent requests on one BLE session used to clobber each other's
  reply future (single slot); the second now fails fast with "another request
  is already in flight" instead of both hanging.
- `recover_product_info` now *verifies* the pair: `PERM` reuses key indices,
  so a genuine pair is self-checking and an inconsistent one is rejected
  instead of returning a key that does not reproduce the response.
- Advert-vs-beacon mode values were indistinguishable magic numbers
  (`0x10` in the advertised UUID vs `MODE_NORMAL = 0x11` in the beacon). They
  are now named `ADVT_MODE_*` with a comment, so the discrepancy cannot be
  "fixed" into a bug.

### Removed

- Dead code: `_refake()` in the secure client, a no-op service-filter block in
  `client.find_characteristics`, a duplicated `self.key_index` assignment.

### Added

- `YALELINK_BLE_TIMEOUT` (server): upper bound on one Bluetooth request.
- Tests for every item above: 136 → 151.

## [0.1.0] - 2026-12-03

Initial public release. A local replacement for the retired Yale Link app
(shutting down 31 December 2026).

### Added

- **Legacy dialect** (iRevo "Bluetooth Pack" plug-in module): frame
  build/parse, XOR checksum, `0x72` challenge/response auth, product-key
  recovery from a captured pair, and a full unlock/lock/status session over
  `bleak`.
- **Secure dialect** (YMI70 built-in "BLE_Main" module): Curve25519 ECDH +
  PBKDF2 + AES-128-ECB envelope (recovered from the vendor app), normal-mode
  handshake, registration mode, and lock-state handling including the `12`
  state the firmware reports for the whole motor cycle.
- `yale_unlock.py` CLI: `scan`, `info`, `register`, `register-secure`,
  `phones`, `phone-address`, `status`, `unlock`, `lock`, `recover-key`.
- `yale_server.py`: token-authenticated remote unlock with single-use guest
  links, rate limiting, an audit log, and a dry-run mode.
- `tools/parse_hci_log.py` and friends: Android HCI snoop-log parser
  (`btsnoop` / Qualcomm `.cfa`) with automatic legacy key recovery.
- `com.yalelink.server.plist` launchd template.
- `BLE_MAIN_PROTOCOL.md` and `PROTOCOL_NOTES.md` write-ups of both dialects.

[Unreleased]: https://github.com/ianfunghk/luck-yalelink-ymi70/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ianfunghk/luck-yalelink-ymi70/releases/tag/v0.1.0
