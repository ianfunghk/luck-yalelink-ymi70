# Security policy

This project talks directly to a physical lock over Bluetooth and stores the
long-term key that the lock uses to recognise your machine. Treat it like a key
to your home.

## Reporting a problem

Open a private security advisory on the repository (GitHub: *Security* →
*Report a vulnerability*). Do not open a public issue for anything that could
unlock, brick or impersonate a lock.

Please include the version/commit, the affected command, and a description of
the impact. Do **not** include:

* `~/.config/yalelink/skr` (the long-term key)
* `~/.config/yalelink/key` (legacy product key)
* `~/.config/yalelink/phone_address`
* `-v` or `--log-file` output without checking it first — a normal `-v` log
  contains session frames, and a log produced with `--diag-secrets` /
  `YALELINK_DIAG_SECRETS=1` contains the session keys themselves

If you already published one of those, delete the post **and re-register**:
remove `~/.config/yalelink/skr` and run `yale_unlock.py register-secure` with
the lock in registration mode. That provisions a fresh key; the leaked one is
then useless on its own.

## Scope

In scope:

* Authentication or authorisation bypass in `yale_server.py` (token, guest
  links, rate limiting, audit log).
* Bugs that let an unauthenticated network client reach the unlock path.
* Cryptographic mistakes in `yalelink/secure.py`, `yalelink/secure_client.py`
  or `yalelink/protocol.py`.
* Anything that writes keys or addresses to disk or to logs without need.

Out of scope:

* The vendor protocol itself (a fixed-product-key scheme in the legacy dialect
  — see `PROTOCOL_NOTES.md`) and known weaknesses documented there.
* Physical access to a lock, or operating a lock you do not own.
* Exposure of your own machine because you port-forwarded 8787 instead of using
  Tailscale or an authenticated tunnel (see the warning in `QUICKSTART.md`).

## Before you open a pull request

Run the hygiene guard — it fails the build in CI, so run it locally first:

```bash
python tools/check_repo_hygiene.py
```

It fails on a real lock/phone MAC, a machine-specific home path, an `SKr`-shaped
32-byte blob in Markdown, a `DIAG` session-key line, or a private key/token. If
it flags something you believe is fake, add it to the synthetic allowlist in
that script rather than removing the check.

Never attach any of these to an issue or PR:

* `.ref/` — APK/IPA dumps, HCI captures, decompiled sources.
* A `-v` or `--log-file` session log (contains every frame of a real session).
* A `*.cfa` / `btsnoop_hci.log` capture. It carries the phone and lock BD
  addresses, which identify one specific door even without any key material.
* `~/.config/yalelink/skr`, `~/.config/yalelink/key`,
  `~/.config/yalelink/phone_address`.

If a real capture is needed to explain a bug, redact every six-byte address to
one of the fixtures (`AA:BB:CC:DD:EE:FF`, `C0FFEE123456`) and say so.

## Deployment rules the code assumes

* `yale_server.py` binds `127.0.0.1` by default and requires
  `YALELINK_TOKEN`. Never expose it straight to the internet.
* Guest links are single-use and expire; they are not a substitute for a
  network-level control.
* `YALELINK_DRY_RUN=1` logs instead of driving the motor — use it while you are
  still validating a setup.

## Firmware behaviour the client cannot fix

* **Rejected-authentication lockout is a denial-of-service within Bluetooth
  range.** After a handful of rejected handshakes a YMI70 refuses *every*
  connection from that phone address for three minutes (advert mode `1A`).
  Anyone nearby can trigger this by presenting a wrong key — they still cannot
  open the door, but they can keep *you* from doing so while they stay in
  range. This is lock firmware; `yale_unlock.py` only reports it clearly
  (`Lock is in 3-MINUTE LOCKOUT`) and refuses to retry into it.
* **The legacy dialect's fixed product key has no replay protection** (see
  `PROTOCOL_NOTES.md`). A single captured challenge/response pair yields the
  key. Treat it as a physical key and keep the HCI capture out of the repo.
