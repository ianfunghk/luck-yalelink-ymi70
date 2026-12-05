# Contributing to yaleLink

Thanks for helping keep these locks usable after the vendor app shuts down.
This project talks to real hardware, so a few rules matter more than usual.

## Ground rules

1. **Only operate locks you own.** Key-recovery and registration tooling exists
   so an owner can keep using their own lock, not to open someone else's.
2. **Never commit anything that identifies a real lock, phone or machine.**
   No real MAC addresses, no CoreBluetooth UUID from `yale_unlock.py scan`, no
   `SKr`, no `-v` log, no `.cfa`/`btsnoop` capture, no `.ref/` contents. The
   test suite uses synthetic fixtures — see the block at the top of
   [`tests/conftest.py`](tests/conftest.py).
3. **Never commit a secret.** See [`SECURITY.md`](SECURITY.md) for what to do
   if you think you have.

`tools/check_repo_hygiene.py` enforces rule 2 and 3 in CI. Run it before you
push:

```bash
python tools/check_repo_hygiene.py
```

## Development setup

Python 3.10 or newer.

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements-dev.txt
export PYTHONDONTWRITEBYTECODE=1     # keeps __pycache__ out of the workspace
```

On Windows the same steps in PowerShell (for the rest of this file, substitute
`.\\.venv\\Scripts\\python` for `./.venv/bin/python` and `$env:NAME = "value"`
for `export NAME=value`):

```powershell
python -m venv .venv
.\\.venv\\Scripts\\python -m pip install -r requirements-dev.txt
$env:PYTHONDONTWRITEBYTECODE = "1"  # keeps __pycache__ out of the workspace
```

## Tests

Everything runs headless — no Bluetooth radio and no lock needed. The scanner
and BLE client are faked.

```bash
./.venv/bin/python -m pytest tests/ -q      # unit + HTTP tests, plus yale_server.py run as a real process
./tests/test_server.sh                      # the same 17 server checks as a bash + curl script (macOS/Linux)
./.venv/bin/python tests/make_sample_btsnoop.py   # HCI parser end-to-end
```

`tests/test_server.sh` needs bash and curl, so it does not run on Windows; its
pytest twin `tests/test_server_process.py` is part of `pytest tests/ -q` and can
be run on its own with `python -m pytest tests/test_server_process.py -q`.

If you touch the protocol layer, run the cross-check tools too:

```bash
./.venv/bin/python tools/curve25519_ref.py
```

## Lint

```bash
./.venv/bin/ruff check .          # Windows: .\.venv\Scripts\ruff check .
```

`ruff` comes from `requirements-dev.txt` (or `pip install -e ".[dev]"`). If the
command above reports "no such file", the dev requirements were never installed
into `.venv` — run `./.venv/bin/pip install -r requirements-dev.txt`. The CI
`lint` job installs it separately, so a missing local install does not hide
lint errors from a pull request; it only hides them from you.

## Testing against a real lock (optional, careful)

Hardware work is welcome but please keep it safe:

* Use `--dry-run` first — it prints the frames without writing to the lock.
* Repeated failed authentication attempts put a YMI70 into a **3-minute
  lockout**. Do not loop on a failing handshake.
* If you need to share a trace to explain a bug, redact every six-byte address
  to a fixture (`AA:BB:CC:DD:EE:FF`, `C0FFEE123456`) and never include the
  `DIAG` lines (those need `--diag-secrets`, which you should not use while
  producing a report).

## Pull requests

* Keep the diff focused; one topic per PR.
* Add or update a test for behaviour changes. If it only reproduces on real
  hardware, say so in the PR and describe the setup.
* Update `CHANGELOG.md` under *Unreleased*.
* Confirm in the PR that you ran `tools/check_repo_hygiene.py` and that no real
  identifiers or captures are included.

## Commit messages

Short imperative subject line, then a paragraph explaining *why*. Reference the
protocol section (`BLE_MAIN_PROTOCOL.md §4`) when the change is protocol-level.

## Licence

By contributing you agree that your contribution is licensed under the
[MIT licence](LICENSE).
