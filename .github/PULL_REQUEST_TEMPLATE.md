## What and why

<!-- What changes, and what problem it solves. Reference a protocol section
     (BLE_MAIN_PROTOCOL.md §4) if this is protocol-level. -->

## How it was tested

<!-- Unit tests added? Hardware? Which dialect? -->

- [ ] `python -m pytest tests/ -q`
- [ ] `./tests/test_server.sh`, or `python -m pytest tests/test_server_process.py -q` on Windows (if the server changed)
- [ ] `python tools/check_repo_hygiene.py`

## Privacy checklist

- [ ] No real lock or phone BD address (only the fixtures in `tests/conftest.py`)
- [ ] No CoreBluetooth UUID from `yale_unlock.py scan`
- [ ] No `SKr`, `key`, `phone_address`, `.ref/` contents, `*.cfa` or btsnoop capture
- [ ] No `-v` / `--log-file` output, or any output containing a `DIAG` line

## Changelog

- [ ] `CHANGELOG.md` updated under *Unreleased* (behaviour changes only)
