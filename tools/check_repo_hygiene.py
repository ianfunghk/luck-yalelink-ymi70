#!/usr/bin/env python3
"""Fail if the tracked tree contains anything that identifies a real lock,
phone, machine or secret.

A BLE MAC is a permanent hardware identifier; a lock's MAC plus the household's
phone addresses fingerprints one specific door.  A ``SKr`` or a ``DIAG`` dump
lets anyone who reads it impersonate the machine on the lock.  Neither may be
committed — see SECURITY.md.

Only files tracked by git are scanned, so local scratch data (``.ref/``) is
irrelevant: it can never reach a clone.

Usage::

    python tools/check_repo_hygiene.py          # scan tracked files, exit 1 on a hit
    python tools/check_repo_hygiene.py --all    # also report files git ignores

Rules
-----
1. No absolute home path (macOS ``/Users/you``, Linux ``/home/you``, Windows
   ``C:\\Users\\you``) with a real user name; ``you`` is the only allowed placeholder.
2. No MAC address outside the synthetic allowlist below.
3. No 64-hex (32-byte) blob in Markdown — that is the shape of an ``SKr``.
4. No ``DIAG our_priv`` / ``SKc`` / ``raw_shared`` line (session key dumps).
5. No private keys or CI/cloud tokens.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Synthetic fixtures from tests/conftest.py and the docs.  Anything else that
# looks like a MAC is a finding: add it here only if it is provably fake.
ALLOWED_MACS = {
    "AA:BB:CC:DD:EE:FF",
    "BE:EF:00:AA:BB:CC",
    "0B:AD:CA:FE:12:34",
    "11:22:33:44:55:66",
    "00:00:00:00:00:00",
}

MAC_RE = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:])")
# macOS ``/Users/<name>``, Linux ``/home/<name>`` or Windows ``C:\Users\<name>``
# / ``C:/Users/<name>`` (drive letter case-insensitive).  Only ``you`` may follow.
HOME_PATH_RE = re.compile(r"((?:/Users/|/home/)|[A-Za-z]:[\\/]+Users[\\/]+)([A-Za-z0-9._-]+)")
HEX64_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
# A DIAG line that actually carries key material. Code that *emits* the line
# (``log.warning("DIAG our_priv=%s", …)``) has no hex literal and is fine.
DIAG_SECRET_RE = re.compile(
    r"DIAG\s+(?:our_priv|SKc|raw_shared)\s*=\s*[0-9A-Fa-f]{16,}"
)
SECRET_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
    r"|\bgh[pousr]_[A-Za-z0-9]{16,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
)

# Placeholders that are meant to be in the docs.
ALLOWED_HOME_USERS = {"you"}

# Binary or vendored files where a false positive is not worth the noise.
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".whl"}

# Directories that hold scratch data, virtualenvs or git internals. `--all`
# skips them: a 1 GB decompiled-APK scratch dir is not what we are auditing.
SKIP_DIRS = {".git", ".venv", "venv", ".ref", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}


def tracked_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout
    return [ROOT / p for p in out.decode().split("\0") if p]


def scan(path: Path) -> list[str]:
    rel = path.relative_to(ROOT)
    if path.suffix.lower() in SKIP_SUFFIXES:
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    findings: list[str] = []
    is_markdown = path.suffix.lower() in {".md", ".markdown", ".rst"}

    for lineno, line in enumerate(text.splitlines(), start=1):
        where = f"{rel}:{lineno}"
        for mac in MAC_RE.findall(line):
            if mac.upper() not in ALLOWED_MACS:
                findings.append(f"{where}: MAC address {mac} is not a synthetic fixture")
        for _root, user in HOME_PATH_RE.findall(line):
            if user not in ALLOWED_HOME_USERS:
                findings.append(f"{where}: machine-specific home path /…{user}")
        if is_markdown and HEX64_RE.search(line):
            findings.append(f"{where}: 64-hex blob in Markdown (SKr-shaped secret)")
        if DIAG_SECRET_RE.search(line):
            findings.append(f"{where}: DIAG session-key dump")
        if SECRET_RE.search(line):
            findings.append(f"{where}: private key or access token")
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--all", action="store_true", help="also scan files that git ignores (noisy)")
    args = ap.parse_args(argv)

    if args.all:
        paths = [
            p
            for p in ROOT.rglob("*")
            if p.is_file() and not SKIP_DIRS.intersection(p.relative_to(ROOT).parts)
        ]
    else:
        paths = tracked_files()

    findings: list[str] = []
    for path in paths:
        findings.extend(scan(path))

    if findings:
        print("Repository hygiene check FAILED:", file=sys.stderr)
        for f in findings:
            print(f"  {f}", file=sys.stderr)
        print(
            "\nReplace the value with a synthetic fixture (see tests/conftest.py) or "
            "delete it. Never commit a real lock/phone MAC, an SKr, or a -v log.",
            file=sys.stderr,
        )
        return 1

    print(f"Repository hygiene check OK ({len(paths)} files scanned).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
