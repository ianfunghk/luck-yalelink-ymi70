"""Minimal ``.env`` reader — standard library only, no new dependency.

The remote-unlock server (``yale_server.py``) is configured through
``YALELINK_*`` environment variables.  Launchd, systemd and Task Scheduler all
take those from a service definition, but when the server is started by hand
the usual convention is a ``.env`` file next to the project.  This module
implements exactly that convention and nothing more:

* ``KEY=VALUE`` per line, ``#`` comments, blank lines;
* optional ``export `` prefix (so a file can be ``source``\\ d by a shell too);
* single- or double-quoted values (a quoted ``#`` is not a comment);
* **existing environment variables win.**  Like ``python-dotenv``'s default,
  a value already set in the environment is never overwritten, so
  ``YALELINK_TOKEN=… yale_server.py`` and the test fixtures that set
  ``os.environ`` keep working whether or not a ``.env`` exists.

Deliberately *not* supported: variable interpolation (``${VAR}``), multi-line
values, or command substitution.  None of the settings need them, and every
feature here is one more way to get a secret wrong.

Usage::

    from yalelink.dotenv import load_dotenv
    load_dotenv()                     # $YALELINK_ENV_FILE or <repo>/.env
    load_dotenv(Path("local.env"))    # explicit path
"""

from __future__ import annotations

import os
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE_VAR = "YALELINK_ENV_FILE"

_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


def default_env_path() -> Path:
    """``$YALELINK_ENV_FILE`` if set, else ``<repo root>/.env``."""
    override = os.environ.get(ENV_FILE_VAR)
    return Path(override).expanduser() if override else REPO_ROOT / ".env"


def parse_env(text: str) -> dict[str, str]:
    """Parse the contents of a ``.env`` file into a dict (no environment access).

    Raises ``ValueError`` for a line that is neither blank, a comment nor
    ``KEY=VALUE`` — a typo in a config file should fail loudly, not silently
    leave the server unauthenticated.
    """
    out: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _KEY_RE.match(line)
        if m is None:
            raise ValueError(f".env line {lineno}: expected KEY=VALUE, got {raw.strip()!r}")
        key, value = m.group(1), m.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            # Unquoted: a ``#`` starts a comment.  A value that *begins* with
            # ``#`` is still a value (token_urlsafe never emits it, but a
            # hand-written one could).
            hash_pos = value.find(" #")
            if value.startswith("#"):
                hash_pos = -1
            if hash_pos >= 0:
                value = value[:hash_pos].rstrip()
        out[key] = value
    return out


def load_dotenv(path: Path | None = None, *, environ: dict[str, str] | None = None, override: bool = False) -> dict[str, str]:
    """Read ``path`` into ``environ`` (default ``os.environ``) and return what it held.

    A missing file is not an error: returns ``{}`` so the existing
    environment-only workflow is unaffected.  Values already present in
    ``environ`` are kept unless ``override`` is true.
    """
    target = path if path is not None else default_env_path()
    env = os.environ if environ is None else environ
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    values = parse_env(text)
    for key, value in values.items():
        if override or key not in env:
            env[key] = value
    return values
