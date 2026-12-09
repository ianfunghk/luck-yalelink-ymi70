"""``yalelink/dotenv.py`` — the stdlib ``.env`` reader used by ``yale_server.py``."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from yalelink.dotenv import load_dotenv, parse_env


def test_parses_comments_quotes_and_export_prefix():
    text = """
    # a comment
    YALELINK_TOKEN=abc123

    export YALELINK_DIALECT="secure"
    YALELINK_BIND='127.0.0.1'
    YALELINK_PORT=8787   # trailing comment
    HASH=in#side
    """
    got = parse_env(text)
    assert got == {
        "YALELINK_TOKEN": "abc123",
        "YALELINK_DIALECT": "secure",
        "YALELINK_BIND": "127.0.0.1",
        "YALELINK_PORT": "8787",
        "HASH": "in#side",
    }


def test_a_hash_inside_quotes_is_not_a_comment():
    assert parse_env('T="a # b"\n') == {"T": "a # b"}
    assert parse_env("T='x # y'\n") == {"T": "x # y"}


def test_a_malformed_line_fails_loudly():
    with pytest.raises(ValueError, match="line 1"):
        parse_env("YALELINK_TOKEN\n")


def test_existing_environment_wins(tmp_path: Path):
    f = tmp_path / ".env"
    f.write_text("A=from-file\nB=from-file\n", encoding="utf-8")
    env = {"A": "from-env"}
    seen = load_dotenv(f, environ=env)
    assert seen == {"A": "from-file", "B": "from-file"}
    assert env == {"A": "from-env", "B": "from-file"}


def test_override_replaces_existing_values(tmp_path: Path):
    f = tmp_path / ".env"
    f.write_text("A=from-file\n", encoding="utf-8")
    env = {"A": "from-env"}
    load_dotenv(f, environ=env, override=True)
    assert env == {"A": "from-file"}


def test_missing_file_is_not_an_error(tmp_path: Path):
    env: dict[str, str] = {}
    assert load_dotenv(tmp_path / "nope.env", environ=env) == {}
    assert env == {}


def test_default_path_honours_the_override_variable(monkeypatch, tmp_path: Path):
    from yalelink.dotenv import default_env_path

    monkeypatch.delenv("YALELINK_ENV_FILE", raising=False)
    assert default_env_path().name == ".env"
    monkeypatch.setenv("YALELINK_ENV_FILE", str(tmp_path / "other.env"))
    assert default_env_path() == tmp_path / "other.env"


def test_empty_values_are_allowed(tmp_path: Path):
    f = tmp_path / ".env"
    f.write_text("YALELINK_ADDRESS=\nEMPTY=''\n", encoding="utf-8")
    assert parse_env(f.read_text(encoding="utf-8")) == {"YALELINK_ADDRESS": "", "EMPTY": ""}


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_a_world_readable_env_file_is_tightened(tmp_path: Path, monkeypatch, capsys):
    """``.env`` holds the token that opens the door; it must not be world-readable.

    The file is created by hand (``cp .env.example .env``) and so arrives as
    0644.  Loading it tightens the mode to 0600, like the key files do
    (``localaddr.protect``), and says so once.
    """
    f = tmp_path / ".env"
    f.write_text("YALELINK_TOKEN=abc123\n", encoding="utf-8")
    os.chmod(f, 0o644)
    monkeypatch.setenv("YALELINK_ENV_FILE", str(f))
    assert load_dotenv() == {"YALELINK_TOKEN": "abc123"}
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
    assert "0600" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_an_already_private_env_file_is_left_alone(tmp_path: Path, monkeypatch, capsys):
    f = tmp_path / ".env"
    f.write_text("YALELINK_TOKEN=abc123\n", encoding="utf-8")
    os.chmod(f, 0o600)
    monkeypatch.setenv("YALELINK_ENV_FILE", str(f))
    load_dotenv(environ={})
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
    # No chmod notice (the file was already private); the "not the repo's .env"
    # hint is expected here, since this file lives in a temp directory.
    assert "0600" not in capsys.readouterr().err


def _raise_permission_error(path, mode) -> None:
    raise PermissionError(13, "Operation not permitted", str(path))


def test_a_settings_file_outside_the_repo_is_noted(tmp_path: Path, monkeypatch, capsys):
    """Loading settings from somewhere other than ``<repo>/.env`` says so once.

    The file is easy to forget once it is set: a change to the repo's ``.env``
    then has no effect, which looks like a bug in the server.
    """
    f = tmp_path / "elsewhere.env"
    f.write_text("YALELINK_TOKEN=abc123\n", encoding="utf-8")
    monkeypatch.setenv("YALELINK_ENV_FILE", str(f))
    assert load_dotenv(environ={}) == {"YALELINK_TOKEN": "abc123"}
    err = capsys.readouterr().err
    assert "YALELINK_ENV_FILE" in err and str(f) in err


def test_the_repo_env_file_is_not_announced(tmp_path: Path, monkeypatch, capsys):
    """The default ``<repo>/.env`` is the normal case and needs no notice."""
    import yalelink.dotenv as dotenv

    f = tmp_path / ".env"
    f.write_text("YALELINK_TOKEN=abc123\n", encoding="utf-8")
    monkeypatch.delenv("YALELINK_ENV_FILE", raising=False)
    # Stand in for the repo's own ``.env`` so the real one is never read.
    monkeypatch.setattr(dotenv, "REPO_ROOT", tmp_path)
    assert load_dotenv(environ={}) == {"YALELINK_TOKEN": "abc123"}
    assert "YALELINK_ENV_FILE" not in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_an_env_file_that_cannot_be_chmodded_is_still_loaded(tmp_path: Path, monkeypatch, capsys):
    """Tightening is best effort: a failure to chmod must not hide the settings.

    The file's owner may chmod it even when it is read-only or sits in a
    read-only directory (true on macOS), so the failure is forced by making
    ``os.chmod`` itself raise, as it does for a file owned by another account.
    """
    f = tmp_path / ".env"
    f.write_text("YALELINK_TOKEN=abc123\n", encoding="utf-8")
    os.chmod(f, 0o644)
    monkeypatch.setattr(os, "chmod", _raise_permission_error)
    monkeypatch.setenv("YALELINK_ENV_FILE", str(f))
    assert load_dotenv(environ={}) == {"YALELINK_TOKEN": "abc123"}
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o644
    # No chmod notice when the chmod failed; the "not the repo's .env" hint is
    # expected here, since this file lives in a temp directory.
    assert "0600" not in capsys.readouterr().err
