"""``yalelink/dotenv.py`` — the stdlib ``.env`` reader used by ``yale_server.py``."""

from __future__ import annotations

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
