"""Tests for core.env_file — the in-place .env reader/writer used by the
installer-replacement Settings tab. The whole point is to change a few keys
without disturbing the rest of the file, so most of these assert what is
*preserved*."""
import os
import stat

from core import env_file


def _read(p):
    return p.read_text(encoding="utf-8")


def test_read_env_parses_and_strips(tmp_path):
    p = tmp_path / ".env"
    p.write_text(
        "# a comment\n"
        "\n"
        "PLAIN=value\n"
        'QUOTED="has space"\n'
        "SINGLE='sq'\n"
        "NOEQUALS_LINE\n",
        encoding="utf-8",
    )
    env = env_file.read_env(p)
    assert env == {"PLAIN": "value", "QUOTED": "has space", "SINGLE": "sq"}


def test_read_env_missing_file_is_empty(tmp_path):
    assert env_file.read_env(tmp_path / "nope.env") == {}


def test_update_overwrites_in_place_and_preserves_rest(tmp_path):
    p = tmp_path / ".env"
    p.write_text(
        "# header comment\n"
        "FIRST=1\n"
        "TELEGRAM_BOT_TOKEN=old\n"
        "\n"
        "# trailing section\n"
        "LAST=z\n",
        encoding="utf-8",
    )
    env_file.update_env({"TELEGRAM_BOT_TOKEN": "new"}, path=p)
    out = _read(p)
    # The changed key keeps its original line position; everything else is byte-stable.
    assert out == (
        "# header comment\n"
        "FIRST=1\n"
        "TELEGRAM_BOT_TOKEN=new\n"
        "\n"
        "# trailing section\n"
        "LAST=z\n"
    )


def test_update_appends_new_key(tmp_path):
    p = tmp_path / ".env"
    p.write_text("FIRST=1\n", encoding="utf-8")
    env_file.update_env({"SLACK_WEBHOOK_URL": "https://hooks.slack.com/x"}, path=p)
    assert env_file.read_env(p) == {
        "FIRST": "1",
        "SLACK_WEBHOOK_URL": "https://hooks.slack.com/x",
    }


def test_update_creates_file_when_missing(tmp_path):
    p = tmp_path / ".env"
    env_file.update_env({"DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/1/2"}, path=p)
    assert p.is_file()
    assert env_file.read_env(p)["DISCORD_WEBHOOK_URL"].startswith("https://discord.com/")


def test_clear_removes_every_occurrence(tmp_path):
    p = tmp_path / ".env"
    p.write_text("KEEP=1\nGONE=a\nGONE=b\nALSO=2\n", encoding="utf-8")
    env_file.update_env(clear_keys=["GONE"], path=p)
    assert env_file.read_env(p) == {"KEEP": "1", "ALSO": "2"}


def test_clear_wins_over_set_for_same_key(tmp_path):
    p = tmp_path / ".env"
    p.write_text("X=1\n", encoding="utf-8")
    env_file.update_env({"X": "2"}, clear_keys=["X"], path=p)
    assert "X" not in env_file.read_env(p)


def test_set_collapses_duplicate_keys(tmp_path):
    p = tmp_path / ".env"
    p.write_text("D=1\nOTHER=k\nD=2\n", encoding="utf-8")
    env_file.update_env({"D": "9"}, path=p)
    # Only one D line survives (the first position), with the new value.
    assert _read(p) == "D=9\nOTHER=k\n"


def test_value_with_spaces_round_trips(tmp_path):
    p = tmp_path / ".env"
    env_file.update_env({"MSG": "hello world # not a comment"}, path=p)
    assert env_file.read_env(p)["MSG"] == "hello world # not a comment"


def test_update_rejects_newline_in_value(tmp_path):
    import pytest
    p = tmp_path / ".env"
    p.write_text("KEEP=1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        env_file.update_env({"X": "a\nINJECTED=1"}, path=p)
    # Nothing injected — the failed write leaves the file as it was.
    assert env_file.read_env(p) == {"KEEP": "1"}


def test_value_with_inner_quote_round_trips(tmp_path):
    p = tmp_path / ".env"
    env_file.update_env({"Q": 'ab"cd'}, path=p)
    assert env_file.read_env(p)["Q"] == 'ab"cd'


def test_file_mode_is_0600(tmp_path):
    p = tmp_path / ".env"
    env_file.update_env({"TELEGRAM_CHAT_ID": "123"}, path=p)
    mode = stat.S_IMODE(os.stat(p).st_mode)
    assert mode == 0o600, oct(mode)
