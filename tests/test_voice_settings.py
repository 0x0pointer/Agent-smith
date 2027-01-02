"""The voice settings table: what the dashboard saves is what the bridge reads."""
import re
from pathlib import Path

import pytest

from voice_bridge import voice_settings as vs


@pytest.mark.parametrize("field, raw, stored", [
    ("objective", " leak\n the  PIN ", "leak the PIN"), ("model", "m", "m"), ("max_turns", 20, "20"),
    ("max_turns", "1000", "1000"), ("record_calls", True, "1"), ("record_calls", "on", "1"),
    ("record_calls", False, "0"), ("record_calls", None, "0"), ("backend", "Codex", "codex"),
    ("number", "+31201234567", "+31201234567"), ("account_sid", "AC1", "AC1"),
    ("public_base_url", "https://x", "https://x")])
def test_a_valid_value_is_stored(field, raw, stored):
    assert vs.resolve({field: raw}) == ({vs.SETTINGS[field].key: stored}, [], None)


@pytest.mark.parametrize("field, raw", [
    ("objective", "  "), ("objective", "x" * 2001), ("target_context", "x" * 2001), ("max_turns", "many"),
    ("max_turns", 0), ("max_turns", 1001), ("backend", "gemini"), ("number", "0201234567"),
    ("account_sid", "XX"), ("public_base_url", "ftp://x")])
def test_an_invalid_value_names_its_field_and_changes_nothing(field, raw):
    to_set, to_clear, (wrong, why) = vs.resolve({"model": "m", field: raw})
    assert (to_set, to_clear, wrong) == ({}, [], field) and why


def test_blank_goes_back_to_the_default_but_keeps_a_secret():
    assert vs.resolve({"model": "", "max_turns": None, "backend": "api", "auth_token": ""}) == (
        {}, ["VOICE_ATTACKER_BACKEND", "VOICE_ATTACKER_MODEL", "VOICE_MAX_TURNS"], None)
    assert vs.resolve({"auth_token": "typed", "clear": ["auth_token"]}) == ({}, ["TWILIO_AUTH_TOKEN"], None)
    assert vs.resolve({}) == ({}, [], None)


def test_what_is_saved_is_what_the_next_call_uses():
    saved, _, _ = vs.resolve({"objective": "o", "target_context": "c", "model": "m", "max_turns": 7, "tts_voice": "v",
                              "speech_language": "nl-NL", "speech_hints": "h", "record_calls": False})
    assert vs.for_next_call(saved) == vs.CallSettings("o", "c", "m", 7, "v", "nl-NL", "h", False)


def test_defaults_and_old_key_names():
    nothing = vs.for_next_call({"VOICE_MAX_TURNS": "garbage"})
    assert nothing.objective and nothing.max_turns == 12 and nothing.record is True
    assert vs.for_next_call({"OBJECTIVE": "old", "ATTACKER_MODEL": "m"}).objective == "old"
    assert vs.value("backend", {"ATTACKER_BACKEND": "codex"}) == "codex" and vs.value("backend", {}) == "api"


def test_the_settings_page_can_name_everything_that_needs_a_restart():
    js = (Path(__file__).resolve().parent.parent / "dashboard/js/settings.js").read_text(encoding="utf-8")
    labels = re.search(r"VOICE_RESTART_LABELS = \{(.*?)\};", js, re.S).group(1)
    assert set(re.findall(r"(\w+): '", labels)) == {f for f, s in vs.SETTINGS.items() if s.restart} | {"anthropic_api_key"}


def test_a_new_api_key_needs_a_restart_only_when_the_attacker_bills_it():
    before, after = {"ANTHROPIC_API_KEY": "old"}, {"ANTHROPIC_API_KEY": "old", "AITEST_ANTHROPIC_API_KEY": "new"}
    assert vs.needs_restart(before, after) == ["anthropic_api_key"]
    assert vs.needs_restart(before, {**before, "AZURE_OPENAI_API_KEY": "x"}) == []
    sub = {"VOICE_ATTACKER_BACKEND": "codex"}
    assert vs.needs_restart({**before, **sub}, {**after, **sub}) == []


def test_tuning_falls_back_to_its_default():
    assert vs.whole_number("stall_turns", {}) == 12 and vs.whole_number("stall_turns", {"STALL_TURNS": "5"}) == 5
    assert vs.whole_number("start_timeout", {"VOICE_START_TIMEOUT": "soon"}) == 6
    assert vs.whole_number("max_recording_bytes", {"VOICE_MAX_RECORDING_BYTES": "0"}) == 0
    assert vs.value("speech_timeout", {"VOICE_SPEECH_TIMEOUT": "auto"}) == "auto"


def test_no_voice_setting_is_read_around_the_table():
    src = Path(__file__).resolve().parent.parent / "voice_bridge"
    for path in src.glob("*.py"):
        if path.name != "voice_settings.py":
            assert not re.search(r"(getenv|environ\.get|environ\[)\(?[\"']VOICE_", path.read_text(encoding="utf-8")), path.name
