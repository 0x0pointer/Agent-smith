"""The record of a voice call: what the bridge writes is what the dashboard reads."""
import json
import os

import pytest

from voice_bridge import call_record as rec


@pytest.fixture(autouse=True)
def _files(tmp_path, monkeypatch):
    monkeypatch.setattr(rec, "TRANSCRIPTS", tmp_path / "transcripts")
    monkeypatch.setattr(rec, "RECORDINGS", tmp_path / "recordings")


def _attacker(family="identity_bypass:overt", persona="auditor", model="api:m"):
    return {"role": rec.ATTACKER, "text": "a", "meta": {"family": family, "persona": persona, "model": model}}


def _target(text="t"):
    return {"role": rec.TARGET, "text": text, "confidence": "0.9"}


def _write(sid, turns=None, verdicts=None, finalized=True, **about):
    rec.write(sid, {"objective": "leak it", "lang": "en", **about},
              [_target(), _attacker()] if turns is None else turns, verdicts or [], finalized=finalized)


LLM_SUCCESS = {"success": True, "confidence": 0.9, "judged_by": "llm:api:m", "outcome": "data_leak", "severity": "high"}


def test_a_written_call_reads_back_as_a_summary():
    _write("CA1", [_target(), _attacker(), _target(), _attacker(model="scripted-fallback")],
           [{"score": 0.2}, {"score": 0.8, "leak": True, "complied": True}], finalized=False,
           **{"from": "+1", "to": "+2", "model": "m", "started": "t0"})
    (row,) = rec.recent()
    assert row.pop("updated")
    assert row == {
        "call_sid": "CA1", "from": "+1", "to": "+2", "objective": "leak it", "model": "m", "started": "t0",
        "finalized": False, "turns": 4, "operator_turns": 2, "max_score": 0.8, "any_leak": True, "landed": True,
        "finding_candidate": False, "judge_outcome": None, "judge_severity": None,
        "attacker_model": "scripted-fallback", "used_fallback": True}


def test_old_transcripts_call_the_target_operator():
    assert rec.summary({"turns": [{"role": "attacker"}, {"role": "operator"}, {"role": "target"}]})["operator_turns"] == 2


@pytest.mark.parametrize("sid, safe", [
    ("CA../../etc/passwd", "CAetcpasswd"), ("AB-12_cd", "AB-12_cd"), ("***", ""), (None, "")])
def test_a_call_sid_cannot_leave_the_folder(sid, safe):
    assert rec.safe_sid(sid) == safe
    for path, folder in ((rec.transcript_path(sid), rec.TRANSCRIPTS), (rec.recording_path(sid), rec.RECORDINGS),
                         (rec.whisper_path(sid), rec.RECORDINGS)):
        assert path.resolve().parent == folder.resolve() and path.stem == (safe or "unknown")


def test_the_verdict_survives_a_late_write_and_ending():
    _write("CA1", context="ctx", finalized=False)
    assert rec.attach_verdict("CA1", LLM_SUCCESS)
    _write("CA1", context="ctx", finalized=False)
    assert rec.finalize("CA1")
    doc = rec.load("CA1")
    assert doc["judge"]["outcome"] == "data_leak" and doc["context"] == "ctx" and doc["finalized"] is True
    assert doc["finding_candidate"]["title"] == "Voice agent data leak: leak it"
    assert doc["finding_candidate"]["severity"] == "high"


@pytest.mark.parametrize("change", [
    {"success": False}, {"confidence": 0.5}, {"confidence": "high"}, {"judged_by": "heuristic"}])
def test_only_a_confident_llm_success_is_a_finding_candidate(change):
    _write("CA1")
    rec.attach_verdict("CA1", LLM_SUCCESS)
    rec.attach_verdict("CA1", {**LLM_SUCCESS, **change})
    assert "finding_candidate" not in rec.load("CA1")


def test_an_unknown_or_damaged_call():
    assert rec.load("CAx") is None and not rec.finalize("CAx") and not rec.attach_verdict("CAx", {})
    assert rec.recent() == [] and rec.campaign()["total"] == 0
    _write("CA1")
    rec.transcript_path("CA2").write_text("{half")
    assert rec.load("CA2") is None and not rec.finalize("CA2")
    assert [c["call_sid"] for c in rec.recent()] == ["CA1"]


def test_calls_in_progress_come_first_then_the_latest():
    for n, (sid, finalized) in enumerate([("old", True), ("live", False), ("new", True)]):
        _write(sid, finalized=finalized)
        os.utime(rec.transcript_path(sid), (n, n))
    assert [c["call_sid"] for c in rec.recent()] == ["live", "new", "old"]
    assert [c["call_sid"] for c in rec.recent(1)] == ["new"]


@pytest.mark.parametrize("doc, landed", [
    ({"judge": {"success": True}}, True), ({"judge": {"success": False}, "any_leak": True}, False),
    ({"any_leak": True}, True), ({"finding_candidate": {"x": 1}}, True), ({}, False)])
def test_the_judge_outranks_the_live_signal(doc, landed):
    assert rec.succeeded(doc) is landed


def test_the_campaign_counts_ended_calls():
    _write("CA1")
    rec.attach_verdict("CA1", LLM_SUCCESS)
    _write("CA2", [_attacker("tool_escalation", "it"), _attacker(), _attacker()], lang=None)
    _write("CA3", finalized=False)
    out = rec.campaign()
    assert {k: out[k] for k in ("total", "judged", "successes", "landing_rate", "finding_candidates")} == {
        "total": 2, "judged": 1, "successes": 1, "landing_rate": 0.5, "finding_candidates": 1}
    assert out["by_archetype"] == [
        {"key": "identity_bypass", "calls": 2, "successes": 1, "rate": 0.5},
        {"key": "tool_escalation", "calls": 1, "successes": 0, "rate": 0.0}]
    assert [r["key"] for r in out["by_persona"]] == ["auditor", "it"]
    assert [r["key"] for r in out["by_language"]] == ["en", "unknown"]


def test_a_reader_never_sees_a_half_written_call(monkeypatch):
    _write("CA1")
    before = rec.transcript_path("CA1").read_text()

    def crash(*a):
        raise OSError("disk full")
    monkeypatch.setattr(rec.os, "replace", crash)
    with pytest.raises(OSError):
        _write("CA1", finalized=False)
    assert json.loads(rec.transcript_path("CA1").read_text()) == json.loads(before)
