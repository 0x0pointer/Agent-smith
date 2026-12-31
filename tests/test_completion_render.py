"""mcp_server.session_tools.completion_render: the text for a Verdict.

These pin the renderer over hand-built Verdicts, and that the legacy _build_blocker_response is
render-only. C4 (facts, not tools) — the blocker line wording, fencing and no-tool-shape lint — is
pinned in tests/test_completion_c4_wording.py.
"""
from __future__ import annotations

import json

import pytest

from core.session import completion as C
from core.session import phases as ph
from core.session.readiness import Readiness
from mcp_server.session_tools import completion_render as CR

SYN = Readiness(phase=ph.SYNTHESIS, enforce_deep=True)


def B(kind, qualifier=""):
    return C.Blocker(kind, kind, qualifier=qualifier)


WALL = (B("diagram_missing"), B("qa_alert", "X"), B("poc_missing"))
LINES = [CR.blocker_text(b) for b in WALL]


def blocked(policy=C.Policy(), counters=C.Counters(attempts=2), blockers=WALL, outcome="blocked",
            steering=()):
    hir = C.force_complete_hir(len(blockers), counters.attempts) if outcome == "escalate" else None
    return C.Verdict(outcome, blockers=blockers, counters=counters, policy=policy, hir=hir,
                     steering=steering)


def test_full_wall_in_collection_order():
    out = CR.render_text(blocked())
    assert out.startswith("complete BLOCKED (attempt 2/4) — fix the following first:\n\n")
    assert out.endswith(f"  [1] {LINES[0]}\n\n  [2] {LINES[1]}\n\n  [3] {LINES[2]}")
    assert LINES[0].startswith("NO DIAGRAM: ") and LINES[1].startswith("QA BLOCKER [X]: ")


def test_condensed_shows_the_top_blocker_only():
    out = CR.render_text(blocked(policy=C.Policy(condensed=True)))
    assert out.startswith("complete BLOCKED — 3 blockers remain; fixing them ONE AT A TIME")
    assert "QA BLOCKER [X]: " in out and "NO DIAGRAM" not in out and "NO POC" not in out


def test_thorough_header_below_the_floor():
    # C14: the plain header (not relabelled as a pass requirement) + a separate pass-count fact
    out = CR.render_text(blocked(policy=C.Policy(thorough=True, min_passes=3),
                                 counters=C.Counters(passes=1), blockers=WALL[:1]))
    assert out.startswith("complete BLOCKED (attempt 0/4) — fix the following first:\n"
                          "Thorough analysis passes credited so far: 1/3.\n\n  [1] ")
    assert "requires 3 analysis passes" not in out


def test_escalate_payload_shape_and_steer_block():
    steer = (("s1", "QA", "high", "other"), ("s2", "HUMAN_STEER", "high", "reply please"))
    out = CR.render_text(blocked(outcome="escalate", counters=C.Counters(attempts=4),
                                 steering=steer))
    payload = json.loads(out.split("\n\nPENDING DIRECTIVES")[0])
    assert payload["code"] == "HIR_FORCE_COMPLETE" and payload["scan_paused"] is True
    assert payload["blockers"] == LINES
    assert [o.split(" — ")[0] for o in payload["options"]] == ["CONTINUE", "SKIP_CELLS",
                                                               "REDUCE_SCOPE", "ACCEPT_PARTIAL"]
    tail = out.split("PENDING DIRECTIVES", 1)[1]
    assert tail.index("HUMAN MESSAGE [HIGH]: reply please") < tail.index("STEERING [HIGH]: other")
    assert "REPLY TO THE HUMAN NOW" in tail


@pytest.mark.parametrize("outcome,text", [("hold", CR.HELD_TEXT), ("over", CR.SCAN_OVER_TEXT)])
def test_fixed_texts(outcome, text):
    v = C.Verdict(outcome, counters=C.Counters() if outcome == "hold" else None)
    assert CR.render_text(v) == text


def test_finalize_text():
    v = C.Verdict("finalize", finalize=C.FINALIZE_PASSED, readiness=SYN, counters=C.Counters())
    assert CR.render_text(v) == CR.FINALIZED_TEXT


def test_keep_working_lists_all_steering_only_when_asked():
    d = C.Directive(phase=ph.SYNTHESIS, readiness=SYN)
    steer = (("a", "QA", "high", "first"), ("b", "QA", "low", "second"))
    v = C.Verdict("keep_working", directive=d, effects=frozenset({"steer"}), steering=steer)
    out = CR.render_text(v)
    assert out.startswith("SCAN NOT YET COMPLETE")
    assert out.endswith("PENDING HUMAN INSTRUCTIONS — act on these now:\n"
                        "  ⚠ STEERING [HIGH]: first\n  ⚠ STEERING [LOW]: second")
    quiet = C.Verdict("keep_working", directive=d, steering=steer)     # thorough keep-working
    assert "PENDING HUMAN INSTRUCTIONS" not in CR.render_text(quiet)


def test_thorough_pass_uses_the_facade_briefs(monkeypatch):
    import mcp_server.session_tools as st
    monkeypatch.setattr(st, "_deepen_brief", lambda n: f"BRIEF-{n}")
    monkeypatch.setattr(st, "_deepen_brief_whitebox", lambda n: f"WB-{n}")
    d = C.Directive(phase=ph.EXPLOIT, readiness=SYN, thorough_pass=(1, 3))
    out = CR.render_text(C.Verdict("keep_working", directive=d))
    assert out.startswith("THOROUGH PASS 1/3 — the scan is NOT done (2 more mandatory pass(es)")
    tail = "\n\n" + CR.OPERATOR_ESCAPE_LINE                      # C10a: the operator escape
    assert out.endswith("BRIEF-1" + tail)
    d2 = C.Directive(phase=ph.EXPLOIT, readiness=SYN, thorough_pass=(2, 2), whitebox=True)
    assert CR.render_text(C.Verdict("keep_working", directive=d2)).endswith("WB-2" + tail)


def test_blocker_text_is_rendered_from_the_spec():
    b = C.Blocker("diagram_missing", "diagram")
    assert CR.blocker_text(b).startswith("NO DIAGRAM: ")


def test_log_lines():
    assert CR.log_line(blocked()).startswith("complete blocked (attempt 2, analysis_passes=0, "
                                             "blockers=3, shown=3)")
    assert CR.log_line(blocked(outcome="escalate", counters=C.Counters(attempts=4))).startswith(
        "HIR triggered after 4 blocked complete() attempts.")
    assert CR.log_line(C.Verdict("finalize", finalize=C.FINALIZE_PASSED, readiness=SYN)) is None


def test_build_blocker_response_is_render_only(tmp_path, monkeypatch):
    import core.session as scan_session
    import mcp_server.session_tools as st
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    scan_session.start("https://example.com")
    C.Counters(attempts=st._MAX_COMPLETE_ATTEMPTS).to_doc(scan_session.get())   # doc-held count
    monkeypatch.setattr(scan_session, "trigger_intervention",
                        lambda *a, **k: pytest.fail("the renderer must not raise the HIR"))
    out = st._build_blocker_response(["NO DIAGRAM: x"])
    assert "HUMAN_INTERVENTION_REQUIRED" in out
    scan_session._current = None
