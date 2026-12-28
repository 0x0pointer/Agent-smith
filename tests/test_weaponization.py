"""Depth-primacy weaponization helper + its wiring (items A–E, 2026-12-21).

core.weaponization.next_recipe hands a concrete escalation recipe when a confirmed foothold
is NOT yet weaponized to code execution. The stall steer (B), recovery next-call (C), STUCK
nudge (D) and the QA weaponization-chain check (E) all consume it. These tests pin the core
logic and the integration points that are unit-testable without a live run.
"""
import json

import core.weaponization as w


def _f(title, sev="critical", it=None, **extra):
    d = {"title": title, "severity": sev}
    if it:
        d["injection_type"] = it
    d.update(extra)
    return d


# ── core: next_recipe / unweaponized_classes ───────────────────────────────────

def test_recipe_for_confirmed_sqli():
    r = w.next_recipe({"findings": [_f("SQL Injection in login", it="sqli")]})
    assert r and "COPY" in r and "post-exploit" in r


def test_recipe_priority_cmdi_over_sqli():
    """A direct code-exec class (cmdi) outranks a data/read class (sqli)."""
    data = {"findings": [_f("SQL Injection", it="sqli"), _f("OS command injection", it="cmdi")]}
    r = w.next_recipe(data)
    assert r and "command injection" in r.lower()


def test_no_recipe_when_already_rce():
    """A code-exec finding of the class suppresses the nag (weaponized, chain not filed yet)."""
    data = {"findings": [_f("Remote Code Execution via SQLi COPY TO PROGRAM", it="sqli")]}
    assert w.next_recipe(data) is None


def test_no_recipe_for_nonfoothold():
    assert w.next_recipe({"findings": [_f("Stored XSS in field", sev="high")]}) is None
    assert w.next_recipe({"findings": [_f("Wildcard CORS", sev="high")]}) is None


def test_no_recipe_for_low_severity_foothold():
    """Only high/critical footholds are owed weaponization."""
    assert w.next_recipe({"findings": [_f("SQL Injection", sev="low", it="sqli")]}) is None


def test_no_recipe_empty():
    assert w.next_recipe({"findings": []}) is None
    assert w.next_recipe(None) is None


def test_recipe_suppressed_by_code_exec_chain(monkeypatch):
    """A foothold weaponized via a proven code-exec chain is no longer owed a recipe."""
    import core.session.phases as ph
    monkeypatch.setattr(ph, "_code_exec_chain_fids", lambda d: {"F1"})
    data = {"findings": [_f("SQL Injection", it="sqli", id="F1")], "chains": []}
    assert w.next_recipe(data) is None


def test_unweaponized_classes_set():
    classes = w.unweaponized_classes({"findings": [
        _f("SQL Injection", it="sqli"), _f("SSTI in template", it="ssti"),
        _f("Stored XSS", sev="high"),
    ]})
    assert classes == {"sqli", "ssti"}


def test_from_workdir(tmp_path):
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [_f("SQL Injection", it="sqli")]}))
    assert w.next_recipe_from_workdir(str(tmp_path))
    # fail-soft on a missing file
    assert w.next_recipe_from_workdir(str(tmp_path / "nope")) is None


def test_from_workdir_bare_list_shape(tmp_path):
    (tmp_path / "findings.json").write_text(json.dumps([_f("OS command injection", it="cmdi")]))
    assert w.next_recipe_from_workdir(str(tmp_path))


# ── C: recovery next-call prioritizes weaponization over the pending drain ──────

def test_recovery_next_call_weaponize_beats_pending():
    from mcp_server.session_tools.recovery_build import _concrete_next_call
    tools = {"httpx", "naabu", "spider", "nuclei"}
    out = _concrete_next_call("http://t", tools, in_progress=[], pending_count=500,
                              phase="coverage", weaponize="RECIPE_X")
    assert "WEAPONIZE" in out and "RECIPE_X" in out
    assert "sweep" not in out  # did NOT fall into the pending-drain escape hatch


def test_recovery_next_call_pending_when_no_weaponize():
    from mcp_server.session_tools.recovery_build import _concrete_next_call
    tools = {"httpx", "naabu", "spider", "nuclei"}
    out = _concrete_next_call("http://t", tools, in_progress=[], pending_count=500,
                              phase="coverage", weaponize=None)
    assert "pending" in out.lower()


def test_recovery_action_list_weaponize_first():
    from mcp_server.session_tools.recovery_build import _build_action_list
    actions = _build_action_list([], [], [], resume_step="7",
                                 unsatisfied_gates=[{"gate_id": "g", "missing_skills": ["x"],
                                                     "trigger": "t"}],
                                 weaponize="RECIPE_Y")
    assert actions[0].startswith("WEAPONIZE") and "RECIPE_Y" in actions[0]


# ── B: supervisor stall steer pushes depth, not the sweep escape hatch ──────────

def test_stall_steer_no_sweep_escape_hatch(tmp_path, monkeypatch):
    import control_plane.supervisor as sup
    captured = {}

    class _FakeQ:
        def add_directive(self, **kw):
            captured.update(kw)
            return True

    import core.steering as st
    monkeypatch.setattr(st, "steering_queue", _FakeQ())
    # no findings.json in tmp_path → no recipe → generic depth message
    ok = sup._steer_stalled_deeper("run-x", str(tmp_path), pending=400,
                                   findings_n=10, cells_n=50)
    assert ok
    msg = captured["message"]
    assert "sweep" not in msg.lower()
    assert "terminal impact" in msg.lower() or "post-exploit" in msg.lower()


def test_stall_steer_includes_recipe_when_foothold_open(tmp_path, monkeypatch):
    import control_plane.supervisor as sup
    captured = {}

    class _FakeQ:
        def add_directive(self, **kw):
            captured.update(kw)
            return True

    import core.steering as st
    monkeypatch.setattr(st, "steering_queue", _FakeQ())
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [_f("SQL Injection", it="sqli")]}))
    sup._steer_stalled_deeper("run-x", str(tmp_path), pending=400, findings_n=10, cells_n=50)
    msg = captured["message"]
    assert "COPY" in msg and "sweep" not in msg.lower()


# ── E: QA weaponization-chain check ─────────────────────────────────────────────

def test_weaponization_check_fires_on_unweaponized_foothold(tmp_path, monkeypatch):
    import core.steering as st_mod
    import core.qa_agent as qa_mod
    from core.qa_agent import _check_weaponization_depth
    sf = tmp_path / "steering_queue.json"
    monkeypatch.setattr(st_mod, "_STEERING_FILE", sf)
    monkeypatch.setattr(qa_mod, "_STEERING_FILE", sf)
    alerts = _check_weaponization_depth({"findings": [_f("SQL Injection in login", it="sqli")]}, {})
    assert alerts and alerts[0]["code"] == "FOOTHOLD_UNWEAPONIZED"
    assert alerts[0]["blocking"] is False
    q = st_mod.SteeringQueue()
    assert any(d["trigger"] == "FOOTHOLD_UNWEAPONIZED" for d in q._load())


def test_weaponization_check_quiet_when_no_foothold():
    from core.qa_agent import _check_weaponization_depth
    assert _check_weaponization_depth({"findings": [_f("Stored XSS", sev="high")]}, {}) == []


def test_weaponization_check_registered_before_post_exploit():
    import core.qa_agent.daemon as d
    names = [c.__name__ for c, _ in d._CHECKS]
    assert "_check_weaponization_depth" in names
    assert names.index("_check_weaponization_depth") < names.index("_check_post_exploit_depth")
