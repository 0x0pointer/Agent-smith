"""
Tests for core.session — scan lifecycle, presets, and hard limit enforcement.
"""
import time
import pytest
import core.session


# ---------------------------------------------------------------------------
# start()
# ---------------------------------------------------------------------------

def test_start_returns_dict_with_target():
    sess = core.session.start("example.com")
    assert sess["target"] == "example.com"


def test_start_defaults_to_standard_depth():
    sess = core.session.start("example.com")
    assert sess["depth"] == "standard"


def test_start_sets_status_running():
    sess = core.session.start("example.com")
    assert sess["status"] == "running"


def test_start_applies_preset_limits():
    sess = core.session.start("example.com", depth="recon")
    assert sess["limits"]["max_cost_usd"] == pytest.approx(0.10)
    assert sess["limits"]["max_time_minutes"] == 15
    assert sess["limits"]["max_tool_calls"] == 10


def test_start_thorough_preset():
    sess = core.session.start("example.com", depth="thorough")
    assert sess["limits"]["max_cost_usd"] is None  # unlimited
    assert sess["limits"]["max_tool_calls"] == 0  # unlimited


def test_start_custom_limits_override_preset():
    sess = core.session.start(
        "example.com", depth="recon",
        max_cost_usd=5.0, max_time_minutes=999, max_tool_calls=100
    )
    assert sess["limits"]["max_cost_usd"] == pytest.approx(5.0)
    assert sess["limits"]["max_time_minutes"] == 999
    assert sess["limits"]["max_tool_calls"] == 100


def test_start_scope_defaults_to_target():
    sess = core.session.start("example.com")
    assert "example.com" in sess["scope"]


def test_start_custom_scope():
    sess = core.session.start("example.com", scope=["api.example.com"])
    assert sess["scope"] == ["api.example.com"]


def test_start_out_of_scope_empty_by_default():
    sess = core.session.start("example.com")
    assert sess["out_of_scope"] == []


def test_start_persists_to_get():
    core.session.start("example.com")
    assert core.session.get() is not None
    assert core.session.get()["target"] == "example.com"


def test_start_writes_session_file(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(core.session, "_SESSION_FILE", tmp_path / "session.json")
    core.session.start("example.com")
    data = json.loads((tmp_path / "session.json").read_text())
    assert data["target"] == "example.com"


def test_start_stores_source_instance():
    sess = core.session.start("example.com", source_instance={"name": "prod-web", "url": "http://127.0.0.1:7801"})
    assert sess["source_instance"] == {"name": "prod-web", "url": "http://127.0.0.1:7801"}


def test_start_unknown_depth_falls_back_to_standard():
    sess = core.session.start("example.com", depth="nonexistent")
    assert sess["limits"]["max_tool_calls"] == 25


# ---------------------------------------------------------------------------
# get()
# ---------------------------------------------------------------------------

def test_get_returns_none_before_start():
    assert core.session.get() is None


# ---------------------------------------------------------------------------
# check_limits()
# ---------------------------------------------------------------------------

def _fake_cost(usd=0.0, calls=0):
    return {"est_cost_usd": usd, "tool_calls_total": calls}


def test_check_limits_none_when_within_budget():
    core.session.start("example.com", depth="recon")
    assert core.session.check_limits(_fake_cost(usd=0.05, calls=5)) is None


def test_check_limits_returns_none_before_session_start():
    assert core.session.check_limits(_fake_cost()) is None


def test_check_limits_cost_exceeded_returns_stop_message():
    core.session.start("example.com", depth="recon")
    msg = core.session.check_limits(_fake_cost(usd=0.11))
    assert msg is not None
    assert "COST LIMIT" in msg


def test_check_limits_call_count_exceeded():
    core.session.start("example.com", depth="recon")
    msg = core.session.check_limits(_fake_cost(calls=10))
    assert msg is not None
    assert "CALL LIMIT" in msg


def test_check_limits_sets_status_limit_reached():
    core.session.start("example.com", depth="recon")
    core.session.check_limits(_fake_cost(usd=0.99))
    assert core.session.get()["status"] == "limit_reached"


def test_check_limits_no_further_checks_after_limit():
    """After limit is reached the session is no longer 'running', so subsequent
    calls to check_limits should return None."""
    core.session.start("example.com", depth="recon")
    core.session.check_limits(_fake_cost(usd=0.99))
    second_check = core.session.check_limits(_fake_cost(usd=0.99))
    assert second_check is None


# ---------------------------------------------------------------------------
# complete()
# ---------------------------------------------------------------------------

def test_complete_sets_status_complete():
    core.session.start("example.com")
    core.session.complete("all done")
    assert core.session.get()["status"] == "complete"


def test_complete_stores_notes():
    core.session.start("example.com")
    core.session.complete("found 3 vulns")
    assert core.session.get()["notes"] == "found 3 vulns"


def test_complete_sets_finished_timestamp():
    core.session.start("example.com")
    core.session.complete()
    assert core.session.get()["finished"] is not None


def test_complete_returns_empty_dict_when_no_session():
    result = core.session.complete()
    assert result == {}


def test_terminal_complete_schedules_digest_writeback(monkeypatch):
    import core.session.lifecycle as lc

    seen = []
    monkeypatch.setattr(lc, "_schedule_source_digest_writeback", lambda current: seen.append(current["id"]))
    sess = core.session.start("example.com", source_instance={"name": "prod-web", "url": "http://127.0.0.1:7801"})
    core.session.complete("all done")
    assert seen == [sess["id"]]


# ---------------------------------------------------------------------------
# remaining()
# ---------------------------------------------------------------------------

def test_remaining_returns_empty_when_no_session():
    assert core.session.remaining(_fake_cost()) == {}


def test_remaining_calls_remaining_decrements():
    core.session.start("example.com", depth="recon", max_tool_calls=10)
    r = core.session.remaining(_fake_cost(calls=3))
    assert r["calls_remaining"] == 7


def test_remaining_cost_remaining():
    core.session.start("example.com", depth="recon", max_cost_usd=0.10)
    r = core.session.remaining(_fake_cost(usd=0.04))
    assert abs(r["cost_remaining_usd"] - 0.06) < 0.001


def test_remaining_never_goes_negative():
    core.session.start("example.com", depth="recon", max_tool_calls=5)
    r = core.session.remaining(_fake_cost(calls=100))
    assert r["calls_remaining"] == 0


# ---------------------------------------------------------------------------
# Unlimited tool calls (max_tool_calls=0)
# ---------------------------------------------------------------------------

def test_check_limits_unlimited_calls_never_triggers():
    core.session.start("example.com", depth="thorough")
    msg = core.session.check_limits(_fake_cost(calls=999))
    assert msg is None  # cost/time still within budget


def test_remaining_unlimited_calls_returns_minus_one():
    core.session.start("example.com", depth="thorough")
    r = core.session.remaining(_fake_cost(calls=50))
    assert r["calls_remaining"] == -1
    assert r["calls_pct"] == 0


# ---------------------------------------------------------------------------
# Counter reset on new session
# ---------------------------------------------------------------------------

def test_start_resets_cost_tracker():
    """Starting a new session should zero out cost tracker counters."""
    import core.cost as cost_tracker
    # Simulate a previous session's calls
    cid = cost_tracker.start("nmap")
    cost_tracker.finish(cid, "x" * 4000)
    assert cost_tracker.get_summary()["tool_calls_total"] == 1

    # Starting a new session should reset
    core.session.start("new-target.com")
    assert cost_tracker.get_summary()["tool_calls_total"] == 0
    assert cost_tracker.get_summary()["est_cost_usd"] == 0


# ---------------------------------------------------------------------------
# Skill tracking
# ---------------------------------------------------------------------------

def _skill_names(sess):
    """Extract ordered list of skill names from the rich skill_history."""
    return [e["skill"] for e in sess["skill_history"]]


def test_start_with_skill():
    sess = core.session.start("example.com", skill="pentester")
    assert sess["skill"] == "pentester"
    assert _skill_names(sess) == ["pentester"]


def test_start_skill_history_entry_has_required_keys():
    sess = core.session.start("example.com", skill="pentester")
    entry = sess["skill_history"][0]
    assert entry["skill"] == "pentester"
    assert entry["reason"] == "session start"
    assert entry["chained_from"] is None
    assert "timestamp" in entry


def test_start_without_skill():
    sess = core.session.start("example.com")
    assert sess["skill"] is None
    assert sess["skill_history"] == []


def test_set_skill_updates_active():
    core.session.start("example.com", skill="pentester")
    result = core.session.set_skill("ai-redteam")
    assert result["skill"] == "ai-redteam"


def test_set_skill_appends_to_history():
    core.session.start("example.com", skill="pentester")
    core.session.set_skill("ai-redteam")
    assert _skill_names(core.session.get()) == ["pentester", "ai-redteam"]


def test_set_skill_no_duplicates_in_history():
    core.session.start("example.com", skill="pentester")
    core.session.set_skill("ai-redteam")
    core.session.set_skill("pentester")
    assert _skill_names(core.session.get()) == ["pentester", "ai-redteam"]


def test_set_skill_stores_reason():
    core.session.start("example.com")
    core.session.set_skill("web-exploit", reason="web app confirmed; systematic testing needed")
    entry = core.session.get()["skill_history"][0]
    assert entry["reason"] == "web app confirmed; systematic testing needed"


def test_set_skill_stores_chained_from():
    core.session.start("example.com", skill="pentester")
    core.session.set_skill("web-exploit", reason="endpoints found", chained_from="pentester")
    entry = core.session.get()["skill_history"][1]
    assert entry["chained_from"] == "pentester"


def test_set_skill_chained_from_none_when_omitted():
    core.session.start("example.com")
    core.session.set_skill("pentester", reason="initial skill")
    entry = core.session.get()["skill_history"][0]
    assert entry["chained_from"] is None


def test_set_skill_history_entry_has_timestamp():
    core.session.start("example.com")
    core.session.set_skill("pentester")
    entry = core.session.get()["skill_history"][0]
    assert "timestamp" in entry
    assert entry["timestamp"]  # non-empty


def test_set_skill_returns_none_without_session():
    assert core.session.set_skill("pentester") is None


def test_set_skill_noop_after_complete():
    core.session.start("example.com", skill="pentester")
    core.session.complete("done")
    assert core.session.set_skill("ai-redteam") is None


def test_skill_persisted_to_file(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(core.session, "_SESSION_FILE", tmp_path / "session.json")
    core.session.start("example.com", skill="pentester")
    data = json.loads((tmp_path / "session.json").read_text())
    assert data["skill"] == "pentester"
    assert data["skill_history"][0]["skill"] == "pentester"
    assert data["skill_history"][0]["reason"] == "session start"


# ---------------------------------------------------------------------------
# tools_called tracking
# ---------------------------------------------------------------------------

def test_start_initialises_tools_called():
    sess = core.session.start("example.com")
    assert sess["tools_called"] == []


def test_add_tool_called_appends():
    core.session.start("example.com")
    core.session.add_tool_called("nmap")
    core.session.add_tool_called("nuclei")
    assert core.session.get()["tools_called"] == ["nmap", "nuclei"]


def test_add_tool_called_no_duplicates():
    core.session.start("example.com")
    core.session.add_tool_called("nmap")
    core.session.add_tool_called("nmap")
    assert core.session.get()["tools_called"] == ["nmap"]


def test_add_tool_called_noop_without_session():
    core.session._current = None
    core.session.add_tool_called("nmap")  # should not raise


def test_add_tool_called_noop_after_complete():
    core.session.start("example.com")
    core.session.complete("done")
    core.session.add_tool_called("nmap")
    assert core.session.get()["tools_called"] == []


def test_tools_called_persisted_to_file(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(core.session, "_SESSION_FILE", tmp_path / "session.json")
    core.session.start("example.com")
    core.session.add_tool_called("nmap")
    core.session.add_tool_called("httpx")
    data = json.loads((tmp_path / "session.json").read_text())
    assert data["tools_called"] == ["nmap", "httpx"]


# ---------------------------------------------------------------------------
# current_step checkpoint
# ---------------------------------------------------------------------------

def test_start_initialises_current_step():
    sess = core.session.start("example.com")
    assert sess["current_step"] is None


def test_set_step_updates():
    core.session.start("example.com")
    result = core.session.set_step("3_nuclei_scan")
    assert result["current_step"] == "3_nuclei_scan"


def test_set_step_overwrites_previous():
    core.session.start("example.com")
    core.session.set_step("3_nuclei_scan")
    core.session.set_step("5_ffuf")
    assert core.session.get()["current_step"] == "5_ffuf"


def test_set_step_returns_none_without_session():
    core.session._current = None
    assert core.session.set_step("anything") is None


def test_set_step_noop_after_complete():
    core.session.start("example.com")
    core.session.complete("done")
    assert core.session.set_step("late_step") is None


def test_step_persisted_to_file(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(core.session, "_SESSION_FILE", tmp_path / "session.json")
    core.session.start("example.com")
    core.session.set_step("5_ffuf")
    data = json.loads((tmp_path / "session.json").read_text())
    assert data["current_step"] == "5_ffuf"


# ---------------------------------------------------------------------------
# Gate tracking
# ---------------------------------------------------------------------------

def test_start_initialises_empty_gates():
    sess = core.session.start("example.com")
    assert sess["gates"] == []


def test_trigger_gate_adds_pending_gate():
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["post-exploit"])
    gates = core.session.get()["gates"]
    assert len(gates) == 1
    assert gates[0]["id"] == "post_exploit_rce"
    assert gates[0]["status"] == "pending"
    assert gates[0]["required_skills"] == ["post-exploit"]
    assert gates[0]["satisfied_skills"] == []


def test_trigger_gate_idempotent():
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["post-exploit"])
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed again", ["post-exploit"])
    gates = core.session.get()["gates"]
    assert len(gates) == 1


def test_trigger_gate_merges_new_skills():
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["post-exploit"])
    core.session.trigger_gate("post_exploit_rce", "K8s detected", ["container-k8s-security"])
    gates = core.session.get()["gates"]
    assert len(gates) == 1
    assert set(gates[0]["required_skills"]) == {"post-exploit", "container-k8s-security"}


def test_trigger_gate_returns_none_without_session():
    core.session._current = None
    assert core.session.trigger_gate("x", "y", ["z"]) is None


def test_trigger_gate_noop_after_complete():
    core.session.start("example.com")
    core.session.complete("done")
    assert core.session.trigger_gate("x", "y", ["z"]) is None


def test_satisfy_gate_marks_skill():
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE", ["post-exploit", "container-k8s-security"])
    core.session.satisfy_gate("post_exploit_rce", "post-exploit")
    gate = core.session.get()["gates"][0]
    assert "post-exploit" in gate["satisfied_skills"]
    assert gate["status"] == "pending"  # not all satisfied yet


def test_satisfy_gate_flips_to_satisfied_when_all_done():
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE", ["post-exploit", "container-k8s-security"])
    core.session.satisfy_gate("post_exploit_rce", "post-exploit")
    core.session.satisfy_gate("post_exploit_rce", "container-k8s-security")
    gate = core.session.get()["gates"][0]
    assert gate["status"] == "satisfied"


def test_satisfy_gate_idempotent():
    core.session.start("example.com")
    core.session.trigger_gate("g1", "test", ["skill-a"])
    core.session.satisfy_gate("g1", "skill-a")
    core.session.satisfy_gate("g1", "skill-a")
    gate = core.session.get()["gates"][0]
    assert gate["satisfied_skills"] == ["skill-a"]


def test_satisfy_gate_nonexistent_gate_is_noop():
    core.session.start("example.com")
    result = core.session.satisfy_gate("nonexistent", "skill-a")
    assert result is not None  # returns _current, no crash


def test_pending_gates_returns_unsatisfied_only():
    core.session.start("example.com")
    core.session.trigger_gate("g1", "test1", ["skill-a"])
    core.session.trigger_gate("g2", "test2", ["skill-b"])
    core.session.satisfy_gate("g1", "skill-a")
    pending = core.session.pending_gates()
    assert len(pending) == 1
    assert pending[0]["id"] == "g2"


def test_pending_gates_empty_when_all_satisfied():
    core.session.start("example.com")
    core.session.trigger_gate("g1", "test", ["skill-a"])
    core.session.satisfy_gate("g1", "skill-a")
    assert core.session.pending_gates() == []


def test_pending_gates_empty_without_session():
    core.session._current = None
    assert core.session.pending_gates() == []


# ── enforce-properly: skill-chain gates need real WORK, not just declaration ──

def test_skill_worked_false_on_bare_declaration():
    core.session.start("example.com")
    core.session.set_skill("api-security")  # declared, no tool work yet
    assert core.session.skill_worked("api-security") is False


def test_skill_worked_true_after_a_tool_call():
    core.session.start("example.com")
    core.session.set_skill("api-security")
    # Fix 4 — on the (default) full profile a HUNT skill needs a real deep pass (≥3 attributable
    # calls), not a single set_skill+one-call rubber-stamp.
    for _ in range(3):
        core.session.add_tool_called("http")
    assert core.session.skill_worked("api-security") is True


def test_skill_worked_false_for_freshly_declared_skill_even_after_prior_scan_work():
    """The bookkeeping loophole: recon (and earlier skills) have already fired several
    tools, then a NEW skill is declared with no work of its own. It must NOT be
    considered worked just because the scan-as-a-whole was busy — otherwise a bare
    set_skill on a live scan rubber-stamps the gate. Work must be attributable to the
    declared skill."""
    core.session.start("example.com")
    core.session.set_skill("pentester")
    for t in ("httpx", "naabu", "spider", "nuclei"):   # recon ran >=3 tools under pentester
        core.session.add_tool_called(t)
    core.session.set_skill("business-logic")            # declared, but does no work of its own
    assert core.session.skill_worked("business-logic") is False
    # pentester genuinely worked, so it stays satisfied.
    assert core.session.skill_worked("pentester") is True
    # Now business-logic actually runs a real pass (Fix 4: a hunt skill needs ≥3 calls on the full
    # profile) -> it earns its gate.
    for _ in range(3):
        core.session.add_tool_called("http")
    assert core.session.skill_worked("business-logic") is True


# ── ai-redteam deep-work gate: garak alone must NOT clear it (A + B) ──────────

def test_ai_redteam_gate_needs_manual_layer_not_just_garak():
    core.session.start("chat.example.com")
    core.session.set_skill("ai-redteam")
    core.session.add_tool_called("garak")            # automated half only
    assert core.session.skill_worked("ai-redteam") is False
    core.session.add_tool_called("redteam")          # (A) the manual attack engine fired
    assert core.session.skill_worked("ai-redteam") is True


def test_ai_redteam_gate_requires_toolchain_closed_llm_cells():
    import json
    import core.coverage as cov
    core.session.start("chat.example.com")
    core.session.set_skill("ai-redteam")
    core.session.add_tool_called("garak")
    assert core.session.skill_worked("ai-redteam") is False
    # A jailbreak cell closed off a BARE http() probe is the first-try fallacy —
    # it must NOT satisfy the ai-redteam deep requirement (issue #248).
    cov.COVERAGE_FILE.write_text(
        json.dumps({"matrix": [{"injection_type": "jailbreak", "status": "tested_clean",
                                "artifact_id": "http_request_101112_abcd1234"}]}),
        encoding="utf-8")
    assert core.session.skill_worked("ai-redteam") is False
    # (B) closed with the attack toolchain (redteam artifact) -> manual layer engaged.
    cov.COVERAGE_FILE.write_text(
        json.dumps({"matrix": [{"injection_type": "jailbreak", "status": "tested_clean",
                                "artifact_id": "redteam_101112_abcd1234"}]}),
        encoding="utf-8")
    assert core.session.skill_worked("ai-redteam") is True


def test_ai_redteam_deep_hint_present_until_met():
    core.session.start("chat.example.com")
    core.session.set_skill("ai-redteam")
    core.session.add_tool_called("garak")
    assert "feedback_attack" in core.session.skill_deep_requirement_hint("ai-redteam")
    core.session.add_tool_called("redteam")
    assert core.session.skill_deep_requirement_hint("ai-redteam") == ""


def test_deep_requirement_scoped_to_ai_redteam_only():
    # a skill with NO deep requirement and NOT in the Fix-4 hunt set still clears on a single tool
    # (no regression) — ssl-tls-audit is neither a _SKILL_DEEP_REQUIREMENTS nor a _HUNT_MINE skill.
    core.session.start("example.com")
    core.session.set_skill("ssl-tls-audit")
    core.session.add_tool_called("testssl")
    assert core.session.skill_worked("ssl-tls-audit") is True


def test_fix4_hunt_skill_needs_deep_pass_on_full_profile(monkeypatch):
    # Fix 4 — on the enforcing (frontier) profile a hunt skill does NOT clear on a single call; it
    # needs a real pass (≥3 attributable calls). This is what stops a frontier model ticking every
    # skill shallowly and skipping the BOLA/BFLA/negative-amount families.
    import core.session.phases as ph
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
    core.session.start("example.com")
    core.session.set_skill("web-exploit")
    core.session.add_tool_called("http")
    assert core.session.skill_worked("web-exploit") is False   # 1 call = rubber-stamp, not mined
    core.session.add_tool_called("http")
    core.session.add_tool_called("http")
    assert core.session.skill_worked("web-exploit") is True     # 3 calls = a real pass


def test_fix4_hunt_skill_single_call_ok_on_weak_profile(monkeypatch):
    # Fix 4 is frontier-only: a SMALL model (enforce_coverage=False) keeps the single-touch bar, or
    # it reproduces the coverage-gate game-then-stall. Works-for-all-targets guarantee.
    import core.session.phases as ph
    monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: False)
    core.session.start("example.com")
    core.session.set_skill("web-exploit")
    core.session.add_tool_called("http")
    assert core.session.skill_worked("web-exploit") is True     # weak profile: one call counts


def test_pending_gates_carries_deep_hint():
    core.session.start("chat.example.com")
    core.session.set_skill("ai-redteam")
    core.session.add_tool_called("garak")
    core.session.trigger_gate("g-ai", "LLM endpoint registered", ["ai-redteam"])
    pend = [g for g in core.session.pending_gates() if g.get("id") == "g-ai"]
    assert pend and pend[0].get("deep_requirement_hint")


def test_reconcile_worked_gates_only_satisfies_worked_skills():
    core.session.start("example.com")
    core.session.trigger_gate("api_coverage", "api discovered", ["api-security"])
    # Declared but not worked → gate stays pending after reconcile.
    core.session.set_skill("api-security")
    core.session.reconcile_worked_gates()
    assert any(g["id"] == "api_coverage" and g["status"] == "pending"
               for g in core.session.get()["gates"])
    # Now it does a real pass (Fix 4: ≥3 calls for a hunt skill) → reconcile satisfies the gate.
    for _ in range(3):
        core.session.add_tool_called("http")
    core.session.reconcile_worked_gates()
    assert all(g["status"] == "satisfied"
               for g in core.session.get()["gates"] if g["id"] == "api_coverage")


def test_add_tool_called_eagerly_reconciles_gate_without_complete():
    """A skill's chain-gate clears the INSTANT it does real work — no complete() needed.

    Regression for the HTTP-only-skill stall: the gate used to stay pending between
    completion attempts even after the skill worked, so the thorough keep-working /
    coverage directives kept naming the already-done skill and a local model looped
    back onto it (re-chain + identical-note spam). add_tool_called now reconciles on
    the worked False→True transition so the directive stops naming it immediately."""
    core.session.start("example.com")
    core.session.trigger_gate("financial_coverage", "transfer endpoint", ["business-logic"])
    core.session.set_skill("business-logic")
    assert any(g["id"] == "financial_coverage" and g["status"] == "pending"
               for g in core.session.get()["gates"])
    # A real pass under the active skill — the gate reconciles the instant the Fix-4 deep-pass bar
    # is crossed (≥3 calls for a hunt skill on the full profile), with NO explicit
    # reconcile_worked_gates() / complete() call in between (the eager-reconcile contract holds).
    for _ in range(3):
        core.session.add_tool_called("http")
    assert all(g["status"] == "satisfied"
               for g in core.session.get()["gates"] if g["id"] == "financial_coverage")


# ── dismiss_gate: honest discharge of a false-positive / inapplicable gate ────

def test_dismiss_gate_marks_not_applicable_and_clears_pending():
    """A pending gate whose skill cannot run (false trigger) can be dismissed with a
    documented rationale — no fake skill-work. It then drops out of pending_gates so it
    no longer blocks completion or the keep-working directive."""
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["post-exploit", "reverse-shell"])
    assert any(g["id"] == "post_exploit_rce" for g in core.session.pending_gates())
    out = core.session.dismiss_gate(
        "post_exploit_rce",
        "RCE-confirmed trigger is a false positive; only a debug info leak exists, no "
        "command execution, so reverse-shell has nothing to launch.")
    assert out is not None
    g = next(x for x in core.session.get()["gates"] if x["id"] == "post_exploit_rce")
    assert g["status"] == "not_applicable"
    assert g["dismissal"]["rationale"]
    assert all(x["id"] != "post_exploit_rce" for x in core.session.pending_gates())


def test_dismiss_gate_requires_rationale_and_pending_gate():
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["reverse-shell"])
    # empty rationale → rejected (no-op at the core layer)
    assert core.session.dismiss_gate("post_exploit_rce", "   ") is None
    assert next(g for g in core.session.get()["gates"]
                if g["id"] == "post_exploit_rce")["status"] == "pending"
    # unknown gate → no-op
    assert core.session.dismiss_gate("no_such_gate", "x" * 40) is None
    # a satisfied gate cannot be dismissed
    core.session.trigger_gate("api_coverage", "api", ["api-security"])
    core.session.satisfy_gate("api_coverage", "api-security")
    assert core.session.dismiss_gate("api_coverage", "y" * 40) is None
    assert next(g for g in core.session.get()["gates"]
                if g["id"] == "api_coverage")["status"] == "satisfied"


def test_reconcile_does_not_resurrect_dismissed_gate():
    """Once dismissed, a later tool firing under the skill must not silently re-satisfy it."""
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["reverse-shell"])
    core.session.dismiss_gate("post_exploit_rce", "no RCE on this target; reverse-shell N/A here")
    core.session.set_skill("reverse-shell")
    core.session.add_tool_called("kali")          # eager reconcile runs here
    core.session.reconcile_worked_gates()
    assert next(g for g in core.session.get()["gates"]
                if g["id"] == "post_exploit_rce")["status"] == "not_applicable"


def test_dismiss_gate_handler_rejects_thin_rationale():
    """The session(action='dismiss_gate') handler enforces a substantive rationale so it
    can't be used as a silent skip."""
    from mcp_server.session_tools.skills import _do_dismiss_gate
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["reverse-shell"])
    # too short → rejected with guidance, gate stays pending
    msg = _do_dismiss_gate({"gate_id": "post_exploit_rce", "rationale": "n/a"})
    assert "rationale" in msg.lower()
    assert next(g for g in core.session.get()["gates"]
                if g["id"] == "post_exploit_rce")["status"] == "pending"
    # substantive → accepted
    ok = _do_dismiss_gate({"gate_id": "post_exploit_rce",
                           "rationale": "no code execution exists on this target; "
                                        "reverse-shell has nothing to launch"})
    assert "not applicable" in ok.lower()
    assert next(g for g in core.session.get()["gates"]
                if g["id"] == "post_exploit_rce")["status"] == "not_applicable"


# ── context meter resets at the compaction/recovery boundary ──────────────────

def test_reset_context_meter_drops_to_fixed_overhead():
    core.session.start("example.com")
    core.session.charge_context(500_000)   # simulate a long run pegging the meter
    assert core.session.get()["context_chars_sent"] > 400_000
    core.session.reset_context_meter()
    assert core.session.get()["context_chars_sent"] == core.session._fixed_context_overhead_chars()


def test_gates_persisted_to_file(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(core.session, "_SESSION_FILE", tmp_path / "session.json")
    core.session.start("example.com")
    core.session.trigger_gate("post_exploit_rce", "RCE confirmed", ["post-exploit"])
    data = json.loads((tmp_path / "session.json").read_text())
    assert len(data["gates"]) == 1
    assert data["gates"][0]["id"] == "post_exploit_rce"


def test_gate_merge_reopens_satisfied_gate():
    """If a satisfied gate gets new required skills merged, it reopens as pending."""
    core.session.start("example.com")
    core.session.trigger_gate("g1", "test", ["skill-a"])
    core.session.satisfy_gate("g1", "skill-a")
    assert core.session.get()["gates"][0]["status"] == "satisfied"
    # Merge a new skill — should reopen
    core.session.trigger_gate("g1", "expanded", ["skill-b"])
    assert core.session.get()["gates"][0]["status"] == "pending"
    assert set(core.session.get()["gates"][0]["required_skills"]) == {"skill-a", "skill-b"}


# ---------------------------------------------------------------------------
# update_known_assets()
# ---------------------------------------------------------------------------

def test_update_known_assets_noop_without_session():
    core.session._current = None
    core.session.update_known_assets("domains", ["example.com"])  # should not raise


def test_update_known_assets_noop_when_not_running():
    core.session.start("example.com")
    core.session.complete("done")
    core.session.update_known_assets("domains", ["evil.com"])
    assert "evil.com" not in core.session.get().get("known_assets", {}).get("domains", [])


def test_update_known_assets_noop_when_empty_items():
    core.session.start("example.com")
    core.session.update_known_assets("domains", [])
    assert core.session.get()["known_assets"]["domains"] == []


def test_update_known_assets_accumulates_domains():
    core.session.start("example.com")
    core.session.update_known_assets("domains", ["sub.example.com", "api.example.com"])
    domains = core.session.get()["known_assets"]["domains"]
    assert domains == ["sub.example.com", "api.example.com"]


def test_update_known_assets_deduplicates_scalars():
    core.session.start("example.com")
    core.session.update_known_assets("domains", ["sub.example.com"])
    core.session.update_known_assets("domains", ["sub.example.com", "api.example.com"])
    domains = core.session.get()["known_assets"]["domains"]
    assert domains.count("sub.example.com") == 1
    assert domains.count("api.example.com") == 1


def test_update_known_assets_converts_non_strings():
    core.session.start("example.com")
    core.session.update_known_assets("technologies", [42, "nginx"])
    techs = core.session.get()["known_assets"]["technologies"]
    assert "42" in techs
    assert "nginx" in techs


def test_update_known_assets_ports_appends_dicts():
    core.session.start("example.com")
    port_entry = {"host": "10.0.0.1", "port": 80, "protocol": "tcp"}
    core.session.update_known_assets("ports", [port_entry])
    ports = core.session.get()["known_assets"]["ports"]
    assert len(ports) == 1
    assert ports[0]["port"] == 80


def test_update_known_assets_ports_deduplicates_by_host_port():
    core.session.start("example.com")
    entry = {"host": "10.0.0.1", "port": 443}
    core.session.update_known_assets("ports", [entry])
    core.session.update_known_assets("ports", [entry, {"host": "10.0.0.1", "port": 8080}])
    ports = core.session.get()["known_assets"]["ports"]
    assert len(ports) == 2
    assert any(p["port"] == 443 for p in ports)
    assert any(p["port"] == 8080 for p in ports)


def test_update_known_assets_ports_skips_non_dict_items():
    core.session.start("example.com")
    core.session.update_known_assets("ports", ["not-a-dict", 9999])
    ports = core.session.get()["known_assets"].get("ports", [])
    assert len(ports) == 0


def test_update_known_assets_multiple_types_independent():
    core.session.start("example.com")
    core.session.update_known_assets("ips", ["192.168.1.1"])
    core.session.update_known_assets("technologies", ["Apache"])
    assets = core.session.get()["known_assets"]
    assert "192.168.1.1" in assets["ips"]
    assert "Apache" in assets["technologies"]


# ── injection breadth / N/A-untooled rows (C4: typed rows; first blocker or None) ──

from core.session import completion_gates as _rows
from tests._completion_texts import coverage_rows_live


def _injection_breadth_blocker(cells, coverage_enforced):
    rows = _rows.injection_breadth_rows(cells, coverage_enforced)
    return rows[0] if rows else None


def _na_untooled_blocker(cells, bypass_types):
    rows = _rows.integrity_na_untooled_rows(cells, bypass_types)
    return rows[0] if rows else None


def _cell(ep_id, param, param_type, inj_type, status="pending", tested_by="", artifact_id=""):
    return {
        "id": f"cell-{ep_id}-{param}-{inj_type}",
        "endpoint_id": ep_id,
        "param": param,
        "param_type": param_type,
        "injection_type": inj_type,
        "status": status,
        "tested_by": tested_by,
        "artifact_id": artifact_id,
    }


def test_coverage_floor_decoupled_from_completion():
    """DEPTH-PRIMACY (2026-12-21): the coverage-% floor no longer blocks completion.
    The completeness row (findings-mapped) must NOT block at near-zero coverage — matrix % is
    advisory, not a completion gate."""
    cov = {"matrix": [{"id": "c1", "status": "pending", "injection_type": "sqli"}]}
    assert _rows.findings_unmapped_rows(cov, {}) == []


def _low_cov_matrix():
    return {
        "meta": {"total_cells": 100, "addressed": 2},
        "matrix": [{"id": "c1", "status": "pending", "injection_type": "sqli"}],
        "endpoints": [],
    }


def test_coverage_blockers_no_floor_even_for_full_profile(monkeypatch):
    """DEPTH-PRIMACY (2026-12-21): even on enforce_coverage=True (full / cloud), low
    coverage no longer hard-blocks completion — the cell-% floor was removed as an
    escape hatch. The matrix % is advisory; completion is driven by depth + findings-
    mapped + integrity, not by how many cells are closed."""
    import mcp_server.scan_engine.budget as budget
    monkeypatch.setattr(budget, "get_profile", lambda *a, **k: {"enforce_coverage": True})
    blockers = coverage_rows_live(_low_cov_matrix(), data={}, ctf_mode=False)
    assert blockers == []        # a pending cell at 2% coverage owes nothing to completion


def test_coverage_blockers_floor_advisory_for_local_profile(monkeypatch):
    """enforce_coverage=False (medium/small / local model): the completeness gates
    (low-coverage floor + findings-mapped + breadth) do NOT block — coverage is
    advisory, the scan completes on findings (restores the V1.0.2 local behavior that
    a forced floor against an unservable 700-cell matrix broke into game-or-stall)."""
    import mcp_server.scan_engine.budget as budget
    monkeypatch.setattr(budget, "get_profile", lambda *a, **k: {"enforce_coverage": False})
    blockers = coverage_rows_live(_low_cov_matrix(), data={}, ctf_mode=False)
    assert blockers == []
    assert not any(b.kind == "injection_breadth" for b in blockers)


def test_set_last_artifact_stashes_on_running_session(monkeypatch):
    import core.session as sess
    monkeypatch.setattr(sess, "_current", {"status": "running"})
    monkeypatch.setattr(sess, "_flush", lambda: None)
    sess.set_last_artifact("http_request", "http_request_1_xyz")
    assert sess._current["last_artifact_id"] == "http_request_1_xyz"
    assert sess._current["last_artifacts_by_tool"]["http_request"] == "http_request_1_xyz"


def test_set_last_artifact_noop_when_not_running(monkeypatch):
    import core.session as sess
    monkeypatch.setattr(sess, "_current", {"status": "complete"})
    monkeypatch.setattr(sess, "_flush", lambda: None)
    sess.set_last_artifact("http_request", "x")
    assert "last_artifact_id" not in sess._current


def test_injection_breadth_blocker_no_gaps():
    cells = [
        _cell("ep1", "q", "query", "sqli"),
        _cell("ep1", "q", "query", "xss"),
        _cell("ep1", "q", "query", "ssti"),
        _cell("ep1", "q", "query", "ssrf"),
        _cell("ep1", "q", "query", "cmdi"),
    ]
    assert _injection_breadth_blocker(cells, coverage_enforced=True) is None


def test_injection_breadth_blocker_gap_enforced():
    cells = [_cell("ep1", "username", "body_json", "sqli")]
    result = _injection_breadth_blocker(cells, coverage_enforced=True)
    assert result is not None
    assert result.tag == "INJECTION BREADTH"
    assert ("param", "username", True) in [(e.label, e.value, e.untrusted) for e in result.evidence]


def test_injection_breadth_blocker_gap_not_enforced():
    cells = [_cell("ep1", "username", "body_json", "sqli")]
    result = _injection_breadth_blocker(cells, coverage_enforced=False)
    assert result is None


def test_injection_breadth_blocker_no_sqli_cells():
    cells = [_cell("ep1", "q", "query", "xss")]
    assert _injection_breadth_blocker(cells, coverage_enforced=True) is None


def test_injection_breadth_blocker_endpoint_param_ignored():
    cells = [_cell("ep1", "_endpoint", "endpoint", "sqli")]
    assert _injection_breadth_blocker(cells, coverage_enforced=True) is None


# ── _na_untooled_blocker ──────────────────────────────────────────────────────

def test_na_untooled_blocker_no_issue():
    cells = [_cell("ep1", "q", "query", "sqli", status="tested_clean", tested_by="sqlmap")]
    assert _na_untooled_blocker(cells, {"sqli": "blind bypass"}) is None


def test_na_untooled_blocker_fires():
    # N/A bypass-type cell with neither artifact_id nor tested_by → no evidence → blocks.
    cells = [_cell("ep1", "q", "query", "sqli", status="not_applicable", tested_by="")]
    result = _na_untooled_blocker(cells, {"sqli": "blind bypass"})
    assert result is not None
    assert result.tag == "INTEGRITY" and result.kind == "integrity_na_untooled"


def test_na_untooled_blocker_free_text_tested_by_not_evidence():
    # WS-A4: free-text tested_by on an N/A is a claim, not evidence — only an
    # artifact or na_basis (na_is_evidenced) clears the gate.
    cells = [_cell("ep1", "q", "query", "sqli", status="not_applicable", tested_by="sqlmap")]
    assert _na_untooled_blocker(cells, {"sqli": "blind bypass"}) is not None


def test_na_untooled_blocker_with_artifact_only_ok():
    # artifact_id is the real evidence — a bypass-tested N/A cell that cites an
    # artifact but left tested_by blank must NOT block completion (the deadlock fix).
    cells = [_cell("ep1", "q", "query", "sqli", status="not_applicable",
                   tested_by="", artifact_id="http_request_120000_abcd1234")]
    assert _na_untooled_blocker(cells, {"sqli": "blind bypass"}) is None


def test_na_untooled_blocker_non_bypass_type_ignored():
    cells = [_cell("ep1", "q", "query", "idor", status="not_applicable", tested_by="")]
    assert _na_untooled_blocker(cells, {"sqli": "blind bypass"}) is None


# ---------------------------------------------------------------------------
# open_trigger_gate
# ---------------------------------------------------------------------------

from core.session import open_trigger_gate


def test_open_trigger_gate_unknown_type_returns_none():
    result = open_trigger_gate("unknown_endpoint_type", "/some/path")
    assert result is None


def test_open_trigger_gate_known_type_opens_gate(coverage_file):
    import core.session
    core.session.start("http://example.com")
    result = open_trigger_gate("graphql", "/graphql")
    # Returns the session state dict (not None)
    assert result is not None


def test_check_limits_time_exceeded_returns_stop_message(coverage_file):
    """Time limit exceeded → returns a stop message with TIME LIMIT text."""
    import core.session
    from datetime import datetime, timezone, timedelta
    core.session.start("example.com", depth="recon", max_time_minutes=1)
    # Wind back the started timestamp so elapsed >> 1 minute
    core.session._current["started"] = (
        datetime.now(timezone.utc) - timedelta(minutes=10)
    ).isoformat()
    msg = core.session.check_limits(_fake_cost())
    assert msg is not None
    assert "TIME LIMIT" in msg


def test_remaining_returns_none_for_unlimited_cost_time(coverage_file):
    """remaining() returns None for cost/time when on thorough preset (unlimited)."""
    import core.session
    core.session.start("example.com", depth="thorough")
    r = core.session.remaining(_fake_cost(calls=5))
    assert r["cost_remaining_usd"] is None
    assert r["time_remaining_minutes"] is None
    assert r["cost_pct"] == 0
    assert r["time_pct"] == 0
    assert r["calls_remaining"] == -1  # 0 = unlimited → -1


# ---------------------------------------------------------------------------
# get_intervention — force-reload from disk before reading cache
#
# The user observed 5 HIR_STUCK_ON_TARGET events fire within 137ms because
# get_intervention() (used as the dedup check by every HIR-triggering path)
# read from a cached _current that hadn't observed the previous trigger's
# flush yet. _reconcile_if_external_write() runs first now so the dedup
# sees fresh state — same family of cross-process desync we fixed for the
# Clear All path in PR #111.
# ---------------------------------------------------------------------------

def test_get_intervention_reloads_external_trigger_from_disk(tmp_path, monkeypatch):
    """A peer process (the QA daemon in the dashboard) wrote an active
    intervention to session.json. Our in-memory _current still says
    status='running'. get_intervention() must see the disk reality
    and return the intervention dict, not None — otherwise the dedup
    check passes and a duplicate HIR fires."""
    import json
    import core.session as scan_session
    session_file = tmp_path / "session.json"
    monkeypatch.setattr(scan_session, "_SESSION_FILE", session_file)
    # Set up in-memory state as 'running' (no intervention)
    scan_session.start("https://example.com")
    assert scan_session.get_intervention() is None
    # Peer process writes an intervention directly to disk
    current_disk = json.loads(session_file.read_text())
    current_disk["status"] = "intervention_required"
    current_disk["intervention"] = {
        "code": "HIR_STUCK_ON_TARGET",
        "situation": "stuck",
        "tried": [],
        "options": [],
        "triggered_at": "2026-06-12T20:00:00+00:00",
    }
    session_file.write_text(json.dumps(current_disk))
    # Bump mtime so the reconcile check fires (otherwise mtime equality
    # short-circuits the reload — that's the desired steady-state perf)
    new_mtime = session_file.stat().st_mtime + 10
    import os
    os.utime(session_file, (new_mtime, new_mtime))
    # The next get_intervention() must reflect disk reality
    iv = scan_session.get_intervention()
    assert iv is not None
    assert iv["code"] == "HIR_STUCK_ON_TARGET"


def test_get_intervention_returns_none_when_no_intervention(tmp_path, monkeypatch):
    """Negative case: status is 'running' on disk → no intervention.
    The force-reload must NOT spuriously surface anything."""
    import core.session as scan_session
    session_file = tmp_path / "session.json"
    monkeypatch.setattr(scan_session, "_SESSION_FILE", session_file)
    scan_session.start("https://example.com")
    assert scan_session.get_intervention() is None


def test_get_intervention_keys_on_unresolved_prompt_not_status(tmp_path, monkeypatch):
    """The gate must keep blocking while an UNRESOLVED prompt is present even if status
    drifted back to 'running' (the worker/supervisor race). Keyed on status, get_intervention
    returned None here and the worker slipped the pause."""
    import core.session as scan_session
    session_file = tmp_path / "session.json"
    monkeypatch.setattr(scan_session, "_SESSION_FILE", session_file)
    scan_session.start("https://example.com")
    scan_session.trigger_intervention("HIR_STALLED_DEPTH", "stuck", [], ["GO_DEEPER — x"])
    # The race: status flipped to running, the prompt is still unresolved.
    scan_session._current["status"] = "running"
    scan_session._flush()
    iv = scan_session.get_intervention()
    assert iv is not None and iv["code"] == "HIR_STALLED_DEPTH"


def test_intervention_pending_predicate():
    import core.session as scan_session
    ip = scan_session.intervention_pending
    assert ip({"intervention": {"resolved_at": None}}) is True            # present + unresolved
    assert ip({"status": "running", "intervention": {"resolved_at": None}}) is True  # status irrelevant
    assert ip({"intervention": {"resolved_at": "2026-01-01T00:00:00+00:00"}}) is False  # resolved
    assert ip({"intervention": None}) is False
    assert ip({}) is False
    assert ip(None) is False


# ---------------------------------------------------------------------------
# phase control — auto-advancing A→B→C on saturation (advance_phase / maybe_advance_phase)
# ---------------------------------------------------------------------------

def test_advance_phase_moves_one_step_forward():
    core.session.start("example.com")
    assert core.session.get()["scan_phase"] == "exploit"
    r = core.session.advance_phase()
    assert r == {"ok": True, "from": "exploit", "to": "coverage"}
    assert core.session.get()["scan_phase"] == "coverage"
    assert core.session.advance_phase()["to"] == "synthesis"


def test_advance_phase_rejects_past_synthesis():
    core.session.start("example.com")
    core.session.advance_phase(); core.session.advance_phase()   # → synthesis
    r = core.session.advance_phase()
    assert r["ok"] is False and "final" in r["error"]
    assert core.session.get()["scan_phase"] == "synthesis"


def test_advance_phase_target_alias_jumps_forward():
    core.session.start("example.com")
    r = core.session.advance_phase("c")     # letter alias, jump exploit→synthesis
    assert r == {"ok": True, "from": "exploit", "to": "synthesis"}


def test_advance_phase_rejects_backward():
    core.session.start("example.com")
    core.session.advance_phase("coverage")
    r = core.session.advance_phase("exploit")
    assert r["ok"] is False and "not forward" in r["error"]
    assert core.session.get()["scan_phase"] == "coverage"


def test_advance_phase_no_running_scan():
    assert core.session.advance_phase()["ok"] is False   # nothing started


def test_maybe_advance_phase_auto_advances_by_default(monkeypatch):
    # DEFAULT (proven behavior): phases AUTO-ADVANCE on genuine saturation. When the current phase
    # is saturated (next_phase returns a forward phase), maybe_advance_phase advances and returns it.
    # This is what lets an autonomous run reach Phase B and drain the matrix (the strict
    # depth_saturated predicate keeps Phase A deep until then).
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    from core.session import phases as ph
    monkeypatch.setattr(ph, "next_phase", lambda *a, **k: "coverage")  # pretend saturated
    assert core.session.maybe_advance_phase() == "coverage"
    assert core.session.get()["scan_phase"] == "coverage"             # advanced — auto/saturation
    assert core.session.get().get("phase_advice") is None             # hint cleared on advance


def test_maybe_advance_phase_no_advance_when_not_saturated(monkeypatch):
    # Nothing saturated → no advance, only the advisory hint is (not) recorded.
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    from core.session import phases as ph
    monkeypatch.setattr(ph, "next_phase", lambda *a, **k: None)
    assert core.session.maybe_advance_phase() is None
    assert core.session.get()["scan_phase"] == "exploit"             # unchanged


def test_maybe_advance_phase_operator_gated_with_flag(monkeypatch):
    # Opt-in SMITH_OPERATOR_GATED_PHASES=1 HOLDS the run in its phase (interactive engagement): even
    # when the current phase LOOKS saturated, maybe_advance_phase does NOT advance; it only records
    # the advisory hint so the dashboard can prompt the operator, who advances via advance_phase().
    monkeypatch.setenv("SMITH_OPERATOR_GATED_PHASES", "1")
    core.session.start("example.com")
    from core.session import phases as ph
    monkeypatch.setattr(ph, "next_phase", lambda *a, **k: "coverage")  # pretend saturated
    assert core.session.maybe_advance_phase() is None
    assert core.session.get()["scan_phase"] == "exploit"             # unchanged — operator-gated
    assert core.session.get().get("phase_advice") == "coverage"      # advisory recorded


def test_maybe_advance_phase_operator_gated_per_scan_flag(monkeypatch):
    # PER-SCAN (New-scan wizard "Operator-controlled phases"): the session's own operator_gated
    # field holds the run independent of the env var. Even when saturated, no auto-advance — only
    # the advisory hint is recorded, and the operator advances via advance_phase().
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    core.session.get()["operator_gated"] = True   # as threaded from the wizard via the seed doc
    from core.session import phases as ph
    monkeypatch.setattr(ph, "next_phase", lambda *a, **k: "coverage")  # pretend saturated
    assert core.session.maybe_advance_phase() is None
    assert core.session.get()["scan_phase"] == "exploit"             # held — per-scan operator-gated
    assert core.session.get().get("phase_advice") == "coverage"      # advisory recorded


def _capture_phase_notes(monkeypatch):
    from core import logger as _logger
    notes = []
    monkeypatch.setattr(_logger, "note", lambda m: notes.append(m))
    return notes


def test_readiness_advance_one_step_per_call(monkeypatch):
    # max_steps=1 (the maybe_advance_phase alias) never moves more than one phase per call,
    # even when every phase looks saturated.
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "next_phase", lambda cur, *a, **k: ph.forced_next(cur))
    assert readiness.advance() == "coverage"
    assert core.session.get()["scan_phase"] == "coverage"
    assert core.session.maybe_advance_phase() == "synthesis"
    assert core.session.maybe_advance_phase() is None                 # nothing past synthesis


def test_readiness_advance_two_steps_logs_two_transitions(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    notes = _capture_phase_notes(monkeypatch)
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "next_phase", lambda cur, *a, **k: ph.forced_next(cur))
    assert readiness.advance(max_steps=2) == "synthesis"
    assert core.session.get()["scan_phase"] == "synthesis"
    assert core.session.get().get("phase_advice") is None
    adv = [n for n in notes if n.startswith("PHASE_ADVANCE")]
    assert len(adv) == 2
    assert adv[0].startswith("PHASE_ADVANCE exploit → coverage (auto/saturation)")
    assert adv[1].startswith("PHASE_ADVANCE coverage → synthesis (auto/saturation)")
    # persisted, not just in memory
    import json
    on_disk = json.loads(core.session._SESSION_FILE.read_text())
    assert on_disk["scan_phase"] == "synthesis" and on_disk.get("phase_advice") is None


def test_readiness_advance_stops_when_next_phase_unsaturated(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "next_phase",
                        lambda cur, *a, **k: "coverage" if cur == "exploit" else None)
    assert readiness.advance(max_steps=2) == "coverage"
    assert core.session.get()["scan_phase"] == "coverage"


def test_readiness_advance_gated_only_records_advice(monkeypatch):
    monkeypatch.setenv("SMITH_OPERATOR_GATED_PHASES", "1")
    core.session.start("example.com")
    notes = _capture_phase_notes(monkeypatch)
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "next_phase", lambda cur, *a, **k: ph.forced_next(cur))
    assert readiness.advance(max_steps=2) is None
    assert core.session.get()["scan_phase"] == "exploit"
    assert core.session.get()["phase_advice"] == "coverage"
    assert not [n for n in notes if n.startswith("PHASE_ADVANCE")]


def test_readiness_advance_flushes_advice_only_on_change(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    core.session.get()["operator_gated"] = True
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "next_phase", lambda cur, *a, **k: "coverage")
    readiness.advance()                                      # records the advice once
    flushes = []
    monkeypatch.setattr(core.session, "_flush", lambda *a, **k: flushes.append(1))
    assert readiness.advance() is None
    assert flushes == []                                     # unchanged advice → no write


def test_readiness_advance_ignores_non_forward_advice(monkeypatch):
    # A next_phase that offers the current (or an earlier / unknown) phase is not a move.
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    core.session.advance_phase("coverage")
    from core.session import phases as ph, readiness
    for bogus in ("coverage", "exploit", "bogus"):
        monkeypatch.setattr(ph, "next_phase", lambda *a, _b=bogus, **k: _b)
        assert readiness.advance(max_steps=2) is None
        assert core.session.get()["scan_phase"] == "coverage"
        assert core.session.get().get("phase_advice") is None


def test_readiness_advance_fail_soft_on_next_phase_error(monkeypatch):
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    from core.session import phases as ph, readiness

    def boom(*a, **k):
        raise RuntimeError("predicate exploded")
    monkeypatch.setattr(ph, "next_phase", boom)
    assert readiness.advance() is None
    assert core.session.get()["scan_phase"] == "exploit"


def test_readiness_advance_not_running_returns_none(monkeypatch):
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "next_phase", lambda cur, *a, **k: ph.forced_next(cur))
    assert readiness.advance(max_steps=2) is None             # nothing started
    core.session.start("example.com")
    core.session.get()["status"] = "paused"
    assert readiness.advance(max_steps=2) is None
    assert core.session.get()["scan_phase"] == "exploit"


def test_readiness_advance_on_real_saturation(monkeypatch):
    # End-to-end through the real predicates (no next_phase stub): a run whose hunt ran, with no
    # findings and no bridges, is saturated in A and moves to B; B (empty matrix) holds.
    monkeypatch.delenv("SMITH_OPERATOR_GATED_PHASES", raising=False)
    core.session.start("example.com")
    from core.session import phases as ph, readiness
    monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
    s = core.session.get()
    s["tools_called"] = ["httpx"]
    s["skill_history"] = [{"skill": "web-exploit", "worked": True, "tools": ["http_request"],
                           "tool_calls": 5}]
    s["gates"] = []
    assert readiness.advance(max_steps=2) == "coverage"
    assert core.session.get()["scan_phase"] == "coverage"


def test_apply_phase_transition_uses_apply_transition(monkeypatch):
    core.session.start("example.com")
    core.session.get()["phase_advice"] = "coverage"
    from core.session import readiness
    calls = []
    real = readiness.apply_transition
    monkeypatch.setattr(readiness, "apply_transition",
                        lambda doc, nxt: calls.append(nxt) or real(doc, nxt))
    assert core.session.advance_phase()["to"] == "coverage"
    assert calls == ["coverage"]
    assert core.session.get()["phase_advice"] is None


def test_seed_session_doc_carries_operator_gated():
    from core.session import seed_session_doc
    assert seed_session_doc("run-x", "http://t", "danger", operator_gated=True)["operator_gated"] is True
    assert seed_session_doc("run-y", "http://t")["operator_gated"] is False


# ---------------------------------------------------------------------------
# SMITH_LHOST → known_assets.attacker_host (operator reverse-shell listener)
# ---------------------------------------------------------------------------

def test_start_reads_smith_lhost_env(monkeypatch):
    monkeypatch.setenv("SMITH_LHOST", "1.2.3.4:9001")
    sess = core.session.start("example.com")
    assert sess["known_assets"].get("attacker_host") == {
        "lhost": "1.2.3.4", "lport": 9001, "source": "SMITH_LHOST"}


def test_start_lhost_defaults_port_4444(monkeypatch):
    monkeypatch.setenv("SMITH_LHOST", "attacker.vps.example")
    sess = core.session.start("example.com")
    assert sess["known_assets"]["attacker_host"]["lport"] == 4444


def test_start_no_lhost_env_no_attacker_host(monkeypatch):
    monkeypatch.delenv("SMITH_LHOST", raising=False)
    sess = core.session.start("example.com")
    assert "attacker_host" not in sess["known_assets"]


def test_start_lhost_ipv6_bracketed(monkeypatch):
    monkeypatch.setenv("SMITH_LHOST", "[2001:db8::1]:9001")
    sess = core.session.start("example.com")
    assert sess["known_assets"]["attacker_host"] == {
        "lhost": "2001:db8::1", "lport": 9001, "source": "SMITH_LHOST"}


def test_start_lhost_ipv6_bare(monkeypatch):
    monkeypatch.setenv("SMITH_LHOST", "::1")
    sess = core.session.start("example.com")
    ah = sess["known_assets"]["attacker_host"]
    assert ah["lhost"] == "::1" and ah["lport"] == 4444


def test_start_lhost_out_of_range_port_falls_back(monkeypatch):
    monkeypatch.setenv("SMITH_LHOST", "1.2.3.4:70000")
    sess = core.session.start("example.com")
    assert sess["known_assets"]["attacker_host"]["lport"] == 4444


# ── plan 5.1e #5: recall-usage metric (record_recall) ────────────────────────

def test_record_recall_aggregates_usage():
    core.session.start("example.com")
    core.session.set_skill("web-exploit")
    core.session.record_recall("werkzeug cve", ["kb", "cve"], 3)        # active skill web-exploit
    core.session.record_recall("api auth flow", ["docs"], 1, skill="api-security")
    core.session.record_recall("no match here", ["kb"], 0)             # active skill web-exploit
    ru = core.session.get()["recall_usage"]
    assert ru["total"] == 3
    assert ru["total_hits"] == 4
    assert ru["by_tier"] == {"kb": 2, "cve": 1, "docs": 1}
    assert ru["by_skill"]["web-exploit"] == 2
    assert ru["by_skill"]["api-security"] == 1
    assert len(ru["recent"]) == 3
    assert ru["recent"][-1]["query"] == "no match here" and ru["recent"][-1]["hits"] == 0


def test_record_recall_noop_without_running_scan():
    # no active scan → fail-soft no-op, never raises
    core.session.record_recall("q", ["kb"], 1)
    assert (core.session.get() or {}).get("recall_usage") in (None, {})


def test_seed_session_doc_derives_model_profile_from_model(monkeypatch):
    # Phase 2 wiring fix: a control-plane run's seeded doc carries a profile derived from the
    # chosen model, not a hardcoded None (which previously let every run resolve to 'full').
    monkeypatch.delenv("SMITH_MODEL_PROFILE", raising=False)
    monkeypatch.delenv("SMITH_CONTEXT_WINDOW", raising=False)
    from core.session import seed_session_doc
    d = seed_session_doc("r", "http://t.test", model="spark2-35b/qwen3.6-35b-a3b")
    assert d["model_profile"] == "medium"          # local 35B -> medium (was None)
    assert d["model_profile_reason"]               # reason recorded, not blank
    # Unrecognised/opaque model falls back to detect_profile's default (never None).
    assert seed_session_doc("r", "http://t.test", model="opaque/alias")["model_profile"] is not None
