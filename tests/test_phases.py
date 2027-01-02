"""Three-phase scan model — saturation predicates (core/session/phases.py)."""
import pytest
import core.session.phases as ph


def _sess(**kw):
    base = {"scan_phase": "exploit",
            "tool_invocations": [{"tool": "httpx"}, {"tool": "spider"}],
            "skill_history": [{"skill": "web-exploit", "worked": True}]}   # hunt genuinely ran
    base.update(kw)
    return base


# A genuine primitive_unblock bridge: provider "p" unblocks the blocked finding "f1" (the default
# _crit id) — what ph.bridge_items returns for an unattempted bridge between real findings.
REAL_BRIDGE = {"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "f1",
               "primitive": "network"}


def _crit(title="Confirmed SQLi", **kw):
    f = {"id": kw.get("id", "f1"), "severity": "critical", "title": title, "description": ""}
    f.update(kw)
    return f


class TestPhaseState:
    def test_default_is_exploit(self):
        assert ph.current_phase({}) == "exploit"
        assert ph.current_phase(None) == "exploit"
        assert ph.current_phase({"scan_phase": "coverage"}) == "coverage"
        assert ph.current_phase({"scan_phase": "bogus"}) == "exploit"  # unknown → default


class TestReconWiring:
    def test_tools_run_reads_tools_called_scanner_names(self):
        # REGRESSION (BUG A): recon scanners are recorded in `tools_called` as SCANNER names
        # (httpx/nmap/...), while tool_invocations[].tool holds DISPATCHER names
        # (http_request/kali). _tools_run must union BOTH — reading only tool_invocations left
        # _recon_done permanently False on real scans (scanner names never appear there), so
        # depth_saturated was always False and the advisory hint could never fire.
        s = {"scan_phase": "exploit",
             "tools_called": ["httpx", "naabu", "nuclei", "ffuf", "spider", "kali"],
             "tool_invocations": [{"tool": "http_request"}, {"tool": "kali"}],
             "skill_history": [{"skill": "web-exploit", "worked": True}]}
        assert "httpx" in ph._tools_run(s)
        assert ph._recon_done(s) is True

    def test_recon_done_false_when_only_dispatcher_names(self):
        s = {"tools_called": [], "tool_invocations": [{"tool": "http_request"}]}
        assert ph._recon_done(s) is False


class TestForcedNext:
    def test_forward_only_and_stops_at_synthesis(self):
        assert ph.forced_next("exploit") == "coverage"
        assert ph.forced_next("coverage") == "synthesis"
        assert ph.forced_next("synthesis") is None
        assert ph.forced_next("bogus") == "coverage"   # unknown → treat as start


class TestDepthSaturation:
    def _fd(self, findings, chains=None):
        return {"findings": findings, "chains": chains or []}

    def test_no_recon_no_hunt_never_saturates(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        s = {"scan_phase": "exploit", "tool_invocations": [], "skill_history": []}
        assert ph.depth_saturated(s, self._fd([_crit()])) is False

    def test_hunt_rubber_stamp_does_not_count(self, monkeypatch):
        # set_skill without attributable work (worked flag unset) must NOT count as the hunt.
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        s = _sess(skill_history=[{"skill": "web-exploit"}])   # declared, never worked
        assert ph.depth_saturated(s, self._fd([])) is False

    def test_hardened_target_saturates_once_hunt_ran(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        # recon + hunt genuinely ran, no high-value findings → depth exhausted → advance
        assert ph.depth_saturated(_sess(), self._fd([{"id": "x", "severity": "low"}])) is True

    def test_non_web_target_can_saturate(self, monkeypatch):
        # REGRESSION (blocker): a network/AD/cloud/mobile scan runs no httpx and no web skill —
        # it must still be able to leave Phase A, not wedge forever.
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        s = {"scan_phase": "exploit", "tool_invocations": [{"tool": "nmap"}],
             "skill_history": [{"skill": "network-assess", "worked": True}]}
        assert ph.depth_saturated(s, self._fd([_crit(title="RCE via code execution")])) is True

    # ── Skill-exhaustion bar (Phase A runs the FULL applicable-skill sweep, not just one) ──
    def test_owed_skill_gate_blocks_saturation(self, monkeypatch):
        # The deep hunt ran ONE skill (web-exploit) but a discovered surface opened a param-fuzz
        # gate that hasn't worked → depth is NOT exhausted, keep hunting (don't drift to breadth).
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
        s = _sess(gates=[{"id": "params", "status": "pending",
                          "required_skills": ["param-fuzz"], "satisfied_skills": []}])
        assert ph.depth_saturated(s, self._fd([])) is False

    def test_all_gate_skills_worked_saturates(self, monkeypatch):
        # Every applicable skill did real work → the deep sweep is complete → advance. Judged by
        # the per-skill bar itself (F4: gates.skill_worked_in — on the full profile a hunt skill
        # must have MINED its surface, >=3 attributable calls), so a gate still marked 'pending'
        # (reconcile not yet run) does not falsely block.
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
        s = _sess(skill_history=[{"skill": "web-exploit", "worked": True, "tool_calls": 5},
                                 {"skill": "param-fuzz", "worked": True, "tool_calls": 3}],
                  gates=[{"id": "params", "status": "pending",
                          "required_skills": ["param-fuzz"], "satisfied_skills": []}])
        assert ph.depth_saturated(s, self._fd([])) is True

    def test_satisfied_gate_never_blocks(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
        s = _sess(gates=[{"id": "g", "status": "satisfied",
                          "required_skills": ["reverse-shell"], "satisfied_skills": ["reverse-shell"]}])
        assert ph.depth_saturated(s, self._fd([])) is True

    def test_weak_profile_keeps_single_skill_bar(self, monkeypatch):
        # On a weak local profile the full-sweep requirement is dropped (else the small model
        # game-then-stalls) — an owed gate does NOT hold Phase A.
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: False)
        s = _sess(gates=[{"id": "params", "status": "pending",
                          "required_skills": ["param-fuzz"], "satisfied_skills": []}])
        assert ph.depth_saturated(s, self._fd([])) is True

    def test_unpursued_high_blocks_saturation(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        # a plain confirmed critical with no chain / lead / terminal text → still to pursue
        assert ph.depth_saturated(_sess(), self._fd([_crit()])) is False

    def test_pursued_via_terminal_text(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        assert ph.depth_saturated(_sess(), self._fd([_crit(title="RCE via code execution on /x")])) is True

    def test_pursued_via_dismissed_lead(self, monkeypatch):
        # Generic criterion-3 discharge: a NON-foothold high is 'pursued' by a free-text dismissed
        # lead (lenient, so synthesis stays drainable). A foothold class has the stricter proof bar
        # (TestFootholdWeaponizationGate); use a non-foothold finding here to test the generic path.
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        f = _crit(title="IDOR on /account/{id}",
                  escalation_leads=[{"lead": "no further escalation path", "status": "dismissed"}])
        assert ph.depth_saturated(_sess(), self._fd([f])) is True

    def test_pursued_via_chain(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        # A NON-foothold high in a chain is pursued (criterion 3). A foothold-class finding
        # (SQLi/LFI/…) has a stricter bar — mere chain membership no longer discharges it; see
        # TestFootholdWeaponizationGate.
        fd = self._fd([_crit(id="f1", title="IDOR on /account/{id}")],
                      chains=[{"steps": [{"from_finding_id": "f1", "to_finding_id": "f2"}]}])
        assert ph.depth_saturated(_sess(), fd) is True

    def test_open_bridge_blocks_saturation(self, monkeypatch):
        # a provable bridge (real provider → real blocked finding) left unattempted
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [REAL_BRIDGE])
        fd = self._fd([_crit(title="RCE via code execution"),
                       {"id": "p", "severity": "medium", "title": "SSRF in /fetch", "description": ""}])
        assert ph.depth_saturated(_sess(), fd) is False


class TestFootholdWeaponizationGate:
    """Generic depth-primacy gate (core/session/phases.py): a confirmed foothold CLASS
    (SQLi/LFI·traversal·XXE/cmdi/SSTI/deser/upload) keeps Phase A open until it is weaponized
    to a code-exec terminal (a PROVEN chain) or dismissed (a documented dead-end lead). Keyed
    on vuln class, deduped by class, enforced only on the deep profile. This is the structural
    fix for the regression where a confirmed SQLi was never driven to RCE."""
    def _fd(self, findings, chains=None):
        return {"findings": findings, "chains": chains or []}

    # ── pure classifier ──────────────────────────────────────────────────────
    def test_foothold_class_detection(self):
        assert ph._foothold_class({"title": "SQL Injection in /login"}) == "sqli"
        assert ph._foothold_class({"injection_type": "traversal", "title": "x"}) == "file_read"
        assert ph._foothold_class({"injection_type": "ssti", "title": "x"}) == "ssti"
        assert ph._foothold_class({"title": "Local File Inclusion via ?page"}) == "file_read"
        assert ph._foothold_class({"title": "Reflected XSS in search"}) is None   # not a foothold class
        assert ph._foothold_class({"title": "Wildcard CORS"}) is None

    def test_description_payload_enumeration_does_not_misclassify(self):
        # Regression (run-9170f613 deadlock): a Stored XSS finding whose DESCRIPTION enumerates
        # example payloads of OTHER classes ("...command injection payloads (;id)...") must NOT be
        # classified as a cmdi foothold — the title names XSS, so it is XSS. Before the fix this
        # single false positive wedged the Phase-A foothold gate on a phantom, un-weaponizable
        # "cmdi" class, trapping the run at 5% matrix until the operator intervened.
        f = {"id": "x", "severity": "high",
             "title": "Stored XSS — Unsanitized Input in Transfer Description Field",
             "description": "XSS payloads (<script>alert(1)</script>), SSTI payloads ({{7*7}}), "
                            "and command injection payloads (;id) are all stored as-is."}
        assert ph._foothold_class(f) is None
        assert ph.unweaponized_foothold_classes(self._fd([f])) == set()

    def test_title_foothold_marker_wins_over_nonfoothold_mention(self):
        # The title names a foothold (ssti) → ssti wins over the incidental "XSS" mention.
        assert ph._foothold_class({"title": "SSTI leading to XSS in template name"}) == "ssti"

    def test_description_fallback_still_classifies_untitled_foothold(self):
        # A real foothold whose TITLE omits the class is still caught via the description fallback
        # (keeps the gate's teeth — this is the test_codeexec_chain_discharges_class finding shape).
        assert ph._foothold_class({"title": "Remote Code Execution via COPY FROM PROGRAM",
                                   "description": "os command exec"}) == "cmdi"

    def test_unweaponized_fires_on_bare_sqli(self):
        f = {"id": "f1", "severity": "critical", "title": "SQL Injection in /login — auth bypass"}
        assert ph.unweaponized_foothold_classes(self._fd([f])) == {"sqli"}

    def test_freetext_dismissal_does_NOT_discharge_class(self, monkeypatch):
        # Fix 1 (depth-primacy): a free-text 'blocked'/'no further' dismissal with NO proof-of-
        # attempt artifact no longer discharges a critical foothold — that was the gaming hole
        # (efb9 stood down a provable Werkzeug RCE / SSRF / SQLi with a sentence). The model must
        # weaponize (file a code-exec chain) or PROVE the dead-end with an attempt artifact.
        monkeypatch.setattr(ph, "_artifact_on_disk", lambda a: False)
        f1 = {"id": "f1", "severity": "critical", "title": "SQL Injection in /login",
              "escalation_leads": [{"lead": "role not superuser, no file-read", "status": "dismissed"}]}
        f2 = {"id": "f2", "severity": "critical", "title": "SQL Injection in /search"}
        assert ph.unweaponized_foothold_classes(self._fd([f1, f2])) == {"sqli"}

    def test_dismissal_with_proof_artifact_discharges_class(self, monkeypatch):
        # dedup by class: dismissing ONE SQLi with a PROVEN attempt discharges the whole SQLi class.
        monkeypatch.setattr(ph, "_artifact_on_disk", lambda a: a == "exec_sandbox_120000_deadbeef")
        f1 = {"id": "f1", "severity": "critical", "title": "SQL Injection in /login",
              "escalation_leads": [{"lead": "not superuser — COPY FROM PROGRAM denied",
                                    "status": "dismissed",
                                    "artifact_id": "exec_sandbox_120000_deadbeef"}]}
        f2 = {"id": "f2", "severity": "critical", "title": "SQL Injection in /search"}
        assert ph.unweaponized_foothold_classes(self._fd([f1, f2])) == set()

    def test_artifact_id_embedded_in_lead_prose_discharges(self, monkeypatch):
        # Forgiving path: the proof artifact id may be embedded in the free-text lead/result the
        # model emits, not only a structured field — as long as it exists on disk.
        monkeypatch.setattr(ph, "_artifact_on_disk", lambda a: a == "kali_131542_0a1b2c3d")
        f = {"id": "f1", "severity": "high", "title": "SQL Error Disclosure on /register",
             "escalation_leads": "Dead end: sqlmap kali_131542_0a1b2c3d found no injectable param."}
        assert ph.unweaponized_foothold_classes(self._fd([f])) == set()

    def test_bare_string_dead_end_does_NOT_discharge_class(self, monkeypatch):
        # A bare free-text dead-end with no artifact id does NOT discharge (Fix 1).
        monkeypatch.setattr(ph, "_artifact_on_disk", lambda a: False)
        f = {"id": "f1", "severity": "high", "title": "SQL Error Disclosure on /register",
             "escalation_leads": "Dead end: error-based only, sqlmap found no injectable param."}
        assert ph.unweaponized_foothold_classes(self._fd([f])) == {"sqli"}

    def test_bare_string_pending_note_does_not_discharge(self):
        # a vague/aspirational string is NOT a resolution — it must not silently discharge
        f = {"id": "f1", "severity": "critical", "title": "SQL Injection in /login",
             "escalation_leads": "Looks interesting, should try pg_read next."}
        assert ph.unweaponized_foothold_classes(self._fd([f])) == {"sqli"}

    def test_codeexec_chain_discharges_class(self):
        sqli = {"id": "f1", "severity": "critical", "title": "SQL Injection in /login"}
        rce = {"id": "f2", "severity": "critical",
               "title": "Remote Code Execution via COPY FROM PROGRAM", "description": "os command exec"}
        fd = self._fd([sqli, rce], chains=[{"terminal_impact": "remote code execution on DB host",
                                            "steps": [{"from_finding_id": "f1", "to_finding_id": "f2"}]}])
        assert ph.unweaponized_foothold_classes(fd) == set()

    def test_app_layer_chain_does_NOT_discharge_class(self):
        # the loophole being closed: SQLi→admin→takeover is a real chain but does NOT weaponize
        # the SQLi (terminal is 'account takeover', not code-exec)
        sqli = {"id": "f1", "severity": "critical", "title": "SQL Injection in /login — admin takeover"}
        admin = {"id": "f2", "severity": "critical", "title": "Admin account takeover", "description": ""}
        fd = self._fd([sqli, admin], chains=[{"terminal_impact": "full account takeover",
                                              "steps": [{"from_finding_id": "f1", "to_finding_id": "f2"}]}])
        assert ph.unweaponized_foothold_classes(fd) == {"sqli"}

    # ── integration with depth_saturated ─────────────────────────────────────
    def test_blocks_saturation_on_deep_profile(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
        # SQLi swept into an app-layer takeover chain → 'pursued' by criterion 3, but still owes
        # weaponization → Phase A stays open on the deep profile.
        sqli = _crit(id="f1", title="SQL Injection in /login — admin takeover")
        admin = {"id": "f2", "severity": "critical", "title": "Admin account takeover", "description": ""}
        fd = self._fd([sqli, admin], chains=[{"terminal_impact": "full account takeover",
                                              "steps": [{"from_finding_id": "f1", "to_finding_id": "f2"}]}])
        assert ph.depth_saturated(_sess(), fd) is False

    def test_weak_profile_does_not_enforce_foothold_gate(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: False)
        sqli = _crit(id="f1", title="SQL Injection in /login — admin takeover")
        admin = {"id": "f2", "severity": "critical", "title": "Admin account takeover", "description": ""}
        fd = self._fd([sqli, admin], chains=[{"terminal_impact": "full account takeover",
                                              "steps": [{"from_finding_id": "f1", "to_finding_id": "f2"}]}])
        assert ph.depth_saturated(_sess(), fd) is True   # weak profile keeps the lighter bar

    def test_weaponized_foothold_saturates(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
        sqli = _crit(id="f1", title="SQL Injection in /login")
        rce = {"id": "f2", "severity": "critical",
               "title": "Remote Code Execution via COPY FROM PROGRAM", "description": "os command exec"}
        fd = self._fd([sqli, rce], chains=[{"terminal_impact": "remote code execution",
                                            "steps": [{"from_finding_id": "f1", "to_finding_id": "f2"}]}])
        assert ph.depth_saturated(_sess(), fd) is True

    def test_non_foothold_high_unaffected(self, monkeypatch):
        monkeypatch.setattr(ph, "bridge_items", lambda fd, bridges=None: [])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: True)
        # a non-foothold high (XSS) that's pursued via a lead → the foothold gate must not block
        f = _crit(title="Stored XSS in profile name",
                  escalation_leads=[{"lead": "no RCE path", "status": "dismissed"}])
        assert ph.depth_saturated(_sess(), self._fd([f])) is True


class TestLateralPivotBridge:
    """open_bridges counts an un-pivoted SSRF/RCE-reached internal host (a lateral_pivot) as an
    open bridge, and it drains through the SAME agent-controllable signals as primitive_unblock —
    so the internal-pivot obligation is real but can never wedge."""

    def _patch_reach_graph(self, monkeypatch, via="ssrf"):
        from core.graph import model as m
        import core.graph as cg

        def make_graph():
            g = m.Graph()
            g.add_node("host:perimeter", m.HOST, "perimeter.test")
            g.add_node("finding:ssrf", m.FINDING, "SSRF in /fetch", severity="high")
            g.add_edge("finding:ssrf", "host:perimeter", m.FOUND_ON)
            g.add_node("host:10.0.0.9", m.HOST, "10.0.0.9", discovered=True, via=via)
            g.add_edge("finding:ssrf", "host:10.0.0.9", m.REACHES, via=via)
            return g
        monkeypatch.setattr(cg, "build_graph", make_graph)

    def _fd(self, **extra):
        f = {"id": "ssrf", "title": "SSRF in /fetch",
             "description": "server-side request forgery reaches internal 10.0.0.9",
             "severity": "high", "status": "confirmed"}
        f.update(extra.pop("finding", {}))
        return {"findings": [f], "chains": extra.get("chains", [])}

    def test_unpivoted_reach_is_an_open_bridge(self, monkeypatch):
        self._patch_reach_graph(monkeypatch)
        fd = self._fd()
        assert ph.open_bridges(fd) == 1
        assert ph.synthesis_saturated(fd) is False

    def test_dismissed_lead_drains_it(self, monkeypatch):
        self._patch_reach_graph(monkeypatch)
        fd = self._fd(finding={"escalation_leads": [{"lead": "pivot", "status": "dismissed"}]})
        assert ph.open_bridges(fd) == 0 and ph.synthesis_saturated(fd) is True

    def test_filed_chain_drains_it(self, monkeypatch):
        self._patch_reach_graph(monkeypatch)
        fd = self._fd(chains=[{"steps": [{"from_finding_id": "ssrf", "to_finding_id": "ssrf"}]}])
        assert ph.open_bridges(fd) == 0

    def test_false_positive_source_never_holds(self, monkeypatch):
        self._patch_reach_graph(monkeypatch)
        fd = self._fd(finding={"status": "false_positive"})
        assert ph.open_bridges(fd) == 0

    def test_recon_reach_is_not_a_bridge(self, monkeypatch):
        self._patch_reach_graph(monkeypatch, via="recon")   # breadth, not a pivot lead
        assert ph.open_bridges(self._fd()) == 0

    def _patch_paired_reach_graph(self, monkeypatch):
        """SSRF reaches an internal host that ALSO carries its own finding → a 2-finding
        lateral_pivot [ssrf (source), redis (terminal)]."""
        from core.graph import model as m
        import core.graph as cg

        def make_graph():
            g = m.Graph()
            g.add_node("host:perimeter", m.HOST, "perimeter.test")
            g.add_node("finding:ssrf", m.FINDING, "SSRF in /fetch", severity="high")
            g.add_edge("finding:ssrf", "host:perimeter", m.FOUND_ON)
            g.add_node("host:10.0.0.9", m.HOST, "10.0.0.9", discovered=True, via="ssrf")
            g.add_edge("finding:ssrf", "host:10.0.0.9", m.REACHES, via="ssrf")
            g.add_node("finding:redis", m.FINDING, "Unauth Redis on 10.0.0.9", severity="critical")
            g.add_edge("finding:redis", "host:10.0.0.9", m.FOUND_ON)
            return g
        monkeypatch.setattr(cg, "build_graph", make_graph)

    def _paired_fd(self, source_extra=None, term_extra=None):
        src = {"id": "ssrf", "title": "SSRF in /fetch", "description": "reaches internal 10.0.0.9",
               "severity": "high", "status": "confirmed"}
        src.update(source_extra or {})
        term = {"id": "redis", "title": "Unauth Redis on 10.0.0.9", "description": "",
                "severity": "critical", "status": "confirmed"}
        term.update(term_extra or {})
        return {"findings": [src, term], "chains": []}

    def test_paired_bridge_open_when_neither_end_pursued(self, monkeypatch):
        self._patch_paired_reach_graph(monkeypatch)
        assert ph.open_bridges(self._paired_fd()) == 1

    def test_paired_bridge_drained_by_dismissing_the_pivot_SOURCE(self, monkeypatch):
        # Fix 6b: the terminal (redis) is NOT pursued, but the model documents the pivot mechanism
        # as a dead-end on the SSRF SOURCE ("metadata creds unreachable / pod isolated"). That must
        # zero the bridge — otherwise a provable-impossible internal pivot wedges synthesis forever
        # (the efb9 stall: coverage drained, phase=synthesis, open_bridges never reaches 0).
        self._patch_paired_reach_graph(monkeypatch)
        fd = self._paired_fd(source_extra={
            "escalation_leads": [{"lead": "pivot reaches host but service unreachable from pod",
                                  "status": "dismissed"}]})
        assert ph.open_bridges(fd) == 0 and ph.synthesis_saturated(fd) is True


class TestCoverageSaturation:
    def test_pending_cells_not_saturated(self):
        assert ph.coverage_saturated({"matrix": [
            {"status": "pending", "injection_type": "sqli"}, {"status": "vulnerable"}]}) is False

    def test_in_progress_blocks_saturation(self):
        # in_progress = started, not concluded → must NOT count as drained
        assert ph.coverage_saturated({"matrix": [
            {"status": "in_progress", "injection_type": "xss"}, {"status": "tested_clean"}]}) is False

    def test_all_closed_saturated(self):
        assert ph.coverage_saturated({"matrix": [
            {"status": "tested_clean", "injection_type": "sqli"}, {"status": "vulnerable"}]}) is True

    def test_no_autocloser_pending_does_not_pin_phase_b(self):
        # rate_limit/jwt/race/... have no autocloser and are expected to linger — must not
        # prevent B→C, else coverage never saturates.
        assert ph.coverage_saturated({"matrix": [
            {"status": "pending", "injection_type": "rate_limit"},
            {"status": "pending", "injection_type": "jwt"},
            {"status": "tested_clean", "injection_type": "sqli"}]}) is True

    def test_empty_matrix_not_saturated(self):
        assert ph.coverage_saturated({"matrix": []}) is False   # nothing built yet

    def test_candidate_pending_does_not_pin_phase_b(self):
        # issue #180: candidate (unconfirmed wordlist) cells can never be closed —
        # they must not block B→C, else phantom endpoints wedge completion forever.
        assert ph.coverage_saturated({"matrix": [
            {"status": "pending", "injection_type": "sqli", "candidate": True},
            {"status": "pending", "injection_type": "cors", "candidate": True},
            {"status": "tested_clean", "injection_type": "sqli"}]}) is True

    def test_confirmed_pending_still_blocks_despite_candidates(self):
        # a real, confirmed pending cell still pins the phase even when candidates exist
        assert ph.coverage_saturated({"matrix": [
            {"status": "pending", "injection_type": "sqli", "candidate": True},
            {"status": "pending", "injection_type": "xss"}]}) is False


class TestTransitions:
    def test_forward_only(self, monkeypatch):
        monkeypatch.setattr(ph, "depth_saturated", lambda s, fd: True)
        monkeypatch.setattr(ph, "coverage_saturated", lambda m: True)
        assert ph.next_phase("exploit", {}, {}, {}) == "coverage"
        assert ph.next_phase("coverage", {}, {}, {}) == "synthesis"
        assert ph.next_phase("synthesis", {}, {}, {}) is None       # terminal phase

    def test_no_advance_when_unsaturated(self, monkeypatch):
        monkeypatch.setattr(ph, "depth_saturated", lambda s, fd: False)
        assert ph.next_phase("exploit", {}, {}, {}) is None


class TestPhaseCompletionBlocker:
    def test_blocks_before_synthesis(self, monkeypatch):
        # C4: the typed phase row over a readiness (the string shim is gone). A pure read: it
        # must never advance the phase itself (complete() advances once).
        from core.session import readiness
        from core.session.completion_gates import phase_open_rows
        monkeypatch.setattr(readiness, "advance",
                            lambda **k: pytest.fail("phase blocker must not advance"))
        for phase, tag in (("exploit", "PHASE A NOT COMPLETE"),
                           ("coverage", "PHASE B NOT COMPLETE"), ("synthesis", None)):
            rows = phase_open_rows(readiness.Readiness(phase=phase, enforce_deep=True))
            assert [b.tag for b in rows] == ([tag] if tag else [])


class TestOpenBridgesWedgeCure:
    """open_bridges() must only count GENUINE, un-pursued unblock obligations — phantom candidate
    bridges (endpoints that are not real confirmed findings) are what wedged Phase A forever."""

    def _patch(self, monkeypatch, bridges):
        import core.graph as g
        monkeypatch.setattr(g, "build_graph", lambda *a, **k: object())
        monkeypatch.setattr(g, "candidate_chains", lambda graph: bridges)

    def test_phantom_candidate_not_counted(self, monkeypatch):
        # Neither endpoint resolves to a real finding → not a real obligation → 0.
        self._patch(monkeypatch, [{"kind": "primitive_unblock", "provider_id": "ghost1", "blocked_id": "ghost2"}])
        fd = {"findings": [], "chains": []}
        assert ph.open_bridges(fd) == 0

    def test_real_unpursued_bridge_counts(self, monkeypatch):
        self._patch(monkeypatch, [{"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "b"}])
        fd = {"findings": [{"id": "p", "severity": "high", "title": "SSRF", "description": ""},
                           {"id": "b", "severity": "high", "title": "internal panel", "description": ""}],
              "chains": []}
        assert ph.open_bridges(fd) == 1

    def test_pursued_blocked_end_discharges_bridge(self, monkeypatch):
        # blocked end reads as a terminal (RCE) → _pursued → discharged even without a filed chain.
        self._patch(monkeypatch, [{"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "b"}])
        fd = {"findings": [{"id": "p", "severity": "high", "title": "SSRF", "description": ""},
                           {"id": "b", "severity": "critical", "title": "Remote code execution via upload", "description": ""}],
              "chains": []}
        assert ph.open_bridges(fd) == 0

    def test_false_positive_endpoint_not_counted(self, monkeypatch):
        self._patch(monkeypatch, [{"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "b"}])
        fd = {"findings": [{"id": "p", "severity": "high", "title": "SSRF", "description": ""},
                           {"id": "b", "severity": "high", "title": "panel", "description": "", "status": "false_positive"}],
              "chains": []}
        assert ph.open_bridges(fd) == 0

    def test_dismissed_lead_discharges_bridge(self, monkeypatch):
        self._patch(monkeypatch, [{"kind": "primitive_unblock", "provider_id": "p", "blocked_id": "b"}])
        fd = {"findings": [{"id": "p", "severity": "high", "title": "SSRF", "description": ""},
                           {"id": "b", "severity": "high", "title": "panel", "description": "",
                            "escalation_leads": [{"status": "dismissed"}]}],
              "chains": []}
        assert ph.open_bridges(fd) == 0

    def test_depth_saturates_once_wedge_cured(self, monkeypatch):
        # Full finished-scan fixture: recon+hunt ran, skills not enforced, lone high is pursued,
        # the only candidate bridge is phantom → open_bridges 0 → depth_saturated True.
        self._patch(monkeypatch, [{"kind": "primitive_unblock", "provider_id": "ghost", "blocked_id": "ghost2"}])
        monkeypatch.setattr(ph, "_enforce_deep_skills", lambda: False)
        sess = _sess()
        fd = {"findings": [{"id": "f1", "severity": "critical",
                            "title": "SQLi to OS command execution", "description": ""}],
              "chains": []}
        assert ph.depth_saturated(sess, fd) is True


class TestCredReuseBridge:
    """cred_reuse bridges (a credential-LEAK finding + a confirmed same-host finding) are
    obligated like the other bridges: prove the leak->authenticate->target chain, or dismiss it
    with a documented dead-end. Only a HIGH/CRITICAL target is obligated (high-confidence), and
    the target being pursued via some OTHER route does NOT discharge it — the teeth are 'prove
    THIS cred chain, or say why not', the chaining discipline a breadth-first model skips."""

    def _patch(self, monkeypatch, bridges):
        import core.graph as g
        monkeypatch.setattr(g, "build_graph", lambda *a, **k: object())
        monkeypatch.setattr(g, "candidate_chains", lambda graph: bridges)

    def _b(self, leaker="lk", target="tg"):
        return {"kind": "cred_reuse", "leaker_id": leaker, "target_id": target,
                "finding_ids": [leaker, target]}

    def _fd(self, target_sev="critical", target_extra=None, leaker_extra=None, chains=None):
        lk = {"id": "lk", "severity": "high", "title": "Secrets leak in /debug",
              "description": "", "status": "confirmed"}
        lk.update(leaker_extra or {})
        tg = {"id": "tg", "severity": target_sev, "title": "Admin API",
              "description": "", "status": "confirmed"}
        tg.update(target_extra or {})
        return {"findings": [lk, tg], "chains": chains or []}

    def test_real_unproven_cred_chain_counts(self, monkeypatch):
        self._patch(monkeypatch, [self._b()])
        assert ph.open_bridges(self._fd()) == 1

    def test_low_sev_target_not_obligated(self, monkeypatch):
        # high-confidence only: a leaked cred into a low-sev surface never wedges the phase.
        self._patch(monkeypatch, [self._b()])
        assert ph.open_bridges(self._fd(target_sev="low")) == 0
        assert ph.open_bridges(self._fd(target_sev="medium")) == 0

    def test_filed_chain_over_both_ends_discharges(self, monkeypatch):
        self._patch(monkeypatch, [self._b()])
        fd = self._fd(chains=[{"steps": [{"from_finding_id": "lk", "to_finding_id": "tg"}]}])
        assert ph.open_bridges(fd) == 0

    def test_dismissed_lead_on_either_end_discharges(self, monkeypatch):
        self._patch(monkeypatch, [self._b()])
        assert ph.open_bridges(
            self._fd(leaker_extra={"escalation_leads": [{"status": "dismissed"}]})) == 0
        assert ph.open_bridges(
            self._fd(target_extra={"escalation_leads": [{"status": "done"}]})) == 0

    def test_target_pursued_elsewhere_does_NOT_discharge(self, monkeypatch):
        # the teeth: the target sits in a DIFFERENT filed chain (not with the leaker), so the
        # leak->auth->target chain is still unproven → the obligation stands.
        self._patch(monkeypatch, [self._b()])
        fd = self._fd(chains=[{"steps": [{"from_finding_id": "other", "to_finding_id": "tg"}]}])
        assert ph.open_bridges(fd) == 1

    def test_phantom_or_false_positive_end_not_counted(self, monkeypatch):
        self._patch(monkeypatch, [self._b()])
        assert ph.open_bridges(
            self._fd(leaker_extra={"status": "false_positive"})) == 0
        self._patch(monkeypatch, [self._b(target="ghost")])
        assert ph.open_bridges(self._fd()) == 0


def test_cred_reuse_obligation_states_its_own_discharge_rule():
    """It showed the generic bridge wording, which says pursuing the target is enough."""
    from core.session import readiness as rd
    fd = {"findings": [{"id": "lk", "severity": "low", "status": "confirmed"},
                       {"id": "tg", "severity": "high", "status": "confirmed"}], "chains": []}
    (o,) = rd._bridge_obligations(fd, [{"kind": "cred_reuse", "leaker_id": "lk", "target_id": "tg"}])
    assert (o.why, o.discharged_by) == rd.CRED_REUSE_TEXT
    assert {e.label for e in o.evidence} <= rd.EVIDENCE_LABELS
