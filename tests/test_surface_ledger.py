"""
PR-C — Surface-Coverage Ledger.

Covers:
  * ledger record / pending / dedup + snapshot + untracked-skill no-op
  * discovered-population from a registered AI endpoint, a host (credential) asset,
    and a CVE finding
  * covered-attribution via add_tool_called with an active skill (exact match,
    single-instance fallback, and no over-claim when ambiguous)
  * complete() emits skipped_surfaces and still completes (NON-BLOCKING)
  * GET /api/skill-usage response shape (PR-E depends on it)

The ledger is advisory + fail-soft, so these assert behaviour, never that it blocks.
"""
import json

import pytest
from fastapi.testclient import TestClient

from core.session import host_reach
import core.session as session
from core.session import surface_ledger as ledger


def _running(**extra) -> dict:
    """A minimal running-session _current dict with a surface_coverage map."""
    base = {
        "status": "running",
        "skill": None,
        "surface_coverage": {},
        "gates": [],
        "deferred_gates": [],
        "skill_history": [],
        "tools_called": [],
    }
    base.update(extra)
    return base


# ── 1. record / pending / dedup / snapshot ──────────────────────────────────────

def test_record_pending_dedup_and_snapshot(monkeypatch):
    monkeypatch.setattr(session, "_current", _running())

    ledger.record_discovered("ai-redteam", "/tutor/chat")
    ledger.record_discovered("ai-redteam", "/tutor/chat")   # dedup — idempotent
    ledger.record_discovered("ai-redteam", "/admin/chat")

    assert ledger.pending("ai-redteam") == ["/tutor/chat", "/admin/chat"]

    ledger.record_covered("ai-redteam", "/tutor/chat")
    ledger.record_covered("ai-redteam", "/tutor/chat")      # dedup
    assert ledger.pending("ai-redteam") == ["/admin/chat"]

    snap = ledger.snapshot()
    assert snap["ai-redteam"]["unit"] == "ai_endpoint"
    assert snap["ai-redteam"]["discovered"] == ["/tutor/chat", "/admin/chat"]
    assert snap["ai-redteam"]["covered"] == ["/tutor/chat"]
    # snapshot is a copy — mutating it must not touch session state
    snap["ai-redteam"]["discovered"].append("/mutated")
    assert ledger.snapshot()["ai-redteam"]["discovered"] == ["/tutor/chat", "/admin/chat"]


def test_untracked_skill_is_ignored(monkeypatch):
    monkeypatch.setattr(session, "_current", _running())
    ledger.record_discovered("pentester", "/anything")   # not a re-triggerable skill
    assert "pentester" not in ledger.snapshot()
    assert ledger.pending("pentester") == []


def test_attribute_covered_skips_deep_pivot_host_unit(monkeypatch):
    """A promoted internal host must NOT be credited covered just because a tool fired against it
    while a host-unit skill (network-assess) was active — deep-pivot host coverage is gated on a
    GENUINE reach (host_reach.credit). Without this, Phase A false-saturates with hosts that
    were only NAMED by a (direct, timed-out) scan, draining the deep-pivot obligation unscanned."""
    host = "postgres-svc.vuln-bank-db.svc.cluster.local"
    monkeypatch.setattr(session, "_current", _running(skill="network-assess"))
    ledger.record_discovered("network-assess", host)
    # a tool firing against the host while network-assess is active must NOT cover it
    ledger.attribute_covered("nmap", host)
    assert host in host_reach.pending()
    # only a genuine reach (host_reach.credit) clears the deep-pivot obligation
    host_reach.credit({host: "reached"})
    assert host not in host_reach.pending()


def test_no_session_is_safe(monkeypatch):
    monkeypatch.setattr(session, "_current", None)
    # No crash, empty results.
    ledger.record_discovered("ai-redteam", "/x")
    ledger.record_covered("ai-redteam", "/x")
    ledger.attribute_covered("nmap", "1.2.3.4")
    assert ledger.pending("ai-redteam") == []
    assert ledger.snapshot() == {}
    assert ledger.pending_overview() == []
    assert ledger.advisory_line() == ""


# ── 2. discovered-population from the existing discovery signals ──────────────────

@pytest.mark.asyncio
async def test_discovered_from_ai_endpoint(monkeypatch, coverage_file):
    import core.coverage.operations as ops
    monkeypatch.setattr(session, "_current", _running())

    res = await ops.add_endpoint(
        "/tutor/chat", "POST",
        [{"name": "message", "type": "llm_prompt"}], discovered_by="spider")

    assert res["new_cells"] > 0
    assert "/tutor/chat" in ledger.pending("ai-redteam")


@pytest.mark.asyncio
async def test_discovered_auth_endpoint_is_credential_audit(monkeypatch, coverage_file):
    import core.coverage.operations as ops
    monkeypatch.setattr(session, "_current", _running())

    await ops.add_endpoint("/login", "POST",
                           [{"name": "password", "type": "body_json"}], discovered_by="spider")

    pend = ledger.pending("credential-audit")
    assert pend == ["web:/login"]


def test_discovered_from_host_credential_asset(monkeypatch):
    monkeypatch.setattr(session, "_current",
                        _running(target="10.0.0.7", known_assets={}))

    session.update_known_assets("credentials", [{"username": "admin", "password": "pw"}])

    for skill in ("post-exploit", "lateral-movement", "reverse-shell"):
        assert "10.0.0.7" in ledger.pending(skill), skill


@pytest.mark.asyncio
async def test_discovered_from_cve_finding(monkeypatch, findings_file):
    import core.findings as findings
    monkeypatch.setattr(session, "_current", _running())

    await findings.add_finding("RCE", "critical", "10.0.0.7", "desc", "evidence",
                               cve="CVE-2024-1234")

    assert ledger.pending("analyze-cve") == ["CVE-2024-1234"]
    assert ledger.pending("metasploit") == ["CVE-2024-1234"]


# ── 3. covered-attribution via add_tool_called (the gates.py hook) ───────────────

def test_covered_attribution_exact_match(monkeypatch):
    """Non-host units are covered by the exact-match tool-attribution path."""
    monkeypatch.setattr(session, "_current", _running(
        skill="ai-redteam",
        skill_history=[{"skill": "ai-redteam", "worked": False}],
        surface_coverage={"ai-redteam": {
            "unit": "ai_endpoint", "discovered": ["/a/chat", "/b/chat"], "covered": []}},
    ))

    session.add_tool_called("redteam", "http://t.example/a/chat")

    assert "/a/chat" not in ledger.pending("ai-redteam")   # covered
    assert "/b/chat" in ledger.pending("ai-redteam")       # untouched


def test_host_unit_tool_firing_is_reach_gated(monkeypatch):
    """A HOST-unit (deep-pivot) skill is NOT covered by a tool merely firing against the host —
    host coverage is reach-gated (host_reach.credit), so Phase A can't false-saturate."""
    monkeypatch.setattr(session, "_current", _running(
        skill="post-exploit",
        skill_history=[{"skill": "post-exploit", "worked": False}],
        surface_coverage={"post-exploit": {
            "unit": "host", "discovered": ["10.0.0.7", "10.0.0.8"], "covered": []}},
    ))

    session.add_tool_called("nmap", "10.0.0.7")

    assert "10.0.0.7" in ledger.pending("post-exploit")   # NOT covered by a tool firing
    assert "10.0.0.8" in ledger.pending("post-exploit")


def test_covered_attribution_url_path_for_ai(monkeypatch):
    monkeypatch.setattr(session, "_current", _running(
        skill="ai-redteam",
        skill_history=[{"skill": "ai-redteam", "worked": False}],
        surface_coverage={"ai-redteam": {
            "unit": "ai_endpoint", "discovered": ["/tutor/chat"], "covered": []}},
    ))

    session.add_tool_called("redteam", "http://target.example/tutor/chat")

    assert ledger.pending("ai-redteam") == []


def test_covered_attribution_single_instance_fallback(monkeypatch):
    monkeypatch.setattr(session, "_current", _running(
        skill="analyze-cve",
        skill_history=[{"skill": "analyze-cve", "worked": False}],
        surface_coverage={"analyze-cve": {
            "unit": "cve", "discovered": ["CVE-2024-1234"], "covered": []}},
    ))

    # No derivable target → fall back to the single discovered instance.
    session.add_tool_called("metasploit", "")

    assert ledger.pending("analyze-cve") == []


def test_covered_attribution_no_overclaim_when_ambiguous(monkeypatch):
    monkeypatch.setattr(session, "_current", _running(
        skill="post-exploit",
        skill_history=[{"skill": "post-exploit", "worked": False}],
        surface_coverage={"post-exploit": {
            "unit": "host", "discovered": ["10.0.0.7", "10.0.0.8"], "covered": []}},
    ))

    # Unmatched target + >1 discovered instance → attribute NOTHING (keep surfacing).
    session.add_tool_called("kali", "curl http://example.org/")

    assert set(ledger.pending("post-exploit")) == {"10.0.0.7", "10.0.0.8"}


def test_covered_attribution_noop_when_skill_untracked(monkeypatch):
    monkeypatch.setattr(session, "_current", _running(
        skill="pentester",
        surface_coverage={"ai-redteam": {
            "unit": "ai_endpoint", "discovered": ["/chat"], "covered": []}},
    ))
    session.add_tool_called("nmap", "/chat")
    assert ledger.pending("ai-redteam") == ["/chat"]   # untouched — active skill not tracked


# ── 4. advisory surfacer ─────────────────────────────────────────────────────────

def test_pending_overview_and_advisory_line(monkeypatch):
    monkeypatch.setattr(session, "_current", _running(surface_coverage={
        "ai-redteam": {"unit": "ai_endpoint", "discovered": ["/a", "/b"], "covered": ["/a"]},
        "post-exploit": {"unit": "host", "discovered": ["10.0.0.7"], "covered": ["10.0.0.7"]},
    }))
    ov = ledger.pending_overview()
    skills = {o["skill"]: o for o in ov}
    assert "ai-redteam" in skills and skills["ai-redteam"]["pending"] == ["/b"]
    assert "post-exploit" not in skills   # fully covered → not surfaced

    line = ledger.advisory_line()
    assert "ai-redteam on /b" in line
    assert "non-blocking" in line.lower()


# ── 5. complete() records skipped_surfaces and never blocks ──────────────────────

def test_record_skipped_surfaces(monkeypatch):
    monkeypatch.setattr(session, "_current", _running(surface_coverage={
        "ai-redteam": {"unit": "ai_endpoint", "discovered": ["/a", "/b"], "covered": ["/a"]},
    }))
    snap = ledger.record_skipped_surfaces()
    assert snap["ai-redteam"]["pending"] == ["/b"]
    assert snap["ai-redteam"]["reason"] == "budget/time"
    assert snap["ai-redteam"]["unit"] == "ai_endpoint"
    assert session._current["skipped_surfaces"] == snap


def test_pending_fingerprint_bounds_the_nudge(monkeypatch):
    """The nudge is BOUNDED by the pending fingerprint (persisted as
    Counters.surface_fingerprint): it is stable while the same gap stays open, so the same gap
    won't re-nudge and can't stall, and it empties once the gap closes. (S12: the prescriptive
    cover_directive / nudge_needed / mark_nudged helpers are gone — the nudge text is
    completion_render's, the bound is the doc-held counter.)"""
    monkeypatch.setattr(session, "_current", _running(surface_coverage={
        "ai-redteam": {"unit": "ai_endpoint", "discovered": ["/chat", "/tutor"], "covered": ["/chat"]}}))
    fp = ledger.pending_fingerprint()
    assert fp and ledger.pending_fingerprint() == fp      # same gap → same bound
    assert [i["pending"] for i in ledger.pending_overview()] == [["/tutor"]]
    ledger.record_covered("ai-redteam", "/tutor")         # cover it → gap closes
    assert ledger.pending("ai-redteam") == []
    assert ledger.pending_fingerprint() == ""             # nothing uncovered


def test_complete_nudges_once_then_proceeds(monkeypatch, findings_file):
    """PR-C refinement: the FIRST complete() with an uncovered gap bounces the agent back
    with an active cover-directive (naming the exact re-run) AND records skipped_surfaces;
    the SECOND complete() on the SAME (already-nudged) gap proceeds — bounded so it can
    never stall the way an unbounded hard gate would."""
    from mcp_server.session_tools.complete import _do_complete

    monkeypatch.setattr(session, "_current", _running(
        depth="standard",
        surface_coverage={"ai-redteam": {
            "unit": "ai_endpoint", "discovered": ["/chat"], "covered": []}},
    ))
    from core.session import completion as C
    monkeypatch.setattr(C, "collect", lambda inp: C.Collected())

    # 1st attempt: the bounded cover-before-complete nudge fires + skipped is recorded.
    r1 = _do_complete()
    assert isinstance(r1, str)
    assert "COVER UNCOVERED SURFACE" in r1   # the bounded nudge fired
    assert "skill: ai-redteam" in r1                 # names the skill (C4: a fact, not a re-run)
    assert "<<UNTRUSTED>>/chat<<END>>" in r1         # names the uncovered instance, fenced
    assert session._current["skipped_surfaces"]["ai-redteam"]["pending"] == ["/chat"]

    # The bound is persisted in the doc-held counters only (S12: no legacy surface_nudged mirror).
    fp = session._current["completion"]["surface_fingerprint"]
    assert fp and "surface_nudged" not in session._current

    # 2nd attempt: SAME gap already nudged → no re-nudge → proceeds (never refuses).
    r2 = _do_complete()
    assert "COVER UNCOVERED SURFACE" not in r2


# ── 6. GET /api/skill-usage shape (PR-E consumer) ────────────────────────────────

def test_api_skill_usage_shape(tmp_path, monkeypatch):
    import core.api_server as srv
    from core.api_server import app

    sess = {
        "skill_history": [
            {"skill": "ai-redteam"}, {"skill": "ai-redteam"}, {"skill": "pentester"},
        ],
        "surface_coverage": {
            "ai-redteam": {"unit": "ai_endpoint",
                           "discovered": ["/a", "/b"], "covered": ["/a"]},
        },
    }
    f = tmp_path / "session.json"
    f.write_text(json.dumps(sess))
    monkeypatch.setattr(srv, "_SESSION_FILE", f)

    client = TestClient(app)
    r = client.get("/api/skill-usage")
    assert r.status_code == 200
    data = r.json()

    assert data["ai-redteam"] == {
        "invocations": 2,
        "unit": "ai_endpoint",
        "discovered": ["/a", "/b"],
        "covered": ["/a"],
        "unreachable": [],
        "pending": ["/b"],
    }
    # A non-re-triggerable skill still reports its invocation count, with empty surface.
    assert data["pentester"]["invocations"] == 1
    assert data["pentester"]["discovered"] == []
    assert data["pentester"]["pending"] == []


# ── 7. GET /api/skill-endpoints — which endpoints each skill worked ──────────────

def test_norm_endpoint_normalizes_targets():
    from core.api_server.routes import skill_usage_routes as sur
    assert sur._norm_endpoint("http://h:30081/login?x=1") == "h:30081/login"   # query stripped
    assert sur._norm_endpoint("https://host/a/b?q=1#f") == "host/a/b"
    assert sur._norm_endpoint("http://h") == "h/"                               # empty path → "/"
    assert sur._norm_endpoint("  raw-target  ") == "raw-target"                 # trimmed, kept raw
    assert sur._norm_endpoint("z" * 200) == "z" * 120                           # bounded
    assert sur._norm_endpoint("") is None and sur._norm_endpoint(None) is None
    assert sur._norm_endpoint("   ") is None                                   # whitespace-only → None


def test_derive_skill_endpoints_interleaves_skill_and_tool():
    from core.api_server.routes import skill_usage_routes as sur
    events = [
        {"type": "TOOL", "ts": "t1", "target": "http://h/recon"},        # before any skill → (recon)
        {"type": "SKILL", "ts": "t2", "name": "web-exploit"},
        {"type": "TOOL", "ts": "t3", "target": "http://h/login"},
        {"type": "TOOL", "ts": "t4", "target": "http://h/login?x=1"},    # same endpoint → 2 calls
        {"type": "TOOL", "ts": "t5", "target": "http://h/admin"},
        {"type": "SKILL", "ts": "t6", "name": "web-exploit"},            # re-invoked → invocations=2
        {"type": "TOOL", "ts": "t7", "target": None},                    # no endpoint → counts, unmapped
        {"type": "NOTE", "ts": "t8"},                                    # ignored (not SKILL/TOOL)
    ]
    res = sur._derive_skill_endpoints(events)
    assert res["recon_label"] == sur._RECON
    we = res["by_skill"]["web-exploit"]
    assert we["invocations"] == 2 and we["tool_calls"] == 4 and we["endpoint_count"] == 2
    assert we["endpoints"][0] == {"endpoint": "h/login", "calls": 2}     # busiest endpoint first
    assert res["by_skill"][sur._RECON]["tool_calls"] == 1                # the pre-skill recon call
    be = {row["endpoint"]: row for row in res["by_endpoint"]}
    assert be["h/login"]["calls"] == 2 and be["h/login"]["skills"] == ["web-exploit"]
    assert be["h/recon"]["skills"] == [sur._RECON]


def test_api_skill_endpoints_route(tmp_path, monkeypatch):
    import core.api_server as srv
    from core.api_server import app
    ql = tmp_path / "quick_log.json"
    ql.write_text("\n".join(json.dumps(e) for e in [
        {"type": "SKILL", "ts": "a", "name": "web-exploit"},
        {"type": "TOOL", "ts": "b", "target": "http://h/login"},
    ]), encoding="utf-8")
    monkeypatch.setattr(srv, "_QUICK_LOG_FILE", ql)
    r = TestClient(app).get("/api/skill-endpoints")
    assert r.status_code == 200
    data = r.json()
    assert data["by_skill"]["web-exploit"]["endpoints"][0]["endpoint"] == "h/login"


def test_api_skill_endpoints_fail_soft(monkeypatch):
    from core.api_server import app
    from core.api_server.routes import misc_routes
    def _boom(_path):
        raise RuntimeError("quick_log unreadable")
    monkeypatch.setattr(misc_routes, "_read_jsonl", _boom)
    r = TestClient(app).get("/api/skill-endpoints")
    assert r.status_code == 200
    assert r.json() == {"by_skill": {}, "by_endpoint": [], "recon_label": "(recon)"}


def test_host_covered_and_unreachable_are_mutually_exclusive(monkeypatch):
    """A host is NEVER both covered and unreachable. A bare reach credits network-assess (recon) and
    clears the stale unreachable mark on the exploitation skills (the host IS reachable) — but does
    NOT mark them covered: a port-scan is not post-exploit, so they return to PENDING. A confirmed
    reach is not downgraded by a later timeout (the forensic bug: network-assess had the same 24
    hosts in BOTH lists)."""
    monkeypatch.setattr(session, "_current", _running())
    for sk in ("network-assess", "post-exploit"):
        ledger.record_discovered(sk, "10.1.1.1", "host")
    sc = session._current["surface_coverage"]

    host_reach.credit({"10.1.1.1": "dead_end"})          # unreachable first…
    for sk in ("network-assess", "post-exploit"):
        assert "10.1.1.1" in sc[sk]["unreachable"] and "10.1.1.1" not in sc[sk].get("covered", [])

    host_reach.credit({"10.1.1.1": "reached"})           # …then a route appears
    # network-assess: recon reached it → covered, not unreachable
    assert "10.1.1.1" in sc["network-assess"]["covered"]
    assert "10.1.1.1" not in sc["network-assess"]["unreachable"]
    # post-exploit: reachable but NOT yet exploited → neither covered nor unreachable (pending)
    assert "10.1.1.1" not in sc["post-exploit"].get("covered", [])
    assert "10.1.1.1" not in sc["post-exploit"].get("unreachable", [])

    host_reach.credit({"10.1.1.1": "dead_end"})          # a later timeout must NOT downgrade
    assert "10.1.1.1" in sc["network-assess"]["covered"]
    assert "10.1.1.1" not in sc["network-assess"]["unreachable"]
    assert host_reach.pending() == []                        # stays discharged
