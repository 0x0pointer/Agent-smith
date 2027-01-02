"""core.session.host_reach: the lifecycle of a deep pivot's internal hosts."""
import pytest

import core.session as session
from core.session import host_reach


@pytest.fixture
def hosts(monkeypatch):
    monkeypatch.setattr(session, "_current", {"status": "running", "surface_coverage": {}})
    monkeypatch.setattr(session, "_flush", lambda *a, **k: None)
    host_reach.promote(["10.0.0.1", "10.0.0.2"])


def test_a_dead_end_from_the_same_probe_survives_the_first_reach(hosts):
    host_reach.credit({"10.0.0.2": "dead_end", "10.0.0.1": "reached"})
    assert host_reach.pending() == [] and host_reach.route_exists(session._current)


def test_a_later_route_reopens_earlier_dead_ends(hosts):
    host_reach.credit({"10.0.0.1": "dead_end", "10.0.0.2": "dead_end"})
    assert host_reach.pending() == []
    host_reach.credit({"10.0.0.1": "reached"})
    assert host_reach.pending() == ["10.0.0.2"]


def test_unknown_and_unpromoted_hosts_change_nothing(hosts):
    host_reach.credit({"10.0.0.1": "unknown", "10.0.0.9": "reached"})
    assert host_reach.pending() == ["10.0.0.1", "10.0.0.2"]
    assert not host_reach.route_exists(session._current)


@pytest.mark.parametrize("skill, unit, resuming, kept", [
    ("network-assess", "host", False, ("discovered",)),
    ("post-exploit", None, False, ("discovered",)),
    ("network-assess", "host", True, ("discovered", "covered", "unreachable")),
    ("ai-redteam", "ai_endpoint", False, ("discovered", "covered", "unreachable")),
])
def test_imported_context_keeps_hosts_owed(skill, unit, resuming, kept):
    from core import session
    session.start("https://t.example")
    try:
        prior = {skill: {"unit": unit, "discovered": ["a", "b", "c"], "covered": ["a"], "unreachable": ["b"]}}
        host_reach.restore(prior, resuming=resuming)
        entry = session.get()["surface_coverage"][skill]
        assert tuple(k for k in ("discovered", "covered", "unreachable") if entry.get(k)) == kept
    finally:
        session._current = None


def test_a_documented_dead_end_is_pending_nowhere(hosts):
    from core.session import surface_ledger as ledger
    host_reach.credit({"10.0.0.1": "dead_end", "10.0.0.2": "dead_end"})
    assert ledger.pending_overview() == [] and ledger.advisory_line() == "" and ledger.pending_fingerprint() == ""
    assert ledger.record_skipped_surfaces() == {}
    entry = session._current["surface_coverage"]["post-exploit"]
    assert ledger.still_owed(entry) == []


def test_still_owed_survives_malformed_entries():
    from core.session.surface_ledger import still_owed
    assert still_owed(None) == [] and still_owed({"discovered": None}) == []
    assert still_owed({"discovered": ["a", "", "b"], "covered": ["a"], "unreachable": None}) == ["b"]


def test_a_reach_covers_the_exploitation_skill_at_work_only():
    from core import session
    from core.session import host_reach
    session.start("https://t.example")
    try:
        host_reach.owe_exploitation(["t.example"])
        host_reach.credit({"t.example": "reached"})
        cov = session.get()["surface_coverage"]
        assert cov["post-exploit"]["covered"] == []              # no exploitation skill is active
        session.get()["skill"] = "post-exploit"
        assert host_reach.tracked() == ["t.example"]
        host_reach.credit({"t.example": "reached"})
        assert cov["post-exploit"]["covered"] == ["t.example"] and cov["reverse-shell"]["covered"] == []
    finally:
        session._current = None


def test_dead_hosts_are_reopened_by_a_new_route_only_once(hosts):
    host_reach.credit({"10.0.0.1": "reached", "10.0.0.2": "dead_end"})
    for _ in range(2):                          # one port of a reached host stays silent, another answers
        host_reach.credit({"10.0.0.1": "dead_end"})
        host_reach.credit({"10.0.0.1": "reached"})
        assert host_reach.pending() == []


def test_reaching_the_public_target_reopens_no_internal_host(hosts):
    host_reach.credit({"10.0.0.1": "dead_end", "10.0.0.2": "dead_end"})
    host_reach.owe_exploitation(["t.example"])
    session._current["skill"] = "post-exploit"
    host_reach.credit({"t.example": "reached"})
    assert host_reach.pending() == []
