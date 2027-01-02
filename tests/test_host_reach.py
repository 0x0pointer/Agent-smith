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
    assert host_reach.carried_over(skill, unit, resuming) == kept
