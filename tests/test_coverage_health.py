"""core.coverage.health: one classification of a cell, read by every consumer."""
import pytest

from core.coverage import health


@pytest.mark.parametrize("cell, outstanding", [
    ({"status": "pending", "injection_type": "sqli"}, True),
    ({"status": "in_progress", "injection_type": "sqli"}, True),
    ({"status": "pending", "injection_type": "jwt"}, False),                     # no automated closer
    ({"status": "pending", "injection_type": "sqli", "candidate": True}, False),  # endpoint unconfirmed
    ({"status": "skipped", "injection_type": "sqli"}, False),
    ({"status": "pending", "injection_type": ["sqli"]}, True),                   # malformed: stays open
])
def test_outstanding(cell, outstanding):
    assert health.is_outstanding(cell) is outstanding


def test_free_text_tested_by_proves_a_test_but_not_an_na():
    assert not health.is_untooled({"status": "tested_clean", "tested_by": "sqlmap"})
    assert health.is_untooled({"status": "tested_clean"})
    assert health.is_unverified_na({"status": "not_applicable", "tested_by": "manual"})
    assert not health.is_unverified_na({"status": "not_applicable", "na_basis": "fact"})


def test_the_systems_own_downgrade_is_not_a_documented_skip():
    assert health.is_documented_skip({"status": "skipped", "skip_reason": "Out_Of_Scope "})
    assert not health.is_documented_skip({"status": "skipped", "skip_reason": "unverified_na"})


def test_counts():
    n = health.counts([
        {"status": "pending", "injection_type": "sqli"},
        {"status": "pending", "injection_type": "race"},
        {"status": "tested_clean", "artifact_id": "a", "candidate": True},
        {"status": "vulnerable"},
        {"status": "not_applicable"},
        {"status": "skipped"},
        "not a cell",
    ])
    assert n == {"total": 6, "pending": 2, "in_progress": 0, "vulnerable": 1, "not_applicable": 1,
                 "skipped": 1, "tested": 2, "addressed": 3, "candidate": 1, "addressed_confirmed": 2,
                 "untooled": 1, "unverified_na": 1, "outstanding": 1}


def test_phase_b_and_the_count_agree():
    """Phase B is saturated exactly when nothing is outstanding."""
    from core.session import phases
    lingering = [{"status": "pending", "injection_type": "jwt", "endpoint_id": "e"},
                 {"status": "pending", "injection_type": "sqli", "endpoint_id": "e", "candidate": True}]
    assert health.counts(lingering)["outstanding"] == 0 and phases.coverage_saturated({"matrix": lingering})
    started = [*lingering, {"status": "in_progress", "injection_type": "sqli", "endpoint_id": "e"}]
    assert health.counts(started)["outstanding"] == 1 and not phases.coverage_saturated({"matrix": started})
