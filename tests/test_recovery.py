"""The recovery policy: signals + state + now → decision. No files, no database, no clock."""
import pytest

from control_plane import recovery as r

NOW = 1_000_000.0


def _signals(**kw) -> r.Signals:
    return r.Signals(**{"alive": False, "tool_calls": 50, "output": (2, 3), "pending": 10, **kw})


def _decide(state=None, now=NOW, **kw) -> r.Decision:
    return r.decide(state or {}, _signals(**kw), now)


SEEN = {"last_progress": [50, 0], "last_progress_ts": NOW - 10_000}


@pytest.mark.parametrize("state, signals, action, label", [
    ({}, {}, r.RESUME, r.DEAD),
    ({}, {"queue_will_resume": True}, r.LEAVE, r.DEAD),
    ({}, {"tool_calls": 0, "log_refusal": True}, r.RESUME, r.REFUSED),
    ({}, {"log_refusal": True}, r.RESUME, r.DEAD),                          # did real work first
    ({}, {"tool_calls": 0, "log_cyber_block": True}, r.PAUSE_BLOCKED, r.CYBER_BLOCKED),
    ({}, {"log_cyber_block": True}, r.RESUME, r.DEAD),                      # did real work first
    ({}, {"tool_calls": 0, "log_cyber_block": True, "alive": True, "tool_age": 5.0}, r.LEAVE, r.WORKING),
    ({}, {"alive": True}, r.LEAVE, r.WORKING),
    (SEEN, {"alive": True}, r.RESUME, r.WEDGED),                            # alive, silent for hours
    (SEEN, {"alive": True, "tool_calls": 51}, r.LEAVE, r.WORKING),          # moved
    (SEEN, {"alive": True, "log_mtime": 9}, r.LEAVE, r.WORKING),            # thinking between tools
    (SEEN, {"alive": True, "tool_age": 60.0}, r.LEAVE, r.WORKING),          # one long tool
    ({}, {"alive": True, "tool_age": 10_000.0}, r.RESUME, r.WEDGED),        # one tool stuck
])
def test_what_each_situation_calls_for(state, signals, action, label):
    decision = _decide(state, **signals)
    assert (decision.action, decision.label) == (action, label)


def test_deciding_changes_nothing_it_was_given():
    state = {"restarts": 1}
    _decide(state)
    assert state == {"restarts": 1}


# ── the budget ────────────────────────────────────────────────────────────────

def _recover_until_it_stops(pending, output=lambda n: (2, 3), limit=1000) -> tuple[int, r.Decision]:
    state, now = {}, NOW
    for n in range(limit):
        decision = _decide(state, now, output=output(n), pending=pending)
        if decision.action != r.RESUME:
            return n, decision
        state, now = r.resumed(decision.state, decision.label, now), now + 1000
    raise AssertionError("never stopped")


def test_recoveries_without_output_stop_at_the_consecutive_cap():
    n, decision = _recover_until_it_stops(pending=10)
    assert n == r._MAX_PER_RUN and decision.cap == ("consecutive", n, n)


def test_a_productive_run_with_open_cells_gets_a_bounded_number_of_extensions():
    n, decision = _recover_until_it_stops(pending=10, output=lambda n: (n, 3))
    assert decision.action == r.GIVE_UP and decision.cap[0] == "total"
    assert n == r._MAX_TOTAL_RESTARTS * (r._MAX_TOTAL_EXTENSIONS + 1)


def test_a_productive_run_with_nothing_left_gets_no_extension():
    n, _ = _recover_until_it_stops(pending=0, output=lambda n: (n, 3))
    assert n == r._MAX_TOTAL_RESTARTS


@pytest.mark.parametrize("change, restarts", [
    ({}, 5), ({"tool_calls": 99, "log_mtime": 99}, 5),                      # churn is not output
    ({"output": (3, 3)}, 0), ({"output": (2, 4)}, 0), ({"phase": "coverage"}, 0), ({"output": None}, 5),
])
def test_only_output_resets_the_futile_count(change, restarts):
    first = _decide({"restarts": 5, "last_restart_ts": NOW})
    second = r.decide(first.state, _signals(**change), NOW + 1)
    assert second.state["restarts"] == restarts


def test_two_recoveries_keep_their_distance_but_the_cap_comes_first():
    assert _decide({"last_restart_ts": NOW - 1}).action == r.WAIT
    assert _decide({"last_restart_ts": NOW - 1, "restarts": r._MAX_PER_RUN}).action == r.GIVE_UP


def test_a_second_refusal_is_left_to_the_operator():
    refused = {"tool_calls": 0, "log_refusal": True}
    first = _decide(**refused)
    state = r.resumed(first.state, first.label, NOW)
    assert _decide(state, NOW + 1000, **refused).action == r.REFUSAL_BLOCKED


def test_an_operator_resume_starts_a_fresh_budget_and_keeps_the_baseline():
    _, decision = _recover_until_it_stops(pending=10)
    fresh = r.fresh_budget(decision.state)
    assert set(fresh) == {"last_progress", "last_progress_ts"}
    assert r.decide(fresh, _signals(), NOW).action == r.RESUME


def test_damaged_counters_count_as_zero():
    assert _decide({"restarts": "x", "total_restarts": None}).action == r.RESUME


# ── working without output ────────────────────────────────────────────────────

def _frozen(pending, state=None, **kw) -> r.Decision:
    """A busy run whose output has not moved for a whole stall window."""
    first = _decide(state or {}, alive=True, pending=pending)
    return r.decide(first.state, _signals(alive=True, tool_calls=60, pending=pending, **kw),
                    NOW + r._STALL_SECONDS)


def test_open_cells_get_a_steer_then_a_notice_never_a_pause():
    state, now, actions = {}, NOW, []
    state = _decide(state, alive=True).state
    for n in range(r._STALL_MAX_STEERS + 2):
        now += r._STALL_SECONDS
        decision = _decide(state, now, alive=True, tool_calls=60 + n)
        state = decision.state
        actions.append(decision.action)
    assert actions == [r.STEER] * r._STALL_MAX_STEERS + [r.KEEP_ALIVE, r.STEER]


def test_the_looping_notice_is_throttled():
    first = r.keep_alive({}, NOW)
    assert first.notify
    assert not r.keep_alive(first.state, NOW + 1).notify
    assert r.keep_alive(first.state, NOW + r._STALL_LOOP_NOTICE_COOLDOWN).notify


def test_nothing_left_to_test_pauses_and_a_resume_gets_a_new_window():
    decision = _frozen(pending=0)
    assert decision.action == r.PAUSE_STALLED and decision.frozen_for == r._STALL_SECONDS
    later = r.decide(decision.state, _signals(alive=True, tool_calls=70, pending=0), NOW + 2 * r._STALL_SECONDS)
    assert later.action == r.LEAVE


@pytest.mark.parametrize("kw", [{"output": (3, 3)}, {"output": None}, {"tool_age": 5.0}])
def test_these_are_not_stalls(kw):
    assert _frozen(pending=0, **kw).action == r.LEAVE


def test_a_run_without_any_output_is_not_a_stall():
    first = _decide(alive=True, output=(0, 0))
    assert r.decide(first.state, _signals(alive=True, tool_calls=60, output=(0, 0), pending=0),
                    NOW + r._STALL_SECONDS).action == r.LEAVE


# ── our own unanswered prompt ─────────────────────────────────────────────────

@pytest.mark.parametrize("asked_ago, ours, action, forgets", [
    (None, True, r.LEAVE, True),
    (60, True, r.LEAVE, False),
    (r._STALL_HIR_GRACE, False, r.LEAVE, True),             # answered, or another prompt
    (r._STALL_HIR_GRACE, True, r.STOP_UNANSWERED, True),
])
def test_an_unanswered_stall_prompt(asked_ago, ours, action, forgets):
    state = {} if asked_ago is None else {"stall_hir_ts": NOW - asked_ago}
    decision = r.decide_unanswered(state, ours, NOW)
    assert decision.action == action and ("stall_hir_ts" not in decision.state) == forgets
