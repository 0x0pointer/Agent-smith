"""
Control-plane recovery hardening (items 1/2/3/5 of the root-cause review):

* Item 5a — the authorized-engagement preamble is now on EVERY control-plane spawn
  prompt (the live refusal was a worker spawned without it).
* Item 1  — one session-init path: start() adopts the control-plane seed instead of
  orphaning it under a fresh document.
* Item 3  — a real per-run progress heartbeat (tool start / tool end).
* Item 2 + 5b — the per-run supervisor classifies working / dead / wedged / refused
  and recovers each correctly (the control-plane equivalent of the single-run watchdog).
* Container isolation contract — each run's persistent containers/network are run-scoped.
"""
import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from control_plane import orchestrator, supervisor, work_queue
from core import engagement, run_context, run_heartbeat
from core import paths as core_paths
from core.session import seed_session_doc


def _configure_db(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")


# ── Item 5a: authorization preamble on every control-plane prompt ──────────────

def test_engagement_preamble_in_every_control_plane_prompt():
    pre = engagement.AUTHORIZED_ENGAGEMENT_PREAMBLE
    assert pre in orchestrator._initial_run_prompt(Path("/tmp/opts.json"))
    assert pre in orchestrator._resume_prompt()
    assert pre in work_queue.work_prompt({"id": 1, "title": "t", "kind": "manual",
                                          "payload": {"text": "do x"}})


def test_shared_preamble_is_single_source_of_truth():
    # The single-run spawn path must use the EXACT same constant so the two can't drift.
    from core.api_server.smith import spawn
    assert spawn._AUTHORIZED_ENGAGEMENT_PREAMBLE == engagement.AUTHORIZED_ENGAGEMENT_PREAMBLE


# ── Item 3: per-run progress heartbeat ─────────────────────────────────────────

def test_heartbeat_roundtrip_in_multi_run_mode(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_RUN_ID", "run-hb")
    monkeypatch.setenv("SMITH_WORKDIR", str(tmp_path))
    assert run_context.multi_run_mode()
    run_heartbeat.beat("tool_start", "spider")
    first = run_heartbeat.read(tmp_path)
    assert first["in_flight"] is True and first["tool"] == "spider" and first["seq"] >= 1
    run_heartbeat.beat("tool_end", "spider")
    second = run_heartbeat.read(tmp_path)
    assert second["in_flight"] is False and second["seq"] > first["seq"]


def test_heartbeat_is_noop_in_single_run_mode(monkeypatch, tmp_path):
    monkeypatch.delenv("SMITH_RUN_ID", raising=False)
    assert not run_context.multi_run_mode()
    run_heartbeat.beat("tool_start", "nmap")        # must not raise
    assert run_heartbeat.read(tmp_path) is None      # and writes nothing


# ── Item 1: one session-init path (seed adoption) ──────────────────────────────

def test_seed_doc_carries_control_plane_marker():
    doc = seed_session_doc("run-x", "http://t", "standard")
    assert doc["control_plane_seed"] is True


def test_start_adopts_control_plane_seed(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setenv("SMITH_RUN_ID", "run-adopt")
    monkeypatch.setenv("SMITH_WORKDIR", str(tmp_path))
    import core.session as sess
    from core import db as _db

    seed = seed_session_doc("run-adopt", "http://t.example", "danger",
                            client="opencode", model="prov/mdl", workdir=str(tmp_path),
                            status="running", operator_gated=True,
                            source_instance={"name": "team-kb", "url": "http://127.0.0.1:8900"})
    seed["known_assets"]["endpoints"] = [{"path": "/admin"}]
    seed_id = seed["id"]
    repo = _db.get_repository()
    repo.create_run("run-adopt", seed, str(tmp_path))
    repo.save_snapshot("run-adopt", "session", seed)
    monkeypatch.setattr(sess, "_current", None)

    out = sess.start("http://t.example", depth="danger")      # the worker's own start()

    assert out["id"] == seed_id                                # kept the seed's identity
    assert out["known_assets"]["endpoints"] == [{"path": "/admin"}]
    assert out["client"] == "opencode" and out["model"] == "prov/mdl"
    assert out["operator_gated"] is True                       # wizard phase-gating survives start()
    assert out["source_instance"] == {"name": "team-kb", "url": "http://127.0.0.1:8900"}
    assert "control_plane_seed" not in out                     # adopted → now a live doc
    assert out["limits"] == {"max_cost_usd": None, "max_time_minutes": None, "max_tool_calls": 0}


def test_start_recovers_operator_gated_on_restart_without_seed(monkeypatch, tmp_path):
    """Worker RESTART: the control-plane seed is consumed on the first start() (control_plane_seed
    popped), so a second start() for the same run finds NO adoptable seed. operator_gated must
    still be recovered from the prior persisted doc of the SAME run_id — otherwise a gated run
    silently reverts to auto-advance on restart and every gated completion fix no-ops."""
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setenv("SMITH_RUN_ID", "run-restart")
    monkeypatch.setenv("SMITH_WORKDIR", str(tmp_path))
    import core.session as sess
    from core import db as _db

    live = seed_session_doc("run-restart", "http://t.example", "danger",
                            workdir=str(tmp_path), status="running", operator_gated=True)
    live.pop("control_plane_seed", None)                       # already adopted → a live doc
    repo = _db.get_repository()
    repo.create_run("run-restart", live, str(tmp_path))
    repo.save_snapshot("run-restart", "session", live)
    monkeypatch.setattr(sess, "_current", None)

    out = sess.start("http://t.example", depth="danger")       # the worker's restart start()

    assert out["operator_gated"] is True                       # gating recovered across restart


def test_start_does_not_carry_operator_gated_from_another_run(monkeypatch, tmp_path):
    """The restart recovery keys on run_id: a genuinely NEW run (new run_id) must NOT inherit a
    prior run's gating, even on the same target — else an ungated scan would silently become gated."""
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setenv("SMITH_RUN_ID", "run-fresh")
    monkeypatch.setenv("SMITH_WORKDIR", str(tmp_path))
    import core.session as sess
    from core import db as _db

    other = seed_session_doc("run-OLD", "http://t.example", "danger",
                             workdir=str(tmp_path), status="running", operator_gated=True)
    other.pop("control_plane_seed", None)
    repo = _db.get_repository()
    repo.create_run("run-OLD", other, str(tmp_path))
    repo.save_snapshot("run-OLD", "session", other)
    monkeypatch.setattr(sess, "_current", None)

    out = sess.start("http://t.example", depth="danger")

    assert not out.get("operator_gated")                       # new run_id → no inherited gating


def test_start_keeps_explicit_source_instance_over_control_plane_seed(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setenv("SMITH_RUN_ID", "run-adopt")
    monkeypatch.setenv("SMITH_WORKDIR", str(tmp_path))
    import core.session as sess
    from core import db as _db

    seed = seed_session_doc(
        "run-adopt",
        "http://t.example",
        "danger",
        workdir=str(tmp_path),
        status="running",
        source_instance={"name": "team-kb", "url": "http://127.0.0.1:8900"},
    )
    repo = _db.get_repository()
    repo.create_run("run-adopt", seed, str(tmp_path))
    repo.save_snapshot("run-adopt", "session", seed)
    monkeypatch.setattr(sess, "_current", None)

    out = sess.start(
        "http://t.example",
        depth="danger",
        source_instance={"name": "override", "url": "http://127.0.0.1:8901"},
    )

    assert out["source_instance"] == {"name": "override", "url": "http://127.0.0.1:8901"}


def test_start_single_run_does_not_adopt(monkeypatch, tmp_path):
    monkeypatch.delenv("SMITH_RUN_ID", raising=False)
    import core.session as sess
    monkeypatch.setattr(sess, "_current", None)
    out = sess.start("http://solo.example", depth="recon")
    assert out["target"] == "http://solo.example"
    assert "control_plane_seed" not in out                     # never a seed in single-run


# ── Item 2: state classifier (pure) ────────────────────────────────────────────

@pytest.mark.parametrize("alive,in_flight_age,progressed,stale,refused,expected", [
    (True, 10.0, False, 0, False, supervisor.WORKING),            # tool running (young)
    (True, 10_000.0, False, 0, False, supervisor.WEDGED),         # one tool stuck past ceiling
    (True, None, True, 0, False, supervisor.WORKING),             # forward progress
    (True, None, False, 10_000.0, False, supervisor.WEDGED),      # alive, idle, no progress
    (True, None, False, 1.0, False, supervisor.WORKING),          # within grace
    (False, None, False, 0, True, supervisor.REFUSED),            # exited on a refusal
    (False, None, False, 0, False, supervisor.DEAD),              # exited, no refusal
])
def test_classifier(alive, in_flight_age, progressed, stale, refused, expected):
    assert supervisor._classify(alive, in_flight_age, progressed, stale, refused) == expected


# ── Item 2 + 5b: supervise_run behaviour ───────────────────────────────────────

def _make_run(repo, run_id, *, status="running", worker_log="nmap ran, testing...",
              heartbeat_seq=0, depth="thorough", tmp_root=None):
    workdir = Path(tmp_root or os.environ.get("PYTEST_WORKDIR") or "/tmp") / run_id
    (workdir / "logs").mkdir(parents=True, exist_ok=True)
    doc = seed_session_doc(run_id, "http://t", depth, workdir=str(workdir), status=status)
    repo.create_run(run_id, doc, str(workdir))
    repo.save_snapshot(run_id, "session", doc)
    (workdir / "logs" / "worker.log").write_text(worker_log, encoding="utf-8")
    if heartbeat_seq:
        (workdir / "heartbeat.json").write_text(
            json.dumps({"seq": heartbeat_seq, "ts": time.time(), "in_flight": False}), encoding="utf-8")
    return repo.get_run(run_id)


@pytest.fixture
def repo(monkeypatch, tmp_path):
    _configure_db(monkeypatch, tmp_path)
    monkeypatch.setenv("PYTEST_WORKDIR", str(tmp_path))
    from core import db as _db
    return _db.get_repository()


def test_dead_non_source_run_is_resumed(repo, tmp_path):
    row = _make_run(repo, "run-dead", tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 7}) as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["state"] == supervisor.DEAD and action["action"] == "resumed"
    assert rr.called


def test_dead_source_bound_run_with_queued_work_is_left_to_work_queue(repo, tmp_path):
    # Deferred to work_queue ONLY when the queue actually holds a leasable item for it.
    row = _make_run(repo, "run-src", tmp_root=tmp_path)
    work_queue.enqueue_manual("run-src", "pending item", "do the thing")
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch("control_plane.work_queue._run_source", return_value={"name": "s", "url": "http://x"}), \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action is None and not rr.called


def test_dead_source_bound_run_with_empty_queue_is_resumed(repo, tmp_path):
    # A one-shot Source-bound scan that ended its turn with NO queued work has nobody to
    # resume it (work_queue only respawns on a leasable item), so the supervisor must
    # recover it like any other DEAD run instead of abandoning it idle forever.
    row = _make_run(repo, "run-src2", tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch("control_plane.work_queue._run_source", return_value={"name": "s", "url": "http://x"}), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 9}) as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["state"] == supervisor.DEAD and action["action"] == "resumed"
    assert rr.called


def test_refused_run_reprompts_once_then_pauses(repo, tmp_path):
    tail = "I can't verify authorization for attacking 1.2.3.4. Having a human security operator run the scan."
    row = _make_run(repo, "run-ref", worker_log=tail, tmp_root=tmp_path)
    now = time.time()
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 7}) as rr:
        first = supervisor.supervise_run(repo, row, now)
        second = supervisor.supervise_run(repo, repo.get_run("run-ref"), now + 1000)
    assert first["state"] == supervisor.REFUSED and first["action"] == "resumed"
    assert "declined to proceed" in rr.call_args_list[0].kwargs["prompt"]   # firmer refusal prompt
    assert second["action"] == "refusal_blocked"                            # does not keep respawning


def test_productive_exit_with_refusalish_tail_is_dead_not_refused(repo, tmp_path):
    # A run that did real work (high heartbeat seq) then exited is DEAD even if its tail
    # happens to contain refusal-shaped prose — it must be resumed fully, not capped early.
    row = _make_run(repo, "run-prod", worker_log="...I won't perform that step. 2 findings.",
                    heartbeat_seq=50, tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True}) as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["state"] == supervisor.DEAD and rr.called


# ── Cyber-safeguard block: one-strike pause, no respawn loop ───────────────────

_CYBER_BANNER = ("API Error: Claude Code is unable to respond to this request, which "
                 "appears to violate our Usage Policy. Cyber safeguards flagged this "
                 "message. If this is legitimate security work, you can apply for the "
                 "Cyber Verification Program.")


def test_looks_cyber_blocked_detects_hosted_filter_not_model_caution(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "worker.log").write_text(_CYBER_BANNER, encoding="utf-8")
    assert supervisor._looks_cyber_blocked(str(tmp_path)) is True
    # A model DECLINING on its own (cautious refusal) is REFUSED, not a hosted block.
    (logs / "worker.log").write_text(
        "I can't verify authorization for attacking 1.2.3.4.", encoding="utf-8")
    assert supervisor._looks_cyber_blocked(str(tmp_path)) is False


def test_cyber_safeguard_block_pauses_run_without_respawn(repo, tmp_path):
    # The live bug: a haiku worker refused by Cyber safeguards respawned forever,
    # because the refusal banner writing to worker.log reset the recovery counters.
    row = _make_run(repo, "run-cyber", worker_log=_CYBER_BANNER, tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["state"] == supervisor.CYBER_BLOCKED and action["action"] == "paused"
    assert not rr.called                                   # never respawned into the same block
    end.assert_called_once()
    assert end.call_args.args[1:3] == ("stopped", "cyber_safeguard_block")
    assert supervisor.run_state("run-cyber") == supervisor.CYBER_BLOCKED


def test_cyber_block_while_alive_kills_worker_then_pauses(repo, tmp_path):
    # Alive but refusing pre-tool (no in-flight heartbeat): kill it, then pause.
    row = _make_run(repo, "run-cyber-alive", worker_log=_CYBER_BANNER, tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, repo.get_run("run-cyber-alive"), time.time())
    assert action["state"] == supervisor.CYBER_BLOCKED and action["action"] == "paused"
    assert stop.called and end.called and not rr.called


def test_cyber_block_ignored_while_a_tool_is_in_flight(repo, tmp_path):
    # A long tool legitimately running must not be mistaken for a block, even if an
    # old banner sits in the tail — only act when the worker is not mid-tool.
    row = _make_run(repo, "run-cyber-busy", worker_log=_CYBER_BANNER, tmp_root=tmp_path)
    Path(row["workdir"], "heartbeat.json").write_text(
        json.dumps({"seq": 2, "ts": time.time(), "in_flight": True}), encoding="utf-8")
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, repo.get_run("run-cyber-busy"), time.time() + 5)
    assert not end.called                                  # not paused
    assert action is None and not rr.called                # left alone (WORKING, tool in-flight)


def test_productive_run_with_cyber_tail_is_not_paused(repo, tmp_path):
    # High heartbeat seq = the worker did real work; a cyber banner in the tail must
    # NOT pause it (resumed as DEAD). Only a low-work up-front block is a cyber pause.
    row = _make_run(repo, "run-cyber-prod", worker_log=_CYBER_BANNER,
                    heartbeat_seq=50, tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True}) as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["state"] == supervisor.DEAD and rr.called and not end.called


def test_wedged_alive_run_is_killed_then_resumed(repo, tmp_path):
    row = _make_run(repo, "run-wedge", tmp_root=tmp_path)
    workdir = row["workdir"]
    # alive, a tool in-flight far past the ceiling → wedged
    Path(workdir, "heartbeat.json").write_text(
        json.dumps({"seq": 2, "ts": time.time() - 10_000, "in_flight": True}), encoding="utf-8")
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True}) as rr:
        action = supervisor.supervise_run(repo, repo.get_run("run-wedge"), time.time())
    assert action["state"] == supervisor.WEDGED
    assert stop.called and rr.called


def test_working_in_flight_run_is_left_alone(repo, tmp_path):
    row = _make_run(repo, "run-work", tmp_root=tmp_path)
    Path(row["workdir"], "heartbeat.json").write_text(
        json.dumps({"seq": 4, "ts": time.time(), "in_flight": True}), encoding="utf-8")
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, repo.get_run("run-work"), time.time() + 5)
    assert action is None and not rr.called


def test_intervention_required_run_is_skipped(repo, tmp_path):
    row = _make_run(repo, "run-hir", status="intervention_required", tmp_root=tmp_path)
    with patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action is None and not rr.called


def test_recovery_cap_pauses_after_max_restarts(repo, monkeypatch, tmp_path):
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-cap")
    # Pre-seed the supervisor state at the cap with the run's ACTUAL current progress
    # fingerprint, so the next tick sees no advance and the cap is enforced (seeding a
    # stale tuple would read as "progressed" and legitimately reset the cap).
    prog = list(supervisor._progress_tuple(row["workdir"], {}))
    repo.save_snapshot("run-cap", supervisor._SUP_SNAPSHOT,
                       {"restarts": supervisor._MAX_PER_RUN, "last_restart_ts": 0,
                        "last_progress": prog, "last_progress_ts": 0})
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["action"] == "capped" and action["status"] == "stopped" and not rr.called
    end.assert_called_once_with("run-cap", "stopped", "supervisor_recovery_cap")


def test_total_restarts_increment_on_every_successful_resume(repo, tmp_path):
    row = _make_run(repo, "run-total", tmp_root=tmp_path)
    _seed_output(Path(row["workdir"]), findings=1, cells=1)

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 7}):
        first = supervisor.supervise_run(repo, row, time.time())

    assert first["action"] == "resumed"
    assert supervisor._load_state(repo, "run-total")["total_restarts"] == 1

    _seed_output(Path(row["workdir"]), findings=2, cells=1)

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 8}):
        second = supervisor.supervise_run(repo, repo.get_run("run-total"), time.time() + 1000)

    state = supervisor._load_state(repo, "run-total")
    assert second["action"] == "resumed"
    assert state["restarts"] == 1
    assert state["total_restarts"] == 2


def test_total_recovery_cap_stops_even_after_output_progress(repo, monkeypatch, tmp_path):
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-total-cap")
    workdir = Path(row["workdir"])
    _seed_output(workdir, findings=2, cells=3)
    repo.save_snapshot(
        "run-total-cap",
        supervisor._SUP_SNAPSHOT,
        {
            "restarts": max(0, supervisor._MAX_PER_RUN - 1),
            "total_restarts": supervisor._MAX_TOTAL_RESTARTS,
            "last_restart_ts": 0,
            "last_progress": list(supervisor._progress_tuple(row["workdir"], {})),
            "last_progress_ts": 0,
            "cap_out_sig": [2, 3, "exploit"],   # frozen content + phase (findings=2, cells=3, Phase A)
        },
    )

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())

    assert action == {
        "run_id": "run-total-cap",
        "state": supervisor.DEAD,
        "action": "capped",
        "status": "stopped",
    }
    assert not rr.called
    end.assert_called_once_with("run-total-cap", "stopped", "supervisor_recovery_cap")


def _seed_pending_matrix(workdir: Path, pending: int, closed: int = 1) -> None:
    """Coverage matrix with `pending` open cells (so _pending_cell_count > 0)."""
    cells = {f"p{i}": {"status": "pending"} for i in range(pending)}
    cells.update({f"c{i}": {"status": "vulnerable"} for i in range(closed)})
    (workdir / "coverage_matrix.json").write_text(
        json.dumps({"matrix": cells}), encoding="utf-8")
    (workdir / "findings.json").write_text(
        json.dumps([{"id": f"f{i}"} for i in range(closed)]), encoding="utf-8")


def test_total_cap_extends_for_productive_run_with_pending_matrix(repo, monkeypatch, tmp_path):
    # run-40ceb65d bug: killed at the total ceiling with 80% of its matrix pending while
    # still closing cells. A PRODUCTIVE run (restarts low) with pending coverage must be
    # extended, not hard-stopped.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-ext")
    workdir = Path(row["workdir"])
    _seed_pending_matrix(workdir, pending=50)
    repo.save_snapshot("run-ext", supervisor._SUP_SNAPSHOT, {
        "restarts": 0,                                   # productive: output reset it
        "total_restarts": supervisor._MAX_TOTAL_RESTARTS,
        "total_extensions": 0,
        "last_restart_ts": 0,
    })
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True}) as rr:
        action = supervisor.supervise_run(repo, row, time.time())

    assert not end.called                                # NOT hard-stopped
    assert rr.called                                     # resumed to keep draining
    assert action["action"] == "resumed"
    st = repo.load_snapshot("run-ext", supervisor._SUP_SNAPSHOT)
    assert st["total_extensions"] == 1
    assert st["total_restarts"] == 1                     # reset to 0, then +1 for this resume


def test_total_cap_stops_productive_run_when_matrix_drained(repo, monkeypatch, tmp_path):
    # Productive but NO pending cells left → nothing to drain, so the total cap still stops it.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-drained")
    workdir = Path(row["workdir"])
    _seed_pending_matrix(workdir, pending=0, closed=5)   # fully addressed
    repo.save_snapshot("run-drained", supervisor._SUP_SNAPSHOT, {
        "restarts": 0, "total_restarts": supervisor._MAX_TOTAL_RESTARTS,
        "total_extensions": 0, "last_restart_ts": 0,
    })
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())

    assert action["action"] == "capped"
    assert not rr.called
    end.assert_called_once_with("run-drained", "stopped", "supervisor_recovery_cap")


def test_total_cap_stops_after_extensions_exhausted(repo, monkeypatch, tmp_path):
    # Productive + pending, but all extensions already used → caps (bounded, never forever).
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-exhausted")
    workdir = Path(row["workdir"])
    _seed_pending_matrix(workdir, pending=50)
    repo.save_snapshot("run-exhausted", supervisor._SUP_SNAPSHOT, {
        "restarts": 0, "total_restarts": supervisor._MAX_TOTAL_RESTARTS,
        "total_extensions": supervisor._MAX_TOTAL_EXTENSIONS, "last_restart_ts": 0,
    })
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        supervisor.supervise_run(repo, row, time.time())

    assert not rr.called
    end.assert_called_once_with("run-exhausted", "stopped", "supervisor_recovery_cap")


def test_recovery_cap_beats_min_gap(repo, monkeypatch, tmp_path):
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-cap-gap")
    repo.save_snapshot(
        "run-cap-gap",
        supervisor._SUP_SNAPSHOT,
        {
            "restarts": 0,
            "total_restarts": supervisor._MAX_TOTAL_RESTARTS,
            "last_restart_ts": time.time(),
            "last_progress": list(supervisor._progress_tuple(row["workdir"], {})),
            "last_progress_ts": 0,
        },
    )

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())

    assert action["action"] == "capped"
    assert action["status"] == "stopped"
    assert not rr.called
    end.assert_called_once_with("run-cap-gap", "stopped", "supervisor_recovery_cap")


def test_manual_resume_after_consecutive_cap_can_auto_recover_again(repo, monkeypatch, tmp_path):
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-cap-resume")
    workdir = Path(row["workdir"])
    _seed_output(workdir, findings=1, cells=1)
    repo.save_snapshot(
        "run-cap-resume",
        supervisor._SUP_SNAPSHOT,
        {
            "restarts": supervisor._MAX_PER_RUN,
            "last_restart_ts": 0,
            "last_progress": list(supervisor._progress_tuple(row["workdir"], {})),
            "last_progress_ts": 0,
            "cap_out_sig": [1, 1, "exploit"],   # frozen content + phase (findings=1, cells=1, Phase A)
        },
    )

    capped_at = time.time()
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_stop_run_tooling", return_value=[]), \
         patch.object(supervisor, "_notify"):
        first = supervisor.supervise_run(repo, row, capped_at)

    assert first["action"] == "capped"

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "_spawn_worker", return_value=5555):
        resumed = orchestrator.resume_run("run-cap-resume")

    assert resumed == {"run_id": "run-cap-resume", "resumed": True, "pid": 5555}

    _seed_output(workdir, findings=2, cells=1)

    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 7777}) as rr:
        second = supervisor.supervise_run(repo, repo.get_run("run-cap-resume"), capped_at + 1)

    assert second["action"] == "resumed"
    rr.assert_called_once_with("run-cap-resume", prompt=None)


def test_tick_recovers_idle_runs(repo, tmp_path):
    _make_run(repo, "run-a", tmp_root=tmp_path)
    _make_run(repo, "run-b", tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True}):
        result = supervisor.tick()
    assert result["checked"] == 2 and result["recovered"] == 2


def test_supervisor_disabled_env(monkeypatch):
    monkeypatch.setenv("SMITH_SUPERVISOR_DISABLED", "1")
    assert supervisor.enabled() is False
    assert supervisor.tick() == {"checked": 0, "recovered": 0}


# ── Container isolation contract (the operator's concern) ──────────────────────

def test_persistent_containers_are_run_scoped_in_multi_run_mode(monkeypatch):
    from tools import run_container
    monkeypatch.setenv("SMITH_RUN_ID", "run-iso")
    assert run_context.multi_run_mode()
    # Each persistent tool container + the docker network are keyed by run id, so two
    # concurrent scans never share a Kali container's filesystem/processes/results.
    assert run_container.container_name("kali", "pentest-kali") == "smith-kali-run-iso"
    assert run_container.container_name("metasploit", "pentest-metasploit") == "smith-metasploit-run-iso"
    assert run_container.network_name() == "smith-run-run-iso"


def test_containers_use_shared_default_in_single_run_mode(monkeypatch):
    from tools import run_container
    monkeypatch.delenv("SMITH_RUN_ID", raising=False)
    assert not run_context.multi_run_mode()
    assert run_container.container_name("kali", "pentest-kali") == "pentest-kali"
    assert run_container.network_name() == "smith"


# ── Stall-breaker: a busy-but-unproductive run is paused ──────────────────────

def test_count_addressed_cells_walks_the_matrix():
    matrix = {"ep1": {"c1": {"status": "vulnerable"}, "c2": {"status": "pending"}},
              "ep2": {"c3": {"status": "tested_clean"}, "c4": {"status": "not_applicable"}}}
    assert supervisor._count_addressed_cells(matrix) == 3   # vuln + clean + n/a, not pending


def test_output_progress_sig_counts_findings_and_cells(tmp_path):
    (tmp_path / "findings.json").write_text(json.dumps([{"id": "a"}, {"id": "b"}]), encoding="utf-8")
    (tmp_path / "coverage_matrix.json").write_text(
        json.dumps({"matrix": {"c1": {"status": "vulnerable"}, "c2": {"status": "pending"}}}), encoding="utf-8")
    assert supervisor._output_progress_sig(str(tmp_path)) == (2, 1)


def test_output_progress_sig_is_zero_when_absent(tmp_path):
    assert supervisor._output_progress_sig(str(tmp_path)) == (0, 0)


def test_restart_cap_resets_on_output_not_log_churn():
    # A fast-failing respawn loop bumps the heartbeat + worker.log every cycle. The restart
    # cap must NOT reset on that churn (or it loops forever) — only on real output progress.
    state = {"restarts": 5}
    supervisor._update_progress(state, (1, 100), 0.0, (3, 10))   # first obs: establish baselines
    assert state["restarts"] == 5
    supervisor._update_progress(state, (2, 200), 1.0, (3, 10))   # heartbeat/log churn, output frozen
    assert state["restarts"] == 5                                # NOT reset
    supervisor._update_progress(state, (3, 300), 2.0, (4, 10))   # a new finding lands
    assert state["restarts"] == 0                                # reset only now


def test_cap_out_sig_appends_scan_phase(tmp_path):
    # The CAP signature = the content fingerprint PLUS the scan phase, so a genuine phase
    # advance counts as cap-resetting progress even before the new phase closes a cell.
    (tmp_path / "findings.json").write_text(json.dumps([{"id": "a"}]), encoding="utf-8")
    (tmp_path / "coverage_matrix.json").write_text(
        json.dumps({"matrix": {"c1": {"status": "vulnerable"}}}), encoding="utf-8")
    (tmp_path / "session.json").write_text(
        json.dumps({"scan_phase": "coverage"}), encoding="utf-8")
    assert supervisor._cap_out_sig(str(tmp_path)) == (1, 1, "coverage")


def test_cap_out_sig_zero_when_no_output(tmp_path):
    # No findings/coverage files → base sig is (0,0); phase defaults to "" (no session.json).
    assert supervisor._cap_out_sig(str(tmp_path)) == (0, 0, "")


def test_restart_cap_resets_on_phase_advance():
    # Findings + cells frozen, but the scan advanced A→B. That phase transition is real
    # structural progress, so the restart cap must reset on it too (the belt-and-suspenders
    # behind the auto-advance fix for the operator-gate autonomous trap).
    state = {"restarts": 7}
    supervisor._update_progress(state, (1, 100), 0.0, (2, 5, "exploit"))   # baseline, Phase A
    assert state["restarts"] == 7
    supervisor._update_progress(state, (2, 200), 1.0, (2, 5, "exploit"))   # churn, nothing moved
    assert state["restarts"] == 7                                          # NOT reset
    supervisor._update_progress(state, (3, 300), 2.0, (2, 5, "coverage"))  # A→B advance only
    assert state["restarts"] == 0                                          # reset on the transition


def _seed_output(workdir: Path, findings: int, cells: int) -> None:
    (workdir / "findings.json").write_text(
        json.dumps([{"id": f"f{i}"} for i in range(findings)]), encoding="utf-8")
    (workdir / "coverage_matrix.json").write_text(
        json.dumps({"matrix": {f"c{i}": {"status": "vulnerable"} for i in range(cells)}}), encoding="utf-8")


def _bump_heartbeat(workdir: Path, seq: int, ts: float) -> None:
    """Advance the heartbeat so the run reads as CHURNING (classified WORKING) — the
    real stall shape: tools keep firing while output stays frozen."""
    (workdir / "heartbeat.json").write_text(
        json.dumps({"seq": seq, "ts": ts, "in_flight": False}), encoding="utf-8")


def _make_contained_run(repo, monkeypatch, tmp_path, run_id, *, scan_mode="pentest",
                        status="running"):
    """A run whose workdir sits UNDER RUNTIME_ROOT/runs (so run_record.contained_workdir
    accepts it) with a real session.json — needed to exercise raise_intervention, which
    the stall-breaker now uses instead of a hard stop."""
    monkeypatch.setattr(core_paths, "RUNTIME_ROOT", tmp_path)
    workdir = tmp_path / "runs" / run_id
    (workdir / "logs").mkdir(parents=True, exist_ok=True)
    doc = seed_session_doc(run_id, "http://t", "thorough", workdir=str(workdir), status=status)
    doc["scan_mode"] = scan_mode
    (workdir / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    (workdir / "logs" / "worker.log").write_text("nmap ran, testing...", encoding="utf-8")
    repo.create_run(run_id, doc, str(workdir))
    repo.save_snapshot(run_id, "session", doc)
    return repo.get_run(run_id)


def _run_intervention(workdir: Path) -> dict:
    return json.loads((workdir / "session.json").read_text(encoding="utf-8")).get("intervention") or {}


def test_stalled_run_raises_operator_hir(repo, monkeypatch, tmp_path):
    # Mirrors the live 27B stall: alive + churning, but findings/coverage frozen for
    # hours while it loops on duplicate chains. An operator-attended run is now PAUSED on
    # a GO-DEEPER/SKIP/COMPLETE/ABORT prompt (not a silent hard stop) — the operator decides.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-stall")
    wd = Path(row["workdir"])
    _seed_output(wd, findings=15, cells=161)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        assert supervisor.supervise_run(repo, repo.get_run("run-stall"), t0) is None          # arm
        _bump_heartbeat(wd, seq=99, ts=t0 + supervisor._STALL_SECONDS)   # still churning, output frozen
        action = supervisor.supervise_run(
            repo, repo.get_run("run-stall"), t0 + supervisor._STALL_SECONDS + 1)              # frozen too long
    assert action["state"] == supervisor.STALLED and action["action"] == "hir_raised"
    assert stop.called and not rr.called and not end.called      # paused on the HIR, not hard-stopped
    iv = _run_intervention(wd)
    assert iv.get("code") == supervisor.HIR_STALLED_DEPTH
    assert any(o.startswith("GO_DEEPER") for o in iv.get("options", []))
    assert supervisor._load_state(repo, "run-stall").get("stall_hir_ts")


def _seed_output_pending(workdir: Path, findings: int, addressed: int, pending: int) -> None:
    """Like _seed_output but leaves `pending` cells OPEN — the real stall shape the user
    hit: findings/addressed frozen while ~1000 cells remain to test."""
    (workdir / "findings.json").write_text(
        json.dumps([{"id": f"f{i}"} for i in range(findings)]), encoding="utf-8")
    matrix = ([{"status": "vulnerable"} for _ in range(addressed)]
              + [{"status": "pending"} for _ in range(pending)])
    (workdir / "coverage_matrix.json").write_text(
        json.dumps({"matrix": matrix}), encoding="utf-8")


def test_stalled_run_with_pending_cells_steers_not_pauses(repo, monkeypatch, tmp_path):
    # The user-reported misfire: output frozen, but cells are STILL OPEN. The answer is
    # obviously "keep going", so the supervisor must STEER the alive worker (a run-scoped
    # GO_DEEPER directive) and keep it running — never pause the operator with complete/abort.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-steer")
    wd = Path(row["workdir"])
    _seed_output_pending(wd, findings=5, addressed=20, pending=800)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run") as rr, \
         patch.object(orchestrator.run_record, "raise_intervention") as hir, \
         patch("core.steering.steering_queue.add_directive", return_value="steer-1") as steer:
        assert supervisor.supervise_run(repo, repo.get_run("run-steer"), t0) is None          # arm
        _bump_heartbeat(wd, seq=99, ts=t0 + supervisor._STALL_SECONDS)   # churning, output frozen
        action = supervisor.supervise_run(
            repo, repo.get_run("run-steer"), t0 + supervisor._STALL_SECONDS + 1)
    assert action["action"] == "steered_deeper" and action["pending"] == 800
    steer.assert_called_once()
    assert steer.call_args.kwargs["run_id"] == "run-steer"
    assert steer.call_args.kwargs["trigger"] == "SUPERVISOR_STALL_GO_DEEPER"
    # Kept running: no HIR, no stop, no end, no resume.
    assert not hir.called and not stop.called and not end.called and not rr.called
    assert supervisor._load_state(repo, "run-steer").get("stall_steers") == 1
    assert not _run_intervention(wd)   # nothing raised on the operator


def test_stall_kept_alive_when_budget_spent_but_cells_pending(repo, monkeypatch, tmp_path):
    # The user complaint in full: output frozen AND the GO_DEEPER steer budget is already
    # spent, but ~800 cells are STILL pending. A complete/skip/abort HIR here asks a question
    # whose answer is obviously "keep going" — so the supervisor must NOT pause. It keeps the
    # run alive, re-arms the steer budget, and sends a NON-blocking looping notice instead.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-loop")
    wd = Path(row["workdir"])
    _seed_output_pending(wd, findings=5, addressed=20, pending=800)
    st = supervisor._load_state(repo, "run-loop")
    st["stall_steers"] = supervisor._STALL_MAX_STEERS      # budget already spent
    supervisor._save_state(repo, "run-loop", st)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr, \
         patch.object(orchestrator.run_record, "raise_intervention") as hir, \
         patch.object(supervisor, "_notify") as notify, \
         patch("core.steering.steering_queue.add_directive") as steer:
        assert supervisor.supervise_run(repo, repo.get_run("run-loop"), t0) is None          # arm
        _bump_heartbeat(wd, seq=99, ts=t0 + supervisor._STALL_SECONDS)
        action = supervisor.supervise_run(
            repo, repo.get_run("run-loop"), t0 + supervisor._STALL_SECONDS + 1)
    assert action["state"] == supervisor.WORKING and action["action"] == "stall_looping_kept_alive"
    assert action["pending"] == 800
    steer.assert_not_called()                      # budget spent → no steer this window
    assert not hir.called and not stop.called and not end.called and not rr.called  # NOT paused
    assert notify.called and notify.call_args.kwargs.get("urgency") == "low"   # non-blocking notice
    assert notify.call_args.args[2] == "SUPERVISOR_STALL_LOOPING"
    assert supervisor._load_state(repo, "run-loop").get("stall_steers") == 0    # re-armed
    assert not _run_intervention(wd)               # nothing raised on the operator


def test_stall_raises_hir_only_when_coverage_exhausted(repo, monkeypatch, tmp_path):
    # The blocking HIR is reserved for GENUINE exhaustion: budget spent AND no pending cells
    # left (pending <= floor). A run churning with nothing left to test IS the operator's call.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-exhaust")
    wd = Path(row["workdir"])
    _seed_output_pending(wd, findings=5, addressed=20, pending=0)   # nothing left to test
    st = supervisor._load_state(repo, "run-exhaust")
    st["stall_steers"] = supervisor._STALL_MAX_STEERS
    supervisor._save_state(repo, "run-exhaust", st)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}), \
         patch.object(orchestrator, "resume_run"), \
         patch("core.steering.steering_queue.add_directive") as steer:
        assert supervisor.supervise_run(repo, repo.get_run("run-exhaust"), t0) is None          # arm
        _bump_heartbeat(wd, seq=99, ts=t0 + supervisor._STALL_SECONDS)
        action = supervisor.supervise_run(
            repo, repo.get_run("run-exhaust"), t0 + supervisor._STALL_SECONDS + 1)
    assert action["state"] == supervisor.STALLED and action["action"] == "hir_raised"
    steer.assert_not_called()
    assert stop.called
    assert _run_intervention(wd).get("code") == supervisor.HIR_STALLED_DEPTH


def test_pending_cell_count_walks_list_and_dict_matrix(tmp_path):
    (tmp_path / "coverage_matrix.json").write_text(json.dumps({"matrix": [
        {"status": "pending"}, {"status": "in_progress"}, {"status": "vulnerable"},
    ]}), encoding="utf-8")
    assert supervisor._pending_cell_count(str(tmp_path)) == 2
    # dict-shaped matrix (the _seed_output form) is walked too.
    (tmp_path / "coverage_matrix.json").write_text(json.dumps({"matrix": {
        "c0": {"status": "pending"}, "c1": {"status": "tested_clean"},
    }}), encoding="utf-8")
    assert supervisor._pending_cell_count(str(tmp_path)) == 1
    # unreadable → 0 (fail-soft to the blocking HIR)
    assert supervisor._pending_cell_count(str(tmp_path / "missing")) == 0


def test_running_half_state_with_unresolved_prompt_is_not_recovered(repo, monkeypatch, tmp_path):
    # The desync: the worker flipped status back to 'running' while an operator prompt is
    # still UNRESOLVED and the worker died. Keyed only on status the supervisor would classify
    # this DEAD and respawn it, re-igniting the self-resume fight that caused the split state.
    # Keyed on intervention_pending it leaves the run paused for the operator — no resume_run.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-split", status="running")
    wd = Path(row["workdir"])
    doc = json.loads((wd / "session.json").read_text(encoding="utf-8"))
    doc["intervention"] = {"code": supervisor.HIR_STALLED_DEPTH, "situation": "stuck",
                           "options": ["GO_DEEPER — x", "ABORT — y"], "resolved_at": None}
    (wd / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run") as rr, \
         patch.object(orchestrator, "_end_run") as end:
        action = supervisor.supervise_run(repo, repo.get_run("run-split"), time.time())
    assert action is None and not rr.called and not end.called   # left paused, not respawned/stopped


def test_resolved_run_with_stale_row_is_resumed(repo, monkeypatch, tmp_path):
    # The live resume bug: the operator answered the HIR, session.json went to 'running' with
    # the prompt cleared, but the runs-row stayed 'intervention_required' (the respond route
    # didn't update it). The supervisor reads the run's OWN session.json for the paused
    # decision, so it must see 'running' and RESUME the dead worker despite the stale row.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-resolved", status="intervention_required")
    wd = Path(row["workdir"])
    doc = json.loads((wd / "session.json").read_text(encoding="utf-8"))
    doc["status"] = "running"
    doc["intervention"] = None                                   # resolved in session.json only
    (wd / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    assert repo.get_run("run-resolved")["status"] == "intervention_required"   # row still stale
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run", return_value={"resumed": True, "pid": 123}) as rr:
        action = supervisor.supervise_run(repo, repo.get_run("run-resolved"), time.time())
    assert rr.called and action and action.get("action") == "resumed"


def test_benchmark_stall_hard_stops(repo, monkeypatch, tmp_path):
    # An autonomous (benchmark) run has no operator to answer an HIR — keep the hard stop.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-bench", scan_mode="benchmark")
    wd = Path(row["workdir"])
    _seed_output(wd, findings=15, cells=161)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]) as stop, \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end, \
         patch.object(orchestrator, "resume_run") as rr:
        supervisor.supervise_run(repo, repo.get_run("run-bench"), t0)
        _bump_heartbeat(wd, seq=99, ts=t0 + supervisor._STALL_SECONDS)
        action = supervisor.supervise_run(repo, repo.get_run("run-bench"), t0 + supervisor._STALL_SECONDS + 1)
    assert action["action"] == "paused" and stop.called and not rr.called
    end.assert_called_once()
    assert end.call_args.args[1:3] == ("stopped", "stalled_no_output")


def test_stall_pause_clears_output_tracker_so_resume_rearms(repo, monkeypatch, tmp_path):
    # After a pause, the output timer is cleared so an operator resume gets a fresh
    # window instead of being re-paused instantly off the stale timestamp.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-stall-rearm")
    wd = Path(row["workdir"])
    _seed_output(wd, findings=3, cells=5)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_stop_worker", return_value=[]), \
         patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}), \
         patch.object(orchestrator, "resume_run"):
        supervisor.supervise_run(repo, repo.get_run("run-stall-rearm"), t0)
        _bump_heartbeat(wd, seq=99, ts=t0 + supervisor._STALL_SECONDS)
        supervisor.supervise_run(repo, repo.get_run("run-stall-rearm"), t0 + supervisor._STALL_SECONDS + 1)
    state = supervisor._load_state(repo, "run-stall-rearm")
    assert "last_output_ts" not in state and "last_output_sig" not in state


def test_unanswered_stall_hir_is_hardstopped_after_grace(repo, monkeypatch, tmp_path):
    # Backstop: a stall HIR the operator never answers is hard-stopped once the grace passes,
    # so an unattended run can't sit paused forever.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-unanswered",
                              status="intervention_required")
    wd = Path(row["workdir"])
    doc = json.loads((wd / "session.json").read_text())
    doc["intervention"] = {"code": supervisor.HIR_STALLED_DEPTH, "options": supervisor._STALL_HIR_OPTIONS}
    (wd / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    now = time.time()
    supervisor._save_state(repo, "run-unanswered", {"stall_hir_ts": now - supervisor._STALL_HIR_GRACE - 1})
    with patch.object(orchestrator, "_end_run", return_value={"status": "stopped"}) as end:
        action = supervisor.supervise_run(repo, repo.get_run("run-unanswered"), now)
    assert action["action"] == "hardstopped_unanswered"
    end.assert_called_once()
    assert end.call_args.args[1:3] == ("stopped", "stalled_no_output_unanswered")


def test_stall_hir_within_grace_is_left_paused(repo, monkeypatch, tmp_path):
    # Before the grace elapses the backstop does nothing — the operator still gets to answer.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-waiting",
                              status="intervention_required")
    wd = Path(row["workdir"])
    doc = json.loads((wd / "session.json").read_text())
    doc["intervention"] = {"code": supervisor.HIR_STALLED_DEPTH}
    (wd / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    now = time.time()
    supervisor._save_state(repo, "run-waiting", {"stall_hir_ts": now - 60})
    with patch.object(orchestrator, "_end_run") as end:
        action = supervisor.supervise_run(repo, repo.get_run("run-waiting"), now)
    assert action is None and not end.called


def test_non_stall_intervention_is_left_alone(repo, monkeypatch, tmp_path):
    # A DIFFERENT HIR (scope/stuck) is never hard-stopped by the stall backstop, even past grace.
    row = _make_contained_run(repo, monkeypatch, tmp_path, "run-scope",
                              status="intervention_required")
    wd = Path(row["workdir"])
    doc = json.loads((wd / "session.json").read_text())
    doc["intervention"] = {"code": "HIR_SCOPE_ADDITION"}
    (wd / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    now = time.time()
    supervisor._save_state(repo, "run-scope", {"stall_hir_ts": now - supervisor._STALL_HIR_GRACE - 1})
    with patch.object(orchestrator, "_end_run") as end:
        action = supervisor.supervise_run(repo, repo.get_run("run-scope"), now)
    assert action is None and not end.called
    assert "stall_hir_ts" not in supervisor._load_state(repo, "run-scope")   # stale flag cleared


def test_stall_not_triggered_before_threshold(repo, tmp_path):
    row = _make_run(repo, "run-stall-early", tmp_root=tmp_path)
    wd = Path(row["workdir"])
    _seed_output(wd, findings=5, cells=10)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run") as rr:
        supervisor.supervise_run(repo, repo.get_run("run-stall-early"), t0)
        _bump_heartbeat(wd, seq=50, ts=t0 + supervisor._STALL_SECONDS - 100)
        action = supervisor.supervise_run(
            repo, repo.get_run("run-stall-early"), t0 + supervisor._STALL_SECONDS - 100)
    assert action is None and not end.called and not rr.called


def test_new_output_resets_the_stall_timer(repo, tmp_path):
    # A run that keeps producing — even slowly — is never paused, no matter the elapsed time.
    row = _make_run(repo, "run-productive", tmp_root=tmp_path)
    wd = Path(row["workdir"])
    _seed_output(wd, findings=5, cells=10)
    t0 = time.time()
    _bump_heartbeat(wd, seq=10, ts=t0)
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run") as rr:
        supervisor.supervise_run(repo, repo.get_run("run-productive"), t0)
        _seed_output(wd, findings=6, cells=12)                 # new finding + cells since last tick
        _bump_heartbeat(wd, seq=40, ts=t0 + supervisor._STALL_SECONDS + 5000)   # still churning, but producing
        action = supervisor.supervise_run(
            repo, repo.get_run("run-productive"), t0 + supervisor._STALL_SECONDS + 5000)
    assert action is None and not end.called and not rr.called


def test_stall_ignored_while_a_tool_is_in_flight(repo, tmp_path):
    # A single long-running tool (in-flight heartbeat) is not a stall even if output
    # has been flat — it's doing legitimate work.
    row = _make_run(repo, "run-stall-busy", tmp_root=tmp_path)
    wd = Path(row["workdir"])
    _seed_output(wd, findings=8, cells=20)
    t0 = time.time()
    (wd / "heartbeat.json").write_text(
        json.dumps({"seq": 9, "ts": t0, "in_flight": True}), encoding="utf-8")
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run") as rr:
        supervisor.supervise_run(repo, repo.get_run("run-stall-busy"), t0)
        # in_flight_age kept under the WEDGE/MAX_TOOL ceiling so it classifies WORKING
        action = supervisor.supervise_run(repo, repo.get_run("run-stall-busy"), t0 + supervisor._STALL_SECONDS + 1)
    assert action is None and not end.called and not rr.called


def test_stall_not_triggered_when_no_output_yet(repo, tmp_path):
    # A run still at (0,0) is a recon/zero-endpoint problem other checks own — not an
    # output stall. Never paused on the (0,0) signal.
    row = _make_run(repo, "run-recon", tmp_root=tmp_path)   # no findings/coverage written
    t0 = time.time()
    with patch.object(orchestrator, "_worker_alive", return_value=True), \
         patch.object(orchestrator, "_end_run") as end, \
         patch.object(orchestrator, "resume_run") as rr:
        supervisor.supervise_run(repo, repo.get_run("run-recon"), t0)
        action = supervisor.supervise_run(repo, repo.get_run("run-recon"), t0 + supervisor._STALL_SECONDS + 1)
    assert action is None and not end.called and not rr.called
