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
                            status="running",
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
    assert out["source_instance"] == {"name": "team-kb", "url": "http://127.0.0.1:8900"}
    assert "control_plane_seed" not in out                     # adopted → now a live doc
    assert out["limits"] == {"max_cost_usd": None, "max_time_minutes": None, "max_tool_calls": 0}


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


def test_dead_source_bound_run_is_left_to_work_queue(repo, tmp_path):
    row = _make_run(repo, "run-src", tmp_root=tmp_path)
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch("control_plane.work_queue._run_source", return_value={"name": "s", "url": "http://x"}), \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action is None and not rr.called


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


def test_recovery_cap_pauses_after_max_restarts(repo, tmp_path):
    row = _make_run(repo, "run-cap", tmp_root=tmp_path)
    # Pre-seed the supervisor state at the cap with the run's ACTUAL current progress
    # fingerprint, so the next tick sees no advance and the cap is enforced (seeding a
    # stale tuple would read as "progressed" and legitimately reset the cap).
    prog = list(supervisor._progress_tuple(row["workdir"], {}))
    repo.save_snapshot("run-cap", supervisor._SUP_SNAPSHOT,
                       {"restarts": supervisor._MAX_PER_RUN, "last_restart_ts": 0,
                        "last_progress": prog, "last_progress_ts": 0})
    with patch.object(orchestrator, "_worker_alive", return_value=False), \
         patch.object(orchestrator, "resume_run") as rr:
        action = supervisor.supervise_run(repo, row, time.time())
    assert action["action"] == "capped" and not rr.called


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
