"""A run's worker, tooling and launch files, through their interfaces and an in-memory OS."""
import json
import sys
from pathlib import Path

import pytest

from control_plane import launch, orchestrator, processes, tooling, work_queue, worker
from core import db as _db
from tests.fake_processes import FakeProcesses


@pytest.fixture
def os_(monkeypatch, tmp_path):
    fake = FakeProcesses()
    monkeypatch.setattr(processes, "adapter", fake)
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setattr(orchestrator._paths, "RUNTIME_ROOT", tmp_path)
    return fake


def _run(**extra) -> str:
    return orchestrator.create_run({"target": "https://a.example", "depth": "recon", **extra})["run_id"]


def _workdir(run_id) -> Path:
    return Path(_db.get_repository().get_run(run_id)["workdir"])


def test_a_started_worker_is_alive_until_it_exits(os_):
    run_id = _run()
    assert worker.alive(run_id) and not orchestrator.run_agent_state(run_id)["idle"]
    os_.die(worker.pid_of(run_id))
    assert not worker.alive(run_id) and orchestrator.run_agent_state(run_id)["idle"]


def test_resume_reuses_what_the_run_was_launched_with(os_):
    run_id = _run(scope=["https://a.example", "https://b.example"], out_of_scope=["https://c.example"],
                  client="claude", model="some-model")
    first = worker.pid_of(run_id)
    os_.die(first)
    assert orchestrator.resume_run(run_id)["resumed"] is True
    again = worker.pid_of(run_id)
    assert again != first
    keys = ("SMITH_RUN_TARGET", "SMITH_RUN_DEPTH", "SMITH_RUN_SCOPE", "SMITH_RUN_OUT_OF_SCOPE", "SMITH_WORKDIR")
    assert [os_.procs[again].env[k] for k in keys] == [os_.procs[first].env[k] for k in keys]
    assert "some-model" in os_.procs[again].args


def test_a_second_resume_does_not_start_a_second_agent(os_):
    run_id = _run()
    before = len(os_.procs)
    assert orchestrator.resume_run(run_id) == {"run_id": run_id, "resumed": False, "reason": "already running"}
    assert len(os_.procs) == before


def test_stopping_reports_a_worker_that_refuses(os_):
    run_id = _run()
    os_.procs[worker.pid_of(run_id)].refuses_to_stop = True
    assert worker.stop(run_id) == [f"worker {run_id}: access denied"]


def test_stopping_a_run_without_a_worker_is_harmless(os_):
    assert worker.stop("run-unknown") == []
    assert worker.alive("run-unknown") is False


def test_a_worker_that_dies_at_once_fails_the_run(os_):
    os_.dies_with = (1, "please run /login")
    with pytest.raises(worker.WorkerStartError) as err:
        _run()
    assert "not signed in" in err.value.public


def test_a_client_that_cannot_be_started_is_reported_plainly(os_):
    os_.spawn_error = FileNotFoundError(2, "secret detail")
    with pytest.raises(worker.WorkerStartError) as err:
        _run()
    assert "could not be started" in err.value.public and "secret" not in err.value.public


# ── tooling ───────────────────────────────────────────────────────────────────

def test_the_companion_lives_and_dies_with_the_run(os_, monkeypatch):
    monkeypatch.delenv("SMITH_QA_COMPANION_DISABLED", raising=False)
    run_id = _run()
    (pid,) = [p for p, proc in os_.procs.items() if proc.args[1:] == ["-m", "control_plane.qa_companion"]]
    assert os_.procs[pid].env["SMITH_RUN_ID"] == run_id
    assert (_workdir(run_id) / "qa.pid").read_text() == str(pid)
    tooling.stop(run_id)
    assert not os_.alive(pid)


def test_a_restarted_dashboard_still_stops_the_companion(os_, monkeypatch):
    monkeypatch.delenv("SMITH_QA_COMPANION_DISABLED", raising=False)
    run_id = _run()
    pid = int((_workdir(run_id) / "qa.pid").read_text())
    monkeypatch.setattr(tooling, "_qa_companion", tooling._Sidecar("qa"))       # no memory of it
    tooling.stop(run_id)
    assert not os_.alive(pid)


def test_restarting_a_sidecar_leaves_no_orphan(os_, tmp_path):
    side = tooling._Sidecar("x")
    side.start("run-1", tmp_path, ["some.module"], {})
    side.start("run-1", tmp_path, ["some.module"], {})
    assert [os_.alive(pid) for pid in os_.procs] == [False, True]


def test_opencode_gets_its_own_sse_server(os_, monkeypatch):
    monkeypatch.setattr(tooling, "_wait_for_sse", lambda port: True)
    run_id = _run(client="opencode", model="prov/mdl")
    server = next(p for p in os_.procs.values() if "sse" in p.args)
    port = server.args[-1]
    assert server.args[:3] == [sys.executable, "-m", "mcp_server"]
    assert (_workdir(run_id) / "mcp_sse.pid").read_text().endswith(f":{port}")
    config = json.loads((_workdir(run_id) / "opencode.json").read_text())
    assert config["mcp"]["pentest-agent"]["url"] == f"http://127.0.0.1:{port}/sse"
    tooling.stop(run_id)
    assert server.state == "dead"


@pytest.mark.parametrize("result, expected", [
    ((0, ""), []),
    ((1, "Error: No such container: x / no such network"), []),
    ((1, "daemon is down"), ["daemon is down"] * 2),
    ((1, ""), ["failed to stop run containers", "failed to remove run network"]),
])
def test_stop_reports_only_real_docker_failures(os_, result, expected):
    os_.docker_result = result
    assert tooling.stop("run-9") == expected
    assert os_.docker_calls == [
        ("stop", "-t", "3", "smith-kali-run-9", "smith-metasploit-run-9", "smith-mobsf-run-9"),
        ("network", "rm", "smith-run-run-9")]


# ── launch files ──────────────────────────────────────────────────────────────

def test_launch_files_round_trip(tmp_path):
    spec = launch.LaunchSpec("t", "danger", ["t", "u"], ["v"], source="wiki", scan_mode="benchmark",
                             extras={"notes": "be nice", "codebase": "/src", "max_cost_usd": 3})
    prompt = spec.record(tmp_path)
    assert str(tmp_path / launch.NOTES_FILENAME) in prompt and "white-box" in prompt and "/src" not in prompt
    options = json.loads((tmp_path / launch.START_OPTIONS_FILENAME).read_text())
    assert options == {"target": "t", "depth": "danger", "scope": ["t", "u"], "out_of_scope": ["v"],
                       "scan_mode": "benchmark", "source": "wiki", "max_cost_usd": 3}
    back = launch.recorded({"payload_json": '{"client": "codex", "model": "m"}'}, tmp_path)
    assert (back.target, back.depth, back.scope, back.out_of_scope, back.client, back.model) == (
        "t", "danger", ["t", "u"], ["v"], "codex", "m")
    assert launch.source_of(tmp_path) == "wiki" and launch.codebase_of(tmp_path) == "/src"


def test_a_plain_launch_records_only_the_basics(tmp_path):
    workdir = tmp_path / "run"
    workdir.mkdir()
    prompt = launch.LaunchSpec("t", "recon", ["t"]).record(workdir)
    assert sorted(p.name for p in workdir.iterdir()) == [launch.START_OPTIONS_FILENAME]
    assert "scan_mode" not in json.loads((workdir / launch.START_OPTIONS_FILENAME).read_text())
    assert "notes" not in prompt and "white-box" not in prompt


@pytest.mark.parametrize("content", [None, "{broken", "[]"])
def test_a_missing_or_broken_options_file_falls_back_to_the_row(tmp_path, content):
    if content is not None:
        (tmp_path / launch.START_OPTIONS_FILENAME).write_text(content)
    spec = launch.recorded({"target": "t", "depth": None, "payload_json": "nope"}, tmp_path)
    assert (spec.target, spec.depth, spec.scope) == ("t", "standard", ["t"])
    assert launch.source_of(tmp_path) == "" and work_queue.run_source({"workdir": str(tmp_path)}) is None


def test_the_real_adapter_reports_a_process_it_may_not_stop(monkeypatch):
    import psutil

    class Denied:
        def __init__(self, pid): pass
        def status(self): return "running"
        def children(self, recursive=False): return []
        def terminate(self): raise psutil.AccessDenied(1)
        kill = terminate
    monkeypatch.setattr(processes.psutil, "Process", Denied)
    monkeypatch.setattr(processes, "_STOP_TIMEOUT_S", 0)
    assert processes.OsProcesses().stop_tree(2 ** 30)


def test_a_finished_run_is_not_resumed_when_its_row_lags(os_):
    run_id = _run()
    os_.die(worker.pid_of(run_id))
    (_workdir(run_id) / "session.json").write_text(json.dumps({"target": "https://a.example", "status": "complete"}))
    assert orchestrator.resume_run(run_id)["resumed"] is False
    assert _db.get_repository().get_run(run_id)["status"] == "complete"


def test_the_stall_steer_judges_a_dismissal_on_the_runs_own_artifacts(tmp_path):
    from core.weaponization import next_recipe_from_workdir
    lead = {"lead": "RCE via sqli", "status": "dismissed", "result": "no FILE privilege", "artifact_id": "kali_1_a"}
    (tmp_path / "findings.json").write_text(json.dumps({"findings": [
        {"id": "F1", "title": "SQL injection in id", "severity": "high", "escalation_leads": [lead]}]}))
    assert next_recipe_from_workdir(str(tmp_path))
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts" / "kali_1_a.txt").write_text("x")
    assert next_recipe_from_workdir(str(tmp_path)) is None


def test_force_stop_ends_a_triage_pass_too(os_, monkeypatch):
    import asyncio
    from control_plane import run_record
    from core import api_server
    from core.api_server.routes import triage_routes

    async def no_tunnels():
        return None
    monkeypatch.setattr(api_server, "_cleanup_tunnels", no_tunnels)
    run_id = _run()
    run_record.set_triage(run_id, True)
    assert asyncio.run(triage_routes._end_platform_run(run_id, complete=False)).status_code == 200
    doc = run_record.load(run_id)[0]
    assert doc["status"] == "stopped" and not doc.get("triage_requested")
