"""control_plane.run_record: one owner for a run's file, snapshot and row."""
import json

import pytest

from control_plane import run_record
from core import db, paths, run_status


@pytest.fixture
def run(monkeypatch, tmp_path):
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    monkeypatch.setattr(paths, "RUNTIME_ROOT", tmp_path)
    workdir = tmp_path / "runs" / "run-a"
    workdir.mkdir(parents=True)
    doc = {"target": "https://t.example", "status": "running", "kept": "file"}
    (workdir / "session.json").write_text(json.dumps(doc), encoding="utf-8")
    repo = db.get_repository()
    repo.upsert_run("run-a", doc, str(workdir))
    repo.save_snapshot("run-a", "session", {**doc, "kept": "stale snapshot"})

    def stores():
        return (json.loads((workdir / "session.json").read_text(encoding="utf-8")),
                repo.load_snapshot("run-a", "session"), repo.get_run("run-a"))
    return stores


def test_end_and_revive_move_all_three_stores(run):
    run_record.end("run-a", "stopped", "operator_stop", cleanup_errors=[])
    file, snapshot, row = run()
    assert file == snapshot and file["kept"] == "file"
    assert file["status"] == row["status"] == "stopped" and file["stop_reason"] == "operator_stop"
    assert row["target"] == "https://t.example"

    run_record.revive("run-a")
    file, snapshot, row = run()
    assert file == snapshot and file["status"] == row["status"] == "running"
    assert not {"stop_reason", "finished", "cleanup_errors"} & set(file)


def test_a_waiting_prompt_is_never_replaced(run):
    assert run_record.raise_intervention("run-a", "HIR_ONE", "stuck", ["A"])
    assert not run_record.raise_intervention("run-a", "HIR_TWO", "stuck", ["B"])
    file, snapshot, row = run()
    assert file == snapshot and file["intervention"]["code"] == "HIR_ONE"
    assert row["status"] == "intervention_required"


def test_a_run_without_a_session_file_falls_back_to_the_snapshot(run, tmp_path):
    (tmp_path / "runs" / "run-a" / "session.json").unlink()
    assert run_record.load("run-a")[0]["kept"] == "stale snapshot"


def test_a_late_answer_does_not_reopen_an_ended_scan():
    from core.session.intervention import resolve_on
    for status in run_status.ENDED:
        doc = {"status": status, "intervention": {"code": "X"}, "intervention_history": [None]}
        resolve_on(doc, "SKIP")
        assert doc["status"] == status and doc["intervention"] is None
        assert [h["resolution"]["choice"] for h in doc["intervention_history"]] == ["SKIP"]


def test_statuses_do_not_overlap():
    assert not run_status.ACTIVE & run_status.ENDED and not run_status.FINISHED & run_status.RESUMABLE


def test_a_failed_database_write_is_not_reported_as_ended(run, monkeypatch):
    repo = db.get_repository()

    def down(*a, **k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(type(repo), "upsert_run", down)
    for change in (lambda: run_record.end("run-a", "stopped", "operator_stop"),
                   lambda: run_record.revive("run-a")):
        with pytest.raises(RuntimeError, match="locked"):
            change()
    assert run()[0]["status"] == "running"            # the stores still agree


def test_a_finished_run_keeps_how_it_ended(run):
    """Stopping a completed run used to turn it into "stopped", which Resume would start again."""
    assert run_record.end("run-a", "complete", "operator_complete") == "complete"
    assert run_record.end("run-a", "stopped", "operator_stop") == "complete"
    run_record.revive("run-a")
    doc, _ = run_record.load("run-a")
    assert (doc["status"], doc["stop_reason"]) == ("complete", "operator_complete")
    assert db.get_repository().get_run("run-a")["status"] == "complete"


def test_a_stopped_run_can_still_be_completed(run):
    run_record.end("run-a", "stopped", "operator_pause")
    assert run_record.end("run-a", "complete", "operator_complete") == "complete"


def test_ending_an_unknown_run_creates_nothing(run):
    with pytest.raises(KeyError):
        run_record.end("run-nope", "stopped", "operator_stop")
    assert db.get_repository().get_run("run-nope") is None


def test_a_finished_run_gets_no_new_prompt(run):
    run_record.end("run-a", "complete", "operator_complete")
    assert run_record.raise_intervention("run-a", "HIR_X", "stuck", ["SKIP"]) is False
    assert run_record.load("run-a")[0]["status"] == "complete"
