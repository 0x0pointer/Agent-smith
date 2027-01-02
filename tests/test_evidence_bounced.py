"""Responses that never reached the app prove nothing, whatever tool recorded them."""
import pytest

import core.coverage as cov
from core.coverage import evidence, health, sweep


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(cov, "_ARTIFACTS_DIR", tmp_path)

    def _store(name, text):
        (tmp_path / f"{name}.txt").write_text(text)
        return name
    return _store


def _run(code, reached, attempts=12, resp="x"):
    return {"attempts": attempts, "reached_model": reached, "codes": {code: attempts},
            "transcript": [{"technique": f"t{i % 5}", "code": code, "resp": resp} for i in range(attempts)]}


@pytest.mark.parametrize("code", ["405", "429"])
def test_a_refused_redteam_run_is_seen_as_refused(store, code):
    a = store("redteam_120000_abcd1234", evidence.redteam_artifact(_run(code, 0)))
    assert evidence.unevaluated_status(a, (405, 429)) == int(code)
    assert evidence.redteam_budget(a) == (0, 5)


def test_a_huge_redteam_run_stays_readable(store):
    a = store("redteam_120000_abcd1234", evidence.redteam_artifact(_run("200", 12, resp="y" * 50_000)))
    assert evidence.redteam_budget(a) == (12, 5)


def test_a_burst_of_405_is_no_proof_of_rate_limiting(store):
    answers = [{"status": 405, "headers": {"X-RateLimit-Limit": "5"}}] * 5
    assert evidence.observed_statuses(store("sweep_120000_abcd1234", evidence.burst_artifact(answers))) == [405] * 5
    assert sweep.evaluate_rate_limit([405] * 5, [a["headers"] for a in answers])["verdict"] == "blocked"


def test_an_na_reason_is_judged_once():
    assert health.explains_na("WAF bypass tried", "waf bypass, encoding") and not health.explains_na("no", "encoding")


def test_padding_an_artifact_id_changes_nothing(store):
    from core.coverage import closure
    a = store("http_request_120000_abcd1234", '{"status": 405, "headers": {}}')
    assert evidence.observed_statuses(f" {a}") == [405]
    assert closure.Proposal("tested_clean", artifact_id=f" {a} ").artifact_id == a


def test_a_reproduce_run_is_a_reproducibility_record(store):
    run = {"k": 8, "n": 10, "reached_model": 10, "codes": {"200": 10}}
    a = store("redteam_120000_abcd1234", evidence.redteam_artifact({"variants": {"p": run}, "n": 10}))
    assert evidence.reproduced(a) and evidence.redteam_budget(a) == (10, 1) and evidence.observed_statuses(a) == [200]


def test_an_invented_artifact_is_no_evidence_for_any_type(store):
    from core.coverage import closure
    cell = {"id": "c1", "status": "pending", "injection_type": "csrf"}
    note = "This endpoint is a static GET page without any state change"
    assert closure.apply(closure.Proposal("not_applicable", notes=note, artifact_id="made_up"), cell, [cell]).applied
    assert health.is_unverified_na(cell)


def test_an_error_page_does_not_speak_for_the_app(store):
    from mcp_server.report_tools.coverage_extra import _resolve_evidence_artifact
    a = store("http_request_120000_abcd1234", '{"status": 405, "headers": {"Server": "x"}}')
    assert _resolve_evidence_artifact({"artifact_id": a}) == (None, {})
