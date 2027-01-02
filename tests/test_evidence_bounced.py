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
