"""A 405 (method not allowed) / 429 (throttled) probe response proves the app
handler never evaluated the sweep payload. The coverage sweep must NOT auto-close
an injection cell tested_clean on such a response (sweep_* artifacts bypass the
http_request_-only status gates in core/coverage/validation.py) — the cell stays
pending and the sweep reports it. rate_limit keeps 429 as its clean signal.
"""
import pytest

import core.coverage
import core.session as scan_session
import mcp_server.http_tools as http_tools
import mcp_server.report_tools as rt
import mcp_server.scan_engine.artifacts as _artifacts
import tools.kali_runner as kali_runner
from core.coverage import sweep as S

_INJ = ("xss", "ssti", "cmdi", "traversal")


@pytest.fixture
def running_session():
    scan_session._current = {"status": "running", "target": "http://t.test",
                             "known_assets": {}}
    yield
    scan_session._current = None


async def _kali_inconclusive(*a, **k):
    return "inconclusive output"


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [405, 429])
async def test_sweep_never_autocloses_on_405_429(code, coverage_file, running_session,
                                                 monkeypatch):
    monkeypatch.setattr(_artifacts, "_ARTIFACTS_DIR", core.coverage._ARTIFACTS_DIR)
    await core.coverage.add_endpoint(
        "/x", "GET", [{"name": "q", "type": "query", "value_hint": ""}])

    async def bounced(url, method="GET", headers=None, body=None, timeout=20):
        return {"status": code, "headers": {}, "body": "Method Not Allowed / Too Many Requests"}

    monkeypatch.setattr(http_tools, "http_probe", bounced)
    monkeypatch.setattr(kali_runner, "exec_command", _kali_inconclusive)

    out = await rt._do_coverage_sweep({"max_cells": 50}, core.coverage)

    statuses = {c["injection_type"]: c["status"]
                for c in core.coverage.get_matrix()["matrix"] if c["param"] == "q"}
    present = [t for t in _INJ if t in statuses]
    assert "xss" in present, f"expected sweepable injection cells on q, got {statuses}"
    for t in present:
        assert statuses[t] == "pending", f"{t} auto-closed on HTTP {code}: {out}"
    assert "not evaluated" in out and str(code) in out
    headline = out.splitlines()[0]
    assert "not evaluated" in headline or "unevaluated" in headline, headline


@pytest.mark.asyncio
async def test_sweep_rate_limit_still_closes_on_429(coverage_file, running_session,
                                                    monkeypatch):
    monkeypatch.setattr(_artifacts, "_ARTIFACTS_DIR", core.coverage._ARTIFACTS_DIR)
    await core.coverage.add_endpoint(
        "/x", "GET", [{"name": "q", "type": "query", "value_hint": ""}])

    async def throttled(url, method="GET", headers=None, body=None, timeout=20):
        return {"status": 429, "headers": {"Retry-After": "1"}, "body": "slow down"}

    monkeypatch.setattr(http_tools, "http_probe", throttled)
    monkeypatch.setattr(kali_runner, "exec_command", _kali_inconclusive)

    await rt._do_coverage_sweep({"max_cells": 50}, core.coverage)
    rl = [c["status"] for c in core.coverage.get_matrix()["matrix"]
          if c["injection_type"] == "rate_limit"]
    assert rl and all(s == "tested_clean" for s in rl)


@pytest.mark.parametrize("code", [405, 429])
@pytest.mark.parametrize("inj", ["xss", "cmdi", "traversal", "ssti"])
def test_evaluate_probe_405_429_not_clean(inj, code):
    v = S.evaluate_probe(inj, "<x>", code, "some body")
    assert v["verdict"] not in ("clean", "candidate")


@pytest.mark.parametrize("code", [405, 429])
def test_ssti_differential_405_429_not_clean(code):
    probes = [{"expected": "49", "payload": "{{a}}", "status": code, "body": "nope"},
              {"expected": "143", "payload": "{{b}}", "status": code, "body": "nope"}]
    assert S.evaluate_ssti_differential(probes)["verdict"] not in ("clean", "candidate")
    mixed = [{"expected": "49", "payload": "{{a}}", "status": 200, "body": "hello"},
             {"expected": "143", "payload": "{{b}}", "status": code, "body": "nope"}]
    assert S.evaluate_ssti_differential(mixed)["verdict"] != "clean"


# sqlmap's own end-of-run summary (lib/core/common.py) when the target bounced requests,
# plus its in-run connection error wording.
_SQLMAP_BOUNCED = {
    405: ("[WARNING] HTTP error codes detected during run:\n"
          "405 (Method Not Allowed) - 214 times\n"
          "[WARNING] all tested parameters do not appear to be injectable."),
    429: ("[WARNING] HTTP error codes detected during run:\n"
          "429 (Too Many Requests) - 198 times\n"
          "[WARNING] all tested parameters do not appear to be injectable."),
}


@pytest.mark.parametrize("code", [405, 429])
def test_sqli_sqlmap_405_429_not_clean(code):
    v = S.evaluate_probe("sqli", "", 0, _SQLMAP_BOUNCED[code])
    assert v["verdict"] == "unevaluated", v
    assert str(code) in v["basis"]


def test_sqli_sqlmap_clean_and_vuln_unchanged():
    assert S.evaluate_probe("sqli", "", 0,
                            "all tested parameters do not appear to be injectable")[
        "verdict"] == "clean"
    # a confirmed injection stays a candidate even if some requests were throttled
    assert S.evaluate_probe("sqli", "", 0,
                            "429 (Too Many Requests) - 3 times\n"
                            "sqlmap identified the following injection point")[
        "verdict"] == "candidate"


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [405, 429])
async def test_sweep_sqli_never_autocloses_on_sqlmap_405_429(code, coverage_file,
                                                             running_session, monkeypatch):
    monkeypatch.setattr(_artifacts, "_ARTIFACTS_DIR", core.coverage._ARTIFACTS_DIR)
    await core.coverage.add_endpoint(
        "/x", "GET", [{"name": "q", "type": "query", "value_hint": ""}])

    async def ok(url, method="GET", headers=None, body=None, timeout=20):
        return {"status": 200, "headers": {}, "body": "hello"}

    async def sqlmap(*a, **k):
        return _SQLMAP_BOUNCED[code]

    monkeypatch.setattr(http_tools, "http_probe", ok)
    monkeypatch.setattr(kali_runner, "exec_command", sqlmap)

    out = await rt._do_coverage_sweep({"max_cells": 50}, core.coverage)
    statuses = {c["injection_type"]: c["status"]
                for c in core.coverage.get_matrix()["matrix"] if c["param"] == "q"}
    assert "sqli" in statuses, statuses
    assert statuses["sqli"] == "pending", f"sqli auto-closed on sqlmap {code}: {out}"
    assert "not evaluated" in out and "sqli" in out
