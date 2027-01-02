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


# ── manual / bulk closure: the same rule whatever tool produced the artifact ─────────────

def _json_artifact(*codes):
    import json
    return "\n--- differential probe ---\n".join(
        json.dumps({"status": c, "headers": {}, "body": "x"}) for c in codes)


_BLOCKED_ARTIFACTS = [
    ("sweep", lambda c: _json_artifact(c)),
    ("sweep", lambda c: _json_artifact(c, c)),
    ("sweep", lambda c: (_json_artifact(c)[:-1] + "y" * 30_000)[:20_000]),      # cut at the cap
    ("kali", lambda c: f"HTTP/1.1 {c} Nope\r\nServer: x\r\n\r\nbody"),
    ("kali", lambda c: f"> GET / HTTP/1.1\n< HTTP/2 {c}\n< server: x\n"),
    ("kali", lambda c: f"HTTP/1.1 100 Continue\n\nHTTP/1.1 {c} Nope\nContent-Length: 4\n\nnope"),
    ("kali", lambda c: f"HTTP/1.1 {c} Nope\nContent-Length: 4\n\nnope"
                       "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                       "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                       "\r  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0"
                       "\r100    12  100    12    0     0    300      0 --:--:-- --:--:-- --:--:--   300\n"),
    ("kali", lambda c: f"HTTP/1.1 {c} Nope\n\nHTTP/1.1 429 Slow down\n\n"),
    ("kali", lambda c: f"> User-Agent: sqlmap/1.9\n< HTTP/1.1 {c} Nope\n< server: x\n"),
]


async def _close(tool, text, how):
    await core.coverage.add_endpoint(
        "/x", "GET", [{"name": "q", "type": "query", "value_hint": ""}])
    cell = next(c for c in core.coverage.get_matrix()["matrix"] if c["injection_type"] == "xss")
    core.coverage._ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    aid = f"{tool}_120000_deadbeef"
    (core.coverage._ARTIFACTS_DIR / f"{aid}.txt").write_text(text)
    fields = {"status": "tested_clean", "notes": "payload <svg onload=1> was encoded",
              "tested_by": "kali", "artifact_id": aid}
    if how == "single":
        await core.coverage.update_cell(cell["id"], **fields)
    else:
        await core.coverage.bulk_update([{"cell_id": cell["id"], **fields}])
    return next(c for c in core.coverage.get_matrix()["matrix"] if c["id"] == cell["id"])["status"]


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["single", "bulk"])
@pytest.mark.parametrize("code", [401, 403, 405, 429])
@pytest.mark.parametrize("tool, text", _BLOCKED_ARTIFACTS)
async def test_blocked_response_never_closes_a_cell_by_hand(tool, text, code, how, coverage_file,
                                                            running_session):
    assert await _close(tool, text(code), how) != "tested_clean"


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["single", "bulk"])
@pytest.mark.parametrize("tool, text", [
    ("sweep", _json_artifact(200)),
    ("sweep", _json_artifact(401, 200)),                       # one probe got through
    ("kali", "HTTP/1.1 401 Unauthorized\n\nHTTP/1.1 200 OK\n\nbody"),
    ("kali", "HTTP/1.1 200 Connection established\n\nHTTP/1.1 200 OK\n"),
    ("kali", "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nnope" + "<p>the real page</p>" * 20),
    ("kali", "HTTP/2 401\nserver: x\n\n{}\n" + "<p>the real page</p>" * 30),
    ("kali", "HTTP/1.1 401 Nope\nContent-Length: 4\n\nnope\n200\n200\n"),
    ("kali", '{"status": 401, "user": "x"}\n{"status": 200}'),       # an app's own JSON field
    ("kali", "raw tool output that merely says 401 (Unauthorized) pages exist"),
])
async def test_evaluated_or_statusless_artifacts_still_close(tool, text, how, coverage_file,
                                                             running_session):
    assert await _close(tool, text, how) == "tested_clean"


@pytest.mark.parametrize("line, code", [
    *[(f"[WARNING] the web server responded with an HTTP error code ({c}) which could interfere with "
       "the results of the tests", c) for c in (403, 405, 429)],
    ("403 (Forbidden) - 22 times", None),              # a WAF that stopped some of the payloads
    ("[CRITICAL] not authorized, try to provide right HTTP authentication type", 401),
    ("429 (Too Many Requests) - 3 times", None), ("403 (Forbidden) - 4 times", None),
    ("429 (Too Many Requests) - 30 times, 500 (Internal Server Error) - 212 times", None)])
def test_sqlmap_artifact_statuses(line, code, tmp_path, monkeypatch):
    from core.coverage import evidence
    monkeypatch.setattr(core.coverage, "_ARTIFACTS_DIR", tmp_path)
    (tmp_path / "kali_1.txt").write_text(
        f"sqlmap/1.9\n{line}\nall tested parameters do not appear to be injectable")
    assert evidence.unevaluated_status("kali_1", (code,)) == code
