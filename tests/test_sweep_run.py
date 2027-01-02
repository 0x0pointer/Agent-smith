"""One coverage sweep, driven through its probe port with canned responses."""
import json
import re
from urllib.parse import unquote

import pytest

import core.coverage as cov
import core.session as scan_session
from core import oob
from core.coverage import payloads, sweep_run

AUTH = {"Authorization": "Bearer T'OK", "Cookie": "sid=1"}
CLEAN_SQLMAP = "all tested parameters do not appear to be injectable"


class Canned:
    """Answers every request with ``respond(url, method, headers)``."""

    def __init__(self, respond=None, kali=CLEAN_SQLMAP, auth=None):
        self.respond = respond or (lambda *_: {"status": 200, "headers": {}, "body": "plain page"})
        self.kali_output, self.auth = kali, auth or {}
        self.requests, self.commands, self.stored = [], [], {}

    async def http(self, url, method, headers=None):
        self.requests.append((url, method, headers))
        return self.respond(url, method, headers)

    async def kali(self, command, timeout):
        self.commands.append((command, timeout))
        return self.kali_output(command) if callable(self.kali_output) else self.kali_output

    def store(self, tool, content):
        artifact_id = f"{tool}_{len(self.stored):06d}_abcd1234"
        self.stored[artifact_id] = content
        (cov._ARTIFACTS_DIR / f"{artifact_id}.txt").write_text(content)
        return artifact_id

    def auth_headers(self):
        return dict(self.auth)


@pytest.fixture(autouse=True)
def session():
    scan_session._current = {"status": "running", "target": "http://t", "known_assets": {}}
    yield
    scan_session._current = None


async def _endpoint(path="/x", method="GET", params=("q",)):
    await cov.add_endpoint(path, method, [{"name": p, "type": "query", "value_hint": ""} for p in params])


def _status(inj):
    return {c["status"] for c in cov.get_matrix()["matrix"] if c["injection_type"] == inj}


def _evaluating(url, *_):
    """A page whose template engine evaluates every a*b it is sent."""
    m = re.search(r"(\d+)\*(\d+)", unquote(url))
    return {"status": 200, "headers": {}, "body": f"= {int(m[1]) * int(m[2])}" if m else "plain"}


async def test_clean_cells_close_and_oracle_hits_stay_pending(coverage_file):
    await _endpoint()
    probes = Canned(_evaluating)
    r = await sweep_run.run(probes, "http://t")
    assert [c["injection"] for c in r.candidates if c["injection"] in ("ssti", "xss", "sqli")] == ["ssti"]
    assert r.candidates[0]["artifact_id"] in probes.stored and r.candidates[0]["endpoint"] == "/x"
    assert _status("ssti") == {"pending"}
    assert _status("xss") == _status("cmdi") == _status("sqli") == {"tested_clean"}


async def test_a_page_that_always_shows_49_is_not_ssti(coverage_file):
    await _endpoint()
    r = await sweep_run.run(Canned(lambda *_: {"status": 200, "headers": {}, "body": "only 49 left"}), "http://t")
    assert "ssti" not in [c["injection"] for c in r.candidates]


async def test_ssti_probes_use_two_different_products(coverage_file):
    await _endpoint()
    probes = Canned()
    await sweep_run.run(probes, "http://t")
    products = {int(a) * int(b) for url, *_ in probes.requests
                for a, b in re.findall(r"(\d+)\*(\d+)", unquote(url))}
    assert len(products) == 2


async def test_401_is_retried_once_with_captured_auth(coverage_file):
    await _endpoint()
    def gated(url, method, headers):
        return {"status": 200 if headers else 401, "headers": {}, "body": "plain"}
    r = await sweep_run.run(Canned(gated, auth=AUTH), "http://t")
    assert r.blocked == 0 and _status("xss") == {"tested_clean"}


@pytest.mark.parametrize("auth", [{}, AUTH])
async def test_401_that_auth_does_not_lift_stays_blocked(auth, coverage_file):
    await _endpoint()
    r = await sweep_run.run(Canned(lambda *_: {"status": 403, "headers": {}, "body": "no"}, auth=auth), "http://t")
    assert r.blocked >= 4 and _status("xss") == {"pending"}


async def test_sqlmap_runs_under_auth_with_quoted_values_and_a_bound(coverage_file):
    await _endpoint()
    probes = Canned(auth=AUTH)
    await sweep_run.run(probes, "http://t")
    (command, timeout), = probes.commands
    import shlex
    argv = shlex.split(command)
    assert "--header=Authorization: Bearer T'OK" in argv and "--cookie=sid=1" in argv
    assert timeout == 90


def test_sqlmap_url_cannot_break_out_of_its_quotes():
    import shlex
    command = payloads.sqlmap_command("http://t", "/a'; id #", "q", "query")
    assert shlex.split(command)[2] == "http://t/a'; id #?q=test"


async def test_one_dead_probe_does_not_stop_the_sweep(coverage_file):
    await _endpoint()
    def flaky(url, *_):
        if "script" in url:
            raise ConnectionError("gone")
        return {"status": 200, "headers": {}, "body": "plain"}
    r = await sweep_run.run(Canned(flaky), "http://t")
    assert r.inconclusive == 1
    assert _status("xss") == {"pending"} and _status("cmdi") == {"tested_clean"}


async def test_rate_limit_never_bursts_a_mutating_method(coverage_file):
    await _endpoint(method="POST")
    probes = Canned()
    await sweep_run.run(probes, "http://t")
    assert ("http://t/x", "POST", None) not in probes.requests
    assert _status("rate_limit") == {"pending"}


async def test_method_tampering_sends_one_nonsense_verb(coverage_file):
    await _endpoint()
    def server(url, method, headers):
        return {"status": 405 if method == "PENTEST" else 200, "headers": {}, "body": "x"}
    probes = Canned(server)
    await sweep_run.run(probes, "http://t")
    assert [m for _, m, _ in probes.requests].count("PENTEST") == 1
    assert _status("method_tampering") == {"tested_clean"}


async def test_limits_to_one_endpoint_and_the_cell_cap(coverage_file):
    await _endpoint("/a", params=("p", "q", "r"))
    await _endpoint("/b")
    first = next(e["id"] for e in cov.get_matrix()["endpoints"] if e["path"] == "/a")
    probes = Canned()
    r = await sweep_run.run(probes, "http://t", endpoint_id=first, max_cells=3)
    assert r.probed <= 6    # 3 injection cells and up to 3 cross-cutting ones
    assert all("/a" in url for url, *_ in probes.requests)


async def test_stack_impossible_cells_close_before_probing(coverage_file):
    await _endpoint(method="POST")
    r = await sweep_run.run(Canned(), "http://t", technologies=["postgresql", "flask"])
    assert r.structural["applied"] == r.structural["planned"] > 0
    assert set(r.structural["ruled_out"])


@pytest.mark.parametrize("techs, inj, payload", [
    ([], "ssti", "{{7*7}}"), (["Ruby on Rails"], "ssti", "<%= 7*7 %>"), (["FreeMarker"], "ssti", "${7*7}"),
    (["IIS"], "cmdi", "& whoami"), (["nginx"], "cmdi", ";id"), (["IIS"], "traversal", r"..\..\..\windows\win.ini"),
])
def test_payload_fits_the_stack(techs, inj, payload):
    assert payloads.build_probe(inj, "http://t", "/x", "GET", "q", technologies=techs)["payload"] == payload


# ── blind SSRF over an out-of-band collaborator ──────────────────────────────

@pytest.fixture
def ssrf_cell(coverage_file):
    coverage_file.write_text(json.dumps({
        "meta": {}, "endpoints": [{"id": "ep1", "path": "/fetch", "method": "GET", "params": []}],
        "matrix": [{"id": "c1", "endpoint_id": "ep1", "param": "url", "param_type": "query",
                    "injection_type": "ssrf", "status": "pending"}]}))


async def test_no_listener_means_no_ssrf_probe(ssrf_cell):
    probes = Canned()
    r = await sweep_run.run(probes, "http://t")
    assert (r.oob_fired, probes.requests) == (0, [])


@pytest.mark.parametrize("called_back", [True, False])
async def test_ssrf_is_confirmed_only_by_its_own_callback(called_back, ssrf_cell, monkeypatch):
    scan_session._current["oob_listener"] = {"base_domain": "oob.example", "mode": "interactsh"}
    monkeypatch.setattr(oob, "parse_interactions",
                        lambda raw, cid: [{"id": cid}] if called_back and cid in sent["url"] else [])
    sent = {}
    def target(url, *_):
        sent["url"] = url
        return {"status": 200, "headers": {}, "body": ""}
    r = await sweep_run.run(Canned(target), "http://t")
    assert sent["url"].startswith("http://t/fetch?url=http://") and "oob.example" in sent["url"]
    assert (r.oob_fired, r.oob_confirmed) == (1, int(called_back))
    assert [c["cell_id"] for c in r.candidates] == (["c1"] if called_back else [])
    assert _status("ssrf") == {"pending"}    # a hit is for the model to confirm and file
    (interaction,) = scan_session._current["known_assets"]["oob_interactions"]
    assert interaction["polled"] and interaction["linked_cell_id"] == "c1"


def test_windows_payload_survives_a_path_parameter():
    probe = payloads.build_probe("traversal", "http://t", "/f/{name}", "GET", "name", "path", technologies=["IIS"])
    assert probe["url"] == r"http://t/f/..\..\..\windows\win.ini"
