"""One server-side coverage sweep (SM-5 / SM-10): pick pending cells, probe each, let the oracle
in ``core.coverage.sweep`` judge the response, and close only the confidently clean ones.

Oracle POSITIVES are returned as candidates for the model to confirm and file — never auto-filed,
which respects the finding_id gate. Everything else stays pending. Bounded and fail-soft: one dead
probe never aborts the sweep.

The outside world is reached through ``Probes`` only; the MCP layer supplies the real one and
tests supply canned responses.
"""
from __future__ import annotations

import json
import random
import shlex
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

import core.coverage as _cov
from core import logger as log
from core import oob
from core.session import assets
from . import autoclose, sweep
from .evidence import AUTH_BLOCKED, probe_artifact
from .payloads import build_probe, resolve_url

# Bound the sub-probe: one sqlmap cell must not burn the default 600s and stall the whole
# sweep (the model then hand-calls sweep in a loop).
_SQLMAP_TIMEOUT = 90
_OOB_POLL_TIMEOUT = 20
_RATE_LIMIT_BURST = 6
_RATE_LIMIT_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_METHOD_TAMPER_VERB = "PENTEST"   # nonsense verb: no handler matches → 405/501, never mutates
# Scheme for the OOB blind-SSRF payload URL. Collaborators (interactsh / the HTTP
# logger) listen on plain HTTP, and this is an SSRF *payload* we want the target to
# fetch — not a client connection of ours to protect — so HTTPS is inapplicable
# here. Kept as a constant so the payload isn't a bare "http://" literal (S5332).
_OOB_PAYLOAD_SCHEME = "http"


class Probes(Protocol):
    """How a sweep touches the world."""

    async def http(self, url: str, method: str, headers: dict | None = None) -> dict:
        """Send one request; returns {status, headers, body}."""

    async def kali(self, command: str, timeout: int) -> str:
        """Run one command in the Kali container; returns its output."""

    def store(self, tool: str, content: str) -> str:
        """Persist an artifact; returns its id."""

    def auth_headers(self) -> dict:
        """The session's captured auth, or {} when the scan holds none."""


@dataclass
class SweepResult:
    probed: int = 0
    closed: int = 0
    candidates: list[dict] = field(default_factory=list)
    unevaluated: list[dict] = field(default_factory=list)   # 405/429 bounce — payload never ran
    blocked: int = 0
    inconclusive: int = 0
    structural: dict = field(default_factory=dict)          # {applied, ruled_out}
    oob_fired: int = 0
    oob_confirmed: int = 0


async def run(probes: Probes, target: str, *, technologies=(), max_cells: int = 25,
              endpoint_id: str | None = None) -> SweepResult:
    """Sweep up to ``max_cells`` pending cells of each sweepable group."""
    result = SweepResult()
    # WS-A1: before probing, pre-close stack-impossible injection cells N/A with a fact basis
    # (evidenced) so the model never drains them by hand. No-op when the stack is unknown.
    result.structural = await autoclose.close_structural_na(technologies)

    matrix = _cov.get_matrix()
    run_ = _Run(probes, target, technologies, result,
                {e["id"]: e for e in matrix.get("endpoints", [])})

    def pending(types):
        return [c for c in matrix.get("matrix", [])
                if c.get("status") == "pending" and c.get("injection_type") in types
                and (not endpoint_id or c.get("endpoint_id") == endpoint_id)][:max_cells]

    closures: list[dict] = []
    # WS-A6 bonus: the deterministic cross-cutting types are probed too, so the SERVER closes them
    # from a real response — removing the surface the model was gaming with prose N/A/skip.
    for cell in pending(sweep.SWEEPABLE) + pending(sweep.CROSSCUTTING_SWEEPABLE):
        result.probed += 1
        try:
            outcome = await run_.probe(cell)
        except Exception as exc:  # fail-soft — one dead probe never aborts the sweep
            log.note(f"{cell['injection_type']} sweep probe error on cell {cell['id']}: {exc}")
            outcome = None
        closures += run_.record(cell, outcome)
    if closures:
        result.closed = (await _cov.bulk_update(closures)).get("updated", 0)

    # CH-9: blind SSRF via OOB. When a collaborator is active, fire OOB-bearing payloads at
    # pending ssrf cells (which the in-band oracle can't see) and confirm via callback —
    # automating the mint→embed→fire→poll chain the model otherwise hand-runs and drops.
    listener = assets.get_oob_listener() or {}
    if listener.get("base_domain"):
        await run_.oob_ssrf(pending({"ssrf"}), listener)
    return result


class _Run:
    def __init__(self, probes: Probes, target: str, technologies, result: SweepResult, endpoints: dict):
        self.probes, self.target, self.technologies = probes, target, technologies
        self.result, self.endpoints = result, endpoints

    def _endpoint(self, cell: dict) -> dict:
        return self.endpoints.get(cell["endpoint_id"], {})

    def _candidate(self, cell: dict, artifact_id: str, basis: str) -> None:
        self.result.candidates.append({
            "cell_id": cell["id"], "injection": cell["injection_type"],
            "endpoint": self._endpoint(cell).get("path", ""), "param": cell.get("param", ""),
            "artifact_id": artifact_id, "basis": basis})

    def record(self, cell: dict, outcome: tuple[str, dict] | None) -> list[dict]:
        """Tally one outcome; returns the closure it earns (only a clean verdict earns one)."""
        artifact_id, judged = outcome or ("", {"verdict": "inconclusive"})
        verdict = judged["verdict"]
        if verdict == "clean":
            return [{"cell_id": cell["id"], "status": "tested_clean",
                     "artifact_id": artifact_id, "notes": f"sweep: {judged['basis']}"}]
        if verdict == "candidate":
            self._candidate(cell, artifact_id, judged["basis"])
        elif verdict == "unevaluated":
            self.result.unevaluated.append({"cell_id": cell["id"], "injection": cell["injection_type"],
                                            "basis": judged["basis"]})
        elif verdict == "blocked":
            self.result.blocked += 1
        else:
            self.result.inconclusive += 1
        return []

    async def probe(self, cell: dict) -> tuple[str, dict] | None:
        """(artifact_id, verdict), or None when the probe couldn't or shouldn't run."""
        inj = cell["injection_type"]
        if inj == "method_tampering":
            return await self._method_tampering(cell)
        if inj == "rate_limit":
            return await self._rate_limit(cell)
        if inj == "ssti":
            return await self._ssti_differential(cell)
        probe = self._build(cell)
        if not probe:
            return None
        if probe["kind"] == "kali":  # sqlmap runs its own oracle
            status, body = 0, await self._sqlmap(probe["cmd"])
            content = body[:20_000]
        else:
            resp = await self._http(probe)
            status, body, content = resp.get("status", 0), resp.get("body", ""), probe_artifact(resp)
        return self.probes.store("sweep", content), sweep.evaluate_probe(inj, probe["payload"], status, body)

    def _build(self, cell: dict, operands=None) -> dict | None:
        ep = self._endpoint(cell)
        return build_probe(cell["injection_type"], self.target, ep.get("path", ""), ep.get("method", "GET"),
                           cell.get("param", ""), cell.get("param_type", "query"),
                           operands=operands, technologies=self.technologies)

    async def _http(self, probe: dict) -> dict:
        """Fire one payload, self-healing a 401/403: auth blocked the payload before it reached the
        code path under test, so RETRY once with the session's captured auth, testing the cell
        UNDER auth instead of recording a permanent auth-block."""
        resp = await self.probes.http(probe["url"], probe["method"])
        if resp.get("status") in AUTH_BLOCKED:
            auth = self.probes.auth_headers()
            if auth:
                healed = await self.probes.http(probe["url"], probe["method"], auth)
                if healed.get("status") not in AUTH_BLOCKED:
                    return healed
        return resp

    async def _sqlmap(self, command: str) -> str:
        # Thread session auth into sqlmap so it tests UNDER auth. Otherwise it hits
        # 401/403, reports "not injectable", and the sweep records a FALSE tested_clean.
        auth = self.probes.auth_headers()
        if auth.get("Authorization"):
            command += f" --header={shlex.quote('Authorization: ' + auth['Authorization'])}"
        if auth.get("Cookie"):
            command += f" --cookie={shlex.quote(auth['Cookie'])}"
        return await self.probes.kali(command, _SQLMAP_TIMEOUT)

    async def _ssti_differential(self, cell: dict) -> tuple[str, dict]:
        """Two randomized arithmetic payloads with distinct products; the response must TRACK both.
        A page that merely contains "49" can't also contain a second random product, so a bare
        constant never false-fires (the biggest single-probe phantom)."""
        first = (random.randint(11, 29), random.randint(11, 29))
        second = first
        while second[0] * second[1] == first[0] * first[1]:
            second = (random.randint(11, 29), random.randint(11, 29))
        responses, results = [], []
        for operands in (first, second):
            probe = self._build(cell, operands)
            resp = await self._http(probe)
            responses.append(resp)
            results.append({"expected": probe["expected"], "payload": probe["payload"],
                            "status": resp.get("status", 0), "body": resp.get("body", "")})
        return (self.probes.store("sweep", probe_artifact(*responses)),
                sweep.evaluate_ssti_differential(results))

    async def _method_tampering(self, cell: dict) -> tuple[str, dict]:
        """ONE request with a nonsense verb. No server handler matches an unknown method, so nothing
        mutates; a 405/501 is the clean signal, a 2xx is a candidate."""
        resp = await self.probes.http(f"{self.target}{self._endpoint(cell).get('path', '')}",
                                      _METHOD_TAMPER_VERB, self.probes.auth_headers() or None)
        content = probe_artifact({"probe_method": _METHOD_TAMPER_VERB, **resp})
        return self.probes.store("sweep", content), sweep.evaluate_method_tampering(resp.get("status", 0))

    async def _rate_limit(self, cell: dict) -> tuple[str, dict] | None:
        """A small bounded burst of the endpoint's OWN method, but ONLY when that method is
        non-mutating, so the burst can't create duplicate state."""
        ep = self._endpoint(cell)
        method = (ep.get("method") or "GET").upper()
        if method not in _RATE_LIMIT_SAFE_METHODS:
            return None
        auth = self.probes.auth_headers() or None
        seen = [await self.probes.http(f"{self.target}{ep.get('path', '')}", method, auth)
                for _ in range(_RATE_LIMIT_BURST)]
        lines = [json.dumps({"status": r.get("status"), "headers": r.get("headers")}) for r in seen]
        artifact_id = self.probes.store("sweep", f"rate_limit burst x{len(seen)}\n" + "\n".join(lines))
        return artifact_id, sweep.evaluate_rate_limit([r.get("status", 0) for r in seen],
                                                      [r.get("headers", {}) for r in seen])

    async def oob_ssrf(self, cells: list[dict], listener: dict) -> None:
        """Fire every probe first, then poll: callbacks lag, so a miss only means "re-check later"."""
        fired = [(cell, await self._fire_oob(cell, listener)) for cell in cells]
        self.result.oob_fired = len(fired)
        for cell, cid in fired:
            try:
                hits = await self._poll_oob(cid, listener)
            except Exception:
                hits = []
            assets.mark_oob_polled(cid, len(hits))
            if hits:
                self._candidate(cell, self.probes.store("oob_interaction", json.dumps(hits, indent=2)),
                                "OOB callback received — blind SSRF CONFIRMED")
                self.result.oob_confirmed += 1

    async def _fire_oob(self, cell: dict, listener: dict) -> str:
        """Mint a unique callback, embed it in the param, send it. Returns its correlation id."""
        cid = uuid.uuid4().hex[:12]
        mint = oob.mint_http_callback if listener.get("mode") == "http" else oob.mint_subdomain
        callback = mint(listener["base_domain"], cid)
        assets.update_known_assets("oob_interactions", [{
            "subdomain": callback, "correlation_id": cid, "linked_cell_id": cell["id"],
            "minted_at": datetime.now(timezone.utc).isoformat(), "polled": False, "hits": 0}])
        ep = self._endpoint(cell)
        url = resolve_url(self.target, ep.get("path", ""), cell.get("param", ""),
                          cell.get("param_type", "query"), f"{_OOB_PAYLOAD_SCHEME}://{callback}/")
        try:
            resp = await self.probes.http(url, ep.get("method", "GET"))
            self.probes.store("sweep_oob", json.dumps(resp)[:8000])
        except Exception:
            pass
        return cid

    async def _poll_oob(self, cid: str, listener: dict) -> list:
        if listener.get("mode") == "http":
            url = oob.http_poll_url(listener.get("poll_url", ""), cid)
            raw = await self.probes.kali(oob.build_http_poll_command(url), _OOB_POLL_TIMEOUT) if url else ""
            return oob.parse_http_hits(raw, cid) if raw else []
        raw = await self.probes.kali(oob.build_poll_command(listener.get("out_file", oob.OOB_OUT_FILE)),
                                     _OOB_POLL_TIMEOUT)
        return oob.parse_interactions(raw, cid)
