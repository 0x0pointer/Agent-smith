"""Consolidated deep-pivot tool — ``pivot()``.

Turns the deep-pivot step from free-form "the agent should stand up a tunnel somehow"
(steering text that local models reliably dodged) into deterministic orchestration over
the pure engine in ``mcp_server.pivot``. Three foothold classes:

  pivot(action="ssrf_scan",   ...)  — class 3: SSRF request template → internal port scanner
  pivot(action="blind_recon", ...)  — class 2: egress-filtered RCE → /dev/tcp sweep via the cmd
  pivot(action="tunnel_up",   ...)  — class 1: RCE + egress → reverse SOCKS tunnel (chisel)
  pivot(action="tunnel_scan", ...)  — scan THROUGH the live tunnel (proxychains) + credit reach
  pivot(action="exec",        ...)  — run one command through a cmd-foothold (primitive/debug)
  pivot(action="tunnel_down", ...)  — tear the tunnel down
  pivot(action="status",      ...)  — active proxy, reachability, pending internal hosts

Every class probes THROUGH the target/foothold, so reach is credited to the surface ledger
directly here (``record_host_scanned``) — the deep-pivot completion blocker drains as hosts
are actually reached, exactly the gap the investigation found. depth=danger / benchmark only.
"""
from __future__ import annotations

import json
import re

from core import cost as cost_tracker
from core import logger as log
from core import session as scan_session
from mcp_server._app import mcp, _ensure_dict, _record
from mcp_server import pivot as _engine
from mcp_server.http_tools import http_probe

_GATE_MSG = ("pivot() is deep-pivot only (depth=danger or scan_mode=benchmark). A normal scan "
             "raises a non-blocking wishlist 'scope' item for the operator to approve pivoting "
             "instead of auto-scanning hosts reached only through the perimeter.")

_HOST_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_][A-Za-z0-9_.-]{0,253})$")


async def _http_sender(method="GET", url="", headers=None, body=None, timeout_s=20) -> dict:
    """Engine sender → the structured HTTP probe (status/headers/body, TLS-lenient)."""
    return await http_probe(url, method=method, headers=headers, body=body, timeout_s=timeout_s)


async def _kali_runner(command: str, timeout: int = 20) -> str:
    """Engine Kali runner → the container command server (no proxy; tunnel stand-up runs
    its own chisel/ss commands directly in Kali)."""
    from tools import kali_runner
    return await kali_runner.exec_command(command, timeout=timeout)


def _store(result: dict, label: str = "pivot") -> None:
    """Persist the result as a citable artifact and stamp ``artifact_id``. Fail-soft."""
    try:
        if (scan_session.get() or {}).get("status") != "running":
            return
        from mcp_server.scan_engine.artifacts import store_artifact
        result["artifact_id"] = store_artifact(label, json.dumps(result, default=str)[:200_000])
    except Exception:
        pass


def _is_dead_end(rec: dict) -> bool:
    """A host probed through a working foothold that answered only with timeouts/filtered
    (never open/refused/closed, and no template error) is a documented dead-end — credit it
    so it stops blocking completion WITHOUT a false 'covered' claim."""
    if rec.get("reached"):
        return False
    neg = rec.get("timeout") or rec.get("filtered")
    err = rec.get("error")
    return bool(neg) and not err


def _credit_reach(results: dict) -> dict:
    """Credit every probed host to the surface ledger: reached ⇒ network-assess covered
    (flips ``pivot_reachable``, drains the blocker); dead-end ⇒ documented unreachable."""
    credited = {"reached": [], "dead_end": []}
    try:
        from core.session import surface_ledger as _ledger
        recs = [(h, r) for h, r in (results or {}).items() if isinstance(r, dict)]
        # Reached first: a NEW reach re-opens earlier dead-ends (record_host_scanned), so a
        # dead-end from this same probe must be recorded after it or it would be undone.
        for host, rec in recs:
            if rec.get("reached"):
                _ledger.record_host_scanned(host, True)
                credited["reached"].append(host)
        for host, rec in recs:
            if not rec.get("reached") and _is_dead_end(rec):
                _ledger.record_host_scanned(host, False)
                credited["dead_end"].append(host)
    except Exception:
        pass
    return credited


def _promote(blob: str) -> None:
    """Promote any brand-new internal host surfaced in the output (so a host the agent
    targeted — or a new one the probe revealed — is tracked before reach is credited)."""
    try:
        from core import pivot as _pivot
        _pivot.handle_internal_host_discovery(blob or "", source="pivot")
    except Exception:
        pass


def _collision_note(hosts) -> str | None:
    hits = [h for h in (hosts or []) if _engine.host_in_collision_net(h)]
    if not hits:
        return None
    return (f"NOTE: {', '.join(hits[:6])} sit in smith's own Docker ranges "
            f"({', '.join(_engine.LOCAL_COLLISION_NETS)}). Through a foothold/tunnel they resolve "
            "on the REMOTE side (no self-collision); a DIRECT Kali scan of them would hit Kali's "
            "own neighbour — use pivot()/tunnel_scan, never a direct nmap.")


@mcp.tool()
async def pivot(action: str, target: str = "", options: dict | str | None = None) -> str:
    """Deterministic deep-pivot engine (depth=danger / benchmark only).

    action:
      ssrf_scan   — class 3. options: foothold={kind:'http_ssrf', request:{method,url,headers,body}}
                    with {{URL}} (or {{TARGET}}/{{HOST}}/{{PORT}}) where the internal address the
                    target fetches is injected; hosts=[...], ports=[...] (default internal top-18),
                    timeout_s=15, baseline={host,port} (a KNOWN-CLOSED host:port to differential
                    against a reflecting wrapper).
      blind_recon — class 2. options: foothold={kind:'http_cmd', request:{...}} with {{CMD}} where
                    the shell command is injected; hosts=[...], ports=[...], timeout_s=60,
                    per_timeout=2, extract=<regex to pull stdout from the body>.
      tunnel_up   — class 1. options: foothold (http_cmd), callback='<host the TARGET reaches Kali
                    at>' (required), transport='chisel'|'ligolo', server_port=8080, socks_port=1080,
                    timeout_s=30. Starts chisel server in Kali, launches the client via the foothold,
                    and POLLS until the SOCKS port is live (ok=true only when confirmed).
      tunnel_scan — scan THROUGH the live tunnel. options: proxy='socks5://127.0.0.1:1080' (default:
                    last stood-up), hosts=[...], ports=[...], timeout_s=300. Runs nmap -sT -Pn over
                    proxychains and credits reach per host.
      exec        — run ONE command through a cmd-foothold. options: foothold (http_cmd), cmd,
                    timeout_s=20. (The primitive the other classes build on; for debugging a foothold.)
      tunnel_down — tear the tunnel down. options: server_port=8080, socks_port=1080.
      status      — active proxy, pivot reachability, and internal hosts still owed a scan.

    Reach is credited to the surface ledger directly (a reached host flips pivot_reachable and
    drains the deep-pivot completion blocker; an all-timeout host is a documented dead-end).
    """
    stop = scan_session.check_limits(cost_tracker.get_summary())
    if stop:
        return stop
    opts = _ensure_dict(options) or {}
    _record("pivot", target or action)

    cur = scan_session.get()
    if not scan_session.deep_pivot_enabled(cur):
        return json.dumps({"status": "SKIPPED", "reason": _GATE_MSG})

    try:
        result = await _dispatch(action, opts)
    except ValueError as exc:
        return json.dumps({"error": str(exc), "action": action})
    except Exception as exc:  # noqa: BLE001 — never raise into the tool boundary
        log.note(f"pivot({action}) failed: {exc}")
        return json.dumps({"error": f"{type(exc).__name__}: {exc}", "action": action})
    return json.dumps(result, default=str)


async def _dispatch(action: str, opts: dict) -> dict:
    action = (action or "").strip().lower()
    if action == "status":
        return _do_status()
    if action == "exec":
        fh = _engine.parse_foothold(opts.get("foothold") or {})
        ex = await _engine.exec_cmd(fh, opts.get("cmd") or "id",
                                    sender=_http_sender, timeout_s=int(opts.get("timeout_s", 20)))
        _promote(ex.get("stdout", "") + " " + ex.get("raw_body", ""))
        _store(ex, "pivot_exec")
        return ex
    if action == "blind_recon":
        return await _do_blind_recon(opts)
    if action == "ssrf_scan":
        return await _do_ssrf_scan(opts)
    if action == "tunnel_up":
        return await _do_tunnel_up(opts)
    if action == "tunnel_scan":
        return await _do_tunnel_scan(opts)
    if action == "tunnel_down":
        res = await _engine.tunnel_down(kali_runner=_kali_runner,
                                        server_port=int(opts.get("server_port", 8080)),
                                        socks_port=int(opts.get("socks_port", 1080)))
        return res
    raise ValueError(f"unknown pivot action '{action}' — one of: ssrf_scan, blind_recon, "
                     "tunnel_up, tunnel_scan, exec, tunnel_down, status")


def _hosts_opt(opts: dict) -> list:
    hosts = opts.get("hosts")
    if isinstance(hosts, str):
        hosts = [h.strip() for h in hosts.replace(",", " ").split() if h.strip()]
    if not hosts:
        # Default to the internal hosts already promoted into the ledger (host_scan_pending).
        try:
            from core.session import surface_ledger as _ledger
            hosts = list(_ledger.host_scan_pending())
        except Exception:
            hosts = []
    if not hosts:
        raise ValueError("no hosts given and none pending in the surface ledger — pass hosts=[...]")
    return hosts


async def _do_blind_recon(opts: dict) -> dict:
    fh = _engine.parse_foothold({**(opts.get("foothold") or {}),
                                 "extract": opts.get("extract") or (opts.get("foothold") or {}).get("extract")})
    hosts = _hosts_opt(opts)
    res = await _engine.blind_recon(fh, hosts, opts.get("ports"), sender=_http_sender,
                                    timeout_s=int(opts.get("timeout_s", 60)),
                                    per_timeout=int(opts.get("per_timeout", 2)))
    _promote(res["exec"].get("stdout", "") + " " + " ".join(hosts))
    res["credited"] = _credit_reach(res.get("results", {}))
    note = _collision_note(hosts)
    if note:
        res["note"] = note
    _store(res, "pivot_blind_recon")
    return res


async def _do_ssrf_scan(opts: dict) -> dict:
    fh = _engine.parse_foothold(opts.get("foothold") or {})
    hosts = _hosts_opt(opts)
    bl = opts.get("baseline") or {}
    baseline_hostport = (bl.get("host"), bl.get("port")) if bl.get("host") and bl.get("port") else None
    res = await _engine.ssrf_scan(fh, hosts, opts.get("ports"), sender=_http_sender,
                                  timeout_s=int(opts.get("timeout_s", 15)),
                                  baseline_hostport=baseline_hostport)
    _promote(" ".join(hosts))
    res["credited"] = _credit_reach(res.get("results", {}))
    note = _collision_note(hosts)
    if note:
        res["note"] = note
    _store(res, "pivot_ssrf_scan")
    return res


async def _do_tunnel_up(opts: dict) -> dict:
    fh = _engine.parse_foothold(opts.get("foothold") or {})
    res = await _engine.tunnel_up(
        fh, kali_runner=_kali_runner, sender=_http_sender,
        callback=opts.get("callback") or "",
        transport=opts.get("transport", "chisel"),
        server_port=int(opts.get("server_port", 8080)),
        socks_port=int(opts.get("socks_port", 1080)),
        timeout_s=int(opts.get("timeout_s", 30)),
    )
    if res.get("ok") and res.get("proxy"):
        # Persist the live proxy so it survives compaction and tunnel_scan can default to it.
        try:
            scan_session.update_known_assets("pivots", [res["proxy"]])
        except Exception:
            pass
    _store(res, "pivot_tunnel_up")
    return res


async def _do_tunnel_scan(opts: dict) -> dict:
    proxy = opts.get("proxy") or _last_pivot_proxy()
    if not proxy:
        raise ValueError("no proxy given and none stood up — run pivot(action='tunnel_up', ...) "
                         "first, or pass proxy='socks5://127.0.0.1:1080'")
    hosts = _hosts_opt(opts)
    ports = opts.get("ports") or list(_engine.DEFAULT_INTERNAL_PORTS)
    port_spec = ",".join(str(int(p)) for p in ports if 0 < int(p) < 65536)
    host_spec = " ".join(h for h in hosts if _HOST_RE.match(str(h).strip()))
    # nmap over SOCKS MUST be a TCP connect scan (-sT); -Pn skips ICMP (blocked over proxy).
    cmd = f"nmap -sT -Pn -n -p {port_spec} {host_spec}"
    from tools import kali_runner
    out = await kali_runner.exec_command(cmd, timeout=int(opts.get("timeout_s", 300)), proxy=proxy)
    _promote(out or "")
    results = _parse_nmap_reach(out or "", hosts)
    credited = _credit_reach(results)
    res = {"proxy": proxy, "command": cmd, "results": results, "credited": credited,
           "output": (out or "")[:8000]}
    _store(res, "pivot_tunnel_scan")
    return res


def _parse_nmap_reach(out: str, hosts) -> dict:
    """Per-host reach from nmap -sT -Pn output over the tunnel, attributed per
    ``Nmap scan report for`` block (``-Pn`` prints 'Host is up' for EVERY host, so it is no
    evidence). An open port ⇒ reached; only filtered/down ⇒ dead-end; anything else is left
    unknown (not credited either way). ``proxied=True``: over SOCKS a 'closed' port is the
    proxy's own refusal, not a target RST."""
    from mcp_server.pivot.reach import reach_verdicts, REACHED, DEAD_END
    verdicts = reach_verdicts(out or "", hosts, proxied=True)
    results = {}
    for h in hosts:
        v = verdicts.get(str(h).strip())
        rec = {"open": [], "reached": v == REACHED}
        if v == DEAD_END:
            rec["timeout"] = [1]  # affirmative negative evidence → dead-end via _is_dead_end
        results[h] = rec
    return results


def _last_pivot_proxy() -> str | None:
    try:
        ka = (scan_session.get() or {}).get("known_assets") or {}
        pivots = ka.get("pivots") or []
        return pivots[-1] if pivots else None
    except Exception:
        return None


def _do_status() -> dict:
    try:
        from core import pivot as _pivot
        from core.session import surface_ledger as _ledger
        cur = scan_session.get() or {}
        pending = list(_ledger.host_scan_pending())
        return {
            "deep_pivot_enabled": True,
            "pivot_reachable": _pivot.pivot_reachable(cur),
            "active_proxy": _last_pivot_proxy(),
            "internal_hosts_pending": pending,
            "pending_count": len(pending),
            "collision_note": _collision_note(pending),
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}
