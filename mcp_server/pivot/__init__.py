"""Deterministic deep-pivot engine (pure-Python, dependency-injected).

The companion to ``core.pivot`` (which PROMOTES SSRF/RCE-discovered internal hosts
into assets + the surface ledger). This package supplies the *orchestration* that
was previously left to free-form model tool-use via steering text — the step local
models reliably dodged, leaving internal hosts promoted-but-never-reached.

Three foothold classes, all probing THROUGH the target/foothold (so the
172.19/172.20 Docker-network self-collision that bit a DIRECT Kali scan never
applies — resolution happens on the remote side):

  1. RCE + egress      → stand up a reverse SOCKS tunnel (chisel/ligolo) through the
                         foothold, then scan the internal net via proxychains.
  2. RCE egress-filtered → drive a bash /dev/tcp sweep THROUGH the command primitive
                         and parse the target-side OPEN/REFUSED/TIMEOUT output.
  3. SSRF-only         → use the SSRF request template as an internal port scanner,
                         classifying open/closed/filtered from status + latency + body.

Every function takes its HTTP sender / Kali runner as an argument, so the unit tests
exercise the full logic with stubs and nothing touches a real container or target.
"""
from __future__ import annotations

from mcp_server.pivot.engine import (
    Foothold,
    parse_foothold,
    render_request,
    exec_cmd,
    build_blind_recon_cmd,
    parse_blind_recon,
    blind_recon,
    classify_ssrf,
    ssrf_scan,
    chisel_server_cmd,
    chisel_client_cmd,
    chisel_teardown_cmd,
    ligolo_commands,
    tunnel_up,
    tunnel_down,
    DEFAULT_INTERNAL_PORTS,
    LOCAL_COLLISION_NETS,
    host_in_collision_net,
)

__all__ = [
    "Foothold",
    "parse_foothold",
    "render_request",
    "exec_cmd",
    "build_blind_recon_cmd",
    "parse_blind_recon",
    "blind_recon",
    "classify_ssrf",
    "ssrf_scan",
    "chisel_server_cmd",
    "chisel_client_cmd",
    "chisel_teardown_cmd",
    "ligolo_commands",
    "tunnel_up",
    "tunnel_down",
    "DEFAULT_INTERNAL_PORTS",
    "LOCAL_COLLISION_NETS",
    "host_in_collision_net",
]
