#!/usr/bin/env python3
"""
run_metrics.py — per-run engagement metrics for the model-serving experiments log.

Extracts the three metrics we track per model run, from a run's on-disk state:

  * tool_calls      — total tool invocations the worker actually issued
                      (canonical = the ⚙ lines in logs/worker.log; falls back to the
                      smith-events `action` count when worker.log is absent)
  * self_steering   — report(action='decision') records = `decision` events in the
                      smith-events stream (the "why" behind the next action). A low
                      number means the agent acted without recording its reasoning.
  * internal_hosts  — distinct internal/non-routable hosts surfaced during the scan:
                      private-RFC1918 / loopback / link-local-metadata IPs in
                      known_assets, plus loopback/metadata hosts reached in findings
                      (e.g. an SSRF to 127.0.0.1:5000 or 169.254.169.254).

Pure stdlib, read-only. Usage:
    python3 scripts/run_metrics.py runs/run-e0f604b9 [runs/run-6274213b ...]
    python3 scripts/run_metrics.py --json runs/run-e0f604b9
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

# loopback / RFC1918 private / link-local (cloud metadata lives at 169.254.169.254)
_INTERNAL_RE = re.compile(
    r"\b(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|localhost|host\.docker\.internal)(?::\d+)?\b"
)


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text()) if path.exists() else {}
    except Exception:
        return {}


def _asset_values(items) -> list[str]:
    out = []
    for it in items or []:
        if isinstance(it, dict):
            out.append(str(it.get("value") or it.get("ip") or it.get("host")
                           or it.get("url") or it))
        else:
            out.append(str(it))
    return out


def _tool_calls(run: Path, events_dir: Path) -> tuple[int, str]:
    worker_log = run / "logs" / "worker.log"
    if worker_log.exists():
        try:
            n = sum(line.count("⚙") for line in
                    worker_log.read_text(errors="ignore").splitlines())
            if n:
                return n, "worker.log"
        except OSError:
            pass
    # fallback: count `action` events in the smith-events stream(s)
    n = 0
    for stream in sorted(events_dir.glob("*.jsonl")):
        for line in stream.read_text(errors="ignore").splitlines():
            line = line.strip()
            if line and '"event_type": "action"' in line.replace('"event_type":"action"',
                                                                  '"event_type": "action"'):
                n += 1
    return n, "smith-events(action)"


def _event_type_counts(events_dir: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    for stream in sorted(events_dir.glob("*.jsonl")):
        for line in stream.read_text(errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                et = json.loads(line).get("event_type")
            except Exception:
                continue
            if et:
                counts[et] = counts.get(et, 0) + 1
    return counts


def _internal_hosts(session: dict, findings) -> list[str]:
    ka = session.get("known_assets", {}) if isinstance(session, dict) else {}
    hosts: set[str] = set()
    for src in ("ips", "endpoints", "domains"):
        for v in _asset_values(ka.get(src)):
            hosts.update(_INTERNAL_RE.findall(v))
    flist = findings if isinstance(findings, list) else (findings or {}).get("findings", [])
    for f in flist or []:
        if not isinstance(f, dict):
            continue
        blob = " ".join(str(f.get(k, "")) for k in ("title", "target", "description", "evidence"))
        hosts.update(_INTERNAL_RE.findall(blob))
    return sorted(hosts)


def metrics(run: Path) -> dict:
    session = _load(run / "session.json")
    findings = _load(run / "findings.json")
    events_dir = run / "logs" / "smith-events"
    et = _event_type_counts(events_dir)
    tc, tc_src = _tool_calls(run, events_dir)
    internal = _internal_hosts(session, findings)
    return {
        "run": run.name,
        "model": session.get("model"),
        "target": session.get("target"),
        "stop_reason": session.get("stop_reason"),
        "tool_calls": tc,
        "tool_calls_source": tc_src,
        "self_steering_decisions": et.get("decision", 0),
        "actions_recorded": et.get("action", 0),
        "internal_hosts": internal,
        "internal_hosts_count": len(internal),
    }


def main(argv: list[str]) -> int:
    as_json = "--json" in argv
    runs = [Path(a) for a in argv if not a.startswith("-")]
    if not runs:
        print(__doc__.strip().splitlines()[-3].strip(), file=sys.stderr)
        return 2
    results = [metrics(r) for r in runs]
    if as_json:
        print(json.dumps(results, indent=2))
        return 0
    for m in results:
        print(f"== {m['run']}  (model={m['model']}, stop={m['stop_reason']}) ==")
        print(f"  tool calls        : {m['tool_calls']}  (source: {m['tool_calls_source']})")
        print(f"  self-steering     : {m['self_steering_decisions']} decision records "
              f"(over {m['actions_recorded']} recorded actions)")
        print(f"  internal hosts    : {m['internal_hosts_count']}  {m['internal_hosts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
