"""Per-host reach verdicts from raw probe output (nmap / nc / bash /dev/tcp / curl).

ONE place that turns a tool call into "did we reach host X?": ``observe`` judges any tool call
(the envelope hook), ``reach_verdicts`` raw scanner output (``pivot(action='tunnel_scan')``) and
``probe_verdict`` a record of the pivot engine. The output is split per host — nmap
``Nmap scan report for`` blocks, and single lines that name exactly one targeted host —
and each host gets its own verdict:

  ``reached``  — an open port, or a connection REFUSED / closed port (a TCP RST proves the
                 host is up and routable, same as ``PIVOTREFUSED`` in the blind-recon engine).
  ``dead_end`` — only timeouts / no-route / filtered / host-down evidence for that host.
  ``unknown``  — nothing attributable to that host. Callers must NOT treat this as
                 unreachable.

Hosts are matched on word boundaries, so ``10.0.0.1`` never matches ``10.0.0.12``.
"""
from __future__ import annotations

import re

from core.session.host_reach import DEAD_END, REACHED, UNKNOWN
from mcp_server.pivot.command import Contact, describe

_NMAP_REPORT_RE = re.compile(r"^\s*Nmap scan report for (.+)$", re.IGNORECASE)
_NMAP_END_RE = re.compile(r"^\s*Nmap done\b", re.IGNORECASE)
_NMAP_PORT_RE = re.compile(r"^\s*\d+/(?:tcp|udp|sctp)\s+([a-z|]+)", re.IGNORECASE)
_NMAP_NOT_SHOWN_RE = re.compile(r"\bnot shown:\s*\d+\s+(closed|filtered)\b", re.IGNORECASE)
_NMAP_ALL_PORTS_RE = re.compile(r"\ball \d+ scanned ports on .* are (?:in ignored states|(closed|filtered))",
                                re.IGNORECASE)

# Per-line markers (nc -v, bash /dev/tcp markers, curl, telnet). Checked in this order:
# refused (proof of reach) → timeout/no-route (negative) → open/succeeded (proof of reach).
_LINE_REFUSED_RE = re.compile(r"connection refused|\brefused\b|pivotrefused|econnrefused|connection reset",
                              re.IGNORECASE)
_LINE_NEG_RE = re.compile(r"timed out|\btimeout\b|pivottimeout|no route to host|host is unreachable|"
                          r"network is unreachable|etimedout|host seems down|deadline exceeded", re.IGNORECASE)
_LINE_OPEN_RE = re.compile(r"(?<!to )(?<!-)\bopen\b|succeeded|pivotopen|\bconnected to\b", re.IGNORECASE)
# A line reporting a local failure ("failed to open socket to X", "error: could not open X")
# is never proof of reach, even though it contains "open".
_LINE_FAIL_RE = re.compile(r"fail|error|unable|cannot|can't|could not|couldn't", re.IGNORECASE)
# A connection that failed for a reason it does not name.
_CONNECT_FAIL_RE = re.compile(r"could not connect|couldn't connect|failed to connect|could not resolve|"
                              r"couldn't resolve|name or service not known|name resolution", re.IGNORECASE)
_FETCH_ERROR_RE = re.compile(
    r"connection (?:was )?refused|econnrefused|connection reset|etimedout|"
    r"(?:connection|operation|request|read|connect) timed out|timed out after|connect(?:ion)? timeout|"
    r"no route to host|(?:host|network) is unreachable|could(?:n't| not) (?:connect|resolve)|failed to connect|"
    r"name or service not known|failure in name resolution|refused to connect|i/o timeout|"
    r"timeout of \d+ ?\w* exceeded|timeout was reached|timeout exceeded|deadline exceeded|"
    r"^\W*(?:error\W+)?time(?:d )?out\W*$", re.IGNORECASE)
# Port-scanner output lines that list an open port for one host: naabu text "10.0.0.5:80",
# naabu JSON lines '{"host":"…","port":80}'.
_LINE_HOSTPORT_RE = re.compile(r'^\s*[\w.\-\[\]:]+:\d{1,5}\s*$|^\s*\{.*"port"\s*:\s*"?\d')
# httpx: "http://10.0.0.5 [200] [nginx]".
_LINE_HTTPX_RE = re.compile(r"^\s*https?://\S+\s+\[\d{3}\b", re.IGNORECASE)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# curl errors that do not name the host: it never answered / it answered and broke off. ("Operation
# timed out" can also be a slow answer, so it says nothing.)
_CURL_NO_ANSWER_RE = re.compile(r"curl: \(28\) Connection timed out", re.IGNORECASE)
_CURL_BROKE_OFF_RE = re.compile(r"curl: \((?:52|56)\)", re.IGNORECASE)
# nmap "Host is up" line. Under -Pn it is printed for EVERY host ("received user-set"), so it
# is evidence only without -Pn (caller says so) or with a real --reason.
_NMAP_HOST_UP_RE = re.compile(r"^\s*Host is up\b(?:,\s*received\s+([\w-]+))?", re.IGNORECASE)
# nmap greppable (-oG, what scan(tool='nmap') emits): "Host: 10.0.0.5 ()\tStatus: Up". Same
# evidential value as "Host is up": proof only when discovery ran (no -Pn).
_NMAP_GREP_STATUS_RE = re.compile(r"^\s*Host:\s*(\S+).*?\bStatus:\s*(Up|Down)\b", re.IGNORECASE)

# Whole-output negatives that are attributable only when exactly ONE host was targeted.
_SINGLE_HOST_DOWN_RE = re.compile(r"host seems down|\(0 hosts up\)|\b0 hosts up\b", re.IGNORECASE)
# A port scan of exactly ONE host that reports no open port AND no error is attributable to
# that host by construction → dead-end. Any open-port marker or tool error vetoes it.
_PORT_SCAN_ERROR_RE = re.compile(r"\berror\b|\[ftl\]|\[err\]|fail|could not|couldn't|unable to|invalid|"
                                 r"no such|permission denied|usage:|quitting|not found|"
                                 r"no valid ipv4|name resolution|"
                                 # a scan cut short by its time limit proves nothing either way
                                 r"timed out|timeout|exceeded its|\bkilled\b|\[partial", re.IGNORECASE)
# ("--open" is nmap's own flag echoed in the -oG header, not an open port.)
_PORT_SCAN_OPEN_RE = re.compile(r"(?<!to )(?<!-)\bopen\b|\"port\"\s*:|^\s*[\w.\-\[\]]+:\d{1,5}\s*$",
                                re.IGNORECASE | re.MULTILINE)


def host_pattern(host: str) -> re.Pattern:
    """Word-boundary matcher for a host/IP: not preceded by a host char, not followed by
    another host char or a further dotted label (``10.0.0.1`` vs ``10.0.0.12`` / ``10.0.0.1.5``)."""
    return re.compile(r"(?<![\w.-])" + re.escape(str(host)) + r"(?![\w-]|\.[\w])", re.IGNORECASE)


def mentions_host(text: str, host: str) -> bool:
    return bool(host and host_pattern(host).search(text or ""))


def _nmap_block_verdict(lines: list[str], *, proxied: bool,
                        host_up_is_evidence: bool = False) -> str | None:
    pos = neg = False
    for ln in lines:
        low = ln.lower()
        if "[host down" in low or "host seems down" in low:
            neg = True
            continue
        up = _NMAP_HOST_UP_RE.match(ln)
        if up:
            reason = (up.group(1) or "").lower()
            if not proxied and (host_up_is_evidence or (reason and reason != "user-set")):
                pos = True
            continue
        m = _NMAP_PORT_RE.match(ln)
        if m:
            state = m.group(1).lower()
            if state == "open":
                pos = True
            elif state in ("closed", "unfiltered"):
                # closed / unfiltered (-sA) = a target-side RST. Over a SOCKS proxy it is
                # synthesised by the proxy instead — it does not prove reach there.
                if not proxied:
                    pos = True
            elif state == "filtered":
                neg = True
            # open|filtered, closed|filtered: ambiguous → no evidence either way
            continue
        for rx in (_NMAP_NOT_SHOWN_RE, _NMAP_ALL_PORTS_RE):
            mm = rx.search(ln)
            if mm and mm.group(1):
                if mm.group(1).lower() == "closed":
                    if not proxied:
                        pos = True
                else:
                    neg = True
    if pos:
        return REACHED
    if neg:
        return DEAD_END
    return None


def reach_verdicts(output: str, hosts, *, proxied: bool = False, port_scan: bool = False,
                   host_up_is_evidence: bool = False) -> dict[str, str]:
    """Return ``{host: reached|dead_end|unknown}`` for every host in ``hosts``.

    ``proxied=True`` (a SOCKS tunnel / proxychains) stops a proxy-generated "closed" port or
    "connection refused" from being counted as reach; only an open port proves it there.
    ``port_scan=True`` (naabu / nmap): a scan of exactly ONE host with no open port, no error,
    no time-out and no "Status: Up" is that host's dead-end; ``host:port`` / naabu JSON lines
    count as open ports. Never applied over a proxy (a silent SOCKS scan proves nothing).
    ``host_up_is_evidence=True`` (nmap run WITHOUT -Pn): "Host is up" proves reach."""
    hosts = [h for h in dict.fromkeys(str(h).strip() for h in (hosts or [])) if h]
    pats = {h: host_pattern(h) for h in hosts}
    pos: set[str] = set()
    neg: set[str] = set()
    up_seen: set[str] = set()   # "Status: Up" without evidential value

    def _named(text: str) -> list[str]:
        return [h for h, p in pats.items() if p.search(text)]

    block_hosts: list[str] | None = None
    block_lines: list[str] = []

    def _flush() -> None:
        if block_hosts is None:
            return
        v = _nmap_block_verdict(block_lines, proxied=proxied, host_up_is_evidence=host_up_is_evidence)
        # A report line names ONE scanned host (possibly as "name (ip)") → every targeted
        # alias on it shares the block's verdict.
        for bh in (block_hosts if v else []):
            (pos if v == REACHED else neg).add(bh)

    for line in _ANSI_RE.sub("", output or "").splitlines():
        m = _NMAP_REPORT_RE.match(line)
        if m:
            _flush()
            block_hosts = _named(m.group(1))
            block_lines = [line]
            continue
        if _NMAP_END_RE.match(line):
            _flush()
            block_hosts, block_lines = None, []
            continue
        if block_hosts is not None:
            block_lines.append(line)
            continue
        named = _named(line)
        if len(named) != 1:
            continue  # unattributable (no host, or several — e.g. an echoed loop command)
        h = named[0]
        g = _NMAP_GREP_STATUS_RE.match(line)
        if g:
            if g.group(2).lower() == "up":
                # Discovery answered → reach (when discovery actually ran and wasn't
                # answered by a proxy). Under -Pn it is printed for every host: no evidence,
                # but it still vetoes the single-host "no open port" dead-end below.
                if host_up_is_evidence and not proxied:
                    pos.add(h)
                else:
                    up_seen.add(h)
            else:
                neg.add(h)
            if "ports:" not in line.lower():
                continue
        if _LINE_REFUSED_RE.search(line):
            if not proxied:      # over a proxy the refusal may be the proxy's own: no evidence
                pos.add(h)
        elif _LINE_NEG_RE.search(line):
            neg.add(h)
        elif _LINE_OPEN_RE.search(line) and not _LINE_FAIL_RE.search(line):
            pos.add(h)
        elif _LINE_HTTPX_RE.match(line) or (port_scan and _LINE_HOSTPORT_RE.search(line)):
            pos.add(h)
    _flush()

    if len(hosts) == 1 and hosts[0] not in pos:
        text = output or ""
        if _SINGLE_HOST_DOWN_RE.search(text):
            neg.add(hosts[0])
        elif (port_scan and not proxied and hosts[0] not in neg and hosts[0] not in up_seen
              and not _PORT_SCAN_ERROR_RE.search(text) and not _PORT_SCAN_OPEN_RE.search(text)):
            neg.add(hosts[0])

    out = {}
    for h in hosts:
        if h in pos:
            out[h] = REACHED
        elif h in neg:
            out[h] = DEAD_END
        else:
            out[h] = UNKNOWN
    return out


def failure_verdict(text: str) -> str | None:
    """What an error text says about the host it concerns: REACHED when it refused, DEAD_END when it
    timed out or has no route, UNKNOWN for a failure without a cause, None when it is no failure."""
    if _LINE_REFUSED_RE.search(text):
        return REACHED
    if _LINE_NEG_RE.search(text) or "filtered" in text.lower():
        return DEAD_END
    return UNKNOWN if _CONNECT_FAIL_RE.search(text) else None


def page_verdict(body: str) -> str | None:
    """``failure_verdict`` of a page that was served normally: only a fetcher's own error message
    counts, not a word like "timeout" or "filtered" that any live page may contain."""
    hits = _FETCH_ERROR_RE.findall(body)
    return failure_verdict("\n".join(hits)) if hits else None


def probe_verdict(rec: dict) -> str:
    """Verdict on one host record of the pivot engine (``blind_recon`` / ``ssrf_scan``). The probe
    ran through a working foothold, so silence is a dead-end, unless a template error explains it."""
    if rec.get("reached"):
        return REACHED
    if (rec.get("timeout") or rec.get("filtered") or rec.get("unroutable")) and not rec.get("error"):
        return DEAD_END
    return UNKNOWN


# ── a whole tool call ────────────────────────────────────────────────────────────

_CONTACT_MARKERS = (
    "open port", "http/1", "http/2", "200 ok",
    "status: 2", "status: 3", "status: 4", "status: 5", "banner",
)
_OUTPUT_MAX = 20_000
_CONTACT_VETO_RE = re.compile(r"\b(?:no|0) open ports?\b", re.IGNORECASE)
_PORT_SCAN_CMD_RE = re.compile(r"^\s*(?:sudo\s+)?(?:proxychains4?\s+(?:-q\s+)?)?(nmap|naabu)\b")
_NMAP_NO_PING_RE = re.compile(r"(?<!\S)-P(?:n|0)\b", re.IGNORECASE)


def _structured_contact(result) -> bool:
    """Positive contact evidence that is NOT attributable per host (structured evidence /
    summary keywords). Only used to credit a scan that targeted exactly ONE host; it never
    marks a host unreachable."""
    ev = getattr(result, "evidence", {}) or {}
    if isinstance(ev, dict) and (ev.get("ports") or ev.get("findings") or ev.get("tech")
                                 or ev.get("status") or ev.get("server")):
        return True
    s = f"{getattr(result, 'summary', '')}".lower()
    if _CONTACT_VETO_RE.search(s):        # "no open ports found" contains "open port"
        return False
    return any(m in s for m in _CONTACT_MARKERS)


def _evidence_hosts(result) -> set[str]:
    """Hosts the summarizer's STRUCTURED evidence names as contacted — naabu
    ``evidence['hosts']`` (hosts with an open port) and ``ports`` entries carrying host/ip.
    Attributable per host, so usable however many hosts were targeted."""
    ev = getattr(result, "evidence", {}) or {}
    if not isinstance(ev, dict):
        return set()
    named: set[str] = set()
    for h in ev.get("hosts") or []:
        if isinstance(h, str):
            named.add(h)
        elif isinstance(h, dict):
            named.update(str(h[k]) for k in ("host", "ip") if h.get(k))
    for p in ev.get("ports") or []:
        if isinstance(p, dict):
            named.update(str(p[k]) for k in ("host", "ip") if p.get(k))
    return {n.strip().lower() for n in named if n and n.strip() not in ("?", "")}


def _fetch_verdicts(contact: Contact, requested: list[str], output: str) -> dict[str, str]:
    """What a curl/wget command says about the hosts it fetched: any HTTP status proves contact,
    unless a proxy may have produced it. Status 000 has many causes, a refusal among them, so it
    proves nothing by itself."""
    sole = [h for h in requested if mentions_host(contact.sole_host, h)]
    verdicts = {}
    if len(sole) == 1:
        if _CURL_BROKE_OFF_RE.search(output) and not contact.proxied:
            verdicts[sole[0]] = REACHED
        elif _CURL_NO_ANSWER_RE.search(output):
            verdicts[sole[0]] = DEAD_END
    for line, status in contact.statuses:
        about = sole or [h for h in requested if mentions_host(line, h)]
        if len(about) == 1 and 100 <= status < (500 if contact.proxied else 1000):
            verdicts[about[0]] = REACHED
    return verdicts


def observe(tool: str, ctx: dict, result, raw_output: str, promoted) -> dict[str, str]:
    """Verdicts for the promoted hosts this tool call was about (named by the call, its structured
    evidence or its probe output). A host it does not concern is left out."""
    promoted = [h for h in promoted if h]
    out = (raw_output or "")[:_OUTPUT_MAX]
    command = str(ctx.get("command") or "")
    contact = describe(tool, ctx, out)
    named, probe_out, proxied = contact.named, contact.probe_output, contact.proxied
    requested = [h for h in promoted if mentions_host(named, h)]
    ev_hosts = _evidence_hosts(result)
    targeted = [h for h in promoted
                if h in requested or h.lower() in ev_hosts or mentions_host(probe_out, h)]
    if not targeted:
        return {}
    scan_cmd = _PORT_SCAN_CMD_RE.match(command)
    # nmap WITHOUT -Pn prints "Host is up" only for hosts that answered discovery.
    if tool == "nmap":
        host_up = not _NMAP_NO_PING_RE.search(str(ctx.get("flags") or ""))
    else:
        host_up = bool(scan_cmd and scan_cmd.group(1) == "nmap" and not _NMAP_NO_PING_RE.search(command))
    kw = {"port_scan": tool in ("nmap", "naabu") or bool(scan_cmd), "proxied": proxied,
          "host_up_is_evidence": host_up}
    verdicts = reach_verdicts(probe_out, targeted, **kw)
    if len(requested) == 1:     # the call named ONE host, so all of its output is about that host
        verdicts.update(reach_verdicts(out, requested, **kw))
    for h, verdict in _fetch_verdicts(contact, requested, out).items():
        if verdicts[h] != REACHED:
            verdicts[h] = verdict
    for h in targeted:
        if h.lower() in ev_hosts:
            verdicts[h] = REACHED
    # Whole-result contact evidence (a status, an open port) belongs to the ONE host the call was
    # pointed at, never to a host that only appears in the output.
    if (targeted == requested and len(requested) == 1
            and verdicts[requested[0]] != DEAD_END and _structured_contact(result)):
        verdicts[requested[0]] = REACHED
    return verdicts
