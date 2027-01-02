"""Per-host reach verdicts from raw probe output (nmap / nc / bash /dev/tcp / curl).

ONE place that turns tool output into "did we reach host X?", so the envelope hook and
``pivot(action='tunnel_scan')`` agree. The output is split per host — nmap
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

REACHED = "reached"
DEAD_END = "dead_end"
UNKNOWN = "unknown"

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
                          r"network is unreachable|etimedout|host seems down", re.IGNORECASE)
_LINE_OPEN_RE = re.compile(r"(?<!to )(?<!-)\bopen\b|succeeded|pivotopen|\bconnected to\b", re.IGNORECASE)
# A line reporting a local failure ("failed to open socket to X", "error: could not open X")
# is never proof of reach, even though it contains "open".
_LINE_FAIL_RE = re.compile(r"fail|error|unable|cannot|can't|could not|couldn't", re.IGNORECASE)
# Port-scanner output lines that list an open port for one host: naabu text "10.0.0.5:80",
# naabu JSON lines '{"host":"…","port":80}'.
_LINE_HOSTPORT_RE = re.compile(r'^\s*[\w.\-\[\]:]+:\d{1,5}\s*$|^\s*\{.*"port"\s*:\s*"?\d')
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

    for line in (output or "").splitlines():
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
        elif port_scan and _LINE_HOSTPORT_RE.search(line):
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
