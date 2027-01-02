"""Host identity: which hosts a text names, which of them are internal, which are the
scanner's own, which are worth pivoting to, and which names mean the same host.

Two questions are asked of the same text and deliberately answered differently:
``extract_internal_hosts`` — hosts worth PROMOTING as pivot-scan targets (no loopback, no
link-local) — and ``mentioned_hosts`` — hosts worth DRAWING in the knowledge graph (loopback
and recorded assets included). Pure stdlib, no session state.

Only INTERNAL addresses are trusted from prose without an asset record: a public
dotted-quad is indistinguishable from a 4-part software version ("sqlmap 1.7.2.1"),
so public IPs are deliberately excluded here (the graph layer qualifies those via
the asset branch instead).
"""
from __future__ import annotations

import re

# A dotted-quad with an optional :port, bounded so it isn't glued to a longer token.
_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\.?(?![\w.])")

# Internal / cloud / orchestration host names trusted as pivot targets on sight —
# require a <label>. prefix AND a specific internal suffix. Bare 'local'/'svc' are
# deliberately EXCLUDED: they collide with ordinary filenames (config.local, app.svc).
_INTERNAL_NAME_RE = re.compile(
    r"(?<![\w.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*"
    r"\.(?:svc\.cluster\.local|cluster\.local|internal|consul)\.?(?![\w.-])", re.I)

# Tool output is often a JSON-encoded blob where a newline/tab is the TWO characters backslash+n
# (or t/r/f/v), not a real control char. The `<label>.<suffix>` regex then matches across the
# escape, gluing the escape letter onto the next host ("…local\nredis…" → "nredis…"). Normalise
# these escape sequences to a space before extraction so host boundaries are clean.
_ESCAPE_WS_RE = re.compile(r"\\[nrtfv]")

# Bare DNS SEARCH-suffixes the `<label>.<suffix>` regex also matches when the "label" is itself a
# suffix token (svc.cluster.local, cluster.local, default.svc.cluster.local). These are search
# domains / namespace suffixes, never a scannable host — a real service always has a service label
# in front (``<svc>.svc.cluster.local``). Dropped after extraction.
_BARE_DNS_SUFFIXES = frozenset({
    "svc.cluster.local", "cluster.local", "svc.cluster", "cluster.local.",
    "default.svc.cluster.local", "svc", "local", "cluster",
})

_METADATA_HOSTS = ("metadata.google.internal", "169.254.169.254", "169.254.170.2",
                   "kubernetes.default.svc.cluster.local", "kubernetes.default.svc",
                   "kubernetes.default")

# SCANNER-OWN infrastructure — reachable only because the scanner itself is containerized,
# and NEVER a pentest target. Promoting these wastes the pivot on the Kali container's own
# Docker bridge + the Docker Desktop gateway (the exact over-promotion seen in the field:
# 172.17.0.2 = Kali's own eth0, 192.168.65.x / host.docker.internal = Docker Desktop vpnkit).
_SCANNER_INFRA_NETS = ("172.17.", "172.18.", "192.168.65.")
# Smith's user-defined pentest Docker networks. NOT excluded from promotion — a target's own
# compose network commonly lands here — only flagged: a DIRECT Kali scan of such an address hits
# Kali's own neighbour (the bogus 172.20.0.2:5000 the investigation caught).
SMITH_COLLISION_NETS = ("172.19.", "172.20.")
# Names: anything under the Docker Desktop internal domains.
_SCANNER_INFRA_NAME_SUFFIXES = (".docker.internal",)
_SCANNER_INFRA_NAMES = frozenset({
    "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal",
    "vpnkit.controller.internal", "docker.for.mac.host.internal", "docker.for.mac.localhost",
    "docker.for.win.host.internal", "docker.for.win.localhost",
})

# Scanner-OWN interface addresses resolved at RUNTIME and excluded as EXACT /32s, never a CIDR
# (IMPROVEMENT-PLAN 1.2). The Kali container's own bridge IP lands inside 10.0.0.0/8 (field:
# 10.110.0.3), so a static range can't carve it out without also blinding genuine 10.x / 172.16/12
# pivot targets (K8s pod CIDRs, a corp LAN — see scannable_internal_ip + the 10.44.0.x test hosts).
# The Kali runner resolves the container's real addresses at start and registers them here; a
# containerized MCP process can register its own via resolve_and_register_local_ips().
_SCANNER_OWN_IPS: set[str] = set()

# A self-referential IP field a target echoes back in a RESPONSE to the scanner's OWN request —
# "your IP", client_ip, remote_addr, an X-Forwarded-For reflection, … The value is the scanner's
# OWN egress address, which behind NAT / inside a K8s pod differs from the local-interface IP that
# resolve_and_register_local_ips() catches (field: the pod egress 10.110.0.4, surfaced in a
# rate-limit body's client_ip, was wrongly ingested as a pivot TARGET and wasted the pivot).
# Bare `ip` / `ip_address` are deliberately OMITTED — they collide with audit-log listings of OTHER
# hosts (genuine pivot targets); only strongly-self-referential keys qualify. The value capture
# tolerates JSON/header/kv forms and takes the FIRST dotted-quad (XFF's left-most = original client).
_SELF_IP_FIELD_RE = re.compile(
    r"(?:your[\s_-]?ip|client[\s_-]?ip|remote[\s_-]?addr|source[\s_-]?ip|origin[\s_-]?ip|"
    r"requester[\s_-]?ip|caller[\s_-]?ip|real[\s_-]?ip|x-real-ip|x-forwarded-for)"
    r"['\"]?\s*[:=]\s*['\"\[\s]*"
    r"((?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE)


def register_self_ips_from_response(text: str) -> frozenset[str]:
    """Detect the scanner's OWN egress IP echoed in a self-referential field (client_ip / your_ip /
    remote_addr / x-forwarded-for …) of a response to the scanner's own request, and register it
    scanner-own so it is NEVER promoted as a pivot target.

    A response that reports "your IP is X" to the requester is reporting the scanner's egress
    address. Behind NAT or inside a K8s pod that differs from the local interface address
    ``resolve_and_register_local_ips`` resolves (field: egress 10.110.0.4 reflected in a rate-limit
    body, wrongly ingested as a target). Only INTERNAL egress IPs are registered — a public echo is
    never promoted anyway. Returns the newly-registered set. Pure, fail-soft."""
    found: set[str] = set()
    try:
        for m in _SELF_IP_FIELD_RE.finditer(text or ""):
            ip = m.group(1)
            if internal_ip(ip):
                found.add(ip)
    except Exception:
        pass
    if found:
        register_scanner_own_ips(found)
    return frozenset(found)


def register_scanner_own_ips(ips) -> None:
    """Record exact scanner-own addresses (bare dotted-quads) to exclude from promotion.
    Idempotent, fail-soft; only well-formed dotted-quads are stored (never a range)."""
    try:
        for ip in ips or ():
            bare = str(ip).split(":", 1)[0].strip().rstrip(".")
            if looks_like_ip(bare):
                _SCANNER_OWN_IPS.add(bare)
    except Exception:
        pass


def scanner_own_ips() -> frozenset[str]:
    """The exact scanner-own addresses currently excluded from promotion (diagnostics/tests)."""
    return frozenset(_SCANNER_OWN_IPS)


def clear_scanner_own_ips() -> None:
    """Drop every registered scanner-own address (test isolation)."""
    _SCANNER_OWN_IPS.clear()


def resolve_and_register_local_ips() -> frozenset[str]:
    """Resolve THIS process's own IPv4 interface addresses (stdlib, fail-soft) and register
    them as scanner-own. Opt-in — call from a containerized-MCP bootstrap; NOT run implicitly,
    so promotion stays deterministic for callers (and tests) that rely only on what the Kali
    runner explicitly registers."""
    found: set[str] = set()
    try:
        import socket
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except Exception:
        pass
    register_scanner_own_ips(found)
    return frozenset(found)


def _scanner_infra_ip(ip: str) -> bool:
    """Docker-local fabric the scanner sits on — the default bridge (172.17/16), the first
    user-defined bridge (172.18/16), and the Docker Desktop vpnkit subnet (192.168.65/24) —
    PLUS the scanner's own runtime-resolved interface addresses (exact /32s; see
    register_scanner_own_ips). These are the scanner's own plumbing, not pivotable target
    networks, so they are excluded from promotion. (A real corp 172.16/12 LAN stays scannable —
    only Docker's own two default /16s, the one Docker Desktop /24, and exact scanner-own
    addresses are carved out.)"""
    bare = ip.split(":", 1)[0]
    if bare in _SCANNER_OWN_IPS:
        return True
    return looks_like_ip(bare) and bare.startswith(_SCANNER_INFRA_NETS)


def _scanner_infra_host(host: str) -> bool:
    """True for a scanner-own-infra host (Docker Desktop name or Docker-local-fabric IP)."""
    h = (host or "").split(":", 1)[0].lower().rstrip(".")
    if h in _SCANNER_INFRA_NAMES or h.endswith(_SCANNER_INFRA_NAME_SUFFIXES):
        return True
    return _scanner_infra_ip(h)


# How an internal host was REACHED, inferred best-effort from finding/output text. Shared by the
# knowledge-graph builder (cosmetic label on the REACHES edge) and the deep-pivot promoter (the
# PIVOT_REACH set below gates loopback promotion). Order matters — first marker-set hit wins.
PIVOT_MECHANISM_MARKERS = (
    (("ssrf", "server-side request forgery", "server side request"), "ssrf"),
    (("xxe", "xml external entity"), "xxe"),
    (("pass-the-hash", "pass the hash", "kerberoast", "ntlm relay", "lateral", "pivot"), "lateral"),
    (("path traversal", "local file inclusion", "lfi", "file read", "file disclosure",
      "/etc/", "arbitrary file"), "file-disclosure"),
    (("connection string", "reused credential", "credential reuse", "hardcoded",
      "leaked credential", "harvested"), "cred-reuse"),
    (("open redirect", "gopher://", "dict://", "proxied", "proxy"), "proxy"),
    (("subdomain", "certificate transparency", "dns record", "resolves to"), "recon"),
)

# Mechanisms that constitute a genuine reach INTO the target's own trust zone (vs a 'recon' /
# 'discovery' mention). Gates the graph's lateral-pivot chain rule (core.graph.chains) — only a
# reach-INTO-target REACHES edge seeds a pivot chain, not a recon one. It is NOT used to promote a
# host as a pivot-scan target: a reflected loopback is never promoted (see extract_internal_hosts).
PIVOT_REACH_MECHANISMS = frozenset({
    "ssrf", "xxe", "lateral", "file-disclosure", "cred-reuse", "proxy"})


def mechanism_of(text: str) -> str:
    """Best-effort classification of HOW an internal host was reached (ssrf / xxe / lateral /
    file-disclosure / cred-reuse / proxy / recon), else 'discovery'. Pure, fail-soft."""
    low = (text or "").lower()
    for markers, label in PIVOT_MECHANISM_MARKERS:
        if any(mk in low for mk in markers):
            return label
    return "discovery"


def internal_ip(ip: str) -> bool:
    """True for an RFC1918 / loopback / link-local / CGNAT address with valid octets —
    the only IPs trusted from prose WITHOUT an asset record."""
    parts = ip.split(":", 1)[0].split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return False
    a, b = int(parts[0]), int(parts[1])
    return (a in (10, 127) or (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31)
            or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127))


def collapse_ports(hosts: set) -> set:
    """Drop a host:port form when its bare host is also present, so one host doesn't
    become two entries (10.0.0.5 + 10.0.0.5:8080)."""
    bare = {h for h in hosts if ":" not in h}
    return {h for h in hosts if ":" not in h or h.split(":")[0] not in bare}


def scannable_internal_ip(ip: str) -> bool:
    """`internal_ip()` minus loopback (127/8) and link-local (169.254/16) — the set that
    is worth PROMOTING as a pivot scan target.

    A reflected ``127.0.0.1`` is the target's (or, from the Kali container, the scanner's)
    OWN localhost, not a pivotable host; generic link-local is not a pivot target either.
    The two real cloud-metadata endpoints (169.254.169.254 / .170.2) are still caught by the
    metadata branch of ``_named_hosts``, independent of this check. ``mentioned_hosts`` uses the
    unrestricted ``internal_ip`` instead (visualization)."""
    if not internal_ip(ip):
        return False
    if _scanner_infra_ip(ip):          # the scanner's own Docker bridge / Desktop gateway
        return False
    a, b = (int(x) for x in ip.split(":", 1)[0].split(".")[:2])
    return not (a == 127 or (a == 169 and b == 254))


def _named_hosts(text: str, accept_ip) -> set[str]:
    """Hosts named in `text`: IPs passing `accept_ip` (any ``:port`` kept), internal/cloud DNS
    names and metadata endpoints — minus the scanner's own fabric and bare DNS search suffixes."""
    text = _ESCAPE_WS_RE.sub(" ", text or "")
    low = text.lower()
    # .rstrip('.') so a sentence-final host ("…10.0.0.9." / "…cluster.local.") normalizes.
    out = {tok for tok in (mo.group(0).lower().rstrip(".") for mo in _IP_RE.finditer(text))
           if accept_ip(tok)}
    out |= {mo.group(0).lower().rstrip(".") for mo in _INTERNAL_NAME_RE.finditer(text)}
    # Cloud/k8s metadata hosts nest as substrings (kubernetes.default ⊂ …svc ⊂ …cluster.local);
    # keep only the maximal match so one host doesn't explode into several.
    metas = [meta for meta in _METADATA_HOSTS if meta in low]
    out |= {mh for mh in metas if not any(mh != o and mh in o for o in metas)}
    return {h for h in out if not _scanner_infra_host(h) and h not in _BARE_DNS_SUFFIXES}


def extract_internal_hosts(text: str) -> set[str]:
    """Internal IPs (RFC1918/link-local/CGNAT), internal/cloud DNS names, and cloud-metadata
    endpoints named in `text`. Public dotted-quads are excluded (version-number false positives).
    Returns BARE hosts — any ``:port`` on an IP is stripped so ``10.0.0.5:5000`` and ``10.0.0.5``
    collapse to one host.

    Loopback (127/8) is NEVER returned as a promotable host. A reflected ``127.0.0.1`` is almost
    always the scanner's/target's own localhost OR an echo of the agent's own injected probe (e.g. an
    ``http://127.0.0.1:80`` SSRF payload reflected back in a debug dump — which also trips the
    pivot-mechanism word "ssrf", the exact false positive that promoted loopback as a phantom pivot
    host), and the target's loopback is not reachable/scannable from outside anyway, so promoting it
    only ever dead-ends. A genuine SSRF-to-localhost reach is still captured as an SSRF *finding* and
    as the knowledge-graph REACHES edge (via mechanism_of) — just not as a pivot-scan target.
    """
    return {h.split(":", 1)[0] for h in _named_hosts(text, scannable_internal_ip)}


def mentioned_hosts(text: str, recorded=()) -> set[str]:
    """The knowledge-graph variant: hosts named in a finding's evidence, INCLUDING loopback and
    link-local (an SSRF that reached 127.0.0.1 is worth drawing, though never worth scanning),
    with ports kept. Public names and IPs qualify only when already in `recorded` — matched on a
    word boundary with a length floor, since a raw substring test links a short name ('api')
    into unrelated prose ('rapid')."""
    low = (text or "").lower()
    out = _named_hosts(text, internal_ip)
    out |= {a for a in recorded
            if len(a) >= 4 and re.search(rf"(?<![\w.-]){re.escape(a)}(?![\w.-])", low)}
    return collapse_ports(out)


# A K8s service's short name and its FQDN are the SAME host.
_CLUSTER_SUFFIXES = (".svc.cluster.local", ".cluster.local", ".svc")


def host_identity(host: str) -> str:
    """The key two names share when they mean the same host: no port, and a K8s service's
    short-name / FQDN variants reduced to one form."""
    h = (host or "").strip().lower().split(":", 1)[0].rstrip(".")
    for suf in _CLUSTER_SUFFIXES:
        if h.endswith(suf):
            return h[: -len(suf)]
    return "kubernetes.default" if h.startswith("kubernetes.default") else h


def is_metadata_host(host: str) -> bool:
    """True for a cloud/K8s metadata endpoint — reachable from any pod, so reaching one says
    nothing about an internal network being exposed."""
    return host in _METADATA_HOSTS


def in_smith_network(host: str) -> bool:
    """True when `host` sits in smith's own pentest Docker ranges (advisory flag only)."""
    return (host or "").startswith(SMITH_COLLISION_NETS)


_HOST_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_][A-Za-z0-9_.-]{0,253})$")


def valid_host(host) -> bool:
    """True when `host` is a bare IP or hostname, safe to place in a shell command."""
    return bool(_HOST_RE.match(str(host or "").strip()))


def looks_like_ip(host: str) -> bool:
    """True when `host` (bare, no port) is a dotted-quad — used to route a promoted
    host into known_assets.ips vs known_assets.domains."""
    parts = host.split(":", 1)[0].split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
