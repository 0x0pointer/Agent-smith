"""Phase 2 of depth=danger (docs/plan-danger-depth.md): deep post-exploit pivot.

When SSRF/RCE reveals internal hosts, a deep-pivot scan (depth=danger /
scan_mode=benchmark) promotes them to assets + per-host scan surfaces and blocks
completion until they're scanned; a normal scan raises a wishlist scope-approval.
"""
import pytest

import core.session as scan_session
import core.wishlist as wl
from core import pivot, netextract
from core.session import surface_ledger as ledger


def _deep_pivot_host_blocker():
    """The deep-pivot completion wall as complete() would render it (C4: typed row + renderer),
    or None. Read only: gather_pre → deep_pivot_rows → blocker_text."""
    from core.session import completion_gates as G
    from mcp_server.session_tools import completion_render, completion_run
    pre = completion_run.gather_pre()
    if not pre.policy.deep_pivot:
        return None
    rows = G.deep_pivot_rows([e.value for e in pre.deep_pivot_pending], pre.deep_pivot_reachable)
    return completion_render.blocker_text(rows[0]) if rows else None

# SSRF evidence naming internal hosts (+ a public IP that must NOT be promoted).
SSRF_TEXT = ("SSRF via /upload_profile_picture_url reached https://10.110.32.1:443/version "
             "and the Flask app pod 10.150.0.158:5000 OPEN; resolver is 8.8.8.8 (public)")


@pytest.fixture
def danger_session(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    # WS-B1 fires an in-flight steer at promotion; keep that write off the real repo
    # steering file during tests.
    import core.steering as _steering
    monkeypatch.setattr(_steering, "_STEERING_FILE", tmp_path / "steering_queue.json")
    scan_session._current = None
    scan_session.start("http://perimeter.test:30081", depth="danger")
    yield
    scan_session._current = None


@pytest.fixture
def normal_session(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    monkeypatch.setattr(wl, "_WISHLIST_FILE", tmp_path / "wishlist.json")
    scan_session._current = None
    scan_session.start("http://perimeter.test:30081", depth="thorough")
    yield
    scan_session._current = None


# ── netextract ──────────────────────────────────────────────────────────────

def test_extract_internal_hosts_only_internal():
    hosts = netextract.extract_internal_hosts(SSRF_TEXT)
    assert "10.110.32.1" in hosts and "10.150.0.158" in hosts   # :port collapsed
    assert "8.8.8.8" not in hosts                               # public excluded


def test_extract_metadata_and_cluster_hosts():
    t = "fetched http://169.254.169.254/latest/meta-data/ and kubernetes.default.svc.cluster.local"
    hosts = netextract.extract_internal_hosts(t)
    assert "169.254.169.254" in hosts
    assert any("cluster.local" in h for h in hosts)


def test_extract_no_escaped_newline_glue():
    """A JSON-encoded tool blob renders newlines as the two chars backslash+n; the host regex used
    to glue the 'n' onto the next host ('...local\\nredis...' -> 'nredis...'). Normalising the
    escape first keeps the real host and drops the phantom."""
    import json
    blob = json.dumps({"out": "vuln-bank-db.svc.cluster.local\nredis.vuln-bank-db.svc.cluster.local"})
    hosts = netextract.extract_internal_hosts(blob)
    assert "redis.vuln-bank-db.svc.cluster.local" in hosts
    assert "nredis.vuln-bank-db.svc.cluster.local" not in hosts


def test_extract_drops_bare_dns_suffixes():
    """The <label>.<suffix> regex also matches when the 'label' is itself a suffix token, promoting
    the bare search-domain 'svc.cluster.local' as if it were a host. It is never a scannable host."""
    hosts = netextract.extract_internal_hosts(
        "search svc.cluster.local cluster.local ; real redis.vuln-bank-db.svc.cluster.local")
    assert "svc.cluster.local" not in hosts
    assert "cluster.local" not in hosts
    assert "redis.vuln-bank-db.svc.cluster.local" in hosts


def test_looks_like_ip():
    assert netextract.looks_like_ip("10.150.0.158")
    assert not netextract.looks_like_ip("kubernetes.default.svc.cluster.local")


def test_loopback_and_linklocal_not_promoted():
    # 127.x (scanner/target localhost) and generic link-local are NOT pivot targets;
    # the two real cloud-metadata IPs are still kept (via _META_HOSTS).
    assert netextract.scannable_internal_ip("10.150.0.158")
    assert not netextract.scannable_internal_ip("127.0.0.1")
    assert not netextract.scannable_internal_ip("169.254.1.5")
    hosts = netextract.extract_internal_hosts(
        "SSRF hit 127.0.0.1:5000/internal and a pod 10.150.0.158:5000; IMDS 169.254.169.254")
    assert "10.150.0.158" in hosts
    assert "127.0.0.1" not in hosts
    assert "169.254.169.254" in hosts        # IMDS kept via metadata-host branch


def test_mechanism_classification():
    # mechanism_of still labels HOW a host was reached (feeds the graph REACHES edge / chain rule);
    # a genuine reach INTO the target is SSRF/XXE/..., a bare mention is 'recon'/'discovery'.
    assert netextract.mechanism_of("SSRF via /fetch reached 127.0.0.1") == "ssrf"
    assert netextract.mechanism_of("XML external entity read /etc/passwd") == "xxe"
    assert netextract.mechanism_of("subdomain api.internal resolves to 10.0.0.9") == "recon"
    assert netextract.mechanism_of("the app is served on 127.0.0.1:5000") == "discovery"
    # The reach-INTO-target labels gate only the graph's lateral-pivot chain rule now.
    assert "ssrf" in netextract.PIVOT_REACH_MECHANISMS
    assert "recon" not in netextract.PIVOT_REACH_MECHANISMS


def test_extract_never_admits_loopback():
    # Loopback is NEVER a promotable host, even in text that reads as an SSRF reach — a reflected
    # 127.0.0.1 is the target's/scanner's own localhost (unreachable from outside), never a pivot
    # target. Real internal pods and the cloud-metadata IP are still returned.
    t = "SSRF hit 127.0.0.1:5000/internal and a pod 10.150.0.158:5000; IMDS 169.254.169.254"
    hosts = netextract.extract_internal_hosts(t)
    assert "127.0.0.1" not in hosts
    assert {"10.150.0.158", "169.254.169.254"} <= hosts


def test_extract_excludes_loopback_and_scanner_fabric():
    # Both the scanner's own Docker bridge AND a reflected target loopback are excluded; only the
    # real internal pod survives.
    t = ("SSRF reached http://172.17.0.2:80 (docker bridge), http://127.0.0.1:8080 target-local, "
         "and a pod at 10.9.9.9:8080")
    hosts = netextract.extract_internal_hosts(t)
    assert "10.9.9.9" in hosts
    assert "127.0.0.1" not in hosts and "172.17.0.2" not in hosts


def test_promote_loopback_never_promoted_bare(danger_session):
    # A bare 127.0.0.1 is never promoted (scanner/target localhost); the real pod is.
    promoted = pivot.promote_internal_hosts("reached 127.0.0.1:5000 and pod 10.9.9.9", source="t")
    assert promoted == ["10.9.9.9"]
    assert "127.0.0.1" not in scan_session.get()["known_assets"]["ips"]


def test_promote_never_includes_loopback_even_under_ssrf(danger_session):
    # Even when the text reads as an SSRF reach to the target's localhost, 127.0.0.1 is NOT promoted
    # as a pivot-scan host (it is never reachable/scannable from outside — promoting it only
    # dead-ends). The real internal pod IS promoted and still opens the internal_network gate.
    promoted = pivot.promote_internal_hosts(
        "SSRF via /fetch proxied to http://127.0.0.1:6379 and reached pod 10.9.9.9", source="ssrf")
    assert promoted == ["10.9.9.9"]
    ips = scan_session.get()["known_assets"]["ips"]
    assert "127.0.0.1" not in ips and "10.9.9.9" in ips
    assert "127.0.0.1" not in set(ledger.pending("network-assess"))
    assert any(g.get("id") == "internal_network" for g in scan_session.pending_gates())


def test_reflected_ssrf_payload_in_debug_dump_does_not_promote_loopback(danger_session):
    # Regression (run-a54591f0): a login/debug response reflects the agent's OWN injected SSRF
    # probe usernames (e.g. "ssrf_test_user:http://127.0.0.1:80") back in a debug_info dump. The
    # literal "ssrf" + "127.0.0.1" must NOT promote loopback as a phantom internal pivot host.
    reflected = (
        '{"debug_info": {"username": "ssrf_test_user:http://127.0.0.1:80\\n'
        'newadmin_ssrf:http://127.0.0.1:80\\ntestuser_pw_ssrf:http://127.0.0.1:80"}}')
    promoted = pivot.promote_internal_hosts(reflected, source="http_request")
    assert promoted == []
    assert "127.0.0.1" not in scan_session.get()["known_assets"]["ips"]


# ── promotion (deep-pivot) ────────────────────────────────────────────────────

def test_promote_internal_hosts_danger(danger_session):
    promoted = pivot.promote_internal_hosts(SSRF_TEXT, source="test")
    assert set(promoted) == {"10.110.32.1", "10.150.0.158"}
    ka = scan_session.get()["known_assets"]
    assert "10.110.32.1" in ka["ips"] and "10.150.0.158" in ka["ips"]
    # per-host scan surface recorded for network-assess
    assert set(ledger.pending("network-assess")) == {"10.110.32.1", "10.150.0.158"}
    # internal_network gate opened
    assert any(g.get("id") == "internal_network" for g in scan_session.pending_gates())


def test_promote_excludes_known_and_target(danger_session):
    scan_session.update_known_assets("ips", ["10.0.0.9"])   # already known
    promoted = pivot.promote_internal_hosts("reached 10.0.0.9 and new host 10.1.2.3")
    assert promoted == ["10.1.2.3"]                          # known one skipped


def test_promote_excludes_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "s.json")
    scan_session._current = None
    scan_session.start("http://p.test", depth="danger", out_of_scope=["10.9.9.9"])
    try:
        assert pivot.promote_internal_hosts("hosts 10.9.9.9 and 10.8.8.8") == ["10.8.8.8"]
    finally:
        scan_session._current = None


def test_promote_noop_when_not_deep_pivot(normal_session):
    assert pivot.promote_internal_hosts(SSRF_TEXT) == []
    assert scan_session.get()["known_assets"]["ips"] == []


# ── normal scan → wishlist scope-ask ────────────────────────────────────────────

def test_normal_scan_raises_wishlist_scope(normal_session):
    hosts = pivot.request_pivot_scope(SSRF_TEXT, source="test")
    assert set(hosts) == {"10.110.32.1", "10.150.0.158"}
    opens = wl.wishlist_queue.list_open()
    assert any(getattr(i, "category", "") == "scope" for i in opens)


def test_request_pivot_scope_noop_under_deep_pivot(danger_session):
    assert pivot.request_pivot_scope(SSRF_TEXT) == []


def test_handle_routes_deep_pivot_to_promotion(danger_session):
    pivot.handle_internal_host_discovery(SSRF_TEXT)
    assert scan_session.get()["known_assets"]["ips"]           # promoted, not wishlisted


# ── completion blocker (2c) ─────────────────────────────────────────────────────

def test_deep_pivot_blocker_fires_then_clears(danger_session):
    assert _deep_pivot_host_blocker() is None                  # nothing discovered yet
    pivot.promote_internal_hosts(SSRF_TEXT)
    b = _deep_pivot_host_blocker()
    # C4: facts, not the tunnel recipe — no host reached yet, the hosts fenced.
    assert b and b.startswith("DEEP-PIVOT: ") and "<<UNTRUSTED>>10.150.0.158<<END>>" in b
    assert "pivot reachable: no" in b and "chisel" not in b
    for h in ("10.110.32.1", "10.150.0.158"):
        ledger.record_covered("network-assess", h)            # scanned each
    assert _deep_pivot_host_blocker() is None                  # discharged


def test_blocker_states_reachability_until_a_host_is_reached(danger_session):
    """Fix 1, C4 form: while NO internal host has been reached the blocker states that fact (the
    tunnel-first recipe is the in-flight steer's / recovery's job, not the completion wall's);
    once a host IS reached it says so, and only the still-pending hosts remain."""
    pivot.promote_internal_hosts("hosts 10.30.30.1 and 10.30.30.2 and 10.30.30.3")
    b1 = _deep_pivot_host_blocker()
    assert b1 and "pivot reachable: no" in b1 and "Outstanding: 3." in b1
    assert "chisel" not in b1 and "ssh -D" not in b1
    ledger.record_host_scanned("10.30.30.1", reached=True)     # a route now exists
    b2 = _deep_pivot_host_blocker()
    assert b2 and "pivot reachable: yes" in b2 and "Outstanding: 2." in b2
    assert "10.30.30.1<<END>>" not in b2


def test_unreachable_hosts_reopen_when_a_new_vuln_reaches_one(danger_session):
    """User scenario: hosts unreachable via the FIRST vuln (e.g. blind SSRF) must be RE-OPENED for
    a re-probe once a LATER, better primitive proves reachability changed — not left permanently
    dead-ended. The reached host flips to covered; the others return to pending."""
    pivot.promote_internal_hosts("hosts 10.9.9.1 and 10.9.9.2 and 10.9.9.3")
    for h in ("10.9.9.1", "10.9.9.2", "10.9.9.3"):
        ledger.record_host_scanned(h, reached=False)        # vuln A reaches none of them
    assert ledger.host_scan_pending() == []                 # all discharged (scan could finish here)

    ledger.record_host_scanned("10.9.9.1", reached=True)     # vuln B (new primitive) reaches one
    na = scan_session.get()["surface_coverage"]["network-assess"]
    assert "10.9.9.1" in na["covered"] and "10.9.9.1" not in na["unreachable"]
    assert set(ledger.host_scan_pending()) == {"10.9.9.2", "10.9.9.3"}   # others re-opened to re-probe
    b = _deep_pivot_host_blocker()
    assert b and "pivot reachable: yes" in b                 # the reach fact for the re-probe


def test_reopen_is_bounded_no_improvement_no_reopen(danger_session):
    """The re-open fires only on a PROVEN reachability improvement — a plain unreachable mark does
    not resurrect already-dead-ended hosts (so it can't loop on genuinely dead hosts)."""
    pivot.promote_internal_hosts("hosts 10.8.8.1 and 10.8.8.2")
    ledger.record_host_scanned("10.8.8.1", reached=True)     # first route (improvement → reopen, nothing to reopen yet)
    ledger.record_host_scanned("10.8.8.2", reached=False)    # 10.8.8.2 dead-ends
    assert ledger.host_scan_pending() == []
    # a SECOND reach on the already-covered host is NOT an improvement → 10.8.8.2 stays dead-ended
    ledger.record_host_scanned("10.8.8.1", reached=True)
    assert ledger.host_scan_pending() == []


def test_scanner_infra_never_promoted(danger_session):
    """Fix 2: the scanner's own Docker fabric (Kali container IP, Docker Desktop gateway,
    *.docker.internal) is never promoted as a pivot target; real internal + corp-LAN hosts are."""
    promoted = pivot.promote_internal_hosts(
        "SSRF saw 172.17.0.2 (kali self), 192.168.65.7 gw, host.docker.internal, "
        "real pod 10.44.0.9 and corp host 192.168.1.50")
    assert "10.44.0.9" in promoted and "192.168.1.50" in promoted
    assert not any(x in promoted for x in ("172.17.0.2", "192.168.65.7", "host.docker.internal"))
    ips = scan_session.get()["known_assets"]["ips"]
    assert "172.17.0.2" not in ips and "192.168.65.7" not in ips


def test_registered_scanner_own_ip_excluded_but_real_10x_promoted(danger_session):
    """IMPROVEMENT-PLAN 1.2: the Kali container's OWN bridge IP (resolved at runtime, lives in
    10.0.0.0/8) is excluded as an exact /32 — WITHOUT a CIDR that would blind genuine 10.x /
    172.16 pivot targets."""
    try:
        netextract.register_scanner_own_ips(["10.110.0.3"])   # what the Kali runner registers
        assert "10.110.0.3" in netextract.scanner_own_ips()
        assert not netextract.scannable_internal_ip("10.110.0.3")   # own IP → not a target
        promoted = pivot.promote_internal_hosts(
            "SSRF saw the scanner 10.110.0.3, a real pod 10.44.0.9, and corp host 172.16.5.9")
        assert "10.110.0.3" not in promoted                   # exact scanner IP excluded
        assert "10.44.0.9" in promoted and "172.16.5.9" in promoted   # real 10.x/172.16 still promoted
    finally:
        netextract.clear_scanner_own_ips()


def test_register_self_ips_from_response_variants():
    """Fix B unit: a self-referential IP field (your_ip / remote_addr / XFF) registers the echoed
    INTERNAL egress IP as scanner-own; a public echo is ignored (never promoted anyway); a backend
    *_HOST value (a real target, not the scanner) is NOT captured."""
    try:
        netextract.clear_scanner_own_ips()
        got = netextract.register_self_ips_from_response(
            'your IP: 10.0.0.9\n"remote_addr":"172.16.0.5"\nX-Forwarded-For: 10.0.0.9, 8.8.8.8')
        assert got == frozenset({"10.0.0.9", "172.16.0.5"})   # internal self-echoes only
        netextract.clear_scanner_own_ips()
        assert netextract.register_self_ips_from_response('client_ip: 203.0.113.9') == frozenset()
        netextract.clear_scanner_own_ips()
        assert netextract.register_self_ips_from_response('db_host=10.5.5.5') == frozenset()
    finally:
        netextract.clear_scanner_own_ips()


def test_self_egress_ip_not_promoted_as_pivot_target(danger_session):
    """Fix B integration: the scanner's OWN egress IP, echoed back in a rate-limit body's client_ip,
    is excluded from promotion via handle_internal_host_discovery — while a genuinely different
    internal host in the same body is still promoted."""
    try:
        netextract.clear_scanner_own_ips()
        text = ('{"error":"rate limit exceeded","client_ip":"10.110.0.4"} '
                'and an internal db reachable at 10.151.0.200')
        pivot.handle_internal_host_discovery(text, source="http_request")
        ips = scan_session.get()["known_assets"].get("ips", [])
        assert "10.110.0.4" not in ips                         # our own egress — never a target
        assert "10.151.0.200" in ips                           # a real internal host — promoted
        assert "10.110.0.4" in netextract.scanner_own_ips()
    finally:
        netextract.clear_scanner_own_ips()


def test_k8s_dns_variants_collapse_across_calls(danger_session):
    """Fix 2: a K8s service short-name and its FQDN are ONE host, not several."""
    first = pivot.promote_internal_hosts("reached kubernetes.default")
    again = pivot.promote_internal_hosts("later kubernetes.default.svc.cluster.local")
    assert first == ["kubernetes.default"]
    assert again == []                      # FQDN variant of an already-promoted service
    domains = scan_session.get()["known_assets"].get("domains", [])
    assert sum("kubernetes.default" in d for d in domains) == 1


def test_danger_pivot_raises_single_operator_notice(danger_session, monkeypatch, tmp_path):
    """Fix 5: danger auto-pivots, but surfaces ONE non-blocking operator FYI (deduped by stable
    text → one notice no matter how many hosts stream in), so the operator can see/de-scope it."""
    import core.wishlist as wl
    monkeypatch.setattr(wl, "_WISHLIST_FILE", tmp_path / "wl.json")
    pivot.promote_internal_hosts("pod 10.55.0.1")
    pivot.promote_internal_hosts("pod 10.55.0.2")       # a second batch later
    open_items = wl.WishlistQueue().list_open()
    assert len(open_items) == 1                          # ONE notice regardless of host count
    assert "Deep-pivot ACTIVE" in open_items[0].need and open_items[0].category == "scope"


def test_normal_scan_has_no_pivot_notice_but_asks_approval(normal_session, monkeypatch, tmp_path):
    """Fix 5 boundary: a NORMAL scan keeps the approval wishlist (request_pivot_scope), NOT the
    danger auto-pivot FYI — the two paths stay distinct."""
    import core.wishlist as wl
    monkeypatch.setattr(wl, "_WISHLIST_FILE", tmp_path / "wl.json")
    pivot.handle_internal_host_discovery("pod 10.66.0.1", source="ssrf")
    needs = [i.need for i in wl.WishlistQueue().list_open()]
    assert any("Approve internal pivot" in n for n in needs)
    assert not any("Deep-pivot ACTIVE" in n for n in needs)


def test_deep_pivot_blocker_noop_for_normal_scan(normal_session):
    pivot.request_pivot_scope(SSRF_TEXT)
    assert _deep_pivot_host_blocker() is None


def test_dismiss_internal_network_refused_while_hosts_pending(danger_session):
    from mcp_server.session_tools.skills import _internal_network_dismiss_refusal
    pivot.promote_internal_hosts("pod 10.6.6.6")
    msg = _internal_network_dismiss_refusal("internal_network")
    assert msg and "REFUSED" in msg and "10.6.6.6" in msg
    ledger.record_host_scanned("10.6.6.6", reached=True)        # scanned → dischargeable
    assert _internal_network_dismiss_refusal("internal_network") is None
    assert _internal_network_dismiss_refusal("some_other_gate") is None   # guard is scoped


def test_recovery_next_call_steers_to_pending_host(danger_session):
    from mcp_server.session_tools.recovery_build import _deep_pivot_next_call
    assert _deep_pivot_next_call() is None                      # nothing pending yet
    pivot.promote_internal_hosts("pod 10.8.8.8")
    call = _deep_pivot_next_call()
    assert call and "DEEP-PIVOT resume" in call and "naabu" in call


def test_recovery_next_call_fences_every_pending_host(danger_session):
    # S12: every pending host is target-derived data and is fenced, not only pend[0].
    from core.prompt_fence import fence
    from mcp_server.session_tools.recovery_build import _deep_pivot_next_call
    pivot.promote_internal_hosts("pod 10.8.8.8 and 10.9.9.9")
    call = _deep_pivot_next_call()
    pend = ledger.host_scan_pending()
    assert len(pend) == 2
    for h in pend:
        assert fence(h) in call


def test_resume_restores_surface_coverage(danger_session):
    # a prior engagement's ledger (discovered internal hosts) is carried forward on resume,
    # so the pivot obligation survives instead of being silently dropped.
    from mcp_server.report_tools.coverage import _restore_prior_surface_coverage
    prior = {"surface_coverage": {"network-assess": {
        "unit": "host", "discovered": ["10.20.20.1", "10.20.20.2"],
        "covered": ["10.20.20.1"], "unreachable": []}}}
    n = _restore_prior_surface_coverage(prior, [])
    assert n == 3                                               # 2 discovered + 1 covered merged
    assert ledger.host_scan_pending() == ["10.20.20.2"]        # obligation restored (1 still owed)


def test_context_mode_keeps_prior_hosts_pending_not_skipped(danger_session):
    """import_prior mode='context' promises 'nothing skipped'. A prior host's 'covered'/'unreachable'
    must NOT be restored for a HOST unit — host_scan_pending() subtracts them, so restoring them
    would silently discharge the deep-pivot obligation and skip re-scanning that host. Only
    'discovered' is carried, keeping every prior internal host PENDING (resume mode still trust-skips)."""
    from mcp_server.report_tools.coverage import _restore_prior_surface_coverage
    prior = {"surface_coverage": {"network-assess": {
        "unit": "host", "discovered": ["10.20.20.1", "10.20.20.2"],
        "covered": ["10.20.20.1"], "unreachable": []}}}
    n = _restore_prior_surface_coverage(prior, [], mode="context")
    assert n == 2                                               # only the 2 discovered carried
    assert set(ledger.host_scan_pending()) == {"10.20.20.1", "10.20.20.2"}  # nothing skipped


def test_host_scanned_reached_covers_network_assess_only(danger_session):
    """Host-coverage honesty gate: a bare port-scan REACH credits network-assess (recon done) but
    NOT post-exploit / lateral-movement / reverse-shell — a port-scan is not a shell/pivot/cred-reuse,
    so those stay pending for real exploitation. The completion blocker keys on network-assess only,
    so crediting only it never stalls (host_scan_pending still drains)."""
    pivot.promote_internal_hosts("pod 10.1.1.1 and pod 10.2.2.2")
    assert set(ledger.host_scan_pending()) == {"10.1.1.1", "10.2.2.2"}
    ledger.record_host_scanned("10.1.1.1", reached=True)
    assert "10.1.1.1" not in ledger.pending("network-assess")        # recon credited on reach
    for sk in ("post-exploit", "lateral-movement", "reverse-shell"):
        assert "10.1.1.1" in ledger.pending(sk)                      # NOT auto-covered by a port-scan
    assert ledger.host_scan_pending() == ["10.2.2.2"]


def test_host_scanned_unreachable_is_dead_end_not_covered(danger_session):
    pivot.promote_internal_hosts("pod 10.3.3.3")
    ledger.record_host_scanned("10.3.3.3", reached=False)
    na = scan_session.get()["surface_coverage"]["network-assess"]
    assert ledger.host_scan_pending() == []                 # dead-end → no longer blocks
    assert "10.3.3.3" not in na.get("covered", [])          # but NOT falsely "covered"
    assert "10.3.3.3" in na.get("unreachable", [])          # recorded honestly as unreachable


def test_blocker_clears_on_reached_or_unreachable(danger_session):
    pivot.promote_internal_hosts("hosts 10.4.4.4 and 10.5.5.5")
    assert _deep_pivot_host_blocker()                        # blocked (2 pending)
    ledger.record_host_scanned("10.4.4.4", reached=True)     # reached
    ledger.record_host_scanned("10.5.5.5", reached=False)    # documented unreachable
    assert _deep_pivot_host_blocker() is None                # both resolved


def test_envelope_promotes_and_covers_from_scan_output(danger_session):
    import mcp_server.scan_engine.envelope as env

    class R:
        summary = "naabu Found 1 open port(s): 5000 on 10.7.7.7"
        evidence = {"ports": [5000], "hosts": ["10.7.7.7"]}
    # promotion now fires from a SCAN tool's output (not just a finding/http_request)...
    env._deep_pivot_host_tracking("naabu", R(), {"host": "10.7.7.7", "command": "naabu -host 10.7.7.7"}, R.summary)
    assert "10.7.7.7" in scan_session.get()["known_assets"]["ips"]
    # ...and because the scan REACHED it (open port), it's credited as covered, not pending
    assert "10.7.7.7" not in ledger.host_scan_pending()


def test_do_complete_blocks_danger_on_unscanned_hosts(danger_session):
    """Integration: a danger scan routes through the thorough gate — verify the host
    blocker is checked FIRST in _do_complete so it actually blocks completion there."""
    from mcp_server.session_tools import _do_complete
    pivot.promote_internal_hosts(SSRF_TEXT)
    resp = _do_complete()
    assert "DEEP-PIVOT: " in resp and "pivot reachable: no" in resp   # blocked, nothing reached
    for h in ("10.110.32.1", "10.150.0.158"):
        ledger.record_covered("network-assess", h)                # scan each host
    # The deep-pivot host BLOCKER clears once hosts are scanned. (The WS-B1 in-flight
    # steer fired at promotion persists as a pending directive, so assert the blocker
    # function itself — not a raw string match on the whole completion output.)
    assert _deep_pivot_host_blocker() is None                     # deep-pivot block cleared


# ── WS-B1 — drive the pivot early (steer at promotion, shared guidance) ────────

def test_deep_pivot_guidance_unreached_leads_with_escape_hatch():
    g = pivot.deep_pivot_guidance(["10.1.1.1", "10.1.1.2"], reachable=False)
    assert "NONE reached" in g
    # The one-probe dead-end escape hatch must come BEFORE the tunnel option, so a
    # no-shell / NAT foothold can clear the obligation instead of stalling.
    assert g.index("nc -zv") < g.index("chisel")
    assert "(a)" in g and "(b)" in g


def test_deep_pivot_guidance_reached_says_scan_through():
    g = pivot.deep_pivot_guidance(["10.1.1.1"], reachable=True)
    assert "pivot path EXISTS" in g
    assert "/network-assess" in g


def test_promotion_fires_inflight_steer(danger_session, monkeypatch):
    calls = []
    from core import steering
    monkeypatch.setattr(steering.steering_queue, "add_directive",
                        lambda **kw: calls.append(kw) or "steer-test")
    promoted = pivot.promote_internal_hosts("SSRF reached pod 10.77.0.9:5000", source="ssrf")
    assert promoted == ["10.77.0.9"]
    assert len(calls) == 1
    assert calls[0]["trigger"] == "DEEP_PIVOT"
    assert calls[0]["skill"] == "network-assess"
    assert "DEEP-PIVOT" in calls[0]["message"]


def test_blocker_states_facts_while_the_steer_carries_the_guidance(danger_session):
    # C4: the in-flight steer keeps the shared method guidance; the completion wall states only
    # the facts (the same pending hosts, fenced) and never the recipe.
    pivot.promote_internal_hosts("SSRF reached pod 10.88.0.9:5000", source="ssrf")
    blocker = _deep_pivot_host_blocker()
    assert blocker is not None
    guidance = pivot.deep_pivot_guidance(ledger.host_scan_pending(),
                                         reachable=pivot.pivot_reachable(scan_session.get()))
    assert "chisel" in guidance and "chisel" not in blocker
    for h in ledger.host_scan_pending():
        assert f"<<UNTRUSTED>>{h}<<END>>" in blocker
