"""core.netextract decides which hosts a text names and when two names mean one host."""
import pytest

from core import netextract, pivot
from core.graph import build, model as m


@pytest.mark.parametrize("a, b", [
    ("redis.default.svc", "redis.default.svc.cluster.local"),
    ("redis.default.cluster.local", "REDIS.default.svc.cluster.local."),
    ("10.0.0.5", "10.0.0.5:8080"),
    ("kubernetes.default", "kubernetes.default.svc.cluster.local:443"),
])
def test_names_for_one_host_share_an_identity(a, b):
    assert netextract.host_identity(a) == netextract.host_identity(b)


@pytest.mark.parametrize("a, b", [
    ("10.0.0.1", "10.0.0.12"),
    ("redis.prod.svc", "redis.staging.svc"),
    ("vault.prod.internal", "vault.prod"),
])
def test_different_hosts_keep_different_identities(a, b):
    assert netextract.host_identity(a) != netextract.host_identity(b)


def test_graph_draws_loopback_that_pivot_never_promotes():
    text = "SSRF reached http://127.0.0.1:8080 and 10.0.0.9"
    assert netextract.mentioned_hosts(text) == {"127.0.0.1:8080", "10.0.0.9"}
    assert netextract.extract_internal_hosts(text) == {"10.0.0.9"}


def test_host_named_only_with_a_port_is_kept():
    assert netextract.mentioned_hosts("db on 10.0.0.5:5432") == {"10.0.0.5:5432"}
    assert netextract.mentioned_hosts("10.0.0.5:5432 on 10.0.0.5") == {"10.0.0.5"}


def test_neither_variant_names_the_scanners_own_fabric():
    text = "172.17.0.2 192.168.65.7 host.docker.internal svc.cluster.local"
    assert netextract.mentioned_hosts(text) == set()
    assert netextract.extract_internal_hosts(text) == set()


def test_recorded_assets_qualify_on_a_word_boundary_only():
    recorded = {"shop", "api", "93.184.216.34", "172.17.0.9"}
    assert netextract.mentioned_hosts("workshop rapid api", recorded) == set()
    assert netextract.mentioned_hosts("shop at 93.184.216.34", recorded) == {"shop", "93.184.216.34"}
    # A host in Docker's range the scan recorded on purpose is a target, not the scanner.
    assert netextract.mentioned_hosts("rce on 172.17.0.9", recorded) == {"172.17.0.9"}


def test_collision_ranges_are_flagged_but_still_promotable():
    assert netextract.in_smith_network("172.19.0.5:80")
    assert netextract.extract_internal_hosts("172.19.0.5") == {"172.19.0.5"}


@pytest.mark.parametrize("host, ok", [
    ("10.0.0.5", True), ("redis_1.internal", True), (" 10.0.0.5 ", True),
    ("10.0.0.5; id", False), ("$(id)", False), ("-oG", False), ("", False), (None, False),
])
def test_valid_host_rejects_shell_metacharacters(host, ok):
    assert netextract.valid_host(host) is ok


def _hosts(findings, target="https://shop.example.com"):
    g = build._assemble(session={"target": target, "known_assets": {}}, matrix={}, findings=findings)
    return g, sorted(n.label for n in g.of_kind(m.HOST) if n.attrs.get("discovered"))


def test_graph_draws_one_node_for_a_service_named_two_ways():
    g, hosts = _hosts([
        {"id": "1", "title": "SSRF", "description": "redis.default.svc.cluster.local"},
        {"id": "2", "title": "SSRF", "description": "redis.default.svc.cluster.local aka "
                                                    "kubernetes.default and redis.default.cluster.local"},
    ])
    assert hosts == ["kubernetes.default", "redis.default.svc.cluster.local"]
    reaches = [e for e in g.edges if e.kind == m.REACHES and "redis" in e.dst]
    assert {e.src for e in reaches} == {"finding:1", "finding:2"}


def test_graph_does_not_redraw_the_target_under_another_name():
    _, hosts = _hosts([{"id": "1", "title": "x", "description": "shop.prod.svc.cluster.local"}],
                      target="http://shop.prod.svc:8080")
    assert hosts == []


def test_pivot_promotes_the_fqdn_once_and_skips_known_variants():
    text = "redis.default.cluster.local redis.default.svc.cluster.local 10.0.0.7:6379"
    assert pivot._new_internal_hosts(text, {}) == ["redis.default.svc.cluster.local", "10.0.0.7"]
    known = {"known_assets": {"domains": ["redis.default.svc"], "ips": ["10.0.0.7"]}}
    assert pivot._new_internal_hosts(text, known) == []
