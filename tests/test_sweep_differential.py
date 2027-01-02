"""#2 — differential phantom-check for the SSTI sweep oracle.

The single-probe oracle fired "SSTI candidate" on `"49" in body`, so any page
containing 49 (a price, an id, the year 1949) produced a phantom. The
differential requires the output to TRACK two randomized operands, which a bare
constant cannot do. These tests prove the phantom is defused while a real
template injection still surfaces.
"""
import random

import pytest

from core.coverage import sweep as S
from core.coverage import payloads


# ── pure differential evaluator ──────────────────────────────────────────────

def _p(expected, body, status=200, payload="{{x}}"):
    return {"expected": str(expected), "body": body, "status": status, "payload": payload}


def test_both_products_tracked_is_candidate():
    v = S.evaluate_ssti_differential([_p(49, "result=49"), _p(143, "result=143")])
    assert v["verdict"] == "candidate"


def test_phantom_single_constant_is_not_candidate():
    """A page that always contains '49' but never the second random product
    must NOT be a candidate — this is the exact phantom the old oracle fired on."""
    v = S.evaluate_ssti_differential([_p(49, "price: 49 USD"), _p(143, "price: 49 USD")])
    assert v["verdict"] == "inconclusive"


def test_no_product_tracked_is_clean():
    v = S.evaluate_ssti_differential([_p(49, "hello world"), _p(143, "hello world")])
    assert v["verdict"] == "clean"


def test_auth_block_is_blocked():
    v = S.evaluate_ssti_differential([_p(49, "", status=401), _p(143, "x")])
    assert v["verdict"] == "blocked"


def test_single_usable_response_is_inconclusive():
    v = S.evaluate_ssti_differential([_p(49, "49"), _p(143, "", status=500)])
    assert v["verdict"] == "inconclusive"


def test_both_5xx_is_inconclusive():
    v = S.evaluate_ssti_differential([_p(49, "", status=500), _p(143, "", status=500)])
    assert v["verdict"] == "inconclusive"


# ── build_probe operand parameterization ─────────────────────────────────────

def test_build_probe_default_ssti():
    p = payloads.build_probe("ssti", "http://t", "/x", "GET", "q", "query")
    assert p["payload"] == "{{7*7}}" and p["expected"] == "49"


def test_build_probe_ssti_operands():
    p = payloads.build_probe("ssti", "http://t", "/x", "GET", "q", "query", operands=(11, 13))
    assert "11*13" in p["payload"] and p["expected"] == "143"
    assert "11*13" in p["url"]


# ── WS-A6 bonus: cross-cutting oracles (method_tampering, rate_limit) ──────────

def test_method_tampering_405_is_clean():
    """A nonsense verb bounced with 405/501 proves the server rejects verb tampering."""
    assert S.evaluate_method_tampering(405)["verdict"] == "clean"
    assert S.evaluate_method_tampering(501)["verdict"] == "clean"


def test_method_tampering_2xx_is_candidate():
    """The server ACCEPTED an unexpected verb — surface it, never auto-close."""
    assert S.evaluate_method_tampering(200)["verdict"] == "candidate"


def test_method_tampering_auth_blocked():
    assert S.evaluate_method_tampering(403)["verdict"] == "blocked"


def test_method_tampering_other_is_inconclusive():
    assert S.evaluate_method_tampering(500)["verdict"] == "inconclusive"


def test_rate_limit_429_is_clean():
    assert S.evaluate_rate_limit([200, 200, 429], [{}, {}, {}])["verdict"] == "clean"


def test_rate_limit_header_is_clean():
    v = S.evaluate_rate_limit([200, 200], [{}, {"Retry-After": "5"}])
    assert v["verdict"] == "clean"
    v2 = S.evaluate_rate_limit([200], [{"X-RateLimit-Remaining": "0"}])
    assert v2["verdict"] == "clean"


def test_rate_limit_no_throttle_is_candidate():
    """A full burst of 2xx with no throttle signal = no rate limiting (a finding lead)."""
    assert S.evaluate_rate_limit([200] * 6, [{}] * 6)["verdict"] == "candidate"


def test_rate_limit_auth_blocked_and_inconclusive():
    assert S.evaluate_rate_limit([200, 401], [{}, {}])["verdict"] == "blocked"
    assert S.evaluate_rate_limit([500, 0], [{}, {}])["verdict"] == "inconclusive"
