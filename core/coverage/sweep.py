"""Server-side sweep oracle — pure probe evaluation (SM-5 / SM-10).

No I/O. Given an executed probe (injection type, payload, response), return a
verdict so the sweep orchestrator can either auto-close a cell ``tested_clean``
(artifact-backed) or flag it as a CANDIDATE for the model to confirm + file.

Verdicts
  clean         payload provably had NO effect and the response is normal
                → safe to auto-close tested_clean (a real artifact backs it)
  candidate     an oracle fired (the payload was evaluated/reflected/executed)
                → cell stays pending; the model confirms, files a finding, closes
  blocked       401/403 — auth blocked the payload, the server never evaluated it
                → cell stays pending (matches the injection-cell closure gate)
  unevaluated   405/429 — the probe was bounced (wrong method / throttled) before
                the app's handler ran it; for sqli, sqlmap's own output reports
                405/429 HTTP errors → cell stays pending (a bounce is not clean)
  inconclusive  couldn't judge honestly (5xx, empty body, unhandled type)
                → cell stays pending; no false-clean is emitted

DESIGN: only the NEGATIVE (clean) verdict auto-mutates the matrix, and only when
the oracle is confidently negative. Positive claims are never auto-filed — that
respects the finding_id integrity gate and the "don't trust a brittle string
oracle for a positive claim" caution. Everything uncertain stays pending.
"""
from __future__ import annotations

import re

# Injection types this oracle can adjudicate. Others (ssrf/xxe/nosqli/idor/…)
# need OOB, multi-request diffing, or human judgment — the sweep leaves them for
# the model rather than guess.
SWEEPABLE = frozenset({"ssti", "xss", "cmdi", "traversal", "sqli"})

_UNIX_FILE_RE = re.compile(r"root:.*?:0:0:")            # /etc/passwd
_WIN_INI_RE = re.compile(r"\bfor 16-bit app support\b|\[extensions\]", re.IGNORECASE)
_CMDI_UNIX_RE = re.compile(r"uid=\d+\(")               # id output
_CMDI_WIN_RE = re.compile(r"(?:\bnt authority\\)|(?:\\\w+\$?\s*$)", re.IGNORECASE)
_SQLMAP_VULN_RE = re.compile(r"is vulnerable|sqlmap identified the following injection|"
                             r"appears to be .* injectable", re.IGNORECASE)
_SQLMAP_CLEAN_RE = re.compile(r"all tested parameters do not appear to be injectable",
                              re.IGNORECASE)


# A 405 (Method Not Allowed) / 429 (Too Many Requests) means the transport bounced
# the probe before the app's handler ran it — the payload was never evaluated, so the
# response is not evidence of anything. Mirrors validation._validate_method_response,
# which only screens http_request_* artifacts (sweep_* artifacts bypass it). These are
# NOT used by the cross-cutting oracles: 405 is method_tampering's clean signal and 429
# is rate_limit's.
_NON_EVALUATING_STATUSES = (405, 429)

# sqlmap reports bounced requests in its end-of-run summary ("HTTP error codes detected
# during run:\n405 (Method Not Allowed) - N times") and in per-request errors
# ("... error code (429) ..."). sqlmap runs with status=0, so this is the sqli analogue
# of the status gate above.
_SQLMAP_BOUNCE_RE = re.compile(
    r"\b(405) \(Method Not Allowed\)|\b(429) \(Too Many Requests\)|"
    r"error code \((405|429)\)", re.IGNORECASE)


def _verdict(v: str, basis: str) -> dict:
    return {"verdict": v, "basis": basis}


def _eval_sqli(body: str) -> dict:
    """sqlmap carries its own verdict in stdout — trust it over a hand oracle."""
    if _SQLMAP_VULN_RE.search(body):
        return _verdict("candidate", "sqlmap reported the parameter injectable")
    bounced = sorted({next(g for g in m.groups() if g)
                      for m in _SQLMAP_BOUNCE_RE.finditer(body)})
    if bounced:
        return _verdict("unevaluated",
                        f"sqlmap requests bounced (HTTP {'/'.join(bounced)}) before the "
                        f"app evaluated them — a 'not injectable' verdict is not evidence")
    if _SQLMAP_CLEAN_RE.search(body):
        return _verdict("clean", "sqlmap: no parameter appears injectable")
    return _verdict("inconclusive", "sqlmap output inconclusive")


def _eval_ssti(payload: str, body: str) -> dict:
    # 7*7=49 for every engine. Evaluated (49 present, literal payload absent) →
    # candidate; a reflected-but-unevaluated payload is an XSS concern, not SSTI.
    # NOTE: single-probe "49 in body" false-fires on any page that merely CONTAINS
    # "49" (a price, an id, the year 1949). Prefer evaluate_ssti_differential()
    # (two randomized operands that must BOTH track) wherever two probes are run.
    if "49" in body and payload not in body:
        return _verdict("candidate", "arithmetic evaluated (49) — template injection")
    return _verdict("clean", "payload not evaluated by a template engine")


def evaluate_ssti_differential(probes: list[dict]) -> dict:
    """Phantom-resistant SSTI verdict from TWO+ probes with distinct expected
    arithmetic results. A page that merely contains one product (e.g. "49")
    cannot also contain a second randomized product (e.g. "143") unless the
    template actually evaluated both — so a positive requires the output to TRACK
    the operands, not match a single constant.

    probes: [{"expected": "49", "payload": "{{7*7}}", "status": int, "body": str}, …]

    Verdicts (same contract as evaluate_probe):
      candidate     >=2 distinct expected products each appear in their own
                    response → the engine evaluated them. Surfaced, never auto-filed.
      clean         NO probe's product appears → safe to auto-close tested_clean.
      inconclusive  exactly one product appears (coincidence or filtered), or no
                    usable pair (5xx / empty) → stays pending, the model decides.
      blocked       any probe auth-blocked (401/403).
      unevaluated   any probe bounced with 405/429 — the payload never ran.
    """
    if any(p.get("status") in (401, 403) for p in probes):
        return _verdict("blocked", "auth blocked a differential probe")
    bounced = sorted({p.get("status") for p in probes
                      if p.get("status") in _NON_EVALUATING_STATUSES})
    if bounced:
        return _verdict("unevaluated",
                        f"differential probe bounced (HTTP {'/'.join(map(str, bounced))}) "
                        f"before the app evaluated it")
    usable = [p for p in probes
              if 0 < p.get("status", 0) < 500 and p.get("body")]
    if len(usable) < 2:
        return _verdict("inconclusive", "need two usable differential responses")
    tracked = {str(p["expected"]) for p in usable if str(p["expected"]) in p["body"]}
    if len(tracked) >= 2:
        return _verdict("candidate",
                        f"arithmetic tracked across differential probes "
                        f"({', '.join(sorted(tracked))}) — template injection")
    if not tracked:
        return _verdict("clean", "no probe's arithmetic was evaluated")
    return _verdict("inconclusive",
                    "only one operand result appeared — coincidental reflection, "
                    "not a tracked evaluation; stays pending")


def _eval_xss(payload: str, body: str) -> dict:
    if payload and payload in body:  # exact, unencoded reflection
        return _verdict("candidate", "payload reflected unencoded in the response")
    return _verdict("clean", "payload absent or encoded in the response")


def _eval_cmdi(body: str) -> dict:
    if _CMDI_UNIX_RE.search(body) or _CMDI_WIN_RE.search(body):
        return _verdict("candidate", "command output present — command injection")
    return _verdict("clean", "no command output in the response")


def _eval_traversal(body: str) -> dict:
    if _UNIX_FILE_RE.search(body) or _WIN_INI_RE.search(body):
        return _verdict("candidate", "file contents leaked — path traversal")
    return _verdict("clean", "no file contents in the response")


def evaluate_probe(inj_type: str, payload: str, status: int, body: str) -> dict:
    """Adjudicate one executed probe. ``body`` is the response body (http) or the
    tool's stdout (sqlmap). Returns ``{"verdict", "basis"}``."""
    if inj_type not in SWEEPABLE:
        return _verdict("inconclusive", f"{inj_type} not server-side sweepable")
    if inj_type == "sqli":
        return _eval_sqli(body)

    # HTTP-payload oracles below need a response to judge.
    if status in (401, 403):
        return _verdict("blocked", f"auth blocked the payload (HTTP {status})")
    if status in _NON_EVALUATING_STATUSES:
        return _verdict("unevaluated",
                        f"probe bounced (HTTP {status}) before the app evaluated it")
    if status >= 500 or not body:
        return _verdict("inconclusive", f"no usable response (HTTP {status})")

    if inj_type == "ssti":
        return _eval_ssti(payload, body)
    if inj_type == "xss":
        return _eval_xss(payload, body)
    if inj_type == "cmdi":
        return _eval_cmdi(body)
    if inj_type == "traversal":
        return _eval_traversal(body)
    return _verdict("inconclusive", "unhandled")


# ---------------------------------------------------------------------------
# WS-A6 bonus — deterministic cross-cutting probes the SERVER can adjudicate, so
# these no-autocloser types get closed from a real response instead of agent prose.
# Only two have a single/bounded deterministic probe: method_tampering (one request
# with an unexpected verb) and rate_limit (a small bounded burst). jwt/race/bfla have
# no single-response oracle → they stay no-autocloser and just linger pending.
# ---------------------------------------------------------------------------

CROSSCUTTING_SWEEPABLE = frozenset({"method_tampering", "rate_limit"})

# Response headers that prove rate limiting is in force even without a 429.
_RATE_LIMIT_HEADERS = (
    "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit-limit",
    "ratelimit-limit", "ratelimit-remaining",
)


def evaluate_method_tampering(status: int) -> dict:
    """Verdict for a method-tampering probe: one request sending an UNEXPECTED verb.

    clean         405/501/400/501 — the server rejects the verb, so verb tampering
                  has no effect here → safe to auto-close tested_clean.
    candidate     2xx — the server ACCEPTED an unexpected verb (possible method-based
                  authz bypass / override). Surfaced, never auto-filed.
    blocked       401/403 — auth gated the request.
    inconclusive  3xx / 5xx / 0 — no clean signal, stays pending.
    """
    if status in (401, 403):
        return _verdict("blocked", f"auth blocked the method probe (HTTP {status})")
    if status in (400, 405, 501):
        return _verdict("clean", f"server rejects the unexpected method (HTTP {status})")
    if 200 <= status < 300:
        return _verdict("candidate", f"server accepted an unexpected method (HTTP {status})")
    return _verdict("inconclusive", f"no clean method-tampering signal (HTTP {status})")


def evaluate_rate_limit(statuses: list[int], headers_list: list[dict]) -> dict:
    """Verdict for a rate-limit probe: a small bounded burst of identical requests.

    clean         any 429, or any rate-limit header (Retry-After / X-RateLimit-*) →
                  throttling IS enforced → auto-close tested_clean.
    candidate     every request succeeded (2xx/3xx) with NO throttle signal → no rate
                  limiting observed in the burst (possible finding). Surfaced, not filed.
    blocked       any 401/403 — auth gated the burst.
    inconclusive  no usable responses (all 5xx / 0) → stays pending.
    """
    if any(s in (401, 403) for s in statuses):
        return _verdict("blocked", "auth blocked the rate-limit burst")
    if any(s == 429 for s in statuses):
        return _verdict("clean", "429 returned — rate limiting enforced")
    for h in headers_list:
        low = {str(k).lower() for k in (h or {})}
        if low & set(_RATE_LIMIT_HEADERS):
            return _verdict("clean", "rate-limit headers present — throttling enforced")
    ok = [s for s in statuses if 200 <= s < 400]
    if len(ok) == len(statuses) and statuses:
        return _verdict("candidate",
                        f"no throttling across {len(statuses)} rapid requests — no rate limit")
    return _verdict("inconclusive", "no usable responses to judge rate limiting")
