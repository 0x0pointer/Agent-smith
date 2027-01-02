"""Payload crafting for injection probes — where a payload goes and which one fits the stack.
Pure: the caller passes the technologies the scan has fingerprinted."""
from __future__ import annotations

import re
import shlex

# CH-1: route the probe payload by the fingerprint already in known_assets, so a
# real probe fires for the detected stack instead of a generic {{7*7}} a non-Jinja
# engine ignores. The single most valuable chaining signal (tech) was inert before.
# Default SSTI arithmetic probe for Jinja-family engines (evaluates to 49).
_JINJA_SSTI_PROBE = "{{7*7}}"
_SSTI_BY_TECH: list[tuple[tuple[str, ...], str]] = [
    (("freemarker",), "${7*7}"),
    (("velocity",), "#set($x=7*7)${x}"),
    (("thymeleaf", "spring"), "${7*7}"),
    (("erb", "rails", "ruby", "puma", "passenger"), "<%= 7*7 %>"),
    (("smarty",), "{7*7}"),
    (("jinja", "flask", "werkzeug", "django", "twig", "symfony",
      "nunjucks", "handlebars", "express", "node"), _JINJA_SSTI_PROBE),
]
_WINDOWS_TECH = ("iis", "asp.net", "microsoft-httpapi", "kestrel", "windows")


def resolve_url(target: str, path: str, param: str, param_type: str, payload: str) -> str:
    """Build the test URL, handling path vs query params correctly."""
    if param_type == "path":
        # Replace {id} or {param_name} in path with payload
        # (as a function: a Windows payload's backslashes are no regex template)
        resolved = re.sub(r'\{[^}]+\}', lambda _: payload, path, count=1)
        return f"{target}{resolved}"
    if param == "_endpoint":
        # Endpoint-level test (no specific param) — just use the URL
        return f"{target}{path}"
    # Query param
    return f"{target}{path}?{param}={payload}"


def _ssti_payload(techs: str) -> str:
    return next((payload for needles, payload in _SSTI_BY_TECH if any(n in techs for n in needles)),
                _JINJA_SSTI_PROBE)


def payloads_for(technologies=()) -> dict[str, str]:
    """{injection type: payload} for the types that carry a payload in the URL, fitted to the stack."""
    techs = " ".join(str(t) for t in (technologies or [])).lower()
    windows = any(t in techs for t in _WINDOWS_TECH)
    return {
        "xss": "<script>alert(1)</script>",
        "ssti": _ssti_payload(techs),
        "cmdi": "& whoami" if windows else ";id",
        "traversal": r"..\..\..\windows\win.ini" if windows else "....//....//etc/passwd",
    }


def sqlmap_command(target: str, path: str, param: str, param_type: str) -> str:
    url = resolve_url(target, path, param, param_type, "1*" if param_type == "path" else "test")
    return f"sqlmap -u {shlex.quote(url)} --batch --level=2"


def build_probe(inj: str, target: str, path: str, method: str, param: str,
                param_type: str = "query", operands: tuple[int, int] | None = None,
                technologies=()) -> dict | None:
    """Structured probe for the server-side sweep (SM-5): the params the sweep executes
    directly. ``None`` when the type isn't server-side sweepable.

      {"kind": "http", "url", "method", "payload", "expected"}  # inject, read response
      {"kind": "kali", "cmd", "payload": ""}                     # sqlmap runs its oracle

    ``operands=(a, b)`` crafts an SSTI arithmetic probe for a*b (default 7*7) and
    sets ``expected`` to the product — the sweep runs two with distinct operands
    so the oracle can require the output to TRACK them (phantom-resistant).
    """
    if inj == "sqli":
        return {"kind": "kali", "payload": "", "cmd": sqlmap_command(target, path, param, param_type)}
    payload = payloads_for(technologies).get(inj)
    if payload is None:
        return None  # ssrf/xxe/nosqli/idor/… need OOB / diffing / judgment — not swept
    expected = None
    if inj == "ssti":
        a, b = operands or (7, 7)
        payload = payload.replace("7*7", f"{a}*{b}")
        expected = str(a * b)
    return {"kind": "http", "method": method, "payload": payload, "expected": expected,
            "url": resolve_url(target, path, param, param_type, payload)}
