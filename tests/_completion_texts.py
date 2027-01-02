"""Test helpers for the typed completion blockers (C4: the string leaf shims are gone).

The pre-refactor ``mcp_server.session_tools`` leaves (``_gate_blockers``, ``_coverage_blockers``,
``_collect_completion_blockers``, …) returned blocker strings. Their replacements are the typed rows
in ``core.session.completion_gates``, walked by ``completion.collect`` over gathered
``CompletionInputs``, and rendered by ``completion_render.blocker_text``. These helpers give tests
the same views without re-creating the shims in production code.
"""
from __future__ import annotations


def text(b, **kw) -> str:
    """One rendered blocker line."""
    from mcp_server.session_tools.completion_render import blocker_text
    return blocker_text(b, **kw)


def texts(rows, **kw) -> list[str]:
    return [text(b, **kw) for b in rows]


def live_inputs():
    """The production post-settle inputs over the live session / findings / matrix (read only)."""
    from mcp_server.session_tools import completion_run
    return completion_run.gather(completion_run.gather_pre())


def live_blockers(**overrides) -> tuple:
    """``completion.collect`` over the live inputs (``overrides`` replace input fields, e.g. a
    hand-built ``readiness``)."""
    import dataclasses

    from core.session import completion as C
    inp = live_inputs()
    if overrides:
        inp = dataclasses.replace(inp, **overrides)
    return tuple(C.collect(inp))


def of_kind(rows, *kinds) -> list:
    return [b for b in rows if b.kind in kinds]


def coverage_rows_live(cov: dict, data: dict | None = None, ctf_mode: bool = False) -> list:
    """The coverage family as the completion decision collects it for ``cov`` on the live session:
    nothing in Phase A (matrix-free by design), else ``completion_gates.coverage_rows`` with the
    live profile's enforce_coverage and the live effective tools."""
    import core.session as scan_session
    import mcp_server.session_tools as st
    from core.session import completion_gates as G
    from core.session import phases as ph
    from mcp_server.scan_engine.budget import get_profile
    cur = scan_session.get()
    if cur and ph.current_phase(cur) == ph.EXPLOIT:
        return []
    return G.coverage_rows(cov, data, ctf=bool(ctf_mode),
                           enforce_cov=bool(get_profile().get("enforce_coverage", True)),
                           effective_tools=frozenset(scan_session.tools_called()))


def tag_priority(line: str):
    """The condensed-view priority of a rendered blocker LINE, by its LEADING tag (longest
    matching ``BLOCKER_SPEC`` tag or variant tag), or None for a tag no kind produces.

    Production ranks typed ``Blocker``s by ``Blocker.priority`` (the kind decides, so a hostile
    title can never reorder anything); the pre-refactor string classifier
    (``blocker_response._blocker_priority``) was removed in S12. This is the test-side view the
    priority tests use to pin that every rendered tag still ranks as its kind does."""
    from core.session import completion as C
    head = str(line).lstrip().lstrip("⛔").lstrip()
    best = None
    for spec in C.BLOCKER_SPEC.values():
        for tag, pri in ((spec.tag, spec.priority), *spec.variants.values()):
            if head.startswith(tag) and (best is None or len(tag) > len(best[0])):
                best = (tag, pri)
    return None if best is None else best[1]


def keep_working_live(r=None) -> str:
    """The keep-working directive for the live phase (render only — never advances or finalizes),
    over ``r`` or the live readiness. Replaces the removed
    ``complete._thorough_keep_working_response`` wrapper (S12) for the wording tests."""
    from core import session as _sess
    from core.coverage import get_matrix
    from core.session import phases as _phases
    from mcp_server.session_tools.completion_render import keep_working_text
    from mcp_server.session_tools.recovery_build import _live_readiness
    pending = sum(1 for c in get_matrix().get("matrix", []) if c.get("status") == "pending")
    return keep_working_text(_live_readiness(r), _phases.current_phase(_sess.get() or {}), pending)
