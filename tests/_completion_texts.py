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
                           effective_tools=frozenset(st._effective_tools()))
