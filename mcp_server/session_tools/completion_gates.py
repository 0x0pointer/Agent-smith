"""The QA-state read the completion gather (and session status) use.

The completion blocker rows themselves are typed and pure (``core.session.completion_gates``);
C4 removed the pre-refactor string leaves that used to live here (``_gate_blockers``,
``_qa_blockers``, ``_collect_completion_blockers``, …) — ``completion.collect`` over gathered
``CompletionInputs`` is the one collector, and ``completion_render.blocker_text`` the one wording.
"""
import json
import os

from core import paths as _paths

import mcp_server.session_tools as _st
from core.session.completion import QaAlert as _QaAlert

# Runtime QA state (SMITH_WORKDIR-aware via core.paths) — a control-plane worker must read
# ITS run's qa_state.json, not the repo-root one of the local scan. The filename still comes
# from _st._QA_STATE_FILENAME so tests patching that name keep working.
_QA_STATE_FILE = _paths.QA_STATE_FILE


def _qa_state_path() -> str:
    return os.path.join(os.path.dirname(str(_QA_STATE_FILE)), _st._QA_STATE_FILENAME)


def _read_qa_alerts(qa_path: str) -> tuple:
    """The open blocking, high-urgency QA alerts in ``qa_path`` as typed ``QaAlert``s (read-only,
    fail-soft: a missing / unreadable file is no alerts). ``fresh`` reflects the state's
    ``updated_at`` (then ``ts``, then the file mtime) against ``completion.QA_FRESH_S`` (3 × the
    120s QA daemon / qa_companion cadence) — consulted under the C5 ``qa_fresh`` flag."""
    try:
        if not os.path.exists(qa_path):
            return ()
        with open(qa_path) as _fh:
            qa = json.loads(_fh.read())
        fresh = _qa_fresh(qa, qa_path)
        out = []
        for a in qa.get("alerts", []):
            if isinstance(a, dict) and a.get("blocking") and a.get("urgency") == "high":
                refs = a.get("refs") if isinstance(a.get("refs"), (list, tuple)) else ()
                out.append(_QaAlert(code=f"{a.get('code', '?')}", message=f"{a.get('message', '')}",
                                    refs=tuple(str(r) for r in refs), fresh=fresh))
        return tuple(out)
    except Exception:
        return ()


def _qa_fresh(qa: dict, qa_path: str) -> bool:
    import time
    from datetime import datetime
    from core.session.completion import QA_FRESH_S
    ts = None
    for key in ("updated_at", "ts"):    # the daemon writes 'ts' (+ 'updated_at' since C5)
        try:
            ts = datetime.fromisoformat(str(qa.get(key))).timestamp()
            break
        except Exception:
            continue
    if ts is None:
        try:
            ts = os.path.getmtime(qa_path)
        except Exception:
            return False
    return (time.time() - ts) <= QA_FRESH_S
