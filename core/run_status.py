"""The status vocabulary of a scan: the one place that says what a stored status means.

"idle" is not here: it is derived on read (an active run whose agent is gone), never stored.
"""
from __future__ import annotations

# The scan is open: its agent works, starts, or waits for the operator.
ACTIVE = frozenset({"starting", "running", "intervention_required"})
# The scan ended by itself or was completed. Sticky: no process may turn it back to running.
FINISHED = frozenset({"complete", "incomplete_with_unresolved_blockers", "limit_reached"})
# The operator ended it early; it can be picked back up.
RESUMABLE = frozenset({"stopped"})
ENDED = FINISHED | RESUMABLE | {"failed"}

# Other spellings that old rows and sessions carry.
_SPELLINGS = {"completed": "complete", "ended": "complete", "done": "complete",
              "error": "failed", "errored": "failed", "canceled": "failed", "cancelled": "failed"}


def normalize(status: object) -> str:
    """A stored status in this module's vocabulary."""
    value = str(status or "").strip().lower()
    return _SPELLINGS.get(value, value)
