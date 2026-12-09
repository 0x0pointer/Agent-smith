"""Scan scheduling: recurrence maths + a JSON store fallback for single-run mode.

The control-plane DB (``core.db``) is the source of truth when it is enabled;
this package holds the parts that do not need it:

- ``recurrence`` — pure functions that turn a schedule's rule into concrete
  UTC occurrence datetimes (presets in v1; cron best-effort when ``croniter`` is
  installed). No I/O, no DB — unit-testable in isolation.

See ``control_plane/scheduler.py`` for the tick that uses these, and
``core/db/repository.py`` for persistence.
"""
