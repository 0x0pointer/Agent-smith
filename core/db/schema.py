from __future__ import annotations

from sqlalchemy import Column, Integer, MetaData, Table, Text, UniqueConstraint

metadata = MetaData()

runs = Table(
    "runs",
    metadata,
    Column("run_id", Text, primary_key=True),
    Column("target", Text, nullable=False, default=""),
    Column("status", Text, nullable=False, default=""),
    Column("depth", Text, nullable=False, default=""),
    Column("workdir", Text, nullable=False, default=""),
    Column("payload_json", Text, nullable=False, default="{}"),
    Column("created_at", Text, nullable=False, default=""),
    Column("updated_at", Text, nullable=False, default=""),
)

run_snapshots = Table(
    "run_snapshots",
    metadata,
    Column("run_id", Text, primary_key=True),
    Column("kind", Text, primary_key=True),
    Column("payload_json", Text, nullable=False, default="{}"),
    Column("updated_at", Text, nullable=False, default=""),
)

dashboard_tokens = Table(
    "dashboard_tokens",
    metadata,
    Column("token_hash", Text, primary_key=True),
    Column("run_id", Text, nullable=False, default=""),
    Column("role", Text, nullable=False, default="run"),
    Column("created_at", Text, nullable=False, default=""),
)

# Durable per-run work queue (modelled on Construct's `scans` job queue).
# New context that arrives while a run is open — e.g. notes added to its bound
# Source — becomes a queued item instead of being pushed into a busy agent.
# An idle run is handed ONE item at a time, each in a fresh agent turn, so a
# burst of updates can neither overwrite each other in context nor be forgotten.
#   queued -> running -> done | failed          (failed is retried, see repository)
# `dedup_key` makes enqueueing idempotent: the same update observed twice
# (a re-poll, a restart) yields one item.
run_work_items = Table(
    "run_work_items",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("run_id", Text, nullable=False),
    Column("kind", Text, nullable=False, default=""),
    Column("dedup_key", Text, nullable=False, default=""),
    Column("title", Text, nullable=False, default=""),
    Column("payload_json", Text, nullable=False, default="{}"),
    Column("status", Text, nullable=False, default="queued"),
    Column("attempts", Integer, nullable=False, default=0),
    Column("note", Text, nullable=False, default=""),
    Column("created_at", Text, nullable=False, default=""),
    Column("started_at", Text, nullable=False, default=""),
    Column("finished_at", Text, nullable=False, default=""),
    UniqueConstraint("run_id", "dedup_key", name="uq_run_work_dedup"),
)

# ── Scan scheduler ───────────────────────────────────────────────────────────
# A `scheduled_scans` row is the DEFINITION (a saved scan request + a "when");
# `scheduled_occurrences` are the concrete fires the planner and queue render.
# Same durable-queue shape as run_work_items: idempotent inserts via a UNIQUE
# constraint, and an atomic status flip to claim a row (see repository).
#   schedule.status:   active | paused | archived
#   occurrence.status: scheduled -> queued -> running -> completed | failed
#                      | skipped (missed window / capacity) | canceled
# dedupe_key is NULL when absent so operator schedules never collide; a producer
# (Source / CI) sets it to make re-posting idempotent (NULLs are distinct under a
# UNIQUE constraint in both SQLite and Postgres).
scheduled_scans = Table(
    "scheduled_scans",
    metadata,
    Column("id", Text, primary_key=True),                               # "sch_<uuid>"
    Column("producer", Text, nullable=False, default="operator"),       # operator | source | ci | …
    Column("created_by", Text, nullable=False, default=""),             # token subject
    Column("label", Text, nullable=False, default=""),
    Column("status", Text, nullable=False, default="active"),
    Column("payload_json", Text, nullable=False, default="{}"),         # the scan request (create_run payload)
    Column("schedule_kind", Text, nullable=False, default="once"),      # once | recurring
    Column("run_at", Text, nullable=False, default=""),                 # ISO-UTC, one-off
    Column("recurrence_json", Text, nullable=False, default="{}"),      # {kind, time, tz, weekdays|day_of_month|cron, until}
    Column("window_json", Text, nullable=False, default="{}"),          # {not_before, must_finish_by}
    Column("grace_seconds", Integer, nullable=False, default=7200),     # miss window -> skip after this
    Column("dedupe_key", Text, nullable=True),                          # NULL = no dedupe (see note above)
    Column("next_fire_at", Text, nullable=False, default=""),
    Column("last_fired_at", Text, nullable=False, default=""),
    Column("created_at", Text, nullable=False, default=""),
    Column("updated_at", Text, nullable=False, default=""),
    UniqueConstraint("producer", "dedupe_key", name="uq_sched_dedupe"),
)

scheduled_occurrences = Table(
    "scheduled_occurrences",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("schedule_id", Text, nullable=False),
    Column("scheduled_for", Text, nullable=False),                      # ISO-UTC — the planner key
    Column("status", Text, nullable=False, default="scheduled"),
    Column("skip_reason", Text, nullable=False, default=""),
    Column("run_id", Text, nullable=False, default=""),                 # FK -> runs once fired
    Column("created_at", Text, nullable=False, default=""),
    Column("started_at", Text, nullable=False, default=""),
    Column("finished_at", Text, nullable=False, default=""),
    UniqueConstraint("schedule_id", "scheduled_for", name="uq_occ"),    # idempotent materialisation
)
