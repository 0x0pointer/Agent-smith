from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import create_engine, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from .schema import (
    dashboard_tokens,
    metadata,
    run_snapshots,
    run_work_items,
    runs,
    scheduled_occurrences,
    scheduled_scans,
)


# Seconds to wait for a Postgres connection. libpq waits forever by default, and
# on some hosts (Docker Desktop on Windows) a connect to the stopped control-plane
# Postgres times out instead of being refused — so `smith status`, the dashboard
# and every caller of get_repository() would hang instead of reporting the
# database unavailable.
_PG_CONNECT_TIMEOUT_S = 5


def _engine_kwargs(url: str) -> dict:
    if url.startswith(("postgresql", "postgres")):
        return {"connect_args": {"connect_timeout": _PG_CONNECT_TIMEOUT_S}}
    return {}


class DatabaseRepository:
    def __init__(self, url: str):
        self._engine: Engine = create_engine(url, future=True, **_engine_kwargs(url))
        metadata.create_all(self._engine)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _run_row(self, run_id: str, payload: dict, workdir: str) -> dict:
        now = self._now()
        return {
            "run_id": run_id,
            "target": str(payload.get("target") or ""),
            "status": str(payload.get("status") or ""),
            "depth": str(payload.get("depth") or ""),
            "workdir": workdir,
            "payload_json": json.dumps(payload),
            "created_at": str(payload.get("started") or now),
            "updated_at": now,
        }

    def create_run(self, run_id: str, payload: dict, workdir: str) -> bool:
        row = self._run_row(run_id, payload, workdir)
        try:
            with self._engine.begin() as conn:
                conn.execute(runs.insert().values(**row))
            return True
        except IntegrityError:
            return False

    def get_run(self, run_id: str) -> dict | None:
        with self._engine.begin() as conn:
            row = conn.execute(select(runs).where(runs.c.run_id == run_id)).mappings().first()
        return dict(row) if row else None

    def upsert_run(self, run_id: str, payload: dict, workdir: str) -> None:
        row = self._run_row(run_id, payload, workdir)
        with self._engine.begin() as conn:
            existing = conn.execute(
                select(runs.c.run_id).where(runs.c.run_id == run_id)
            ).first()
            if existing:
                conn.execute(
                    runs.update().where(runs.c.run_id == run_id).values(**row)
                )
            else:
                conn.execute(runs.insert().values(**row))

    def save_snapshot(self, run_id: str, kind: str, payload: dict) -> None:
        row = {
            "run_id": run_id,
            "kind": kind,
            "payload_json": json.dumps(payload),
            "updated_at": self._now(),
        }
        with self._engine.begin() as conn:
            existing = conn.execute(
                select(run_snapshots.c.run_id).where(
                    (run_snapshots.c.run_id == run_id)
                    & (run_snapshots.c.kind == kind)
                )
            ).first()
            if existing:
                conn.execute(
                    run_snapshots.update().where(
                        (run_snapshots.c.run_id == run_id)
                        & (run_snapshots.c.kind == kind)
                    ).values(**row)
                )
            else:
                conn.execute(run_snapshots.insert().values(**row))

    def load_snapshot(self, run_id: str, kind: str) -> dict | None:
        with self._engine.begin() as conn:
            row = conn.execute(
                select(run_snapshots.c.payload_json).where(
                    (run_snapshots.c.run_id == run_id)
                    & (run_snapshots.c.kind == kind)
                )
            ).first()
        if not row:
            return None
        return json.loads(row[0])

    def delete_run(self, run_id: str) -> None:
        """Permanently remove a run and every run-scoped row (snapshots, work
        items, dashboard tokens, and the run itself)."""
        with self._engine.begin() as conn:
            conn.execute(run_snapshots.delete().where(run_snapshots.c.run_id == run_id))
            conn.execute(run_work_items.delete().where(run_work_items.c.run_id == run_id))
            conn.execute(dashboard_tokens.delete().where(dashboard_tokens.c.run_id == run_id))
            conn.execute(runs.delete().where(runs.c.run_id == run_id))

    def list_runs(self) -> list[dict]:
        with self._engine.begin() as conn:
            rows = conn.execute(select(runs).order_by(runs.c.updated_at.desc())).mappings().all()
        return [dict(row) for row in rows]

    def save_dashboard_token(self, token_hash: str, run_id: str, role: str) -> None:
        row = {
            "token_hash": token_hash,
            "run_id": run_id,
            "role": role,
            "created_at": self._now(),
        }
        with self._engine.begin() as conn:
            conn.execute(
                dashboard_tokens.delete().where(dashboard_tokens.c.token_hash == token_hash)
            )
            conn.execute(dashboard_tokens.insert().values(**row))

    def lookup_dashboard_token(self, token_hash: str) -> dict | None:
        with self._engine.begin() as conn:
            row = conn.execute(
                select(dashboard_tokens).where(dashboard_tokens.c.token_hash == token_hash)
            ).mappings().first()
        return dict(row) if row else None

    def delete_dashboard_tokens(self, subject: str, role: str) -> int:
        """Revoke every token for a subject+role (e.g. a producer's tokens).
        Returns how many were removed."""
        with self._engine.begin() as conn:
            res = conn.execute(
                dashboard_tokens.delete().where(
                    (dashboard_tokens.c.run_id == subject)
                    & (dashboard_tokens.c.role == role)
                )
            )
        return int(res.rowcount or 0)

    # ── Work queue ──────────────────────────────────────────────────────────

    WORK_MAX_ATTEMPTS = 3

    @staticmethod
    def _work_row(row) -> dict:
        d = dict(row)
        try:
            d["payload"] = json.loads(d.pop("payload_json") or "{}")
        except ValueError:
            d["payload"] = {}
        return d

    def enqueue_work(self, run_id: str, kind: str, dedup_key: str, title: str, payload: dict) -> int | None:
        """Queue one work item. Returns its id, or None if this dedup_key is already known."""
        row = {
            "run_id": run_id, "kind": kind, "dedup_key": dedup_key, "title": title[:300],
            "payload_json": json.dumps(payload), "status": "queued", "attempts": 0, "note": "",
            "created_at": self._now(), "started_at": "", "finished_at": "",
        }
        try:
            with self._engine.begin() as conn:
                result = conn.execute(run_work_items.insert().values(**row))
                return int(result.inserted_primary_key[0])
        except IntegrityError:
            return None

    def list_work(self, run_id: str, statuses: tuple[str, ...] | None = None, limit: int = 200) -> list[dict]:
        query = select(run_work_items).where(run_work_items.c.run_id == run_id)
        if statuses:
            query = query.where(run_work_items.c.status.in_(statuses))
        query = query.order_by(run_work_items.c.id.desc()).limit(limit)
        with self._engine.begin() as conn:
            return [self._work_row(r) for r in conn.execute(query).mappings().all()]

    def lease_next_work(self, run_id: str) -> dict | None:
        """Claim the oldest queued item of a run (queued -> running), or None.

        The claim is a conditional UPDATE on status, so two dispatchers racing for
        the same row cannot both win.
        """
        with self._engine.begin() as conn:
            row = conn.execute(
                select(run_work_items)
                .where(run_work_items.c.run_id == run_id, run_work_items.c.status == "queued")
                .order_by(run_work_items.c.id.asc()).limit(1)
            ).mappings().first()
            if not row:
                return None
            claimed = conn.execute(
                update(run_work_items)
                .where(run_work_items.c.id == row["id"], run_work_items.c.status == "queued")
                .values(status="running", attempts=row["attempts"] + 1, started_at=self._now(), finished_at="")
            )
            if claimed.rowcount != 1:
                return None
            fresh = conn.execute(select(run_work_items).where(run_work_items.c.id == row["id"])).mappings().first()
        return self._work_row(fresh)

    def finish_work(self, item_id: int, ok: bool, note: str = "") -> str:
        """Close a running item. A failed item goes back to the queue until it has
        used WORK_MAX_ATTEMPTS, then stays failed. Returns the resulting status."""
        with self._engine.begin() as conn:
            row = conn.execute(select(run_work_items).where(run_work_items.c.id == item_id)).mappings().first()
            if not row or row["status"] != "running":
                return str(row["status"]) if row else "missing"
            if ok:
                status = "done"
            else:
                status = "queued" if row["attempts"] < self.WORK_MAX_ATTEMPTS else "failed"
            conn.execute(
                update(run_work_items).where(run_work_items.c.id == item_id, run_work_items.c.status == "running")
                .values(status=status, note=note[:500], finished_at=self._now() if status != "queued" else "")
            )
        return status

    # ── Scan scheduler ────────────────────────────────────────────────────────

    _SCHED_UPDATABLE = {
        "label", "status", "schedule_kind", "run_at", "grace_seconds",
        "next_fire_at", "last_fired_at", "dedupe_key",
    }
    _OCC_UPDATABLE = {"status", "skip_reason", "run_id", "started_at", "finished_at"}

    @staticmethod
    def _sched_row(row) -> dict:
        d = dict(row)
        for jkey, key in (("payload_json", "payload"), ("recurrence_json", "recurrence"),
                          ("window_json", "window")):
            try:
                d[key] = json.loads(d.get(jkey) or "{}")
            except (ValueError, TypeError):
                d[key] = {}
        return d

    def _schedule_values(self, sched: dict) -> dict:
        """Map a normalised schedule dict to DB column values."""
        dk = sched.get("dedupe_key")
        return {
            "producer": str(sched.get("producer") or "operator"),
            "created_by": str(sched.get("created_by") or ""),
            "label": str(sched.get("label") or ""),
            "status": str(sched.get("status") or "active"),
            "payload_json": json.dumps(sched.get("payload") or {}),
            "schedule_kind": str(sched.get("schedule_kind") or "once"),
            "run_at": str(sched.get("run_at") or ""),
            "recurrence_json": json.dumps(sched.get("recurrence") or {}),
            "window_json": json.dumps(sched.get("window") or {}),
            "grace_seconds": int(sched.get("grace_seconds") or 7200),
            "dedupe_key": (str(dk) if dk else None),
            "next_fire_at": str(sched.get("next_fire_at") or ""),
            "last_fired_at": str(sched.get("last_fired_at") or ""),
        }

    def create_schedule(self, sched: dict) -> dict:
        """Insert a schedule. Idempotent on (producer, dedupe_key): a re-create with
        the same non-empty dedupe_key updates the existing row in place and returns
        it, so a producer (Source/CI) can POST the same thing twice safely."""
        now = self._now()
        values = self._schedule_values(sched)
        producer, dk = values["producer"], values["dedupe_key"]
        with self._engine.begin() as conn:
            if dk:
                existing = conn.execute(
                    select(scheduled_scans).where(
                        (scheduled_scans.c.producer == producer)
                        & (scheduled_scans.c.dedupe_key == dk)
                    )
                ).mappings().first()
                if existing:
                    conn.execute(
                        scheduled_scans.update()
                        .where(scheduled_scans.c.id == existing["id"])
                        .values(**values, updated_at=now)
                    )
                    fresh = conn.execute(
                        select(scheduled_scans).where(scheduled_scans.c.id == existing["id"])
                    ).mappings().first()
                    return self._sched_row(fresh)
            sid = str(sched.get("id") or f"sch_{uuid.uuid4().hex}")
            conn.execute(scheduled_scans.insert().values(
                id=sid, created_at=now, updated_at=now, **values))
            fresh = conn.execute(
                select(scheduled_scans).where(scheduled_scans.c.id == sid)
            ).mappings().first()
        return self._sched_row(fresh)

    def get_schedule(self, sched_id: str) -> dict | None:
        with self._engine.begin() as conn:
            row = conn.execute(
                select(scheduled_scans).where(scheduled_scans.c.id == sched_id)
            ).mappings().first()
        return self._sched_row(row) if row else None

    def list_schedules(self, status: str | None = None, producer: str | None = None) -> list[dict]:
        query = select(scheduled_scans)
        if status is not None:
            query = query.where(scheduled_scans.c.status == status)
        if producer is not None:
            query = query.where(scheduled_scans.c.producer == producer)
        query = query.order_by(scheduled_scans.c.created_at.desc())
        with self._engine.begin() as conn:
            return [self._sched_row(r) for r in conn.execute(query).mappings().all()]

    def update_schedule(self, sched_id: str, **fields) -> bool:
        vals: dict = {k: v for k, v in fields.items() if k in self._SCHED_UPDATABLE and v is not None}
        for jkey, key in (("payload_json", "payload"), ("recurrence_json", "recurrence"),
                          ("window_json", "window")):
            if key in fields and fields[key] is not None:
                vals[jkey] = json.dumps(fields[key])
        if "grace_seconds" in vals:
            vals["grace_seconds"] = int(vals["grace_seconds"])
        if not vals:
            return False
        vals["updated_at"] = self._now()
        with self._engine.begin() as conn:
            res = conn.execute(
                scheduled_scans.update().where(scheduled_scans.c.id == sched_id).values(**vals)
            )
        return res.rowcount == 1

    def delete_schedule(self, sched_id: str) -> None:
        """Hard-delete a schedule and its occurrences. (The API soft-archives via
        status='archived'; this is the real purge.)"""
        with self._engine.begin() as conn:
            conn.execute(scheduled_occurrences.delete().where(
                scheduled_occurrences.c.schedule_id == sched_id))
            conn.execute(scheduled_scans.delete().where(scheduled_scans.c.id == sched_id))

    # ── occurrences ──

    @staticmethod
    def _occ_row(row) -> dict:
        return dict(row)

    def upsert_occurrence(self, schedule_id: str, scheduled_for: str,
                          status: str = "scheduled", started_at: str = "") -> int | None:
        """Materialise one occurrence. Returns its id, or None if it already
        exists (idempotent via uq_occ) — so the tick can re-materialise freely.
        ``status='queued'`` + ``started_at`` inserts it already claimed (run-now)."""
        row = {
            "schedule_id": schedule_id, "scheduled_for": scheduled_for, "status": status,
            "skip_reason": "", "run_id": "", "created_at": self._now(),
            "started_at": started_at, "finished_at": "",
        }
        try:
            with self._engine.begin() as conn:
                res = conn.execute(scheduled_occurrences.insert().values(**row))
                return int(res.inserted_primary_key[0])
        except IntegrityError:
            return None

    def get_occurrence(self, occ_id: int) -> dict | None:
        with self._engine.begin() as conn:
            row = conn.execute(
                select(scheduled_occurrences).where(scheduled_occurrences.c.id == occ_id)
            ).mappings().first()
        return self._occ_row(row) if row else None

    def drop_scheduled_occurrences(self, schedule_id: str) -> None:
        """Forget a schedule's fires that have not been claimed yet: its timing changed, and the next
        tick materialises the new ones. Claimed, running and ended occurrences are history and stay."""
        with self._engine.begin() as conn:
            conn.execute(scheduled_occurrences.delete().where(
                (scheduled_occurrences.c.schedule_id == schedule_id)
                & (scheduled_occurrences.c.status == "scheduled")))

    def list_occurrences(self, status: str | None = None, schedule_id: str | None = None,
                         limit: int = 500) -> list[dict]:
        query = select(scheduled_occurrences)
        if status is not None:
            query = query.where(scheduled_occurrences.c.status == status)
        if schedule_id is not None:
            query = query.where(scheduled_occurrences.c.schedule_id == schedule_id)
        query = query.order_by(scheduled_occurrences.c.scheduled_for.asc()).limit(limit)
        with self._engine.begin() as conn:
            return [self._occ_row(r) for r in conn.execute(query).mappings().all()]

    def due_occurrences(self, now_iso: str, limit: int = 100) -> list[dict]:
        """Occurrences that are due to fire: status='scheduled' and scheduled_for<=now,
        oldest first. ISO-UTC strings (same +00:00 offset) sort chronologically."""
        query = (
            select(scheduled_occurrences)
            .where(
                (scheduled_occurrences.c.status == "scheduled")
                & (scheduled_occurrences.c.scheduled_for <= now_iso)
            )
            .order_by(scheduled_occurrences.c.scheduled_for.asc())
            .limit(limit)
        )
        with self._engine.begin() as conn:
            return [self._occ_row(r) for r in conn.execute(query).mappings().all()]

    def occurrences_between(self, lo_iso: str, hi_iso: str, limit: int = 2000) -> list[dict]:
        """Persisted occurrences whose scheduled_for is within [lo, hi] — for the
        planner, overlaid on the computed projection so real statuses win."""
        query = (
            select(scheduled_occurrences)
            .where(
                (scheduled_occurrences.c.scheduled_for >= lo_iso)
                & (scheduled_occurrences.c.scheduled_for <= hi_iso)
            )
            .order_by(scheduled_occurrences.c.scheduled_for.asc())
            .limit(limit)
        )
        with self._engine.begin() as conn:
            return [self._occ_row(r) for r in conn.execute(query).mappings().all()]

    def claim_occurrence(self, occ_id: int, started_at: str = "") -> bool:
        """Atomically flip scheduled -> queued so two ticks never double-fire.
        ``started_at`` stamps the claim time, so orphan recovery can tell an
        in-flight launch from a crashed one."""
        vals = {"status": "queued"}
        if started_at:
            vals["started_at"] = started_at
        with self._engine.begin() as conn:
            res = conn.execute(
                update(scheduled_occurrences)
                .where(
                    (scheduled_occurrences.c.id == occ_id)
                    & (scheduled_occurrences.c.status == "scheduled")
                )
                .values(**vals)
            )
        return res.rowcount == 1

    def set_occurrence(self, occ_id: int, **fields) -> None:
        vals = {k: v for k, v in fields.items() if k in self._OCC_UPDATABLE and v is not None}
        if not vals:
            return
        with self._engine.begin() as conn:
            conn.execute(
                scheduled_occurrences.update()
                .where(scheduled_occurrences.c.id == occ_id).values(**vals)
            )

    def count_scheduler_active_runs(self) -> int:
        """Live runs the scheduler owns right now — occurrences in 'queued'/'running'
        whose run hasn't terminated. Used for the capacity gate."""
        with self._engine.begin() as conn:
            rows = conn.execute(
                select(scheduled_occurrences.c.id).where(
                    scheduled_occurrences.c.status.in_(("queued", "running"))
                )
            ).all()
        return len(rows)
