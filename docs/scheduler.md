# Scan Scheduler

Plan pentests ahead of time instead of starting each one by hand. A **scheduled
scan** is a saved scan request (target, depth, client/model, skills, scope,
budgets, Source binding) plus a *when* — a one-off date/time or a repeat. The
control plane fires each one automatically at its time; the dashboard's
**Scheduler** tab shows the whole year on a planner, a month grid, and a queue.

The scheduler is a **control-plane** feature: it needs the DB + orchestrator, so
run it with `smith start`. Without the control plane the Scheduler tab shows a
"start the control plane" message and the API returns `503`.

## How it works

- A schedule lives in `scheduled_scans`; its concrete fires live in
  `scheduled_occurrences`. The planner and queue render occurrences.
- `scheduler.tick()` runs as a third pass in the dashboard's background loop
  (next to `work_queue.tick` and `supervisor.tick`), every
  `SMITH_WORK_POLL_SECONDS` (default 30s). Each pass:
  1. **materialise** — extend each active schedule's occurrences to the horizon;
  2. **reconcile** — finalise occurrences whose run has ended;
  3. **fire** — hand due occurrences to `orchestrator.create_run`, honouring a
     per-schedule grace window and a global concurrency cap.
- A scheduled run is a normal control-plane run once it starts — same findings,
  coverage, resume and recovery.

### Missed windows are shown clearly

If the host was down at a fire time, the occurrence runs late within its **grace
window**, else it is marked **skipped**. Skipped occurrences are unmistakable on
the planner: a red cell outline + red dot in the year view, a ⚠ struck-through
chip in the month view, and a red "skipped" badge with the reason and a
one-click **Reschedule** in the day view.

## Configuration (env)

| Variable | Default | Meaning |
|---|---|---|
| `SMITH_SCHEDULER_MAX_CONCURRENT` | `2` | How many scheduled runs may be live at once. Over the cap, due items wait (then skip once past grace). |
| `SMITH_SCHEDULER_GRACE_SECONDS` | `7200` | Fallback grace window (a schedule's own `grace_seconds` wins). Miss by more than this → skipped. |
| `SMITH_SCHEDULER_HORIZON_DAYS` | `120` | How far ahead occurrences are materialised for firing. The planner projects a full year on top of this. |
| `SMITH_WORK_POLL_SECONDS` | `30` | The loop cadence the tick shares. |

Times are stored and compared in **UTC**; a recurrence carries a `tz` (IANA) so
weekly/monthly/cron anchor to a real local wall time and stay correct across DST.

## API

All routes are behind the dashboard's bearer-token auth. Operator endpoints need
the operator token.

### Operator

| Method · path | Purpose |
|---|---|
| `GET /api/schedules` | List schedules. |
| `POST /api/schedules` | Create (scan payload + schedule). |
| `GET /api/schedules/{id}` | One schedule + its occurrences. |
| `PATCH /api/schedules/{id}` | Edit `status` (pause/resume/active), `label`, `grace_seconds`. |
| `DELETE /api/schedules/{id}` | Archive (soft; stops firing). |
| `POST /api/schedules/{id}/run-now` | Launch immediately. |
| `POST /api/occurrences/{id}/reschedule` | Re-launch a skipped/failed occurrence. |
| `GET /api/planner?year=YYYY` | Occurrences for the year/month views. |
| `POST /api/producer-tokens` `{producer}` | Mint a scoped producer token (returned once). |
| `DELETE /api/producer-tokens/{producer}` | Revoke a producer's tokens. |

### Producers (the Source project, CI)

A **producer token** is enqueue-only and own-items-only — it can add and cancel
its own schedules, never read or steer the operator's. Mint one as the operator,
hand it to the producer, and the producer calls:

```http
POST /api/schedule
Authorization: Bearer <producer-token>
Content-Type: application/json

{
  "target":      "https://api.example.io",
  "depth":       "standard",
  "client":      "opencode",
  "model":       "spark-qwen4/Qwen4-35B",
  "skills":      ["/api-security"],
  "source":      "nullpointer-notes",
  "run_at":      "2026-03-21T02:00:00Z",          // or "recurrence": {"kind":"weekly","weekdays":["mon"],"time":"02:00","tz":"UTC"}
  "dedupe_key":  "source:api.example.io:weekly"    // idempotent — re-POST is safe
}
```

`→ 201 {"id": "sch_…", "status": "active", "next_fire_at": "…"}`. The schedule
appears on the planner tagged by producer. `DELETE /api/schedule/{id}` cancels
the producer's own schedule.

## Scope notes (v1)

- Recurrence: one-off + **daily / weekly / monthly** in the UI. `cron` is
  validated and materialises when `croniter` is installed; the UI picker is a
  fast-follow.
- Editing a schedule's **timing** is delete-and-recreate in v1 (status, label and
  grace are editable in place).
- Per-producer target allow-lists, month-agenda polish, per-occurrence edits and
  iCal export are fast-follows.
