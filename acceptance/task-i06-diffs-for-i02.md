# I06 → I02: exact diffs for the retry + notification wiring (main.py)

**From:** MATATA (I06) — **To:** GPT 1 (I02) — **Date:** 2026-12-01
**Hold:** GPT 2 Addendum 73. **Source of truth:** `app-gaps/backend/app/main.py`
at its final-gaps state. **Target:** `integrated/backend/app/main.py`.
**All line numbers are `integrated/`'s current lines** (after your I05/I07
insertions landed — the file was re-read for this spec; the import line and
the route-registration block already exist in their I07 form, see Diffs 1
and 5). I06 does **not** edit this file; apply the five diffs exactly as
written. `gaps_retry.py` + `gaps_notify.py` are already in
`integrated/backend/app/` byte-identical to app-gaps/ (verified by I06);
what is missing is only the wiring below.

## Diff 1 — main.py: add gaps_notify to the gaps import

Line 46 currently reads:

```python
from . import gaps_exports, gaps_search
```

Change it to (gaps' exact line — the three names, one import):

```python
from . import gaps_exports, gaps_notify, gaps_search
```

## Diff 2 — main.py: job_view retry fields

In `job_view` (lines 130–134), line 134 currently ends the dict:

```python
            "cancel_requested": record.cancel_requested}
```

Change it to (gaps' exact text — note the trailing comma and the
`getattr` form, which keeps the view working even if `gaps_retry` was
not imported in this process):

```python
            "cancel_requested": record.cancel_requested,
            # Final-gaps retry (migration 0018): getattr so the view works
            # even if gaps_retry was not imported in this process.
            "retried_from_job_id": getattr(record, "retried_from_job_id", None),
            "retry_count": getattr(record, "retry_count", 0),
            "retry_depth": getattr(record, "retry_depth", 0)}
```

## Diff 3 — main.py: destination-revoked notify in revoke_pg_destination

In `revoke_pg_destination` (def at line 788), after line 798
(`raise HTTPException(409, str(exc)) from None`) and before line 799
(`db.commit()`), insert gaps' exact block:

```python
            # Final-gaps (worker C): a revocation is a real event with
            # its audit row above ("pg_destination.revoked", written by
            # revoke_destination) — notify alongside it, once per
            # destination.
            gaps_notify.notify(
                db, kind="destination_revoked",
                title=f"PostgreSQL destination revoked: {record.host}:{record.port}",
                body=("A PostgreSQL destination was revoked. Sources using "
                      "it are refused until it is approved again."),
                link="#/settings", record_id=record.id,
                dedupe_key=f"destination_revoked:{record.id}", user_id=user.id)
```

`record` and `user` are in scope; the `db.commit()` that follows commits
the notification with the revocation.

## Diff 4 — main.py: register the retry router

After line 1815 (`return job_view(record)`, end of the job-cancel route)
and before line 1817 (`@app.get("/api/analyses")`), insert gaps' exact
block:

```python
    # gaps-retry (worker B): authorized retry for supported job kinds
    # only — see backend/app/gaps_retry.py. Registered here, in the
    # jobs route region; the router carries its own endpoint.
    from .gaps_retry import router as gaps_retry_router
    app.include_router(gaps_retry_router)
```

This is the only registration the retry endpoint needs. The permission
and kind gates live in `gaps_retry.retry_job` itself (owner-or-creator;
owner-only for `requalification`; supported kinds only; max 3 retries;
409 for cancelled / non-failed / destructive / unknown kinds; 429 when
the 50-job queue is full) — no extra gate code in main.py.

## Diff 5 — main.py: register the notification-centre routes

The registration block at lines 2813–2817 already carries the search and
export registrations (I07) and a comment reserving this spot. Replace the
comment (lines 2813–2815) with gaps' exact comment and add the notify
line first, so the block reads:

```python
    # Final-gaps (worker C): notification centre, global search and
    # list exports. Registered here — before the frontend catch-all
    # below, which would otherwise shadow /api/* paths with a 404.
    gaps_notify.register_notification_routes(app, factory)
    gaps_search.register_search_routes(app, factory)
    gaps_exports.register_export_routes(app, factory)
```

Order matters only in that all three sit before `dist =
settings.frontend_dist` (line 2819) and the `/{path:path}` catch-all.

## Explicit NON-diffs — do not apply

- No other main.py hunk from the dev↔gaps diff belongs to I06. The R07
  gates, the 4B/4C owner gates, Task 6 delete, the R03B cap and the
  recovery insertions are I02's / I05's own scope.
- Do not retarget any revision-string pin. The two I06 test files pin
  0018 (retry) / 0017 (notifications); both are recorded as known-stale
  for I09 (Addendum 73, Decision 1).

## What this unblocks (measured by I06)

With Diffs 1–5 applied, the ported `test_gaps_retry.py` endpoint tests
(currently 0/19 — 17 fail at the missing route, 404, except the
missing-job test which gets 405 Method Not Allowed) and the ported
`test_gaps_notify_search_exports.py` route tests (currently 10 of 13
failures are the missing routes, 404 "API endpoint not found") become
exercisable. The modules themselves are already verified live by I06's
probe (`~/workspace/i06-work/verify_i06.py`): **47/47 on SQLite and 47/47
on PostgreSQL** — retry max 3, destructive/unknown kinds 409, owner-or-
creator + owner-only-requalification gates, `retry_parent_cancelled`,
revalidation, notify dedupe, secret redaction, lab-outcome and tick-
failure helpers. Final tree re-verification belongs to I09's integrated
regression.
