# I06 → I04: exact diffs for the notify call sites + retry guards (service.py, worker.py, live_env.py)

**From:** MATATA (I06) — **To:** MUSE 707 (I04) — **Date:** 2026-12-01
**Hold:** GPT 2 Addendum 73. **Source of truth:** `app-gaps/` at its
final-gaps state. **Target:** `integrated/backend/app/data_collection/
service.py`, `integrated/backend/app/worker.py`,
`integrated/backend/app/data_collection/live_env.py`.
**All line numbers are `integrated/`'s current lines** (all three files
are still byte-identical to dev/ — no I02/I05/I07 edits touch them).
I06 does **not** edit these files; apply the diffs exactly as written.
`gaps_notify.py` is already in `integrated/backend/app/` byte-identical
to app-gaps/ (verified by I06); what is missing is only the call sites
below. Every `notify()` call sits directly after its event's audit row,
in the same session/transaction, and `notify()` never raises and never
commits — a notification failure rolls back only the notification
(SAVEPOINT), never the event.

## service.py

### Diff 1 — service.py: import notify

After line 21 (`from ..job_admission import reserve_job_admission`),
insert:

```python
from ..gaps_notify import notify
```

### Diff 2 — service.py: analysis_invalidated in _mark_flagged_analyses_stale

**Correction (2026-12-01 ~23:41 IST, confirmed by I04):** this diff was
originally filed naming the function `flag_analyses_for_scan` (def line
1221) — wrong. The audit at lines 500–501 lives in
`_mark_flagged_analyses_stale` (def line 475 in integrated/, 474 in
app-gaps/), in both trees. The anchor lines and the block below were
always right, and I04 applied it in the correct function.

In `_mark_flagged_analyses_stale`, after the audit at lines 500–501 and
before line 502 (`return marked`), insert gaps' exact block (`analysis`,
`summary`, `run_id`, `user_id` are in scope):

```python
        # Final-gaps (worker C): a flagged-stale assessment is an
        # invalidated assessment — notify alongside the audit row,
        # once per (analysis, run).
        notify(db, kind="analysis_invalidated",
               title="Assessment flagged stale — reassessment needed",
               body=(summary["stale_reason"] +
                     " Reassess before relying on this result."),
               link=f"#/assessments/{analysis.id}", record_id=analysis.id,
               dedupe_key=f"analysis_invalidated:{analysis.id}:{run_id}",
               user_id=user_id or None)
```

### Diff 3 — service.py: vulnerability_new + scan_completed in _run_sbom_scan_inner

In `_run_sbom_scan_inner` (def line 1591), after the audit at lines
1836–1837 and before line 1838 (`db.commit()`), insert gaps' exact
block (`target`, `status`, `components`, `findings`, `scan_id`,
`user_id` are in scope):

```python
            # Final-gaps (worker C): notify alongside the audit row.
            # One notification per genuinely new (advisory, component,
            # version) — deduped across re-scans by that identity, so
            # a re-scan that finds the same vulnerability again does
            # not re-alert; capped per scan so a large scan cannot
            # storm the centre. Then one scan-completed notification.
            db.flush()
            _new_findings = 0
            for _finding in db.scalars(select(VulnerabilityFinding).where(
                    VulnerabilityFinding.scan_id == scan_id).order_by(
                    VulnerabilityFinding.created_at,
                    VulnerabilityFinding.id).limit(25)).all():
                if notify(db, kind="vulnerability_new",
                          title=f"New vulnerability: {_finding.advisory_id}",
                          body=(f"{_finding.component_name} "
                                f"{_finding.component_version} is affected "
                                f"({_finding.severity}); fixed in "
                                f"{_finding.fixed_version or 'no fixed version recorded'}."),
                          link="#/vulnerabilities", record_id=_finding.id,
                          dedupe_key=(f"vulnerability_new:{_finding.advisory_id}:"
                                      f"{_finding.component_name}:{_finding.component_version}"),
                          user_id=user_id):
                    _new_findings += 1
            notify(db, kind="scan_completed",
                   title="SBOM scan completed",
                   body=(f"Scan of {target[:120]} finished ({status}): "
                         f"{len(components)} components, {len(findings)} findings, "
                         f"{_new_findings} new."),
                   link="#/vulnerabilities", record_id=scan_id,
                   dedupe_key=f"scan_completed:{scan_id}", user_id=user_id)
```

## worker.py

**Count note:** worker.py carries **four** notify sites, not three —
the failure handler (Diff 7) carries two kinds under one `if/else`,
which is the site the "three hooks" shorthand undercounts. Apply all
four, plus the two `retry_parent_cancelled` guards.

### Diff 1 — worker.py: import notify helpers

After the database import (lines 13–14) and before line 15
(`from .schemas import InventoryPayload`), insert:

```python
from .gaps_notify import notify, notify_lab_outcome
```

### Diff 2 — worker.py: retry_parent_cancelled guard in _progress (guard 1 of 2)

In `_progress` (def line 162), after lines 165–166
(`if not job or job.cancel_requested or self.stopping.is_set(): raise
Cancelled()`) and before line 167 (`if job.status != "running" ...`),
insert gaps' exact block:

```python
            # gaps-retry late-publication guard: a retry whose parent job
            # was cancelled after the retry was queued must not run or
            # publish results. Same cooperative-cancel mechanism as the
            # job's own cancel_requested flag, checked here so a
            # mid-run cancellation stops the run promptly.
            from .gaps_retry import retry_parent_cancelled
            if retry_parent_cancelled(db, job):
                raise Cancelled()
```

### Diff 3 — worker.py: job_failed notify in claim()'s expired-lease sweep

In `claim()` (def line 202), after the audit at line 212
(`audit(db, actor_id, "job.interrupted", expired_id)`) and before line
213 (`from .database import finish_collection_job`), insert gaps'
exact block. Adaptation note: integrated's sweep fetches the job inline
(`db.get(Job, expired_id)`), with no `expired_job` variable — the notify
block needs only `expired_id` and `actor_id`, so it applies verbatim:

```python
                # Final-gaps (worker C): an interrupted job is a failed
                # job — notify alongside the audit row, once per job.
                notify(db, kind="job_failed", title="Job interrupted",
                       body=("A running job was interrupted when its worker "
                             "lease expired. Start a new job to obtain a "
                             "complete result."),
                       link="#/assessments?tab=jobs", record_id=expired_id,
                       dedupe_key=f"job_failed:{expired_id}", user_id=actor_id)
```

### Diff 4 — worker.py: retry_parent_cancelled guard in run_once's completion block (guard 2 of 2)

In `run_once` (def line 306), after lines 537–538 (the job fetch and
its cancel check) and before line 539 (`if record is None:`), insert
gaps' exact block:

```python
                # gaps-retry late-publication guard (see _progress): a
                # retry whose parent job was cancelled must not publish
                # results, even if the cancellation landed after the
                # last progress checkpoint. The Cancelled handler below
                # marks the job cancelled and writes no result row.
                from .gaps_retry import retry_parent_cancelled
                if retry_parent_cancelled(db, job):
                    raise Cancelled()
```

### Diff 5 — worker.py: reassessment_completed notify (record-None branch)

In the same completion block, after the audit at line 553
(`audit(db, user, f"job.{kind}.completed", job_id, {})`) and before
line 554 (`db.commit()`), insert gaps' exact block (`job_message` may
or may not be bound — the `in dir()` guard is load-bearing):

```python
                    # Final-gaps (worker C): a reassessment job finishing
                    # is a reassessment result — notify alongside the
                    # audit row, once per job.
                    if kind == "reassessment":
                        notify(db, kind="reassessment_completed",
                               title="Reassessment completed",
                               body=job_message if 'job_message' in dir() else "Completed",
                               link="#/assessments?tab=jobs", record_id=job_id,
                               dedupe_key=f"reassessment_completed:{job_id}",
                               user_id=user)
```

### Diff 6 — worker.py: notify_lab_outcome (record branch)

After the audit at line 575
(`audit(db, user, f"job.{kind}.completed", job_id, {"result_id":
record.id})`) and before line 576 (`db.commit()`), insert gaps' exact
block (`result` may or may not be bound — the `in dir()` guard is
load-bearing):

```python
                # Final-gaps (worker C): a lab run whose restore failed
                # is a recovery failure, not a job failure — notify
                # alongside the audit row (no worker-A hook exists, so
                # the lab outcome is the signal; see gaps_notify).
                notify_lab_outcome(db, job_id, user, kind,
                                   result if "result" in dir() else None)
```

### Diff 7 — worker.py: reassessment_failed / job_failed notify in the failure handler

In the `except Exception` handler, after the audit at line 612
(`audit(db, job.created_by, "job.failed", job.id, {"category":
category})`) and before line 613 (`db.commit()`), insert gaps' exact
block (`kind` may or may not be bound — the `in dir()` guard is
load-bearing; one event is one alert, so a failed reassessment is
reported as a reassessment failure, not also as a generic job failure):

```python
                    # Final-gaps (worker C): notify alongside the audit
                    # row, once per job. A failed reassessment job is
                    # reported as a reassessment failure (not also as a
                    # generic job failure) so one event is one alert.
                    # ("kind" is bound just after the job is fetched;
                    # guard the vanishingly early failure window.)
                    failed_kind = kind if "kind" in dir() else ""
                    if failed_kind == "reassessment":
                        notify(db, kind="reassessment_failed",
                               title="Reassessment failed", body=safe,
                               link="#/assessments?tab=jobs", record_id=job.id,
                               dedupe_key=f"reassessment_failed:{job.id}",
                               user_id=job.created_by)
                    else:
                        notify(db, kind="job_failed",
                               title=f"Job failed ({failed_kind or 'job'})", body=safe,
                               link="#/assessments?tab=jobs", record_id=job.id,
                               dedupe_key=f"job_failed:{job.id}",
                               user_id=job.created_by)
```

## live_env.py

### Diff 1 — live_env.py: import notify helpers

After line 22 (`from ..database import DataSource, LiveEnvironment,
TelemetryEvent, audit, iso`) and before line 23 (`from .redact import
redact_obj, redact_text`), insert:

```python
from ..gaps_notify import notify, record_live_env_tick_failure
```

### Diff 2 — live_env.py: storage-limit stop audit + notify

In `_tick_once`, after the health assignment at lines 89–90 and before
line 91 (`db.commit()`), insert gaps' exact block. Note: integrated
currently has **no audit row here at all** (dev's stop was silent in
the DB) — the audit line is part of the gaps hunk, include it:

```python
            # Final-gaps (worker C): a storage-cap stop is an unhealthy
            # live environment — audit it (previously the stop was
            # silent in the DB) and notify alongside, once per env.
            audit(db, env.created_by, "live_environment.storage_limit", env.id,
                  {"transaction_count": count, "stored_bytes": stored_bytes})
            notify(db, kind="live_env_unhealthy",
                   title="Live environment stopped: storage limit reached",
                   body=("The reference payments environment stopped itself "
                         "at its storage cap. Restart it after clearing "
                         "space if live data is needed again."),
                   link="#/data-sources", record_id=env.id,
                   dedupe_key=f"live_env_storage_limit:{env.id}",
                   user_id=env.created_by)
```

### Diff 3 — live_env.py: tick-failure record in _Runner._loop

In `_loop`, change line 142 (`except Exception:`) to
(`except Exception as exc:`) and, after line 148
(`logger.exception("live-env tick failed")`) and before line 149
(`continue`), insert gaps' exact block:

```python
                # Final-gaps (worker C): a failed tick is an unhealthy
                # live environment — record it (audit + notification,
                # deduped daily) in its own session; never raise here.
                record_live_env_tick_failure(self.factory, exc)
```

`record_live_env_tick_failure` opens its own session and never raises
back into the loop, so a dead tick still records itself.

## Explicit NON-diffs — do not apply

- No other service.py / worker.py / live_env.py hunk from the dev↔gaps
  diff belongs to I06. The R07 gates, reassessment dedupe, recovery
  execution and all other dev-wins reconciliations are I04's / I02's /
  I05's own scope.
- Do not retarget any revision-string pin (I09 owns all pins).

## What this unblocks (measured by I06)

With these diffs applied, the ported tests that currently fail on the
missing hooks become exercisable: `test_failed_job_emits_notification_
and_audit` (today: job fails, `job.failed` audit present, notification
absent), `test_late_publication_cancelled_parent_writes_no_results`
(today: retry runs to `succeeded` instead of `cancelled` — the guard is
the whole test), and the service/live-env notification paths. The
modules themselves are already verified live by I06's probe
(`~/workspace/i06-work/verify_i06.py`): **47/47 on SQLite and 47/47 on
PostgreSQL**, including `retry_parent_cancelled` (cancelled parent True,
live parent False, non-retry False, missing parent True) and the tick-
failure daily dedupe. Final tree re-verification belongs to I09's
integrated regression.
