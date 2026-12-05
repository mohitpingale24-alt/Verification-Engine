# Task 4D.4 — Monitoring authorization

**Date:** 2026-12-01 ~16:16 IST · **Track:** GPT 1 (security / owner-gate series)
**Scope:** dev/ only. Mac, frozen candidates untouched.
**Hold:** notice + gap notice sent first; GPT 2 confirmed explicitly (hold +
ownership, Addendum 21 in the handover) before any edit. auth.py read-only.

## Root cause

Two evidence-monitor routes ran under `Depends(auth.require_user)`:

1. Create `POST /api/analyses/{record_id}/evidence-monitors`
   (`backend/app/main.py:1419`): a collaborator — and a cross-workspace
   user — could create a monitor (201), writing an EvidenceMonitor row +
   a MONITORS relationship + audit event, and that monitor then drives
   automatic scheduled monitoring.
2. Modify `PUT /api/evidence-monitors/{record_id}` (`main.py:1447`): a
   collaborator could change the policy including `enabled` — this PUT is
   the activation/suspension mechanism (no separate activate/suspend route
   exists) — plus interval and max age, under If-Match revision
   concurrency. Live verification showed a collaborator suspending the
   owner's monitor (200, `enabled` flipped, revision bumped).

Live verification before the fix (`/tmp/monitor_4d4_verify.py`, scratch
app + DB, owner/collaborator/reviewer/cross-workspace clients): 23/33 —
all 10 failures were the two gaps, with zero denial rows.

## Files changed (dev/ only)

1. `backend/app/main.py` — the two monitor routes only.
   - Create: explicit analysis/source 404s first (same messages as
     `validate_monitor_binding`), then `auth.require_owner(request)`,
     then the full binding validation for the business preconditions
     (scope match, strategy certificate, contract — 409s). NF5 order
     404 → 403 → 409. Route gains a `request: Request` parameter.
   - Update: the monitor lookup moved first (404), then
     `auth.require_owner(request)` (403), then the existing If-Match
     checks (428/400), then the optimistic-concurrency update (409).
     The gate runs before the header checks, so every unauthorized
     request is 403 and changes nothing.
   - Denials are recorded by the shared Task 4A auditing in
     `require_owner` (one sanitized `authz.denied` row, details exactly
     {route, role}). No other route touched.
2. `backend/tests/test_4d4_monitoring_authorization.py` — new, 10 tests:
   collaborator/reviewer/cross-workspace create 403 with nothing created
   (no monitor, no job, exactly one denial row); collaborator/reviewer/
   cross-workspace update 403 with the monitor byte-unchanged (including
   a suspend attempt and an update with no If-Match header); NF5 order
   on both routes (missing analysis/source/monitor 404); owner create
   201 + automatic scheduling still queues the monitor via
   `queue_due_monitors` + owner suspend/re-enable 200 with revision
   bumps; live environment stays owner-only (collaborator start/stop
   403 + denial rows + no runtime state change, owner start/stop 200
   with state running → stopped); collaborator reads preserved (monitor
   list + runs 200); denial rows sanitized (exactly {route, role}, the
   four monitoring route labels).

## Exact test results

- New tests: **10 passed** (33s).
- Live verification script `/tmp/monitor_4d4_verify.py`: **33/33 after the
  fix** (23/33 before — all 10 failures were the gap).
- Regression batch (log `~/workspace/batch4d4.log`): **287 passed, 0 failed
  (554s)** — new 4D.4 file + evidence-monitoring application/core/capacity/
  migration + step1 live-env logging + data collection + D6/D7 telemetry
  repair + L8 hardening live + 4D.3 + 4D.2 + 4D.1 + 4C + 4B + 4A denial
  audit + B4 + Tasks 1–3 denial files + NF2/NF5 delete inventory.

## Verified, not changed

- **No DELETE evidence-monitor route exists** anywhere in main.py — verified
  by search; nothing to gate, and no test invents one. (This also settles
  one of the two R3-L2 routes that lacked an explicit collaborator-scope
  decision: the monitor PUT is now owner-only.)
- Live-environment start/stop were already `Depends(auth.require_owner)`
  and already pinned in the NF2 file (collaborator 403 / owner 200) —
  verified live, unchanged, re-pinned in the new file.
- Reads stay open: GET monitors list, GET monitor runs, GET live-environment
  status all remain `require_user`.
- Automatic scheduled monitoring is worker-side (`queue_due_monitors` on the
  worker loop, no HTTP auth) — gating only the HTTP routes leaves it
  untouched; proven by the scheduler queuing an owner-created monitor.
- Resource limits and restart recovery are untouched: live-env storage
  limits (CSX_LIVE_MAX_TRANSACTIONS/BYTES) and `resume_live_environment`
  on startup behave as before.

## Remaining limitations

- Evidence-source submission stays collaborator-operable by design (pinned
  in the NF2 file) — out of scope for this task.
- No independent qualification verdict — merge + freeze + full
  qualification still owed before any Mac deployment.
- The broader owner-gate extension decision (remaining surfaces beyond
  4B/4C/4D.1–4D.4) is still owed from the user where it is not already
  ordered.
