# Task 4D.3 — Software rebuild authorization

**Date:** 2026-12-01 ~16:02 IST · **Track:** GPT 1 (security / owner-gate series)
**Scope:** dev/ only. Mac, frozen candidates untouched.
**Hold:** notice + gap notice sent first; GPT 2 confirmed explicitly (hold +
ownership, Addendum 16 in the handover) before any edit. auth.py read-only.

## Root cause

Rebuild initiation `POST /api/lab/releases/{version}/rebuild`
(`backend/app/main.py:2438`) ran under `Depends(auth.require_user)`, so a
collaborator — and a cross-workspace user — got 202 and `save_job` queued a
real `release_rebuild` job; the worker then runs `rebuild_release` (docker
build + Syft/Grype where available; in this VM it records `unsupported` but
still creates the ReleaseRebuild row + job). Approve and reject were already
owner-only; initiation was the one unguarded operation in the rebuild chain.

Live verification before the fix (`/tmp/rebuild_4d3_verify.py`, scratch app +
DB, owner/collaborator/reviewer/cross-workspace clients): 20/27 — a
collaborator rebuild returned 202 with a real job queued and zero denial
rows; a cross-workspace rebuild did the same; a collaborator malformed
version returned 422 (validation ran before any gate).

## Files changed (dev/ only)

1. `backend/app/main.py` — the rebuild initiation route only. It now holds
   the `release_file` ValueError instead of raising it, checks file
   existence → 404, then calls `auth.require_owner(request)` → 403, then
   raises the held 422 for the owner on a malformed version. NF5 order
   404 → 403 → 422, the same pattern as Tasks 4B/4C. The gate sits before
   `save_job`, so a denied request queues no job, creates no ReleaseRebuild
   row, records no approval, and starts no Docker/scanner/network process.
   Denials are recorded by the shared Task 4A auditing in `require_owner`
   (one sanitized `authz.denied` row, details exactly {route, role}).
   No other route touched.
2. `backend/tests/test_4d3_rebuild_authorization.py` — new, 8 tests:
   collaborator rebuild 403 + nothing created (drained: still nothing);
   reviewer rebuild 403; cross-workspace rebuild 403; owner rebuild 202
   and honestly `unsupported` here (no Docker) with `approved` False and
   no faked scan, approve/reject 409 with no succeeded rebuild; NF5
   ordering (owner missing 404 / malformed 422 / real 202; collaborator
   missing 404 / malformed 403 / real 403); approve/reject stay owner-only
   for collaborator, reviewer and cross-workspace (403 + one denial row
   each) with owner 409 and nothing approved; collaborator rebuild list
   read preserved (200); denial rows sanitized (exactly {route, role},
   the three rebuild route labels).

## Exact test results

- New tests: **8 passed** (29s).
- Live verification script `/tmp/rebuild_4d3_verify.py`: **27/27 after the
  fix** (20/27 before — all 7 failures were the gap).
- Regression batch (log `~/workspace/batch4d3.log`): **211 passed, 0 failed
  (534s)** — new 4D.3 file + L2 rebuild validation + step2a invalidation /
  requalify + step2a relationships + integrated lab + B4 + 4B + 4C + 4D.1 +
  4D.2 + 4A denial audit + Tasks 1–3 denial files + NF2/NF5 delete
  inventory + step3 pages.

## Verified, not changed

- Approve `POST /api/lab/releases/{version}/approve` and reject
  `POST /api/lab/releases/{version}/reject` were already
  `Depends(auth.require_owner)` — no change; pinned by the new tests.
- `GET /api/lab/releases/{version}/rebuilds` stays a read under
  `require_user` — collaborator/reviewer reads preserved.
- Software integrity, vulnerability policies and independent approval are
  untouched: approval is still a separate explicit owner-only endpoint,
  never set by the build; the rebuild still records `unsupported` honestly
  where Docker is absent and never fakes a scan or an approval.

## Remaining limitations

- Docker support is explicitly out of scope: in this VM a rebuild records
  `unsupported`; the Docker-present path (real build + Syft/Grype scan +
  stale-flagging of dependent analyses) is qualified only where Docker
  exists, i.e. Mac-side.
- No independent qualification verdict — merge + freeze + full
  qualification still owed before any Mac deployment.
- The broader owner-gate extension decision (remaining surfaces beyond
  4B/4C/4D.1/4D.2/4D.3) is still owed from the user where it is not
  already ordered.
