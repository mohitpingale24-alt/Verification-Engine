# P11 session-expiry message fix (VM only, 2026-12-07)

Fixes the finding from the Formal Verification / Auth first checks:
after a session expired the user landed on a bare "Sign in" form with no
explanation. The message existed — `App.tsx` set it — but was never
shown. NOT landed; MacBook verifies before anything lands.

## The bug, exactly

`App.tsx` line 179 (`onUnauthorized`) sets `loadError` to "Your session
expired. Sign in again to continue." — but line 260 returns `<Auth/>`
before the shell that renders `loadError` (line 294), so the message
never reached the screen.

The first fix attempt (pass `loadError` into Auth as `notice`) exposed a
second layer, caught by the wired check: `refresh` (lines 186–190) runs
`Promise.allSettled` over overview/inventories/contracts/analyses/jobs,
and its failure handler does `setLoadError(failure.reason.message)`.
`api()` calls `unauthorized?.()` synchronously and *then* throws with
the 401 body's detail as the message, so `refresh` overwrites the
friendly sentence with the raw 401 detail before the next render. The
wired screenshot of that attempt showed the banner reading only
"Session expired" (the mock's 401 detail) instead of the full sentence.

## The fix (2 files, 5 lines)

`Auth.tsx` — optional `notice?: string` prop, rendered as
`<ErrorBanner message={notice} />` above the existing login-error
banner. `ErrorBanner` returns null on an empty message, so first-visit
and setup renders are byte-identical in behaviour.

`App.tsx` — a dedicated `sessionExpired` boolean, set in
`onUnauthorized` and cleared in `onLogin`, passed as
`notice={sessionExpired ? 'Your session expired. Sign in again to continue.' : ''}`.
The notice no longer routes through `loadError`, so `refresh`'s
failure handler cannot overwrite it. The `setLoadError(...)` call in
`onUnauthorized` is left in place (it feeds the shell banner at line
294); it is overwritten before any render that could show it, and
removing it is out of scope for this fix.

No other file touched. No redesign, no new styling, no change to the
Microsegmentation wiring or anything else.

## Verification

| Check | Result |
|---|---|
| Single-file `tsc` on fixed `Auth.tsx` | 0 errors |
| Full wired `tsc -b` on the fixed tree | 0 errors |
| Render check (`verify/render-auth/check_fix_render.py`, port 5193) | **12 checks passed, 0 failed, 0 console/page errors**, light + dark |
| Wired expiry (`verify/wired/check_wired.py expiry`, port 5194 + mock 8021) | **6 checks passed, 0 failed** (401s are the mechanism) |
| Wired login (`check_wired.py login`) | **5 checks passed, 0 failed** |

Render covers: the notice is visible as the alert banner; a wrong
password adds its own error under the notice and the notice stays;
sign-in works with the notice showing; no notice means no banner and no
expiry text; setup creates the session with the name; dark theme renders
the notice.

Wired expiry covers, against the real fixed App: the 401s fire,
`onUnauthorized` runs, the sign-in page shows the exact sentence "Your
session expired. Sign in again to continue." as the alert banner;
re-login loads the workspace and the notice is gone. Wired login
covers: first visit shows the sign-in page with no banner and no expiry
text, then sign-in loads the workspace. Screenshots read back
(`wired-expiry-fixed.png`, `auth-notice-light.png` — both show the exact
sentence in the banner).

## Base files

Fixed against the Mac's current `App.tsx` read fresh this task:
56,255 B, 506 lines, md5 `adef9162…` — the merged file with the
Microsegmentation wiring, byte-identical to the patch built in the
Microsegmentation task. `Auth.tsx` 2,489 B, md5 `2d9b8e80…`, unchanged
since the first checks.

Side observation, not part of this fix: the Mac-side worker has landed
the Microsegmentation page since the first checks — `Microsegmentation.tsx`
is on the Mac at 61,143 B (the deliverable's exact size), modified
13:16:56Z, and the current `App.tsx` is byte-identical to the landing
patch. `Assessments.tsx` (59,837 B, modified 13:22:11Z) and
`pagination.tsx` (5,494 B) also changed — the Assessments focus fix
appears landed; `SecurityPosture.tsx` changed too (29,481 B). Those
landings are the Mac-side worker's work, recorded here only because the
fresh listing showed them.

## Deliverables

`~/workspace/v4-work/p11-session-expiry-fix/` — `mac-current/`
(fresh Mac `App.tsx` + `Auth.tsx`), `fixed/` (the two corrected files),
`session-expiry-fix.patch` (applies clean with `git apply --check`
against the Mac originals; patched files byte-identical to `fixed/`),
`verify/` (render harness port 5193 + wired App port 5194 + stateful
mock backend + check scripts + screenshots).

## Harness notes

- Port 8020 in this VM is held by another task's mock
  (`mock_backend.py`, csrf "click-test"); the wired mock and Vite proxy
  run on 8021 for this task instead. Nothing else was touched.
- The mock is stateful: expiry mode 401s `/api/notifications` and
  `/api/overview` until the first successful login POST; login mode
  starts unauthenticated. Accepted credentials
  `owner@example.com` / `correct-password-12`, matching the backend's
  401 detail for anything else.
- One `git apply --check` failure during the build was the patch-check
  directory still holding the first (superseded) version of the patch;
  reset to the Mac originals and the current patch applies clean.
