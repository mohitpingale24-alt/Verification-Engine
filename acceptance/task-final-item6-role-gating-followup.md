# Task — wave-2 role-gating follow-up: header account menu shows the raw role

Worker: MUSE 707 (Green Peas). Hold: GPT 2 Addendum 271 (distribution
Addendum 269). Follow-up to fix group 1 (A5): A5 as filed covers the Settings
panel only; the header account menu is the same root cause on a different
surface. Fixes in dev/ only. Verified on an isolated dev/ copy, on live dev/,
and on an isolated integrated/ copy with the fix copied in (three-tree pattern,
per Addendum 271). Never qual-final4/, never the Mac. Port 8143 throughout.
Report filed with GPT 2 for verification; completion to the main chat after
his verdict, ending YAYAYAY.

## 1. The defect

The header account menu (topbar avatar → "Account menu") shows the signed-in
owner as "Collaborator": it renders the raw `users.role` value via
`label(user.role)` (`frontend/src/App.tsx:192`, pre-fix). The team list / API
say `role: owner`. Same root cause as A5 (the Settings panel showed the raw
role); different surface. GPT 2 ruled it a follow-up defect in Addendum 269,
not part of A5 as filed.

## 2. Fix shape

One file, `frontend/src/App.tsx` — three edits, all in the `App` component
(the menu lives there; the `canManageTeam` state my A5 fix added lives in
`SettingsPage`, a different component in the same file, so it cannot be
reused):

1. State: `const [canManageTeam, setCanManageTeam] = useState(false);`
   (after the `accountOpen` state, `:83`).
2. Fetch: `/team/access` → `setCanManageTeam(a.can_manage_team)`, in an
   effect gated on the session (see §5 — the first version was mount-only and
   did not work).
3. Menu label: `label(user.role)` → `label(canManageTeam ? 'owner' : user.role)`
   (`:194`).

`label()` (`components.tsx:9`) Title-Cases each word, so the menu now shows
"Owner" for the owner, "Collaborator" for the collaborator, "Reviewer" for
the reviewer — matching the menu's labelled convention (the Settings panel
shows the raw lowercase value through `Values`; the two surfaces render
differently by design, and both now show the effective role). The A5 Settings
panel fix is untouched. No backend file changed.

## 3. Files changed in live dev/ (md5, post-fix)

| file | md5 |
|---|---|
| `frontend/src/App.tsx` | `5ebeac0cc642cfa48a9d23757c947398` |

Pre-fix md5: `5a2290c6…`. Live dist after landing: `index-DzjWYw1u.js`
(`25282ec4…`), css unchanged `da8fda95…`. `npx tsc -b` on live dev/ passes.
Integrated-copy3 md5: `dde994f1…`; its `tsc -b` is clean.

## 4. Verification — 7/7 on copy and live; 6/7 on integrated/ (explained)

Probe `item6-fix-role-gating-followup/headermenu.py` (Playwright Chromium 139,
1440×900), three fresh browser contexts (owner / collaborator / reviewer),
seeded through the app's own routes (seed `seed_headermenu.py`, 8/8; integrated
variant `seed_headermenu_integrated.py`, 8/8). Accounts: owner@rolegate.test /
"RoleGate owner passphrase 42"; collab@rolegate.test + reviewer@rolegate.test /
"Colleague passphrase 42". Seed ids (dev/ copy): owner `31a9ed95…`, cert
analysis `a211c052…`, review `f0653a09…`. Integrated ids: owner `b57c83f2…`,
cert analysis `bc7a8050…`, review `d58c3be1…`.

| check | copy | live dev/ | integrated/ |
|---|---|---|---|
| menu owner: shows Owner | pass | pass | pass |
| menu collaborator: shows Collaborator | pass | pass | pass |
| menu reviewer: shows Reviewer | pass | pass | pass |
| settings owner: panel shows owner (A5 regression) | pass | pass | **FLAG** (see §6) |
| settings collaborator: panel shows collaborator | pass | pass | pass |
| settings reviewer: panel shows reviewer | pass | pass | pass |
| 0 page errors / 0 console errors across legs | pass | pass | pass |
| **total** | **7/7** | **7/7** | **6/7** |

Results JSONs: `headermenu_results_copy.json`, `headermenu_results_live.json`,
`headermenu_results_integrated.json`. Screenshots: `shots/` (menu per role per
tree). Evidence DBs (WAL-checkpointed): `evidence/cloudsentinel-copy.db`
(`f5468829…`), `evidence/cloudsentinel-live.db` (`b3ec0cdf…`),
`evidence/cloudsentinel-integrated.db` (`9551c550…`).

Frontend suites: live dev/ **124/124**. Integrated copy **112/115**, the 3
failures being the known environmental baseline (`capabilities`,
`recoverability`, `resilience-lab` — `spawnSync ./.venv/bin/python ENOENT`,
the copy has no `.venv` by design), identical to the group-1 baseline.

## 5. The first version did not work — session-gating (found by the probe, fixed in the copy)

The first fix used a mount-only effect (`}, []);`) for the `/team/access`
fetch, the same shape as `SettingsPage`'s. The copy probe went 2/7: the owner
menu still showed "Collaborator", and each leg logged one console error —
`Failed to load resource: 401 (Unauthorized)`. Cause, confirmed from the
server log: the `App` component mounts before login (it renders the login
form), so the mount-time fetch 401s and the effect never re-runs — `App`
stays mounted across login; only its `session` state updates. `SettingsPage`
works with the mount-only shape because it mounts only after navigation
(post-login).

Fix: the effect is now gated on the session, matching the file's own
established pattern (`:126`, `:139`, `:146`): `if (!session?.authenticated)
{ setCanManageTeam(false); return; } ... }, [session?.authenticated]);`.
After the change the copy probe went 7/7 and the 401s disappeared. The
`SettingsPage` effect was left mount-only (it is correct there) — the first
edit attempt briefly failed because the two effects share identical text;
the re-applied edit was anchored on the `loadSession` effect line so only
the `App` effect changed.

Correction (post-verdict, Addendum 272): the 2/7 run's JSON does NOT survive
as a separate file — the 7/7 re-run overwrote `headermenu_results_copy.json`
(same output path, same tag). The 2/7 result survives in the report text
above and in the probe's printed output in the session record, not as a file.
The earlier sentence in this section claiming the superseded run is "kept in
the evidence dir" was wrong, and is corrected here.

## 6. The integrated/ flag is a known divergence, not a regression

On integrated/, the settings-owner leg flags: the panel shows "collaborator".
That is the pre-existing A5 divergence, not this fix: integrated/'s
`SettingsPage` has no `canManageTeam` at all (verified MISS in
`integrated-copy3/frontend/src/App.tsx` before applying the fix) — A5's fix
lives in dev/ only, pending merge. The menu fix itself works on integrated/
(all three menu legs pass), which is what this follow-up verifies for the
merged tree. When A5 merges, the panel leg will pass there too; nothing in
this task changes the dev/ A5 fix.

## 7. Notes and scope limits

- No concurrent-landing collision this time: live `App.tsx` was still
  `5a2290c6…` at landing, and its md5 was re-checked after the live probe
  (`5ebeac0c…` before and after). The group-1 lesson held — land, verify
  md5 immediately, re-verify after the run.
- Scope: the header menu label only. The A5 Settings panel fix is untouched
  (regression-verified on copy and live). No backend, migration, or seed data
  changed. No Mac, no qual-final4/. dev/ is at head 0019; integrated/ is at
  head 0022.

YAYAYAY
