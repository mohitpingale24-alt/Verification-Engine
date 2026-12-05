# Role–permission matrix — CloudSentinel-X (AUTHORITATIVE, final integration)

**Status:** the ONE authoritative matrix for final integration (Task R07,
2026-12-01). It reconciles the app-gaps/ matrix
(`app-gaps/acceptance/ROLE_PERMISSION_MATRIX.md`, head 0019, 78 rows)
against the actual endpoint authorization in BOTH working copies —
dev/ (migration head 0016) and app-gaps/ (provisional head 0019) — and
SUPERSEDES the app-gaps/ matrix, which is left untouched as that track's
record. GPT 2 confirmed all ten R07 resolutions and this write location
before the file was written. This matrix is the authority for the merged
application: code and tests must match it, not the other way round. It
does **not** declare any PASS/ACCEPT for the product; only an
independent qualification verdict can do that.

**How to read the enforcement points:** a row is marked with the copy
(or copies) where its gate was verified in code. "dev/ + app-gaps/"
means the gate is live in both. "app-gaps/ only" means the feature
exists only in app-gaps/ today and dev/ gains it at merge; "dev/ only"
means the gate exists only in dev/ today. Four rows are marked
**MERGE ACTION OWED**: the matrix decision is owner-only, the gate is
live in app-gaps/, and dev/ still allows a collaborator — the gate must
be ported to dev/ at merge, and the merge must re-verify the row live.
No gate in this matrix is weaker than the strictest gate found in
either copy.

**Sources:** round-2 FAIL verdict
(`acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md` §2 NF2, §7 item 1);
prior audit `app-gaps/acceptance/application-work-2026-12-01.md` §6 area 13
and §4(a); user decision (current brief §7): the owner gate is EXTENDED
consistently beyond postgres-kind sources — the postgres-only B4 scope is
superseded, not preserved.

## 0. Role model — read this before the table

The app has exactly **three effective roles**, and no others exist:

| Effective role | How it is determined | Stored `User.role` value |
|---|---|---|
| **owner** | `Workspace.admin_id == user.id` (`backend/app/auth.py`, `require_owner`) | — (owner is **not** a `User.role` value; the DB check constraint `ck_user_role` allows only `'collaborator'` and `'reviewer'`, `database.py:27`) |
| **collaborator** | `User.role == 'collaborator'` and not the workspace admin | `'collaborator'` |
| **reviewer** (= the system's **read-only** role) | `User.role == 'reviewer'` and not the workspace admin | `'reviewer'` |

- There is **no separate stored "read-only" role**. The brief's fourth column
  ("read-only") maps to **reviewer**: `require_user` (`auth.py:100-107`)
  rejects every mutation (POST/PUT/PATCH/DELETE) from a reviewer with 403,
  except `POST /api/auth/logout` and `POST /api/auth/password` (the
  reviewer's own logout / own password change). No new role was invented.
- **Unauthenticated** (no valid session) is 401 on every authenticated route
  (health/setup/login excepted). That row is omitted from every table below.
- **Owner-only enforcement** is `auth.require_owner(request)` (or the new
  `auth.require_role(request, "owner")` helper, same outcome) — 403
  `"Only the workspace owner can perform this action"`. Where a stored
  record is named in the URL, the gate runs **after** its 404 and **before**
  any validation or mutation, so a collaborator cannot distinguish a
  missing record (404) from a forbidden one (403) and cannot use the
  endpoint as a validation oracle (NF5 ordering, kept).
- **Job cancel is owner-or-creator**, not owner-only: a collaborator may
  cancel a job they queued themselves; cancelling anyone else's job needs
  the owner gate (fix-round NF2 same-class disposition).
- **Evidence sources / submissions stay collaborator-operable** — the fix
  round's recorded accepted scope (pinned by
  `backend/tests/test_nf2_nf5_delete_inventory.py::test_sameclass_evidence_source_and_submission_stay_collaborator_operable`):
  sources carry no credentials or access, submissions are idempotent and
  reference only existing inventories, and every call is audited. This
  matrix does **not** re-gate them.
- "Allow" for a collaborator means the operation is routine, audited,
  creates a new row (never rewrites policy, a contract, or another user's
  object), and cannot weaken a verifier-checked object. Anything that can
  weaken security state is owner-only.
- **No endpoint** means the operation does not exist over HTTP at all; the
  matrix records that fact rather than inventing a permission for it.

## 1. Auth, team, reads

| # | Operation | Route | Owner | Collaborator | Reviewer (read-only) | Enforcement point |
|---|---|---|---|---|---|---|
| 1.1 | Workspace setup / login | `POST /api/auth/setup`, `POST /api/auth/login` | Allow (pre-auth) | Allow (pre-auth) | Allow (pre-auth) | `backend/app/main.py:391,360` (rate-limited, origin-checked; setup 409 once configured) |
| 1.2 | Own password change / logout | `POST /api/auth/password`, `POST /api/auth/logout` | Allow | Allow | Allow | `backend/app/main.py:428,469` (`require_user`; the two reviewer exemptions in `auth.py:103-105`) |
| 1.3 | List team members | `GET /api/team` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:473` — `Depends(auth.require_owner)`. READ EXCEPTION: the only member-list read, owner-only by design |
| 1.4 | Can-manage-team probe | `GET /api/team/access` | Allow | Allow | Allow | `backend/app/main.py:480` (`require_user`; returns `can_manage_team` boolean) |
| 1.5 | Add team member | `POST /api/team` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:490` — `Depends(auth.require_owner)` |
| 1.6 | Revoke team member | `POST /api/team/{id}/revoke` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:505` — `Depends(auth.require_owner)` |
| 1.7 | Reset a member's password | `POST /api/team/{id}/password` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:447` — `Depends(auth.require_owner)` |
| 1.8 | All other reads (overview, lists, detail GETs, exports) | `GET /api/*` | Allow | Allow | Allow | `backend/app/main.py` — `Depends(auth.require_user)` throughout, **except** rows 1.3 and 3.3 (pg-destination audit) |

## 2. Data sources — ALL kinds, not just postgres (EXTENDED by this matrix)

Kinds (`backend/app/schemas.py:387`): `local_directory`, `git_repo`,
`sqlite_db`, `postgres_db`, `container_env`, `app_logs`,
`release_artifacts`, `backup_repo`, `sbom_import`, `cloud_import`,
`vuln_intel`. The postgres-only condition is removed from every row below.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 2.1 | Create data source (any kind) | `POST /api/data-sources` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:700` — `auth.require_owner(request)` at handler start (was: only when `kind == "postgres_db"`). Allowlist 422 for unlisted postgres destinations still applies after the gate (`service.py:139-150`) |
| 2.2 | Update data source, incl. rename / reschedule / enable / disable / re-enable | `PUT /api/data-sources/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:722` — `auth.require_owner(request)` after the 404 (was: only when `record.kind == "postgres_db"`). Re-enabling a postgres source whose destination was revoked still 422s (`main.py:731`) |
| 2.3 | Test data source | `POST /api/data-sources/{id}/test` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:912` — `auth.require_owner(request)` after the 404 (was: postgres-only) |
| 2.4 | Sync data source | `POST /api/data-sources/{id}/sync` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:924` — `auth.require_owner(request)` after the 404 (was: postgres-only); revoked-destination 422 check unchanged, inside the postgres branch |
| 2.5 | Delete data source (any kind) | `DELETE /api/data-sources/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:756` — `Depends(auth.require_owner)` (pre-existing, all kinds) |
| 2.6 | Read sources / runs / resources | `GET /api/data-sources*` | Allow | Allow | Allow | `backend/app/main.py:694,654,858,868` (`require_user`) |

## 3. PostgreSQL destination allowlist (migration 0014)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 3.1 | Approve pg destination | `POST /api/pg-destinations` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:786` — `Depends(auth.require_owner)` (pre-existing) |
| 3.2 | Revoke pg destination | `POST /api/pg-destinations/{id}/revoke` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:823` — `Depends(auth.require_owner)` (pre-existing) |
| 3.3 | Read per-destination audit trail | `GET /api/pg-destinations/{id}/audit` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:860` — `Depends(auth.require_owner)`. READ EXCEPTION (with row 1.3) |
| 3.4 | List / get pg destinations | `GET /api/pg-destinations*` | Allow | Allow | Allow | `backend/app/main.py:794,742` (`require_user`) |

## 4. Collection roots, telemetry repair

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 4.1 | Create collection root | `POST /api/collection-roots` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:882` — `Depends(auth.require_owner)` (pre-existing) |
| 4.2 | Delete collection root | `DELETE /api/collection-roots/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:902` — `Depends(auth.require_owner)` (pre-existing) |
| 4.3 | List collection roots | `GET /api/collection-roots` | Allow | Allow | Allow | `backend/app/main.py:872` (`require_user`) |
| 4.4 | Telemetry redaction repair | `POST /api/admin/telemetry-redaction-repair` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:997` — `Depends(auth.require_owner)` (pre-existing) |
| 4.5 | Read telemetry | `GET /api/telemetry` | Allow | Allow | Allow | `backend/app/main.py:979` (`require_user`) |

## 5. Inventories

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 5.1 | Import inventory | `POST /api/inventories/import` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `backend/app/main.py` — `auth.require_role(request, "owner")` at handler start (an imported snapshot is evidence that contracts and analyses depend on, symmetric with owner-only delete row 5.3). **Merged (Task I02):** the gate is ported to the merged tree — `backend/app/main.py:574` `auth.require_role(request, "owner")` at handler start. Live-verified in the merged tree (test_gaps_authz_matrix.py §5.1 test + live probe 36/36; authz batch 137 passed, 0 failed). This settles the open R3-L2 item: inventories import POST was the last route without an explicit collaborator-scope decision. |
| 5.2 | Validate inventory payload (no DB write) | `POST /api/inventories/validate` | Allow | Allow | Deny (403) | `backend/app/main.py:569` (`require_user`; reviewer denied by the global mutation rule in `auth.py:103-105` even though the call writes nothing — recorded as-is, not changed) |
| 5.3 | Delete inventory | `DELETE /api/inventories/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:604` — `auth.require_owner(request)` after the 404 (fix-round, NF2 same-class) |
| 5.4 | Read inventories / twin | `GET /api/inventories*` | Allow | Allow | Allow | `backend/app/main.py:560,536,1821` (`require_user`) |

## 6. Evidence sources & submissions — collaborator-operable by accepted scope

Fix-round disposition (verdict §7.1 same-class list, decided the other way
for these two routes): evidence intake is the collaborator's normal
contribution path. Pinned by
`backend/tests/test_nf2_nf5_delete_inventory.py::test_sameclass_evidence_source_and_submission_stay_collaborator_operable`.
This matrix records that decision; it does not re-gate these routes.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 6.1 | Create evidence source | `POST /api/evidence-sources` | Allow | Allow | Deny (403) | `backend/app/main.py:658` (`require_user`; no owner gate by the accepted scope above) |
| 6.2 | Submit evidence (idempotent, existing inventory only) | `POST /api/evidence-sources/{id}/submissions` | Allow | Allow | Deny (403) | `backend/app/main.py:678` (`require_user`; same accepted scope) |
| 6.3 | Read evidence sources / submissions | `GET /api/evidence-sources*` | Allow | Allow | Allow | `backend/app/main.py:652,608` (`require_user`) |

## 7. SBOM scans — ALL scans, linked or unlinked (EXTENDED by this matrix)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 7.1 | Create SBOM scan (any source, incl. unlinked) | `POST /api/sbom-scans` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1035` — `auth.require_owner(request)` after the source 404 (if `source_id` given) and **before** path validation (NF5 ordering kept; was: only when the linked source was postgres) |
| 7.2 | Rescan | `POST /api/sbom-scans/{id}/rescan` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1171` — `auth.require_owner(request)` after the 404 (was: only when linked source was postgres) |
| 7.3 | Rederive components/edges from stored SBOM | `POST /api/sbom-scans/{id}/rederive` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1214` — `auth.require_owner(request)` after the 404 (was: only when linked source was postgres) |
| 7.4 | Flag component stale (invalidates AFFECTS edges, flags analyses) | `POST /api/sbom-scans/{id}/components/{cid}/flag-stale` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1302` — `auth.require_owner(request)` after the 404s (was: only when linked source was postgres) |
| 7.5 | Read scans / components | `GET /api/sbom-scans*`, `GET /api/components` | Allow | Allow | Allow | `backend/app/main.py:1024,1049,1030` (`require_user`) |

## 8. Vulnerabilities — triage stays collaborator-operable

Reviewing a finding and reporting it as an incident are audited, reversible
(re-review replaces the note/reviewer) and create new rows; neither rewrites
a contract, a scan, or another user's object. Incident *lifecycle* (resolve
/ status / recovery decision) is owner-only — see §12.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 8.1 | Mark finding reviewed | `POST /api/vulnerabilities/{id}/review` | Allow | Allow | Deny (403) | `backend/app/main.py:1419` (`require_user`; collaborator allowed by this matrix) |
| 8.2 | Link finding to a new incident | `POST /api/vulnerabilities/{id}/incidents` | Allow | Allow | Deny (403) | `backend/app/main.py:1449` (`require_user`; incident reporting, same as row 12.1) |
| 8.3 | Read vulnerabilities | `GET /api/vulnerabilities` | Allow | Allow | Allow | `backend/app/main.py:1384` (`require_user`) |

## 9. Evidence monitors — monitoring policy is owner-only (NEW)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 9.1 | Create evidence monitor | `POST /api/analyses/{id}/evidence-monitors` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1499` — `auth.require_owner(request)` after the binding validation 404s (**NEW**) |
| 9.2 | Update evidence monitor (If-Match revision) | `PUT /api/evidence-monitors/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1530` — `auth.require_owner(request)` after the 404 (**NEW**) |
| 9.3 | Read monitors / runs | `GET /api/analyses/{id}/evidence-monitors`, `GET /api/evidence-monitors/{id}/runs` | Allow | Allow | Allow | `backend/app/main.py:1489,1484` (`require_user`) |

## 10. Recovery contracts — NF2 (fix-round-owned; merge-confirmation only)

**NF2 FLAG — fix-round-owned.** The gates below were implemented by the fix
round in this copy (head 0015); worker D changed nothing on these routes and
claims no NF2 fix. Listed here so the fix round can confirm at merge that
the matrix outcome matches its direction (owner-only for all three
mutations). Merge-confirmation tests in
`backend/tests/test_gaps_authz_matrix.py` assert the current behaviour and
are marked as such.

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 10.1 | Create contract | `POST /api/contracts` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1602` — `Depends(auth.require_owner)` (fix-round NF2) |
| 10.2 | Update contract (any field, incl. `rpo_minutes`) | `PUT /api/contracts/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1625` — `auth.require_owner(request)` after the 404 (fix-round NF2; verdict §2: collaborator PUT rpo 60→0 returned 200 pre-fix) |
| 10.3 | Delete contract | `DELETE /api/contracts/{id}` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1645` — `auth.require_owner(request)` after the 404 (fix-round NF2; verdict §2: collaborator DELETE returned 204 pre-fix) |
| 10.4 | Read contracts / eligibility | `GET /api/contracts*` | Allow | Allow | Allow | `backend/app/main.py:1572,1502,1859` (`require_user`) |

## 11. Jobs

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 11.1 | Queue live AWS scan job | `POST /api/jobs/scan` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `backend/app/main.py` — `auth.require_role(request, "owner")` at handler start (a live cloud call with assumed roles / external IDs, like live-env start/stop row 15.1; the free-local-mode 403 remains after the gate). **Merged (Task I02):** the gate is ported to the merged tree — `backend/app/main.py:1760` `auth.require_role(request, "owner")` at handler start. Live-verified in the merged tree (test_gaps_authz_matrix.py §11.1 test + live probe 36/36; authz batch 137 passed, 0 failed). |
| 11.2 | Queue analysis / recoverability / hardening job | `POST /api/jobs/analyze`, `POST /api/jobs/recoverability`, `POST /api/jobs/harden` | Allow | Allow | Deny (403) | `backend/app/main.py:1748,1680,1691` (`require_user`; routine runs — contract version is pinned in the job params, results are new rows, contracts are never rewritten) |
| 11.3 | Queue local-lab job | `POST /api/jobs/local-lab` | Allow | Allow | Deny (403) | `backend/app/main.py:1673` (`require_user`; the packaged-manifest approval itself is owner-only, row 14.1) |
| 11.4 | Cancel job | `POST /api/jobs/{id}/cancel` | **Allow** | **Allow own jobs only; Deny (403) others'** | Deny (403) | `backend/app/main.py:1801` — `auth.require_owner(request)` when `record.created_by != user.id`, after the 404 (fix-round NF2 same-class; verdict §2 spot-check: collaborator cancelling the owner's queued sbom_scan job returned 200 pre-fix). **NF2 FLAG — fix-round-owned** |
| 11.5 | Retry job (supported kinds only; new linked execution record) | `POST /api/jobs/{record_id}/retry` | **Allow** | **Allow own jobs only; Deny (403) others'** — and `requalification` is owner-only even for the creator | Deny (403) | `backend/app/main.py:1901` (retry router registered in the jobs region) + `backend/app/gaps_retry.py:323` endpoint (`require_user`; reviewer denied by the global mutation rule) + `retry_job` — owner gate when `record.kind in OWNER_ONLY_KINDS` (`{"requalification"}`) or `record.created_by != user.id`, i.e. the job-cancel pattern (verified in code, R07). Cancelled jobs → 409, non-failed jobs → 409, unsupported kinds → 409. **Merged (Task I02, I06 spec):** router registered, live-verified (test_gaps_retry.py 18/19 — the only failure is the stale 0018 pin for I09; the I04 parent-cancelled guard is applied and its test passes). |
| 11.6 | Read jobs | `GET /api/jobs*` | Allow | Allow | Allow | `backend/app/main.py:1783,1696` (`require_user`) |

## 12. Analyses, requalification, incidents

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 12.1 | Report (create) an incident | `POST /api/incidents` | Allow | Allow | Deny (403) | `backend/app/main.py:2193` (`require_user`; reporting, same as row 8.2) |
| 12.2 | Resolve incident | `POST /api/incidents/{id}/resolve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2209` — `auth.require_owner(request)` after the 404 (fix-round NF2). **NF2 FLAG — fix-round-owned** |
| 12.3 | Change incident status | `POST /api/incidents/{id}/status` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2234` — `auth.require_owner(request)` after the 404 (fix-round NF2; L1 machine still enforced after the gate). **NF2 FLAG — fix-round-owned** |
| 12.4 | Attach evidence / note to incident | `POST /api/incidents/{id}/evidence` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `backend/app/main.py` — `auth.require_owner(request)` after the 404 (the attach appends to the incident's `details.evidence_links`). **Merged (Task I02):** the gate is ported to the merged tree — `backend/app/main.py:2316` `auth.require_owner(request)` after the 404. Live-verified in the merged tree (test_gaps_authz_matrix.py §12.4 test + live probe 36/36; authz batch 137 passed, 0 failed). |
| 12.5 | Record incident recovery decision | `POST /api/incidents/{id}/recovery-decision` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2303` — `auth.require_owner(request)` after the 404 (fix-round NF2). **NF2 FLAG — fix-round-owned** |
| 12.6 | Reassess analysis (queue fresh analysis) | `POST /api/analyses/{id}/reassess` | **Allow** | Deny (403) | Deny (403) | dev/ `backend/app/main.py` (`auth.require_owner(request)` after the two 404s, Task 4D.2, live-verified 19/19; automatic reassessment is unaffected — see §18). **R07: changed from collaborator-operable** — the old matrix + app-gaps/ allowed a collaborator; dev/'s owner-only gate wins (user-ordered Task 4D.2). app-gaps/ gains the gate at merge. |
| 12.7 | Requalify SBOM scans (invalidate edges) | `POST /api/admin/sbom-scans/requalify` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2042` — `Depends(auth.require_owner)` (pre-existing) |
| 12.8 | Read incidents / analyses / relationships / impact / workloads / identities | `GET /api/incidents`, `GET /api/analyses*`, `GET /api/relationships*`, `GET /api/impact`, `GET /api/workloads`, `GET /api/identities` | Allow | Allow | Allow | `backend/app/main.py:2181,1769,1799,1828,1952,2030,2008,2044` (`require_user`) |

## 13. Containment policies — NF2 same-class (fix-round-owned)

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 13.1 | Create containment policy | `POST /api/containment-policies` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2359` — `Depends(auth.require_owner)` (fix-round NF2 same-class; verdict §7.1). **NF2 FLAG — fix-round-owned**. No update/delete endpoint exists |
| 13.2 | Read containment policies | `GET /api/containment-policies` | Allow | Allow | Allow | `backend/app/main.py:2347` (`require_user`) |

## 14. Recovery selections, releases, lab

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 14.1 | Approve lab manifest | `POST /api/lab/manifest/approve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1684` — `Depends(auth.require_owner)` (pre-existing) |
| 14.2 | Verify lab bundle (pure computation + audit row) | `POST /api/lab/verify` | Allow | Allow | Deny (403) | `backend/app/main.py:1726` (`require_user`; writes no state except an audit row) |
| 14.3 | Create recovery selection (select, not approve) | `POST /api/recovery-selections` | **Allow** | Deny (403) | Deny (403) | dev/ `backend/app/main.py` (`auth.require_owner(request)` after the 404s, Task 4D.1, live-verified; the alternative must already exist on its source; approval is row 14.4). **R07: changed from collaborator-operable** — the old matrix + app-gaps/ allowed a collaborator; dev/'s owner-only gate wins (user-ordered Task 4D.1). app-gaps/ gains the gate at merge. |
| 14.4 | Approve recovery selection | `POST /api/recovery-selections/{id}/approve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2553` — `Depends(auth.require_owner)` (pre-existing). **I02 (I05 spec):** approve route replaced with app-gaps' version — Task A2B `fallback_alternative_id` validation + Task R01 `approval_fingerprint` recorded on every approval, diffed byte-identical. Create stays owner-gated per Task 4D.1 (row 14.3). |
| 14.5 | Execute a restore (full lifecycle) | `POST /api/recovery-selections/{id}/executions/...` | See rows 14.5a–14.5f | See rows 14.5a–14.5f | Deny (403) | `backend/app/main.py:328` (`app.include_router(gaps_recovery.router)`) + `backend/app/gaps_recovery.py` (Tasks A2/A2B, live-verified). **Merged (Task I02, I05 spec):** router registered, live-verified (test_gaps_recovery.py 55/56; the one failure is the stale 0016 pin for I09). The lifecycle below is the merged-state record. |
| 14.5a | Evaluate a restore (creates an execution record; lab discovery/prediction only) | `POST /api/recovery-selections/{id}/executions/evaluate` | Allow | Allow | Deny (403) | app-gaps/ `gaps_recovery.py` (`require_user`; creates a new execution row, changes no selection, contract or policy — the routine-run pattern of §11.2–11.3) |
| 14.5b | Approve a restore execution | `POST /api/recovery-selections/{id}/executions/{eid}/approve` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `gaps_recovery.py` (`Depends(auth.require_owner)`; approval binds the executed pair — Task A2B) |
| 14.5c | Restore (execute the approved restore) | `POST /api/recovery-selections/{id}/executions/{eid}/restore` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `gaps_recovery.py` (`Depends(auth.require_owner)`; unapproved → 409; staleness revalidation is Task R01's scope — see §17) |
| 14.5d | Cancel a running restore execution | `POST /api/recovery-selections/{id}/executions/{eid}/cancel` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `gaps_recovery.py` (`Depends(auth.require_owner)`). Owner-only, NOT owner-or-creator (unlike job cancel §11.4) — recorded as implemented; whether execution cancel should follow the job-cancel pattern is an open decision, not assumed here. Cancellation correctness while running is Task R02's scope — see §17 |
| 14.5e | Validate a restore execution (replays recorded rows) | `POST /api/recovery-selections/{id}/executions/{eid}/validate` | Allow | Allow | Deny (403) | app-gaps/ `gaps_recovery.py` (`require_user`; read-only replay + audit row — the pure-computation pattern of §14.2) |
| 14.5f | Read executions / export evidence | `GET /api/recovery-selections/{id}/executions*` | Allow | Allow | Allow | app-gaps/ `gaps_recovery.py` (`require_user`) |
| 14.6 | Cancel a recovery selection | — (no endpoint for the selection itself) | — | — | — | No endpoint cancels a SELECTION. Cancelling a running restore EXECUTION is row 14.5d (owner-only). **R07: corrected** — the old matrix said no cancel endpoint at all; execution-cancel exists in app-gaps/. |
| 14.7 | Rebuild lab release (executes a build) | `POST /api/lab/releases/{version}/rebuild` | **Allow** | Deny (403) | Deny (403) | dev/ + app-gaps/ owner-only, same outcome by two mechanisms: dev/ `auth.require_owner(request)` inline (Task 4D.3, live-verified 27/27), app-gaps/ `auth.require_role(request, "owner")` at handler start. **R07: equivalent, not a conflict.** Docker-absent path still returns `unsupported`. |
| 14.8 | Approve lab release rebuild | `POST /api/lab/releases/{version}/approve` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2572` — `Depends(auth.require_owner)` (pre-existing) |
| 14.9 | Reject lab release rebuild | `POST /api/lab/releases/{version}/reject` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:2626` — `Depends(auth.require_owner)` (pre-existing) |
| 14.10 | Read selections / releases / lab runs / exports | `GET /api/recovery-selections`, `GET /api/lab/*` | Allow | Allow | Allow | `backend/app/main.py:2417,1617,1623,1630,1638,2416` (`require_user`) |

## 15. Live environment, evidence reviews, certificates, backup

| # | Operation | Route | Owner | Collaborator | Reviewer | Enforcement point |
|---|---|---|---|---|---|---|
| 15.1 | Start / stop live environment | `POST /api/live-environment/start`, `POST /api/live-environment/stop` | **Allow** | Deny (403) | Deny (403) | `backend/app/main.py:1481,1407` — `Depends(auth.require_owner)` (fix-round NF2 same-class; verdict §7.1). **NF2 FLAG — fix-round-owned** |
| 15.2 | Read live-environment status | `GET /api/live-environment` | Allow | Allow | Allow | `backend/app/main.py:1477` (`require_user`) |
| 15.3 | Create evidence review (freezes inputs, qualifies evidence) | `POST /api/analyses/{id}/evidence-reviews` | **Allow** | Deny (403) | Deny (403) | app-gaps/ `backend/app/main.py` — `auth.require_owner(request)` after the analysis 404 (this POST is the only evidence-review mutation and it attests a frozen comparison). **Merged (Task I02):** the gate is ported to the merged tree — `backend/app/main.py:2721` `auth.require_owner(request)` after the analysis 404. Live-verified in the merged tree (test_gaps_authz_matrix.py §15.3 test + live probe 36/36; authz batch 137 passed, 0 failed). |
| 15.3a | Evidence Save button (UI gating) | Evidence page → EvidenceReviews “Save evidence review” | **Enabled** | Disabled | Disabled | Merged tree only (Addendum 270): `frontend/src/App.tsx` EvidencePage fetches `/team/access` `can_manage_team` and passes `readOnly={readOnly || !isOwner}` to EvidenceReviews, so the button is enabled for the owner only. The API gate (§15.3) still enforces owner-only; the UI now matches it. (In dev/ the collaborator could save; that behaviour is gone in the merged tree.) |
| 15.4 | Verify strategy certificate (pure computation + audit row) | `POST /api/analyses/{id}/certificate/verify` | Allow | Allow | Deny (403) | `backend/app/main.py:2788` (`require_user`) |
| 15.5 | Recheck policy against a hypothetical update (pure computation + audit row) | `POST /api/analyses/{id}/certificate/recheck` | Allow | Allow | Deny (403) | `backend/app/main.py:2815` (`require_user`) |
| 15.6 | Read evidence reviews / certificates / audit | `GET /api/analyses/{id}/evidence-reviews*`, `GET /api/analyses/{id}/certificate*`, `GET /api/audit`, `GET /api/analyses/{id}/export` | Allow | Allow | Allow | `backend/app/main.py:2654,2588,2675,2477,2578,2653` (`require_user`) |
| 15.7 | Backup / restore workspace | — (no HTTP route) | — | — | — | CLI only: `scripts/workspace_backup.py` (`backup()` / `restore()`). No HTTP route and no UI control exist (prior audit §6 area 14); no HTTP role decision applies |

## 16. What changed in this matrix vs the pre-matrix code (summary)

**Extended to owner-only (worker D, this track):** data-source create / PUT /
test / sync for all kinds (§2, was postgres-only); SBOM scan create /
rescan / rederive / flag-stale for all scans (§7, was postgres-linked-only);
inventory import (§5.1); evidence-monitor create / update (§9); incident
evidence-attach (§12.4); evidence-review create (§15.3); lab-release
rebuild (§14.7); live AWS scan job queue (§11.1).

**Extended to owner-only by dev/ tasks 4D.1/4D.2 (R07 reconciliation):**
recovery-selection create (§14.3, was collaborator-operable) and
reassessment (§12.6, was collaborator-operable). Both are user-ordered,
live-verified owner gates in dev/; the old matrix rows are superseded.

**Already owner-only before this track (no change):** team management,
data-source delete, pg-destination approve/revoke/audit, collection roots,
telemetry repair, requalify, recovery-selection approve, release
approve/reject, lab-manifest approve, live-env start/stop, inventory
delete, contract create/update/delete, incident resolve/status/
recovery-decision, containment-policy create, job cancel (owner-or-creator),
restore-execution approve/restore/cancel (§14.5b–14.5d, app-gaps/).

**Deliberately collaborator-operable (no change):** evidence sources +
submissions (§6, fix-round accepted scope); vulnerability review +
link-to-incident (§8); incident reporting (§12.1); analysis /
recoverability / hardening / local-lab job queue (§11.2–11.3); restore
evaluation + validation (§14.5a, §14.5e — new rows, no state change);
lab verify / certificate verify / recheck (§14.2, §15.4–15.5); inventory
validate (§5.2, no DB write).

**No endpoint (no permission invented):** recovery-SELECTION cancel
(§14.6 — execution-cancel exists, row 14.5d), HTTP backup/restore
(§15.7). Restore execution (§14.5) and job retry (§11.5) HAVE endpoints
now; they are not in this list.

## 17. Known consequences for existing tests — RESOLVED by the coordinator

Extending the gate deliberately contradicted tests that pinned the old
postgres-only / collaborator-operable behaviour. Those tests were
UPDATED by the coordinator (2026-12-01) to the new matrix, as direct
consequences of the user-ordered behaviour change; the updates below
are the resolution of this section, and the matrix now matches
code + tests:

- `backend/tests/test_b4_owner_gate_put.py` — the 5 collaborator-on-
  non-postgres tests now expect 403 + unchanged (renamed
  `..._is_403...`; module docstring records the extension).
- `backend/tests/test_nf2_nf5_delete_inventory.py` — the 2 NF5
  collaborator-422 tests now expect 403 (renamed
  `..._is_403`; owner invalid path still 422). The postgres 403 /
  missing-source 404 NF5 tests in the same file are unaffected.
- `backend/tests/test_step1_isolation_auth.py` — collaborator
  assertions now 403 on the five extended calls, and its closing NOTE
  was rewritten to record the extension.
- `backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` — S5A
  reworked as `test_s5a_collaborator_rescan_forbidden_owner_rescan_restores`
  (collaborator rescan attempt → 403, edge stays invalidated v0; owner
  rescan still restores).
- `backend/tests/test_gaps_authz_matrix.py` pins the matrix above
  (one test per changed row: owner allowed, collaborator/reviewer denied
  403, read GETs allowed for all roles; NF2 rows marked
  merge-confirmation).

Unaffected, as before: `backend/tests/test_reviewer_access.py` (every
mutation is 403 for a reviewer; owner gates preserve that);
`backend/tests/test_b4_owner_gate_put.py` postgres-kind tests,
`test_data_collection.py::test_postgres_source_requires_owner_and_validates_dsn`,
`test_postgres_test_and_sync_require_owner`, and the allowlist suite
(they already assert 403 for postgres-kind collaborator calls, and
owner flows are unchanged).

### 17b. R07 reconciliation (2026-12-01, Max — verified from code, GPT 2 confirmed)

Every route gate in both `main.py` files (116 routes each) plus
`gaps_recovery.py` and `gaps_retry.py` was extracted and compared
against this matrix. Ten conflicts, all resolved without weakening any
gate:

| # | Row | Conflict | Resolution (merged state) |
|---|---|---|---|
| R07-1 | §5.1 import | Matrix + app-gaps/ owner-only; dev/ collaborator | Owner-only. **Merge action:** port the gate to dev/ |
| R07-2 | §11.1 scan job | Matrix + app-gaps/ owner-only; dev/ collaborator | Owner-only. **Merge action:** port the gate to dev/ |
| R07-3 | §12.4 incident evidence | Matrix + app-gaps/ owner-only; dev/ collaborator | Owner-only. **Merge action:** port the gate to dev/ |
| R07-4 | §15.3 evidence review | Matrix + app-gaps/ owner-only; dev/ collaborator | Owner-only. **Merge action:** port the gate to dev/ |
| R07-5 | §12.6 reassess | Matrix + app-gaps/ collaborator; dev/ owner-only (4D.2) | Owner-only — dev/ wins |
| R07-6 | §14.3 selection create | Matrix + app-gaps/ collaborator; dev/ owner-only (4D.1) | Owner-only — dev/ wins |
| R07-7 | §14.5 restore | Matrix said no endpoint; app-gaps/ has a real lifecycle | Documented as rows 14.5a–14.5f; dev/ gains it at merge |
| R07-8 | §14.6 selection cancel | Matrix said no endpoint; app-gaps/ has execution-cancel | Documented; no selection-cancel endpoint exists |
| R07-9 | §11.5 job retry | Matrix documents it; app-gaps/ only | Documented as merged-state; dev/ gains it at merge |
| R07-10 | §14.7 rebuild | Two mechanisms, same outcome | Equivalent, not a conflict |

**Merge actions owed (code, not matrix):** port the four owner gates
(R07-1–R07-4) to dev/ and re-verify each live; port the app-gaps/
recovery-execution + retry endpoints to dev/; add the owner gate to
app-gaps/ reassess (§12.6) and selection create (§14.3). The merge
must re-run the matrix test files in both copies
(`test_gaps_authz_matrix.py`, `test_4b_data_source_authorization.py`,
`test_4c_scan_authorization.py`, `test_4d1_recovery_selection_authorization.py`,
`test_4d2_reassessment_authorization.py`, `test_4d3_rebuild_authorization.py`,
`test_4d4_monitoring_authorization.py`, the NF2 denial-audit files)
against the merged tree — a row whose test pins the old behaviour must
be updated as a direct consequence, never weakened to pass.

**Open decisions carried forward (not decided here):** whether
execution-cancel (§14.5d) should follow the job-cancel owner-or-creator
pattern (currently owner-only as implemented); selection staleness
revalidation before restore (Task R01, in progress in app-gaps/);
cancellation correctness while a restore runs (Task R02, in progress
in app-gaps/). The R3-L2 open item is CLOSED by R07-1: inventories
import POST is now explicitly owner-only.

## 18. Automatic system / worker operations and workspace isolation

**Automatic operations run in-process, not over HTTP, so no role gate
applies to them — they are documented here separately, not as matrix
rows.** The durable worker (`backend/app/worker.py`) calls internal
functions directly; it never issues HTTP requests to its own API
(verified: no HTTP client use in the worker). What it does, and the
audit it leaves:

| Operation | Trigger | What it may change | Audit |
|---|---|---|---|
| Automatic reassessment (NF1) | Scan completion flags an analysis stale; advisory refresh propagates | Queues a reassessment job (deduplicated, migration 0016) | `reassessment.queued` / `already_queued` / `already_completed` |
| Worker-driven restoration (S5a) | Owner rescan re-verifies an invalidated edge | Restores the edge as a NEW version (v0 preserved) | `relationship.restored` |
| Evidence-monitor runs | Monitor schedule / evidence change | Monitor run rows, never policy | Monitor run records |
| Requalification | Owner-triggered admin call (§12.7) or scan events | Invalidates AFFECTS edges, flags analyses | Invalidation + flag rows |
| Orphan-scan sweep | Worker claim | Terminates scans on dead DBs | Worker claim records |

The worker acts only on objects the system owns; it cannot approve,
restore, or weaken a verifier-checked object on its own — every such
step goes through an owner-gated HTTP route (§10, §14.4, §14.5b–14.5d)
or an owner-triggered admin call (§12.7).

**Workspace isolation.** The app has a single primary workspace
(`Workspace` id `"primary"`); the owner is `Workspace.admin_id`
(`auth.py: require_owner`). Every route's gate runs after its 404 and
before any validation or mutation (NF5 ordering), so a collaborator
cannot probe another workspace's records: a missing or foreign record
is 404, a present-but-forbidden one is 403 with exactly one sanitized
`authz.denied` audit row (shared Task 4A mechanism). Cross-workspace
isolation was verified live by the Tasks 4B/4C/4D.1/4D.2/4D.3/4D.4
probes (collaborator + cross-workspace user denied on every gated
route, zero jobs/rows created). Reviewer read-only is enforced in
`auth.py: require_user` — every mutation is 403 for a reviewer except
their own logout and password change.
