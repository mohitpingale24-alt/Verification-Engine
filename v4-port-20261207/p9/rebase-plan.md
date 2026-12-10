# P9 landing — diff/rebase plan (VM build → Mac checkout)

Status: PREP ONLY. No Mac file has been touched; no landing has happened.
MacBook verifies the P9 build first, and the rebase happens only after
that. This plan is the rebase the landing hold will execute.

Build: `~/workspace/v4-work/p9-operational-lab/work/` (VM only, 9 P9
tests passed, full L1–L11 run holds_within_bounds in 41.3 s).
Design: verified PASS, Addendum 349; Mohit accepted all rulings.
Notes: `~/workspace/v4-work/p9-operational-lab/p9-lab-notes.md`.

## Basis — Mac files read fresh

Read 2026-12-07 ~13:07–13:20 UTC from the Mac checkout
`/Users/mohit/College/ERI-v4` (files-only reads + uploads; the Mac
timed out on four calls mid-read and recovered — the four timeouts
were all reads, no writes, nothing was retried into a write).
Copies kept here for the rebaser: `mac-current/` (11 files) and the
Mac→VM diffs in `diffs/`.

| Mac file | size | md5 |
|---|---|---|
| backend/app/main.py | 181,165 B | 408b3a22ce07764b03f22c134cad0120 |
| backend/app/worker.py | 56,385 B | 4e430d169cf3794e527fba6f9e95556b |
| backend/app/database.py | 45,895 B | 351686bab291c4952cc4b3c00de76933 |
| backend/validation/manifests.py | 5,532 B | 0ddfc60d9834f118123ea284e8c77d45 |
| backend/app/requalification.py | 37,308 B | b1f578d75fc25716d6490a573f644fc6 |
| backend/app/change_detection.py | 4,774 B | cbe0b715913e3baae836ad905f995e9c |
| backend/app/policy_synthesis.py | 75,316 B | b64cb0152ce314d182ed1c6778e00926 |
| backend/tests/test_evidence_review_migration.py | 10,413 B | ddad0bf3b5d4631de6e11b1cacdd2efc |
| backend/tests/test_evidence_monitoring_migration.py | 10,696 B | 1590515e053162df189e35c57320b1b2 |
| backend/tests/test_step2a_relationships.py | 51,184 B | 89d85bd8a3f6057eda3056134b5dcb20 |
| backend/migrations/versions/0026_service_identity_relationships.py | 3,781 B | 43fda49dccbf1a17d73905e4e3b67e66 |

Confirmed absent on the Mac (read returned not_found):
`backend/app/operational_lab.py`, `backend/tests/test_p9_lab.py`.
Confirmed present: `backend/tests/test_mac_service_identity.py`
(326 lines) — the SI writer tests live there on the Mac.
Mac migration head: **0026** (`0026_service_identity_relationships.py`,
down_revision 0025). No 0027 exists on the Mac.

## Headline findings — these change the build, not just the rebase

### A. L5/L7 will raise on the Mac as written: P5 is schema 7 there

The Mac's `policy_synthesis.py` has
`SUPPORTED_GRAPH_SCHEMA_VERSION = 7` and
`SUPPORTED_EXPOSURE_SCHEMA_VERSION = 7` (the VM base has 6 both).
`validate_graph` raises `SynthesisError("Unsupported security-graph
schema version: 6 (this synthesis supports 7)")` and
`validate_findings` does the same for exposure schema 6
(`policy_synthesis.py:211-214, 269-272`).

The lab's `_p5_graph_from_projection` stamps `"schema_version": 6`
and `_p5_findings` stamps `"schema_version": 6` — the schema-6
conversion was a recorded deviation that existed only because the VM
base's P5 module supported schema 6. On the Mac it is wrong: L5 and
L7 fail at the first P5 call.

Rebase fix: stamp 7 on the converted entity shape — the exact change
is designed in `fix-designs.md` §A (two literals in
`_p5_graph_from_projection` and `_p5_findings` + the docstring; the
validator's code was read and the shape is accepted at schema 7).
Then re-run L5/L7 on the Mac. (CORRECTED 2026-12-07 ~13:56 UTC: the
app-pin re-pin has LANDED — the Mac's `validate_graph` docstring now
says "(schema 7)" at line 201, app pin `c7c727d1…`. The earlier note
that it still said schema 6 was true at the 13:07 UTC read and is now
stale. The rebase touches `policy_synthesis.py` not at all.)

### B. L10 will fail on the Mac as written: the re-check + the stale mapping

The Mac's `run_p8_requalification` (37,308 B, 748 lines) differs
from the VM's (696 lines) in ~305 diff lines, in BOTH directions —
neither copy is simply newer. Two Mac behaviours the VM lacks break
L10's `state_after == "requalified"` assertion:

1. **Post-rerun dependency re-check.** After every successful rerun
   the Mac re-fetches live hashes and flips the outcome to
   `"unknown"` if any manifest dependency is unreadable or changed
   (`requalification.py`, in the run loop after `execute_rerun`).
   The VM has no such check. The L2 manifest carries a
   `finding:<id>` dependency (needed by `fetch_rerun_inputs` for the
   recorrelate identity), and `fetch_current_hashes` has no `finding`
   reader on either machine — it returns `None` for it (docstring:
   "None when the row cannot be read at all"). The recorrelate rerun
   returns verdict `"exposed"` on a match, which is not in the
   excluded set, so the re-check runs and flips it to unknown.
2. **Stricter state mapping.** The Mac maps `{"stale", "unknown",
   "reassessment_queued"}` → `"stale"`; the VM maps only `"stale"`
   → `"stale"` (an unknown verdict lands as `"requalified"` on the
   VM). So the flipped unknown becomes `state_after == "stale"` on
   the Mac, and L10's assertion fails.

Also relevant: the Mac writes P8 run rows only after each rerun
completes (the VM writes stale pre-rows first, then updates them);
the Mac's `guard` parameter is optional (`guard=None`), so the lab's
guard-less `run_p8_requalification` call works unchanged; the Mac's
planner checks the index bound first and computes preservation
failures up front via `_dependent_closure`, while the VM checks
preservation per-manifest in the loop. The return shape is the same
(`{job_message, decision, rows}`); the job_message wording differs
(Mac: "Checked N result(s), M requalified: ..."; VM: "Requalified N
result(s): ...") — the P9 test does not assert the wording.

Fix options, for MacBook to rule on (the rebase does not decide):
(a) add a `finding` reader to `fetch_current_hashes` — the finding
row exists (VulnerabilityFinding), its identity hash is computable;
this is a P8 change, and it also fixes the fresh-manifest `None` the
build notes already record; (b) drop the `finding:` dep from the L2
manifest — but `fetch_rerun_inputs` needs it for the recorrelate
identity, so the rerun would need another way to get the identity;
(c) weaken L10's expectation — weaker evidence, not recommended.
Recommended: (a), ruled by MacBook. Whichever is chosen, L10 must be
re-run on the Mac; its VM pass does not transfer.

### C. The Mac's P8 requalification routes are newer — do not carry the VM's over

The Mac's `requalification_history` / `requalification_runs` routes
have pagination (cursor, limit) and the `re_run_output["verdict"]`
column; the VM's are the older simple versions. The rebase keeps the
Mac's routes untouched. (Same rule throughout: the Mac's file is the
base; only the P9 hunks move.)

## Per-file verdicts

| File | Verdict | What moves / what stays |
|---|---|---|
| `backend/app/operational_lab.py` | **Needs rebase** (new file) | New file, but fix finding A (schema-6 conversion) and finding B (L10) before it counts. Also: `change_detection.py` is byte-identical on the Mac (md5 match), so L9 is safe; `guard` is optional on the Mac, so the L10 call signature is fine. |
| `backend/migrations/versions/0027_p9_lab_runs.py` | **Clean** (new file) | Copy as-is. `revision = "0027"`, `down_revision = "0026"` — the Mac head is 0026, so the chain holds. See §Migration below. |
| `backend/tests/test_p9_lab.py` | **Needs rebase** (new file) | Copy as-is, then re-run on the Mac: L5/L7 (finding A) and L10 (finding B) must pass there. No Mac conflict (file absent). |
| `backend/app/database.py` | **Needs rebase** | Add the `P9LabRun` model (VM lines after `P8RequalificationRun`, Mac line 220; insert before `class DataSource`, Mac line 251). KEEP the Mac's `collector_kind` column on Inventory (Mac line 57) — Mac drift from its 0026 migration; the VM base predates it. |
| `backend/app/worker.py` | **Needs rebase** | Add the `p9_lab_run` branch after the Mac's `p8_requalification` branch (ends Mac line 716, `job_message = outcome["job_message"]`), before `elif kind == "reassessment":` (Mac line 718). Anchor on the Mac's branch text — it carries `guard_requalification_write`, which the VM's lacks. KEEP all Mac-only code: the whole P5 synthesis worker (`_policy_synthesis_*` + `run_policy_synthesis`, Mac lines 74-...), the `threat_intel_refresh` branch (Mac line 661), the `policy_synthesis` branch (Mac line 803), the P8 schedule poll. |
| `backend/app/main.py` | **Needs rebase** | Add the three P9 routes between the local-lab evidence return (Mac line 1776) and `@app.post("/api/lab/verify")` (Mac line 1778), and add `P9LabRun` to the import at Mac line 33 (`from .database import P8RequalificationRun, PgDestination, PgDestinationAudit`). KEEP the Mac's P5 propose/poll/preview routes (Mac lines 1821+), the defensive-counterfactual route, the threat-intel + formal-verification router includes, and the newer P8 history/runs routes. |
| `backend/validation/manifests.py` | **Clean** | Add `"lab_run"` to `RECORD_KINDS` (Mac lines 29-36, after `"monitor_verdict"`), with the VM's comment. No Mac drift in this file. |
| `backend/tests/test_evidence_review_migration.py` | **Clean** | One line: Mac line 121, `"0026"` → `"0027"`. |
| `backend/tests/test_evidence_monitoring_migration.py` | **Clean** | One line: Mac line 74, `"0026"` → `"0027"`. |
| `backend/tests/test_step2a_relationships.py` | **Needs rebase** | Two assertions `"0026"` → `"0027"` (Mac lines 844, 900) and rename `test_fresh_head_0022_schema` → `test_fresh_head_0027_schema` (Mac line 885; the Mac's name is stale from the 0022 era). Do NOT carry the VM's 189-line P2 SERVICE_IDENTITY writer-test block (VM lines 908-1099) — it is not a P9 change; those tests live on the Mac in `test_mac_service_identity.py`. |
| `backend/migrations/versions/0026_service_identity_relationships.py` | **No change** | The Mac's 0026 stays exactly as it is. It is a SUPERSET of the VM's `0026_service_identity_projection.py`: same revision/down_revision (0026/0025), same CHECK widening, plus the `collector_kind` column + backfill and a stricter SERVICE_IDENTITY backfill (verified-collection check + label validation). The VM's 0026 file is superseded and must NOT be copied over the Mac's. |
| `backend/app/requalification.py` | **No change from P9** | Not a P9 file. Drift is Mac-side P8 evolution (finding B); the lab calls it guard-less, which the Mac accepts. |
| `backend/app/change_detection.py` | **No change** | Byte-identical (md5 `cbe0b715…` both). |
| `backend/app/policy_synthesis.py` | **No change from P9** | Not a P9 file. Mac is schema 7 (finding A); the lab adapts to it, not the reverse. |

## Mac drift since the VM base (preserve all of it)

The VM base tree predates these Mac landings; the diffs prove each
one. The rebase preserves every item — a P9 change that overwrites
any of them is a defect:

- P5 routes + worker (`policy_synthesis` propose/poll/preview,
  `run_policy_synthesis` + helpers) — landed via Hold 10; the VM
  tree has none of them, which is why its 5 P5 route tests fail 405.
- P6 threat-intel wiring (migration 0024): routes + router include
  + `threat_intel_refresh` worker branch.
- Formal Verification workbench router include.
- P3 slice 5 defensive-counterfactual route.
- Newer P8 requalification history/runs routes (pagination, verdict
  column) + the lease-guard `guard_requalification_write` + the P8
  schedule poll (`queue_due_formal_backstop`,
  `queue_recovery_contract_drift`).
- SERVICE_IDENTITY 0026 superset (collector_kind column + backfill).
- Reworked `requalification.py` (guard, stricter bound, closure
  helper, profile-manifest fetcher, post-rerun re-check, stricter
  stale mapping, qualified-count audit).
- P5 schema 7 (`SUPPORTED_GRAPH_SCHEMA_VERSION = 7`,
  `SUPPORTED_EXPOSURE_SCHEMA_VERSION = 7`).

## Migration-number resolution — the 0027 collision

**P9 keeps 0027. Beta's P5 proposals-table migration takes 0028
(down_revision 0027) when it is implemented.**

The collision: P9's migration is `0027_p9_lab_runs.py`
(down_revision 0026), and Beta's P5 action-space design
(`~/workspace/v4-work/p5-action-space/p5-action-space-design.md`
§2.5, §6) also names migration `0027` (down_revision 0026) for the
`proposals` table. Both cannot land as 0027; the Mac head is 0026
today, so the next migration to land takes 0027 and the one after
takes 0028.

Why P9 lands first (assumption for the plan; MacBook rules the
landing order):

1. P9 is BUILT: code + migration + 9 tests, verified end to end in
   the VM, awaiting only MacBook's verification of the build. Beta's
   proposals table is DESIGN-ONLY: the design itself still needs
   MacBook verification before any implementation begins, so its
   landing path is strictly longer.
2. Renumbering P9 invalidates verified work: the migration file, the
   three head-pin test assertions and the full P9 suite (145 s) were
   all run against 0027. Renumbering Beta's is a doc edit (design
   §2.5 + §6 + the register) — no code exists yet.
3. Beta's own design anticipates this: §6 says "the implementation
   confirms the exact files against the Mac at build time", and D5
   (landing order) is explicitly undecided in the design — the design
   recommends the table first but does not decide it.

Exact steps when Beta's proposals migration is implemented:

1. Name it `0028_proposals.py` (or the implementer's chosen name),
   `revision = "0028"`, `down_revision = "0027"`.
2. Its head-pin assertions move `0027` → `0028` in the same three
   test files (evidence-review, evidence-monitoring, step2a) — the
   same three files P9 touched.
3. Its downgrade refuses if any proposal row exists (mirroring the
   0026/0027 precedent).
4. If the landing order flips (Beta lands before P9 — only by
   MacBook's ruling), then P9 takes 0028 instead: rename
   `0027_p9_lab_runs.py` → `0028_p9_lab_runs.py`, `revision`
   `0027` → `0028`, `down_revision` `0026` → `0027`, the three
   head-pin assertions `0027` → `0028`, re-run the full P9 suite
   (it must pass again before the landing counts), and update
   `p9-lab-notes.md` + MEMORY.md. The P9 code itself needs no
   change — the revision number is not referenced anywhere in
   `operational_lab.py` or the routes.

## Exact rebase steps (in order, after MacBook verifies the build)

All edits are on the Mac, under a numbered hold + go-ahead per Mac
touch (a hold is opened for the landing, never skipped). Work from
the Mac files in `mac-current/` as the base — never copy a VM file
over a Mac file whole.

1. **New files** (copy from the VM work tree, then fix):
   - `backend/app/operational_lab.py` — copy, then apply finding A
     (adapt the schema-6 conversion to the Mac's schema-7 validator)
     and finding B (L10 — per MacBook's ruling on the fix).
   - `backend/migrations/versions/0027_p9_lab_runs.py` — copy as-is.
   - `backend/tests/test_p9_lab.py` — copy as-is.
2. **database.py** — insert the `P9LabRun` model after
   `P8RequalificationRun` (before `class DataSource`). Verify
   `collector_kind` is still present afterwards.
3. **worker.py** — insert the `p9_lab_run` branch after the Mac's
   p8 branch (before `elif kind == "reassessment":`, Mac line 718).
   Take the branch text from the VM's `worker.py`; do not touch the
   Mac's P5/threat-intel/schedule code.
4. **main.py** — insert the three P9 routes before `lab_verify`
   (Mac line 1778); add `P9LabRun` to the line-33 import.
5. **manifests.py** — add `"lab_run"` to `RECORD_KINDS` with the
   VM's comment.
6. **Head-pin tests** — the three single-line bumps + the step2a
   rename (see the per-file table). Do not copy the VM's SI
   writer-test block.
7. **Do not touch**: the Mac's 0026 migration, `requalification.py`,
   `change_detection.py`, `policy_synthesis.py`, or any P5/P6/P8
   route, worker branch, or model.
8. **Verify on the Mac** (Mohit pastes commands, one at a time):
   - `alembic upgrade head` on a disposable copy — head must read
     0027; fresh-head + metadata comparison must pass.
   - Full P9 suite `backend/tests/test_p9_lab.py` — 9 passed. L5/L7
     (finding A) and L10 (finding B) are the two that must pass on
     the Mac; their VM passes do not transfer.
   - Regression set from the build notes (3.0 lab, exposure, P5,
     recoverability, P8 requalification, migration/head, step2a) —
     expect the same shape as the VM run (251 passed / 2 skipped /
     5 failed), except the 5 P5 route tests should now PASS on the
     Mac (the routes exist there) — if they still fail, that is a
     new finding, not the known VM gap.
   - One fresh lab run end to end + export inspection (hashes,
     cover page, Gate 17, no secrets).
9. **MacBook verifies the rebase** before it counts as landed
   (diff the landed Mac files against this plan + re-run the suite).
   Then record the landing (commit, Addendum, MEMORY.md) and close
   the hold.

## Open items for MacBook / the landing hold

- Rule on finding B's fix: add a `finding` reader to
  `fetch_current_hashes`, or another route.
- Rule on the landing order (P9 first as assumed here, or Beta
  first — which renumbers P9 to 0028 per the steps above).
- Confirm the schema-7 shape `validate_graph` expects, so finding
  A's adaptation is exact.
- The app-pin re-pin (validate_graph docstring, 657eec52… →
  c7c727d1…) has LANDED (confirmed 2026-12-07 ~13:56 UTC — the
  docstring now says schema 7). No action: the rebase touches
  `policy_synthesis.py` not at all, and the pin value is now the
  landed one.
- Fix B's design is written (`fix-designs.md` §B): the recommended
  option is the identity-hash finding reader, with the alternatives
  and the advisory-reader side finding. MacBook rules on the option
  before the landing hold applies it.
