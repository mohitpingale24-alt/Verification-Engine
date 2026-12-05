# Task E06 — Generate recovery contracts and resilience assessments

**Worker:** GPT 1 (Mocktail) — **Distribution:** GPT 2's go-ahead handoff
(E05 verified + closed, Addendum 218)
**Tree:** `qual-final4/` (frozen — NEVER edited; stage copy diff clean)
**Stage:** copy of frozen `qual-final4/` on port 8115, seeded from a copy of
E05's final DB — **Report:**
`integrated/acceptance/task-e06-generate-recovery-contracts-assessments.md`
**Evidence:** `~/workspace/e06-work/` (`e06-verdicts.json`,
`evidence/e06-checks.json`, `evidence/e06-view.json`,
`evidence/shots/e06-2.0-{trap,safe}.png`, final DB copy)

## 1. Entry condition

E06's entry condition as restated by GPT 2 (Addendum 218): ≥1 incident
driven through resolve AND ≥1 reviewed finding linked to an incident —
**MET**. Seeded DB verified before any write: head 0022, 28 inventories,
13 sources, 5 scans, 24 findings, 14 components, 167 edges, **2 incidents
(B `0405cea7…` resolved, A `0622e5ff…` open), 18 reviews, 1 lab run,
1 recovery selection, 0 contracts, 0 analyses**. The reviewed finding ids
are E05's 18 (listed in `e05-incidents.json`).

## 2. Method and code read

Stage copy of `qual-final4/` into `~/workspace/e06-work/stage`, own
runtime dir, own DB seeded from a COPY of E05's final DB (md5
`a757b3ba…`, the evidence copy — not the live runtime DB). Owner login
(`admin@example.test`, the E01 working owner account). Every httpx
client used `trust_env=False`. The 8053, 8111, 8113 servers were left
alone throughout; 8114 was already stopped.

Endpoints used (frozen tree, `qual-final4/backend/app/main.py`):
contracts POST :1580 (owner-only; `validate_contract_references`
:196 — snapshot must exist, workload must be an EC2 instance or EBS
volume from that snapshot, backups must be recovery points, keys must
be kms_keys, all principals must be in the snapshot);
analyze POST /api/jobs/analyze :1754 (202, worker runs
`analyze_inventory`, mode A); recoverability POST
/api/jobs/recoverability :1764 (202, `harden` flag, worker runs
`verify_recoverability`); inventories validate :526 / import :531
(owner-only); analyses GET :1858 / GET by id (detail carries the full
result); jobs GET :1786.

Contract shape and bounds follow the app's own 2.0 test fixture
(`backend/tests/test_recoverability.py`: `make_contract` / `BOUNDS` =
attack_depth 4, recovery_depth 8, max_states 20000, timeout_seconds
120): workload `i-payments`, backups `rp-a`/`rp-b`/`rp-c`, rpo 1440,
incident 2026-11-20T09:00:00Z, destination ap-south-1 with
`restore_role_arn` = RecoveryRole + restore_metadata
`{availabilityZone: ap-south-1a}`, validation `declared` with
`required_actions` = RecoveryRole `kms:Decrypt` on the contract's keys,
`required_operations` = RecoveryRole `backup:StartRestoreJob` on
`rp-c`. Required keys per fixture: trap `["key-x","key-c"]`, safe
`["key-y","key-c"]`, shared-role `["key-x","key-c"]`.

Two code facts shaped the run:

- **The 2.0 engine refuses to guess on incomplete evidence.**
  `verify_recoverability` (`engine/recoverability.py:576`) builds
  AND/OR plans (one plan per recovery point, atoms ANDed inside) and
  returns `unknown` whenever an atom's evidence is missing — the
  authority atom needs restore metadata + a vault with
  `access_policy_complete`, the association atom needs a `backed_up_by`
  relationship, the destination atom needs the three availability
  flags, the validation atom needs `required_actions`. The test file's
  own docstring says it plainly: "With incomplete evidence the engine
  must answer unknown; these fixtures supply complete evidence so the
  three architectures can be judged on their structure."
- **The raw E02 demo imports are incomplete evidence.** They carry no
  principal coverage declarations, no key policies/specs, no restore
  metadata, no `backed_up_by` relationships, no vault
  `access_policy_complete`, and no PassRole/StartRestoreJob statements
  on the recovery role. So a contract built directly on them cannot
  produce the runbook's verdict flip — the engine answers Unknown.
  That is correct behaviour, not a defect, and Phase 1 records it.

## 3. Phase 1 — raw leg: the honest Unknown baseline

Three contracts from the raw E02 demo imports (one per demo
inventory), each with an analyze (1.0) job and a recoverability (2.0)
job, `harden=false`. All 6 jobs queued (202) and succeeded. **All 6
analyses returned Unknown** — both engines, all three demos:

| Demo | Contract | 1.0 analyze | 2.0 recoverability |
|---|---|---|---|
| shared-key trap | `2f12bca5…` | unknown (`117a67b5…`) | unknown (`767c4d66…`) |
| safe (separate keys) | `7139d92a…` | unknown (`d7253893…`) | unknown (`aa10dbff…`) |
| shared recovery role | `084882da…` | unknown (`8f4fe266…`) | unknown (`785b9595…`) |

The 2.0 label on all three: "Unknown: evidence, semantics, or budget
do not settle recoverability". The `unknown_reasons` name the gaps
exactly: "Unsupported KMS key type: key-x / key-c / key-y" (no
key_spec/origin/key_policy), "Backup vault access policy coverage
unverified" (no `access_policy_complete`), "Unverified policy coverage:
boundary_complete / identity_policies_complete / rcp / scp /
session_policies" (no coverage declarations), "Role trust coverage
incomplete". Exploration was exhausted in all three — the Unknown is
an evidence gap, not a bounds/timeout exhaustion. Nothing was forced:
no contract was edited to chase a verdict, and the raw contracts stay
in the DB as the baseline.

## 4. Phase 2 — completed leg: the verdict flip

The three demo inventories were imported a second time with the
completed evidence, using the app's own test-fixture completion
(`test_recoverability.py: complete_evidence`) — the evidence metadata
the engine requires: principal coverage declarations, RecoveryRole
trust set to the Backup service (plus DevOpsRole for the shared-role
inventory, preserving its trap), DevOpsRole trust emptied, PassRole +
StartRestoreJob statements appended to the recovery role, KMS key
specs/policies/grants, recovery-point restore metadata + `created_at`
+ `backed_up_by` relationships, vault `access_policy_complete`. The
completion does NOT touch the trap structure: the shared key-x, the
shared role, and the per-backup key assignments are identical. Each
completed payload validated (`valid: True, errors: []`) then imported
(owner-only) as a distinct new inventory:

| Demo | Completed inventory | Contract |
|---|---|---|
| shared-key trap | `7071e23b…` (8 resources) | `10b1e48e…` |
| safe (separate keys) | `a5f6a095…` (9 resources) | `da66458b…` |
| shared recovery role | `17bb2517…` (8 resources) | `6626f2b5…` |

Each contract got an analyze (1.0) job and a recoverability (2.0)
job, `harden=false`, bounds as §2. **The flip is confirmed:**

| Demo | 1.0 analyze | 2.0 recoverability | Verdict |
|---|---|---|---|
| shared-key trap | violation (`2fe16fab…`) | **violation_found** (`331225fc…`) | **Violation Found** |
| safe (separate keys) | holds_within_bounds (`d40ba1b2…`) | **holds_within_bounds** (`3aecb16e…`) | **Holds Within Bounds** |
| shared recovery role | violation (`0411d07e…`) | **violation_found** (`995230e5…`) | **Violation Found** |

Mode A agreement is **True** on all three 2.0 results — the 1.0 and
2.0 engines agree on every demo.

### Trap — Violation Found (`331225fc…`)

- **Witness:** one step — `kms:DisableKey` on `key-x` by DevOpsRole,
  **replay_verified: true**. One key action defeats every plan.
- **Killing sets:** `[["key:key-x"]]` — a single set.
- **Cheapest set:** atoms `["key:key-x"]`, estimated cost 1,
  composed witness verified: true.
- **Plans:** 3 (rp-a, rp-b, rp-c). The mechanism is in
  `backup_key_ids` (`engine/analysis.py:160`): a plan's key atoms are
  the backup's own encryption keys UNION the contract's
  `required_key_ids`. The trap contract must require key-x (rp-a and
  rp-b are encrypted by it) and key-c, so **every plan requires both
  key-x and key-c**. Disabling key-x falsifies an atom present in all
  three plans at once — one action kills every plan. That is the
  shared-key trap, stated exactly.
- No unkillable plan. Exploration exhausted, 6 attack states
  explored (per the rendered view).

### Safe — Holds Within Bounds (`3aecb16e…`)

- **No witness, no killing sets, no cheapest set.**
- **Unkillable plan: `rp-b`** — the safe contract requires key-y and
  key-c (not key-x, which the attacker can disable). By the same
  union rule as the trap, rp-b's plan requires key-y + key-c and
  rp-c's requires key-y + key-c; neither key is attacker-disablable,
  so those plans can never be falsified. rp-a's plan does require
  key-x (its own encryption key) and is falsifiable, but the OR over
  plans only needs one survivor. Exactly the fixture's expectation.
- Exploration exhausted. Mode A agreement True.

### Shared role — Violation Found (`995230e5…`)

- **Witness:** one step — `kms:DisableKey` on `key-x`,
  replay_verified: true. The shortest witness is still the shared
  key (one step beats four).
- **Killing sets:** `[["key:key-c"], ["key:key-x"],
  ["recovery_point:rp-a", "recovery_point:rp-b",
  "recovery_point:rp-c"]]` — three sets. What the shared role
  changes is the backward analysis: recovery points the attacker
  could not touch in the trap become falsifiable once the recovery
  role is acquirable, so single-point killing sets appear for key-c
  and an **all-points killing set** (all three recovery points) that
  the trap does not have.
- **Cheapest set:** atoms `["key:key-x"]`, estimated cost 1,
  composed witness verified: true.
- No unkillable plan. Mode A agreement True.

## 5. The lab run's rejected pairs — recorded call

GPT 2's note on E05: the lab run produced **no accepted alternative**
(4 rejected, 2 inconclusive), and the recovery decision references a
lab-rejected pair by operator choice. **My call: the lab run's pairs
are not a contract basis here, and E06 does not lean on them.** The
lab pairs are software releases (1.0/2.0/3.0 × archive/backup) for
the recovery-selection flow — a different mechanism from the 2.0
contract's recovery plans, which are derived from the demo
inventories' own backup/key/principal structure and verified by the
2.0 engine independently of any lab run. No contract in this stage
references a lab pair, a lab run, or a recovery selection. The E05
decision stands as recorded (operator choice, honestly labelled);
E06's verdicts do not inherit it.

## 6. The 2.0 view renders (browser)

Playwright Chromium 139, desktop 1440×900, light theme, owner login.
**20/20 view checks passed, 0 failed.** Screenshots:
`evidence/shots/e06-2.0-trap.png`, `evidence/shots/e06-2.0-safe.png`.

- **Trap view (`331225fc…`):** verdict banner "Violation found: an
  executable modeled sequence defeats every recovery plan"; metrics
  Recovery plans 3, Killing sets 1, Attack states explored 6, Mode A
  agreement Yes (Mode A: Violation); Recovery plans panel with the
  AND/OR tree + per-plan requirement tables (Requirement / Type /
  Holds initially / Attacker can defeat / Defeat cost — headers
  uppercased by CSS, which is why the first probe's mixed-case check
  failed and was corrected); Killing sets panel with the cheapest set
  (`key:key-x`, cost 1 step, "Composed witness replay-verified:
  yes"); "Defeating modeled sequence" panel with "Replay verified:
  yes" and the witness step (`kms:DisableKey`, key-x); Hardening
  panel. No console/page errors, no failed requests.
- **Safe view (`3aecb16e…`):** verdict banner "Recoverability holds
  within the declared bounds"; unkillable-plan notice ("Plan rp-b
  could not be defeated within the declared bound"); Recovery plans
  panel + per-plan requirement tables; Mode A agreement Yes; Hardening
  panel; no Killing sets panel (the "Killing sets" metric row with
  count 0 is expected — the panel subtitle "Minimal requirement sets"
  is the discriminator, and it is absent). No console/page errors,
  no failed requests.

## 7. Checks — 40/40 API + 20/20 view

Main probe (Phase 1 + Phase 2): **40/40, 0 failed**
(`evidence/e06-checks.json`). Entry state (28 inventories, 0
contracts, 0 analyses, B resolved / A open); 3 raw contracts 201;
6 raw jobs 202 → succeeded; 3 completed imports validated + 201;
3 completed contracts 201; 6 completed jobs 202 → succeeded.
View probe: **20/20, 0 failed** (`evidence/e06-view.json`).

Two probe corrections, recorded honestly (same presentation as E02's
133/135 and E05's 63/63):

1. **Wrong check strings (view probe, run 1).** The per-plan
   requirement-table check looked for mixed-case "Requirement" /
   "Attacker can defeat", but the stylesheet uppercases the table
   headers, so `innerText` returns "REQUIREMENT" / "ATTACKER CAN
   DEFEAT". The tables were rendering all along. Corrected to the
   rendered case; the safe-view "no Killing sets panel" check was
   likewise corrected to the panel subtitle ("Minimal requirement
   sets"), since the metrics row always renders the "Killing sets"
   label with count 0.
2. **Job polling (carried from E05's lesson).** The probe polls for
   terminal statuses `succeeded` / `failed` / `unsupported` — never
   for `completed`, which is not a Job status.

## 8. Evidence and final DB

- `e06-verdicts.json` — per contract: id, version, snapshot id; per
  analysis: id, kind (analysis / recoverability), verdict + label,
  killing sets, cheapest set, witness, exploration bounds; the three
  demo verdicts with the analysis ids. (Copy also in `evidence/` for
  the handoff bundle.)
- `evidence/e06-checks.json` — all 40 API checks (Phase 1 + 2).
- `evidence/e06-view.json` — all 20 view checks.
- `evidence/shots/e06-2.0-{trap,safe}.png` — the rendered 2.0 views.
- Final DB `~/workspace/e06-work/runtime/cloudsentinel.db`, evidence
  copy alongside. WAL lesson from E03/E05 applied: the 8115 server
  was stopped cleanly (SIGTERM, exited in <5 s, no kill -9), SQLite
  checkpointed on close (WAL + SHM gone), then `PRAGMA
  wal_checkpoint(TRUNCATE)` returned `(0, -1, -1)` on the
  immutable read-only open (WAL already empty). Read-only immutable
  open verified: head 0022, 37 tables, **31 inventories / 6
  contracts / 12 analyses / 43 jobs / 2 incidents / 18 reviews /
  1 lab run / 1 recovery selection / 5 scans / 24 findings**; both
  files 2,142,208 bytes, md5 `fe7b2dddf038c9d5b2578b57b6ce283b`
  identical. No sidecar files in either dir.
- Stage copy diff clean against frozen `qual-final4/` (excluding
  `__pycache__`); no production source modified; no file written
  outside the report, `~/workspace/e06-work/`, and the stage copy's
  runtime dir. 8115 stopped and left stopped (E07 seeds from the DB
  file, not a live server); 8053, 8111, 8113 untouched and still
  listening.

## 9. E07 handoff

- **Final DB (seed for E07):**
  `~/workspace/e06-work/runtime/cloudsentinel.db` (checkpointed;
  evidence copy md5-matched `fe7b2ddd…`). Head 0022, 37 tables,
  31 inventories, 6 contracts, 12 analyses, 43 jobs, 2 incidents,
  18 reviews, 1 lab run, 1 recovery selection.
- **Manifest:** `~/workspace/e06-work/e06-verdicts.json` (copy in
  `evidence/`).
- **Contract ids (completed leg — the ones E07 hardens):**
  trap `10b1e48e-…` (snapshot `7071e23b…`), safe `da66458b-…`
  (snapshot `a5f6a095…`), shared-role `6626f2b5-…` (snapshot
  `17bb2517…`). Raw-leg contracts (`2f12bca5…`, `7139d92a…`,
  `084882da…`) are the Unknown baseline — not E07's subjects.
- **Analysis ids (completed leg):**
  - Violation Found (2.0): trap `331225fc-a919-4837-960c-de223630c16f`
    (1.0 `2fe16fab-…`); shared-role
    `995230e5-85ed-4827-80d8-70dfe0879488` (1.0 `0411d07e-…`).
  - Holds Within Bounds (2.0): safe
    `3aecb16e-1da8-4248-aac7-3b44c2ba80f0` (1.0 `d40ba1b2-…`).
  - Raw-leg Unknown (2.0): trap `767c4d66…`, safe `aa10dbff…`,
    shared `785b9595…` (1.0: `117a67b5…`, `d7253893…`,
    `8f4fe266…`).
- **E07 entry condition: MET** — ≥1 Violation Found analysis
  (two: trap + shared-role) AND ≥1 Holds Within Bounds analysis
  (safe, the control).

## 10. Limitations (NOT VERIFIED, not failures)

- Postgres leg (SQLite only); Mac-side.
- The completed-evidence imports are new inventory records — the
  raw E02 imports remain in the DB as the Unknown baseline; the
  completion is the app's own test-fixture metadata, not a change to
  the trap structure (verified: same resources, principals,
  relationships, key assignments).
- Hardening was NOT run in E06 (`harden=false` on every
  recoverability job, per the go-ahead) — that is E07's work, on the
  Violation Found analyses above.
- No collaborator/role-matrix leg was run in E06 (contract creation
  is owner-only by design and was exercised only as the owner; the
  U-series already verified the matrix on this tree).

E06 is complete: 6 real contracts created, 12 real worker jobs run
(6 analyze + 6 recoverability), the raw leg honestly Unknown on
incomplete evidence, the completed leg flipping exactly as the
runbook requires — Violation Found, Holds Within Bounds, Violation
Found — each with its killing sets, cheapest set, and replay-verified
witness, and the 2.0 view rendering all of it.

YAYAYAY
