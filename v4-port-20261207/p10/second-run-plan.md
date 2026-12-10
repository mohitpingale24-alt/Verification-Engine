# P10 real second run — measurement plan for D7 / D10 / D9

**Status: PLAN ONLY. No run has happened. No Mac touch.**
This plan is ready to execute the moment the P9 lab lands on the
Mac and the proposals table is implemented. It is written from
the dry run (`dry-run-20261207-vm1`), which proved the D7/D10
measurement code works end to end and checked the D9 inputs
honestly — the real run re-runs that code against the landed Mac
lab, with its own run id, and must not copy a single dry-run
number into its records.

- Work dir: `~/workspace/v4-work/p10-research-evaluation/`
- Runner: `/home/hatch/workspace/eri_data_collection/dev/.venv/bin/python`
  (Z3 5.4.1). System python3 lacks pytest here; do not use it.
- Run id: chosen at run time, `run-<yyyymmdd>-maclab1` (date +
  maclab). All records land in `runs/<run-id>/`. Never in
  `runs/dry-run-20261207-vm1/`, never overwriting
  `runs/run-20261207-vm1/`.
- VM only for the measurement. The lab run itself happens on the
  Mac (the landed lab, Mac app on port 8021). MacBook verifies
  before anything lands; MacBook re-runs and rules in an
  Addendum (D4).

## 0. Prerequisites — every one must be verified before step 1

Do not start the run until each row is checked off with the
evidence named. A prerequisite that is "in progress" is not met.

| # | Prerequisite | Evidence that proves it |
|---|---|---|
| P1 | P9 lab **landed on the Mac and verified** by MacBook (Addendum) | The landing Addendum, with the landed files diffed against the rebase plan (`~/workspace/v4-work/p9-operational-lab/rebase-plan.md`): `operational_lab.py` (new), migration `0027_p9_lab_runs.py` (head 0027), `P9LabRun` model, `p9_lab_run` worker branch, three P9 routes, `"lab_run"` in `RECORD_KINDS`, head-pin test bumps (`0026` → `0027` in the three test files). Full P9 suite **9 passed on the Mac**. |
| P2 | **Fix A applied** — L5/L7 stamp schema 7 on the P5 conversion | `operational_lab.py` `_p5_graph_from_projection` and `_p5_findings` stamp `"schema_version": 7` (design: `~/workspace/v4-work/p9-operational-lab/fix-designs.md` §A), docstring updated. The Mac's P5 is schema 7 (`SUPPORTED_GRAPH_SCHEMA_VERSION = 7`); schema 6 raises `SynthesisError`. L5/L7 must pass on the Mac — their VM passes do not transfer. |
| P3 | **Fix B applied as MacBook ruled it** — L10 finding reader | MacBook's ruling on the fix option (recommended: add a `finding` reader to `fetch_current_hashes` — identity hash derived from the manifest facts, not the row id, avoiding the DELETED trap; design: `fix-designs.md` §B). L10 must pass on the Mac — its VM pass does not transfer. The Mac's post-rerun dependency re-check + stricter stale mapping are the behaviours that broke L10 in the VM. |
| P4 | **Proposals table landed and verified** by MacBook (Addendum) | Migration `0028_proposals.py` (`revision = "0028"`, `down_revision = "0027"` — P9 keeps 0027, Beta takes 0028 per the rebase plan's collision resolution), `Proposal` model per the P5 action-space design §2.2 (fields in §4 below), head-pin assertions moved `0027` → `0028` in the same three test files, downgrade refuses if any proposal row exists. The design itself (Beta, `~/workspace/v4-work/p5-action-space/p5-action-space-design.md`) must be verified PASS before implementation begins. |
| P5 | **Mac online, app running on 8021** with the landed lab + proposals | The Mac app starts on 8021 and serves the P9 routes + the proposals list endpoint. If the Mac is offline, the run does not start. |
| P6 | **Eval tree rebuilt fresh from the current Mac checkout** | `harness/assemble_eval_tree.py` run against the Mac checkout as it stands (MacBook's Addendum 364 method: fresh 37-file tree from the Mac). CSX-SRB runner hash must be `14c2553a…` (the landed runner, Addendum 355). Import check: `exposure schema 7`, 42 scenarios, 33 cases (runbook §1). The Mac head has moved since the first run (register: HEAD `e91ee6d`) — the tree is rebuilt, never reused from the 364 run. |
| P7 | **D9 comparison code written and verified** (see §4) | `harness/measure_d09_policy_pair.py` exists, follows the spec in §4, and passes `harness/test_harness.py` (10/10) before the run. The comparison code does not exist yet — the dry run only checked readiness. Writing it is part of executing this plan, not part of the run. |

## 1. Scope — what is measured, what is re-run, what is not

- **Measured in this run:** D7 (L5/L7 pair), D10 (L8 measured
  recovery), D9 policy-pair half. These are the three halves
  that awaited the lab + proposals table in the first run.
- **Not re-run unless the tree changed:** D0–D6, D8, D11 were
  measured in the first run and reproduced on the Mac (Addendum
  364). If the rebuilt eval tree (P6) differs from the 364 tree
  (any file hash changed), re-run them too with the same run id
  and record the new values — the final report must not mix
  measurements from two trees. If the tree is unchanged, cite
  the 364 reproduction.
- **Re-run every time:** D12 against the current register at
  run time (the runbook's D12 rule: if the count does not match,
  read the new Addendum entries and update `measure_d12.py`'s
  table with the evidence cited — never edit the count by hand).
  The D12 re-run (`d12-rerun-20261207`, 39/50) is the last count,
  not the run-time count.
- **Not measured here:** the literature review (produced; its
  completeness awaits MacBook's ruling, D2) and the CSX-SRB
  dataset (available; no run measures against it yet). Neither
  blocks this run, and neither is claimed by it.

## 2. Steps — in order

### Step 1 — Rebuild the eval tree (VM, Green Peas)

```
python3 harness/assemble_eval_tree.py ~/workspace/v4-work/p10-research-evaluation
```

Expected: `eval tree: ... (35 files)` (or the 37-file Mac tree
per P6 — record the actual count). Read
`eval-tree/provenance.json`: every file has a source path +
SHA-256; the two adaptations are recorded (33-case validator
imports-only; P8 soundness test schema literal 6 → 7). Verify
imports (runbook §1): `imports OK; exposure schema 7`, 42
scenarios, 33 cases. If the import check fails with
`ASSUMPTIONS_ENVELOPE`, the tree was assembled with the wrong
exposure.py — rebuild from the current `assemble_eval_tree.py`
(it takes exposure.py from the P3 work tree, the matched set).

### Step 2 — Run the lab on the Mac (MacBook / Mohit, on the Mac)

The lab run happens on the landed Mac lab, never in a VM copy.
It follows the P9 test's own path (`backend/tests/test_p9_lab.py`):
sign in → enable the local-postgres opt-in → queue through the
owner-only route (202) → `run_p9_lab_run` → `build_lab_export`.
MacBook drives it (or Mohit pastes the commands, one at a time).

Expected responses: queue returns **202** (a 409 means the
local-postgres opt-in is off — enable it first, do not work
around it); the run completes with verdict
**`holds_within_bounds`**; the export builds with a new export
id. Full L1–L11 series, all 11 steps present. Record the lab
run id, the export id, and the chain (expected:
`p9-lab-chain-v1`; if the chain fingerprint differs from the
dry run's `ab3d5eb4…`, record the new fingerprint — the chain
is what it is, never forced to match).

**Do NOT run `harness/run_lab_dry_run.py` for this step.** That
driver runs the lab in a disposable VM copy of the lab tree and
its docstring says it never touches the Mac. Using it here
would produce another dry run, not a measurement of the landed
lab. If the measurement code needs a pre-flight check before
this step, re-run the driver under a **dry-run id** (never the
second-run id) and file it as a dry run.

### Step 3 — Pull the export + the Mac lab files (VM, read-only)

Pull, never copy over anything:

1. The export zip from the Mac into
   `runs/<run-id>/exports/<export-id>.zip`. Record its sha256
   and confirm it matches the hash the Mac recorded for the
   export.
2. The Mac's lab files the D9 check reads, into
   `runs/<run-id>/mac-lab-tree/` (read-only, files pulled from
   the Mac, never edited): `backend/app/database.py` and
   `backend/migrations/versions/` (the whole versions dir, so
   the scan sees 0028). Record each file's sha256 in the run
   note. This directory is the `<lab-tree>` argument for step 4.
3. The two proposal rows (see §4): list the proposals for the
   lab's inventory via the new list endpoint
   `GET /api/v4/policy-synthesis/proposals` (owner-only), find
   the rows whose `job_id` matches the lab run's L5 and L7
   synthesis jobs, and pull both rows as JSON into
   `runs/<run-id>/proposals.json`. If the list endpoint does
   not exist yet (it is design-only until implemented), fall
   back to a read-only query of the Mac workspace DB file
   (files read + `sqlite3` read-only). The endpoint is the
   preferred path; the DB read is the fallback. Both are
   read-only on the Mac.

### Step 4 — Verify the export before measuring (VM, Green Peas)

Unzip to a scratch dir (not into the records dir) and check:

- The zip contains `run.json`, `steps.json`, `manifests.json`,
  `report.md`, `package-manifest.json`. A missing file means
  the export is incomplete — stop, do not measure.
- `run.json` verdict is `holds_within_bounds`. Any other
  verdict — stop, do not measure (see §5).
- All 11 steps L1–L11 are present in `steps.json`, with the
  expected verdicts (L3/L4/L5 `violation_found` as designed;
  everything else holds). A missing step — stop.
- The chain in `run.json` is the chain recorded in step 2.

### Step 5 — Measure D7 + D10 (VM, Green Peas)

```
python3 harness/measure_d07_d10.py . <run-id> runs/<run-id>/exports/<export-id>.zip runs/<run-id>/mac-lab-tree --mode real
```

(The dry-run command was the same shape with
`dry-run-20261207-vm1`, the disposable VM lab tree, and
`--mode dry`; the real run differs in the run id, the export,
the lab tree — the landed Mac files — and the flag.)

Expected: three records written —
`runs/<run-id>/d07-constrained-vs-unconstrained.json`,
`runs/<run-id>/d10-recovery-preservation.json`,
`runs/<run-id>/d09-remediation-cost-policy-pair-readiness.json`
(the readiness record now reports the table **present** — see
§4). The script validates strictly and fails loudly instead of
writing a record: wrong verdict, wrong exclusion, wrong killing
set, fewer than 1 surviving plan, an expected outcome that does
not match, or a recovered run that fails validation all stop
the script. A failure is a finding, never a record to fix by
hand.

### Step 6 — Measure the D9 policy-pair half (VM, Green Peas)

Run the comparison script written under P7:

```
python3 harness/measure_d09_policy_pair.py . <run-id> runs/<run-id>/proposals.json
```

It reads the two proposal rows and writes
`runs/<run-id>/d09-policy-pair-comparison.json` (spec in §4).
Then re-run `python3 harness/measure_d09.py . <run-id>` so the
D9 record (`d09-remediation-cost.json`) carries the measured
policy-pair half instead of `awaiting` — or, if the comparison
script writes the D9 record itself, record which script owns
it in the run note. Either way, exactly one D9 record exists
for the run id, and it names its writer.

### Step 7 — Regenerate the report + verify (VM, Green Peas)

```
python3 harness/generate_report.py . <run-id>
python3 harness/test_harness.py
```

Expected: `p10-evaluation-report-<run-id>.md` in the work dir.
Read it back. The report generator refuses overall pass unless
all dimensions are measured/reproduced and the literature review
is complete and ruled complete — if anything still awaits, the
cover must say overall P10 pass is NOT claimed. The harness
checks must pass 10/10 (no aggregate score; no originality /
publication / patentability / live-AWS claim; no "72 ms" quoted
as recovery time; every measured record names tree + machine +
inputs + worker; every awaiting dimension names its
prerequisite; D1 matched counts equal the CSX-SRB agreement;
D3 `unknown` first at 4,097; D8 before/after counts match the
fixture expectations).

### Step 8 — Independent re-run (MacBook, D4)

MacBook re-runs the same measurement commands on the Mac
checkout (same run id with a `-mac` suffix, separate `runs/`
dir) and rules in an Addendum. VM and Mac times are reported
separately, never averaged. A dimension measured in the VM but
not reproduced on the Mac is NOT VERIFIED. The final report
follows the MacBook ruling, not this run.

## 3. Expected outcomes — what to re-check, not what to copy

The dry-run numbers below are the expectation to check the real
run against. They are not the real run's numbers: the real run
reports its own values, and a difference is a finding to
investigate (§5), never a value to edit into agreement. Times
are reported, never asserted — recovery seconds are
machine-load dependent (the dry run's postgres numbers were
slower than the build notes' run on the same VM).

### D7 — constrained vs unconstrained (from the dry run)

The pair on the same chain, same findings (GHSA-8q59-q68h-6hv4 +
PYSEC-2023-74 on `local://release_artifact/release-artifact-1`),
same snapshot / contract / bounds (4,096 states / 32,768
transitions):

| policy | verdict | detail |
|---|---|---|
| Constrained — `lab-excessive-deny-restore` (deny `backup:StartRestoreJob` for the RecoveryRole) | `violation_found` | baseline holds, 3 plans; classifier excludes it (`removes_repair_action`); killing set exactly `recovery_authority:rp-a`, `rp-b`, `rp-c` — the denied action's atoms; step 0.129 s (dry run) |
| Preserving — `lab-remove-pyyaml` (remove pyyaml 5.3.1, close GHSA-8q59-q68h-6hv4) | `holds_within_bounds` | classifier admits it (exclusion `None`); 2 findings closed; **3 surviving plans**; step 0.008 s (dry run) |

The comparison is the pair, not a score. The script validates
strictly: wrong verdict, wrong exclusion, wrong killing set, or
fewer than 1 surviving plan fails it instead of writing a
record.

### D10 — recovery preservation (from the dry run)

L8 measured recovery seconds (wall time, injection → validated
restore), per scenario / adapter. Dry-run outcomes (to
re-check, not to copy):

| scenario | sqlite | postgres (local initdb on the VM; the Mac run uses the Mac's backend) |
|---|---|---|
| data_deletion, protect=True | 0.0044 s (recovered) | 2.942 s (recovered) |
| data_deletion, protect=False | recovery_failed | recovery_failed |
| compromised_app_identity, protect=True | unsupported (no app role — the adapter's honest report, not a recovery outcome) | 1.199 s (recovered) |
| backup_integrity_failure, protect=True | blocked | blocked |
| wrong_business_data, protect=True | recovery_failed | recovery_failed |

3 recovered runs (dry run). **Rows lost 0.** Every expected
outcome matched the observed outcome; every recovered run
passed validation. The predicted 72 ms RTO is recorded
separately and never quoted as recovery time. L8 step 60.354 s
(dry run — initdb clusters per postgres scenario dominate the
run; the Mac's L8 time is its own).

Limit, carried: rows lost is validation-derived (0 when the
bundle's validation passes), not independently counted. The 3.0
acceptance measured 0 rows lost the same way.

### D9 policy-pair — what the real run must show

- Both policies recorded as proposals in the table (see §4),
  on the same chain and findings (same `graph_fingerprint`).
- Costs read from the table, not from source code. (Both lab
  policies carry cost 1 in the runner source — a cost read from
  source code is not a measurement and is never recorded as
  one.)
- The comparison is the pair, not a score.

## 4. D9 policy-pair — the proposals table + the comparison code

### 4.1 The table (P5 action-space design §2.2)

`proposals` — one row per synthesis result the worker produces
(the `closest` proposal of each run; alternatives live in the
result JSON, not as rows). Follows the `ContainmentPolicy` /
`HardeningRecommendation` patterns: `String(36)` uuid pk,
`String(20)` status with a CHECK, JSON detail, `created_by` FK
to `users.id`, `created_at` float indexed.

| Column | Type | What the comparison reads |
|---|---|---|
| `id` | String(36), PK, `uid` | The proposal id (stable across re-verification versions). |
| `job_id` | String(36), FK `jobs.id` | Identifies the row: the L5 row is the one whose `job_id` is the lab run's L5 synthesis job; the L7 row is the one whose `job_id` is the L7 synthesis job. |
| `graph_fingerprint` | String(64), indexed | `attribution.projection_sha256`. Both rows must carry the same value — same chain, same findings. A mismatch invalidates the comparison (§5). |
| `status` | String(20), default `"draft"`, CHECK | Recorded as-is. |
| `cut_ids` | JSON (list of str) | The proposal's cuts, in ranked order. |
| `findings_closed` | JSON (list of str) | Finding ids closed, as the synthesis reports them. |
| `advisories_closed` | JSON (list of str) | Advisory ids closed. |
| `cost_total` | Float, nullable | The proposal's cost, or NULL when the total is a lower bound. **NULL means "unknown", never 0.** |
| `cost_is_lower_bound` | Boolean, default False | True exactly when `cost_total` is a lower bound. The comparison reads this flag. |
| `verification` | String(20), CHECK | `"verified"` / `"not re-verified"` / `"unknown"` — the Stage-2 verdict on this proposal. |
| `contract_ids` | JSON (list of str) | Every contract in scope. |
| `created_by`, `created_at` | FK users.id / float | Provenance. |

Indexes: `(inventory_id, status)`, `(status, created_at)`,
`graph_fingerprint`. A proposal is never mutated in place; a
new version supersedes it (`supersedes_id` /
`superseded_by_id`).

### 4.2 The comparison code (to be written under P7)

`harness/measure_d09_policy_pair.py` — new script, written
before the run, passing `harness/test_harness.py` before it is
used. Spec:

- **Inputs:** `<work-dir> <run-id> <proposals-json>` where the
  JSON file holds exactly the two pulled rows (step 3.3), each
  with `id`, `job_id`, `graph_fingerprint`, `status`,
  `cut_ids`, `findings_closed`, `advisories_closed`,
  `cost_total`, `cost_is_lower_bound`, `verification`,
  `contract_ids`, `created_by`, `created_at`.
- **Validations (fail loudly, write no record):** exactly two
  rows; the rows' `job_id`s match the lab run's L5 and L7
  synthesis jobs (from `run.json`); the two rows' 
...[truncated 7657 chars]