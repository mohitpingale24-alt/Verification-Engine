# P9-gated measurements — harness dry run (VM only)

**This is a harness dry run, NOT a second P10 run.** The P9 lab is
built but not verified or landed, so no P10 dimension can be
claimed from it yet. What this dry run proves is that the
measurement code works end to end against the VM P9 build: the
D7 (L5/L7 pair) and D10 (L8 measured recovery) code runs, reads a
real lab export, validates the step outputs strictly, and writes
real-numbered records — and that the D9 policy-pair half has its
inputs checked honestly. The real second P10 run re-runs this
code against the verified / landed lab.

- Dry-run id: `dry-run-20261207-vm1`
- Date: 2026-12-07 (VM)
- Lab run id: `70a855bd-14cb-437f-8bd9-b8ffb2edd665`
- Lab export id: `aa6dba05-b793-4d76-a824-6a6adac6d5a5`
- Lab verdict: `holds_within_bounds`
- Machine: `htch-runtime` (this VM). Chain: `p9-lab-chain-v1`,
  chain sha256 `ab3d5eb41e38435e…`
- Driver wall time: 105 s (app startup + migrations + the lab
  series + export). Lab step time total: 61.1 s.

## Setup (disposable, VM only, no Mac touch)

- Lab tree: a real copy (`cp -r`, no hardlinks) of
  `~/workspace/v4-work/p9-operational-lab/work/` into
  `runs/dry-run-20261207-vm1/lab-tree/`. Verified byte-identical
  to the source excluding `__pycache__` (full-tree sha256 diff,
  empty). `operational_lab.py` md5 `66e0567b…` matches the P9
  build notes. The P9 work tree was not touched.
- Own sqlite workspace db (`runs/dry-run-20261207-vm1/tmp/`),
  own exports dir. Migrations ran 0001 → 0027 in the disposable
  db. Postgres ran on the **local** backend (initdb cluster in an
  owned temp dir; Docker is absent in this VM) — the same backend
  the P9 tests use.
- `TMPDIR=/var/tmp` (the postgres clusters + the app tmp live
  there; `/tmp` is a 512M tmpfs).
- The 2.0 demo snapshot is resolved by the lab itself relative
  to the lab file (`work/demo-inventory-safe.json` inside the
  disposable copy) — no read outside the copy was needed.
- The driver (`harness/run_lab_dry_run.py`) replicates the P9
  test's own path: workspace fixture → sign in → enable the
  local-postgres opt-in → queue through the owner-only route
  (202) → `run_p9_lab_run` → `build_lab_export`.
- Full L1–L11 series, all 11 steps present. L3/L4/L5
  `violation_found` (as designed — the checker can say no);
  everything else holds. Step times: L1 0.128 s, L2 0.004 s,
  L3 0.043 s, L4 0.000 s, L5 0.129 s, L6 0.000 s, L7 0.008 s,
  L8 60.354 s, L9 0.042 s, L10 0.399 s, L11 0.000 s.

## D7 — constrained vs unconstrained (measured, dry run)

Record: `runs/dry-run-20261207-vm1/d07-constrained-vs-unconstrained.json`

The pair on the same chain, same findings (GHSA-8q59-q68h-6hv4 +
PYSEC-2023-74 on `local://release_artifact/release-artifact-1`),
same snapshot / contract / bounds (4,096 states / 32,768
transitions):

| policy | verdict | detail |
|---|---|---|
| Constrained — `lab-excessive-deny-restore` (deny `backup:StartRestoreJob` for the RecoveryRole) | `violation_found` | baseline holds, 3 plans; classifier excludes it (`removes_repair_action`); killing set `recovery_authority:rp-a`, `rp-b`, `rp-c` — exactly the denied action's atoms; step 0.129 s |
| Preserving — `lab-remove-pyyaml` (remove pyyaml 5.3.1, close GHSA-8q59-q68h-6hv4) | `holds_within_bounds` | classifier admits it (exclusion `None`); 2 findings closed; **3 surviving plans**; step 0.008 s |

The comparison is the pair, not a score. The D7 measurement
code (`harness/measure_d07_d10.py`) validates the pair strictly
— wrong verdict, wrong exclusion, wrong killing set, or fewer
than 1 surviving plan fails the script instead of writing a
record. It passed here.

## D10 — recovery preservation (measured, dry run)

Record: `runs/dry-run-20261207-vm1/d10-recovery-preservation.json`

L8 measured recovery seconds (wall time, injection → validated
restore), per scenario / adapter. Every expected outcome matched
the observed outcome; every recovered run passed validation;
**rows lost 0**. The predicted 72 ms RTO is recorded separately
and never quoted as recovery time.

| scenario | sqlite | postgres (local initdb) |
|---|---|---|
| data_deletion, protect=True | 0.0044 s (recovered) | 2.942 s (recovered) |
| data_deletion, protect=False | recovery_failed | recovery_failed |
| compromised_app_identity, protect=True | unsupported (no app role — the adapter's honest report, not a recovery outcome) | 1.199 s (recovered) |
| backup_integrity_failure, protect=True | blocked | blocked |
| wrong_business_data, protect=True | recovery_failed | recovery_failed |

3 recovered runs. L8 step time 60.354 s (initdb clusters per
postgres scenario dominate the run).

**Timing note, stated plainly:** this run's postgres numbers are
slower than the P9 build notes' run on the same VM
(data_deletion postgres 2.942 s vs 1.409 s; L8 60.4 s vs 41.1 s;
compromised_app_identity postgres 1.199 s vs 1.168 s, close).
Outcomes all matched and validation passed, so this is
run-to-run / machine-load variation, not a defect — but it means
recovery seconds are machine-load dependent and the real second
run must report its own times, never average them with these.

**Limit, carried from the P9 notes:** rows lost is
validation-derived (0 when the bundle's validation passes), not
independently counted. The 3.0 acceptance measured 0 rows lost
the same way. Postgres runs on the local initdb backend, not
Docker; the container lifecycle is unqualified until Mac
acceptance.

## D9 — policy-pair half (awaiting, not measured)

Record: `runs/dry-run-20261207-vm1/d09-remediation-cost (policy-pair readiness).json`

The D9 measurable half (cheapest killing set on the demo
inventories) was measured in the first P10 run. The policy-pair
half is **not measurable yet**, and this dry run checked why
instead of inventing it:

- No proposals table exists in the VM P9 build: no `Proposal`
  model in `database.py`, no proposals migration. Verified by
  search over the disposable tree.
- The lab run record carries no policy costs: the L5/L7 step
  outputs hold verdicts, the killing set, surviving plans and
  findings closed — not costs.
- Both policies are synthesised in-process by the P5 module
  during L5/L7 and persisted nowhere. The P5 module's propose
  flow (202 + poll, preview, require_user, no apply) produces
  drafts, not a table.

What the half will need (design open item: action-space gap,
proposal table): a persisted proposals table (proposal id,
policy, cost, findings closed, graph fingerprint, status,
provenance); the L5 excessive policy and the L7 alternative
policy each recorded as a proposal; a comparison that reads both
policies' costs from the table, on the same chain and findings.

One honest footnote: both lab policies carry cost 1 in the
runner source. A cost read from source code is not a
measurement, so it is **not** recorded here as one.

## Harness fixes found by this dry run

1. **FIXED — `measure_d07_d10.py` crashed on the D9 check.**
   The migration scan did `open()` on every entry in
   `migrations/versions/`, including the `__pycache__` directory
   the lab run itself created, raising `IsADirectoryError`.
   Now skips non-`.py` entries. D7 and D10 had already written
   their records before the crash; the script was re-run clean
   after the fix and all three records are present.
2. **Cosmetic, fix before the real second run** —
   `common.write_record` derives the filename from the metric
   string, so the D9 readiness record landed as
   `d09-remediation-cost (policy-pair readiness).json` (spaces
   and parentheses). **FIXED 2026-12-07 during the D12 re-run:**
   `common.py` now sanitises metric strings into filename-safe
   form (`safe_metric` — lowercase, non-alphanumeric runs
   collapsed to one hyphen). Verified by re-running the dry-run
   measurement against the same export: the D9 record now lands
   as `d09-remediation-cost-policy-pair-readiness.json`, D7/D10
   values identical, and the old spaced file was removed.
3. **Noted, no fix needed** — the lab-tree copy accumulates
   `__pycache__` when the lab runs from it. Harmless: the
   provenance hashes in the records cover source files only.
   A future copy should exclude `__pycache__` again before
   hashing, as this one did.

## Out of scope for this dry run (Mac-specific, per the task)

- The L5/L7 schema-6 conversion (the Mac's P5 is schema 7 — the
  lab's conversion raises `SynthesisError` there) and the L10
  re-check (the Mac's `run_p8_requalification` has a post-rerun
  dependency re-check and a stricter stale mapping the VM lacks)
  are Mac issues from the rebase plan. They were not exercised
  here and are unchanged by this dry run.

## What this does NOT claim

- Not a second P10 run. D7/D10 here are dry-run measurements
  only; the first run's D7/D10 awaiting records stand until the
  real second run.
- The lab is still unverified and unlanded. MacBook verifies
  before anything lands; MacBook rules on the lab run in an
  Addendum (D4) once the lab is verified and landed.
- The real second P10 run re-runs `measure_d07_d10.py` against
  the verified / landed lab's export, with its own run id, and
  re-checks the D9 readiness (the proposals table may exist by
  then).

## Files

- This report: `~/workspace/v4-work/p10-research-evaluation/p9-gated-dry-run.md`
- Dry-run records: `~/workspace/v4-work/p10-research-evaluation/runs/dry-run-20261207-vm1/`
  - `lab-tree/` — disposable copy of the VM P9 build (byte-identical to source excl. `__pycache__`)
  - `tmp/` — disposable sqlite workspace db + app tmp
  - `exports/aa6dba05-b793-4d76-a824-6a6adac6d5a5.zip` — the lab export (run.json, steps.json, manifests.json, report.md, package-manifest.json)
  - `lab-run-summary.json` — run id, export id, verdict
  - `d07-constrained-vs-unconstrained.json`, `d10-recovery-preservation.json`, `d09-remediation-cost-policy-pair-readiness.json` (renamed from the spaced name by the `common.py` filename fix, verified by re-running the measurement — values identical)
- New harness code: `harness/run_lab_dry_run.py` (lab-run driver),
  `harness/measure_d07_d10.py` (D7/D10 measurement + D9 readiness
  check, with the `__pycache__` fix applied)
