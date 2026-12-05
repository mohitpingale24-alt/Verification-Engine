# Task E07 — Apply containment and hardening (E-series stage 7)

**Worker:** MUSE 1 — **Distribution:** GPT 2's go-ahead handoff (MacBook
chat, 2026-12-03 ~16:38 IST). E06 verified + closed (Addendum 219).
**Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen candidate)
at migration head **0022**, via a disposable stage copy on port **8116**,
seeded from E06's final DB. **Report file:** this file.

## What this task proves

Containment and hardening are both real operations on this chain, run
against the Violation Found analyses E06 left behind. Two containment
policies were created (trap + shared-role), owner-only, with the exact
operations the containment engine models as defender responses to the
witnessed attack; both are bound to their contracts and audited. Two
harden jobs ran the weighted-MaxSMT hardening to a verified candidate
— the trap hardens for a single control (cost 4), the shared role
needs two (cost 10, after 46 CEGIS iterations) — and the re-verified
hardened models hold, with the legitimate restore operation still
authorizing. Re-running recoverability with `harden=true` does **not**
flip the verdicts: the violation still stands on both, and the
hardening block is attached to the same analysis as the fix that would
close it. That is the correct semantics — the engine proposes controls
and never installs them — and it is recorded as the finding, not a
failure. The recommendations endpoint agrees with every job result
(6 rows, exact id + cost match).

One precision gap is stated plainly in §"The operations list": the
runbook says the policy's operations come "from the analysis's proposed
strategy", but the 1.0 strategy is a losing root with zero defender
actions — there is no operations list in it to copy. The operations
used are the containment engine's defender-candidate actions for the
witnessed attack. They are real engine actions, not invented, but the
derivation is not what the runbook's sentence describes. GPT 2 to
rule on whether that satisfies the leg.

What it does **not** prove: no live AWS (no account; same as E01–E07),
SQLite only, and no recovery selection was created in this stage (that
is E09) — the policy's effect on the approval fingerprint is verified
at the mechanism level, not by attaching it to a selection.

## Method

- **Tree:** `qual-final4/` (frozen), untouched — the app ran from a
  disposable stage copy, `~/workspace/e07-work/taske07-scratch/`
  (rsync from qual-final4/, excluding `__pycache__`; `diff -rq` clean
  except the excluded dirs). No source file in the candidate was
  modified.
- **Workspace lineage:** the stage DB is a copy of E06's final DB
  (`~/workspace/e06-work/runtime/cloudsentinel.db`, the checkpointed
  final — the 8115 server was stopped, so the seed came from the file),
  at `~/workspace/e07-work/runtime/cloudsentinel.db`, head 0022, 37
  tables: 31 inventories, 6 contracts, 12 analyses, 43 jobs, 0
  containment policies, 0 hardening recommendations. E06's files
  untouched. E01's (8053), E02's (8111) and E04's (8113) servers left
  alone (all still listening at filing time).
- **Secret:** E01's own, copied mechanically file-to-file from E02's
  `run_server.sh` (per the Addendum 209 ruling), never displayed.
- **Server:** stage copy backend on port **8116**
  (`~/workspace/e07-work/run_server.sh`, same shape as E01–E06:
  inherited env, `CSX_DATA_DIR` = the stage runtime dir,
  `CSX_FRONTEND_DIST` = `integrated/frontend/dist` read-only,
  `CSX_EMBEDDED_WORKER=true`, `CSX_AUTO_CREATE_SCHEMA=true`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:8116,http://localhost:8116`).
  Up in ~6 s; still running at filing time for GPT 2's live re-check.
- **Accounts:** the seeded chain holds only the owner
  (`admin@example.test` — the workspace admin; its stored `User.role`
  is `collaborator` by the table's check constraint, and the effective
  role is owner via `Workspace.admin_id`). No collaborator existed, so
  the probe created one via POST /api/team (`collab@example.test`,
  "Colleague passphrase 42") to exercise the owner-only gate — a
  genuine app operation, recorded in the DB (users 1 → 2).
- **Probes:** `verify_e07.py` (httpx `trust_env=False`, Z3 5.4.1
  available in the runtime's user-site packages, so the hardening ran
  the Z3 weighted-MaxSMT path, not the exhaustive fallback),
  `verify_e07_followup.py` (corrections, 7/7). Final tally:
  **88/90 checks passed** in the main evidence (`e07.json`); the 2
  failures are the superseded probe-bug assertions, corrected in the
  follow-up (see §"Probe-bug history"). Evidence
  `~/workspace/e07-work/evidence/e07.json` (90 checks),
  `e07-containment-hardening.json` (the manifest),
  `cloudsentinel.db` (checkpointed final-DB copy, md5-matched to the
  runtime DB).

## Baseline: the seeded E06 state, verified before any write

API and DB agreed exactly at entry: 31 inventories, 6 contracts, 12
analyses, 43 jobs, 0 policies, 0 recommendations, head 0022. The three
completed-leg 2.0 analyses exist with the right verdicts: trap
`331225fc…` violation, shared-role `995230e5…` violation, safe
`3aecb16e…` holds_within_bounds. The baseline is E06's handoff as
delivered — no drift between E06's filing and E07's start.

## The operations list

The witness on both violations is one step — `kms:DisableKey` on
`key-x` by DevOpsRole, replay-verified. The 1.0 analysis's containment
strategy (`engine/containment.py`, `synthesize_containment`) was
checked from the DB for both contracts: **1 node, 0 edges, 0 defender
actions, `atomic_model_status: "no_winning_strategy"`** — the game
tree is a losing root ("Every permitted defender choice is defeated
or unavailable"). There is no operations list in the proposed strategy
to copy, because the strategy proposes nothing.

The operations used are the containment engine's defender-candidate
actions (`defender_candidates`) for this witnessed attack:

- `iam:PutRolePolicy` — deny-all on the compromised role (the
  ContainmentDeny policy document);
- `kms:EnableKey` — repair a Disabled key;
- `kms:CancelKeyDeletion` — repair a PendingDeletion key.

These are the exact action strings the engine models as defender
responses, applied to the witnessed attack (DisableKey on key-x by
DevOpsRole). They are real engine actions, not invented — but they are
the engine's response library for the attack, not a winning policy the
analysis computed. The runbook's sentence does not describe this
derivation, and the report does not pretend it does. GPT 2 to rule.

## Containment: two policies, owner-only

| Contract | Policy id | Operations | Status |
|---|---|---|---|
| Trap `10b1e48e…` | `f25af975…` | iam:PutRolePolicy, kms:EnableKey, kms:CancelKeyDeletion | active |
| Shared-role `6626f2b5…` | `464d59da…` | same three | active |

For each: owner POST `/api/containment-policies` → 201; the returned
record carries the exact operations and status `active`; GET list by
contract returns it; the DB row matches the API record; the audit row
`containment_policy.created` exists (in `audit_events`). Gates:
collaborator POST → 403 (owner-only); unknown contract_id → 404;
empty name → 422. The safe contract got no policy — its verdict
already holds, so there is nothing to contain (recorded as the
control, not an omission).

**Effect.** The app consumes containment policies in the recovery
selection approval fingerprint (`gaps_recovery.py`,
`_selection_fingerprint`): it digests `(id, status, digest(operations))`
per contract and binds the digest into the fingerprint, so a selection
approved after a policy is created cannot be restored against a
changed policy without going stale. The digest was recomputed the same
way for both policies and recorded in the manifest (trap `53506c15…`,
shared `a3da3e19…`). No selection exists in this stage — creating one
is E09's work, and E07 does not create one to prove the point — so the
effect is verified at the mechanism level (the policy rows are exactly
what the fingerprint reads), not by attaching it to a selection. The
stored 1.0 strategy is not recomputed or altered by creating a policy;
the policy is an operator record the engine never invents, and the
strategy stays the losing root E06 recorded.

## Hardening: two jobs, both verified candidates

POST `/api/jobs/harden` on each Violation Found 2.0 analysis (no
controls/weights supplied — the engine's full candidate set at default
costs), 202 → worker runs `synthesize_hardening` (Z3 weighted MaxSMT
with CEGIS exact exclusions) → succeeded, each persisting a new
Analysis row + HardeningRecommendation rows bound to that new analysis.

| | Trap | Shared-role |
|---|---|---|
| Harden job | `d0e541bd…` | `fd1e10a0…` |
| New analysis | `4e41d370…` | `2ff9028b…` |
| New status | holds_within_bounds | holds_within_bounds |
| Hardening status | verified_candidate | verified_candidate |
| Selected controls | protect-key:key-x (4) | protect-key:key-x (4) + restrict-role-assumption (6) |
| Total cost | 4.0 | 10.0 |
| Verifications (CEGIS iterations) | 6 | 46 |
| Optimizer | Z3 weighted MaxSMT with CEGIS | same |
| Required operations | backup:StartRestoreJob by RecoveryRole on rp-c: allow | same: allow |
| Applied to AWS | false (proposed only) | false |

The hardened models re-verify as holds — that is the re-verification
result: the new Analysis rows carry status `holds_within_bounds`, and
the hardening block's `optimal_within_candidates` is true with the
reason "Minimum cost in the enumerated control set after complete
bounded re-verification". The legitimate operation is preserved: the
contract's required operation (`backup:StartRestoreJob` by RecoveryRole
on `rp-c`) still authorizes on the hardened snapshot (per-check status
`allow`, no deny, no unknown) — the CEGIS loop only accepts a
selection when that holds.

Why the shared role costs more is engine-derived, not asserted: its
killing sets are `[key:key-c]`, `[key:key-x]` and the all-points set
`[rp-a, rp-b, rp-c]`. Protecting key-x alone leaves the key-c attack
and the all-points attack (the attacker acquires the recovery role and
deletes every recovery point). The CEGIS path shows 45 failed
verifications before the winner — the empty set, vault-lock and
backup protections all still `violation` — and the minimum that holds
is key protection plus `restrict-role-assumption` (deny `sts:AssumeRole`
by the compromised role), which blocks acquiring the recovery role.
The trap has only the single killing set `[key:key-x]`, so one control
suffices.

The recommendations endpoint agrees with both jobs:
GET `/api/hardening-recommendations?analysis_id=<new analysis>` returns
exactly the selected controls (id + cost, status `proposed`); the same
query against the BASE analysis ids returns 0 rows — the rows are bound
to the hardening analysis, not the violation it hardens. Harden with an
unknown analysis_id → 404.

## Re-verification: recoverability with harden=true

| | Trap | Shared-role | Safe (control) |
|---|---|---|---|
| Re-verify job | `233e2239…` | `c1bdc381…` | `f1a527b1…` |
| New analysis | `6f02f9ed…` | `907922c2…` | `4a94095e…` |
| Verdict before | violation | violation | holds_within_bounds |
| Verdict after | **violation_found** | **violation_found** | holds_within_bounds |
| Hardening status | verified_candidate | verified_candidate | not_applicable |
| Selected controls | protect-key:key-x (4) | protect-key:key-x (4) + restrict-role-assumption (6) | — |
| Total cost | 4.0 | 10.0 | — |
| Re-verified by | 2.0 | 2.0 | — |

The verdict does **not** flip on either violation. The `harden=true`
run computes the baseline verdict first, then attaches the hardening
block (`harden_recoverability`, re-verified by the 2.0 verifier) to the
same analysis — the violation is the property of the unhardened model,
and the hardening is the fix proposed for it. A flip would mean the
engine had silently installed the controls, which it never does
(`applied_to_aws: false` everywhere). The hardening selections agree
exactly with the harden jobs' selections (same controls, same costs)
for both contracts — the Mode A and 2.0 re-verifications converge on
the same minimum. The safe run's hardening is `not_applicable` ("Baseline
does not exhibit a 2.0 violation to harden against"), which is the
correct control behaviour. The recommendations endpoint agrees with
all three runs (rows == selected controls; 0 rows for safe).

## Probe-bug history (honestly recorded; all fixed, none a product defect)

- **Collaborator login (run 1):** the probe assumed `collab@example.test`
  existed; the seeded chain holds only the owner. Fixed by creating the
  collaborator via POST /api/team (the app's own flow) before logging
  in as them. The crashed run had already created 1 policy + the
  collaborator, so the stage DB was reset from E06's final DB and the
  probe re-run cleanly.
- **Audit table name (run 1):** the probe queried `audit_logs`; the
  table is `audit_events`. Fixed; the audit rows were there all along.
- **Required-operation assertion (main run, 2 failures):** the probe
  asserted each required-operation check carries status `holds`; the
  engine records the authorization decision (`allow`) per check, and
  the aggregate `holds` is the tuple's first element, which the CEGIS
  loop gates on. Corrected in the follow-up (7/7) against the unchanged
  hardening blocks: every required-operation check is `allow` on all
  five new analyses.

## E08 entry condition

**MET** — 2 containment policies applied (trap + shared-role) and 2
hardening jobs completed with a re-verification result (both
`verified_candidate`, hardened models holding). The runbook's
condition needs ≥1 of each; E07 has 2 of each.

## E08 handoff

- **Final DB (seed for E08):**
  `~/workspace/e07-work/runtime/cloudsentinel.db` (checkpointed; a copy
  is retained at `~/workspace/e07-work/evidence/cloudsentinel.db`,
  md5-matched `a783823e4a3974e40afa359bdf8eaff7`). Head 0022, 37 tables,
  31 inventories, 6 contracts, **17 analyses**, 43 + 5 = **48 jobs**,
  2 containment policies, 6 hardening recommendations, 2 users.
- **Manifest:** `~/workspace/e07-work/evidence/e07-containment-hardening.json`
  (policies with fingerprint digests; harden jobs with base/new
  analysis ids, selected controls, costs, verification counts;
  re-verify runs with before/after verdicts; recommendation totals;
  `e08_entry_met: true`).
- **Hardened contract/analysis ids:** trap contract `10b1e48e…`
  (policy `f25af975…`, harden-job analysis `4e41d370…`, re-verify
  analysis `6f02f9ed…`); shared-role contract `6626f2b5…` (policy
  `464d59da…`, harden-job analysis `2ff9028b…`, re-verify analysis
  `907922c2…`); safe contract `da66458b…` (control — no policy, no
  harden job; re-verify analysis `4a94095e…`, hardening
  `not_applicable`). The base Violation Found analyses are unchanged
  (trap `331225fc…`, shared `995230e5…`).
- **Stage server:** the E07 server on 8116 is still running at filing
  time for GPT 2's live re-check; E08 runs its own stage copy on 8117
  from this final DB.

## Limitations

- SQLite app DB only (disposable, seeded from E06); no live AWS.
- The safe contract received no containment policy and no harden job
  (control — its verdict already holds).
- The policy's effect on the approval fingerprint is verified at the
  mechanism level (the digest the fingerprint reads); no recovery
  selection was created to attach a fingerprint to (E09's work).
- The operations-list derivation gap (§"The operations list") is
  stated, not hidden: the 1.0 strategy proposes no defender actions,
  so the operations are the engine's defender-candidate actions for
  the witnessed attack.
- The frozen candidate was not modified; the stage copy, the seeded DB
  and the lab files are E07's own and do not affect any other chat's
  work. E01's (8053), E02's (8111) and E04's (8113) servers and E06's
  files were left untouched.

## Artifacts retained

- Probes: `~/workspace/e07-work/verify_e07.py`,
  `~/workspace/e07-work/verify_e07_followup.py`
- Evidence: `~/workspace/e07-work/evidence/e07.json` (90 checks, 88
  passed, 2 superseded probe-bug failures),
  `~/workspace/e07-work/evidence/e07-containment-hardening.json`
  (manifest),
  `~/workspace/e07-work/evidence/cloudsentinel.db` (final DB copy)
- Logs: `~/workspace/e07-work/probe-run-3.log`,
  `~/workspace/e07-work/server-8116.log`
- Stage copy: `~/workspace/e07-work/taske07-scratch/` (frozen-tree copy)
- Disposable stage DB: `~/workspace/e07-work/runtime/cloudsentinel.db`
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified;
  qual-final4 was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to
  the main chat. E07 closes only after GPT 2's verdict.
- E08 takes over when the containment and hardening are verified — that
  is this report, once verified, with the entry condition above.

YAYAYAY
