# D9 pull path — live proof against the P5 proposals build (Beta, 2026-12-07)

**Status:** proven live, end to end. Green Peas' static check
(`d9-beta-compat-check.md`) found full field compatibility;
this is the run it could not give: two real proposals pulled
through the endpoint path the D9 script expects, compared by
the script, record written. Report only — neither the D9
script nor the implementation was edited. VM only, no Mac
touch.

## §1 What ran

Work dir (all scratch, mine — nothing written into the P10
tree or the build tree):
`~/workspace/v4-work/p5-proposals-implementation/d9-live-check/`

- Driver: `drive_d9_live_pull.py` — TestClient against the
  build tree (`p5-proposals-implementation/build/`), reusing
  the integration test's own seed/propose helpers
  (`test_p5_policy_synthesis_integration.py`: `_seed`,
  `_run_recoverability`, `_propose_and_poll`). One seeded
  inventory + contract, one recoverability baseline, then
  **two** `POST /api/v4/policy-synthesis/proposals` on the
  same inventory/contract, drained and polled.
- Pull: `GET /api/v4/policy-synthesis/proposals?inventory_id=`
  (the plan step 3.3 path) returned exactly 2 rows;
  `GET .../by-id/<id>` returned byte-identical rows;
  each job's poll carried `proposal_id` matching its row.
- Comparison: `python3 <p10>/harness/measure_d09_policy_pair.py
  . d9-live-pull-20261207 proposals.json` (work dir = the
  scratch dir, run id `d9-live-pull-20261207`).

## §2 The pair (real rows, endpoint shape)

Both rows are `verified` / `proven_optimum`, schema-7 graph,
same inventory `643981d1…`, same contract `8ed27650…`:

| | excessive | alternative |
|---|---|---|
| proposal id | `789498dc-fc04-4dad-bd88-585a207621e1` | `15a808a1-cb75-42c4-8c2b-ae11230b9785` |
| job_id | `8504bd53-0929-45f1-9312-fca113741c63` | `487f6c2c-6c3d-42a3-8034-99061aadf5fb` |
| graph_fingerprint | `bf4b9ef163bda32d2c8c93d3178b6715bf2c6128a950894042a947c2368090eb` | same |
| status / verification | verified / verified | verified / verified |
| cut_ids | one mapping-table control, `remove-component:pkg:pypi/requests@2.28.0@local://release_artifact//var/tmp/d9-live-5mj54vb2/release` | same single cut |
| findings_closed | 8 (identical sets on both sides) | 8 |
| advisories_closed | 8 (GHSA-9hjg-9r4m-mvj7, GHSA-9wx4-h78v-vm56, GHSA-gc5v-m9x4-r6x2, GHSA-j8r2-6x86-q33q, PYSEC-2023-74, PYSEC-2026-1872, PYSEC-2026-1873, PYSEC-2026-2275) | 8, identical |
| cost_total / cost_is_lower_bound | NULL / true | NULL / true |

All 10 of the script's REQUIRED_FIELDS are present in both
rows (checked). The pull log is `pull-log.json`; the pulled
rows are `proposals.json` (`lab_run_id` says plainly this is
a Beta live check, not a P9 lab run).

## §3 The script read them, compared them, wrote the record

Exit 0. Stdout:
`D9 policy-pair: not comparable (same chain bf4b9ef163bda32d)`

Record: `runs/d9-live-pull-20261207/d09-policy-pair-comparison.json`
(5,849 B, dimension 9, metric `policy-pair-comparison`,
status `measured`):

- `same_chain: true`, fingerprint `bf4b9ef1…`.
- `cost_comparison`: outcome **`not comparable`**,
  reason *"cost_total is NULL (unknown) on the excessive
  side; NULL means unknown, never 0"*.
- Both sides summarised with cost `"unknown"`,
  `cost_is_lower_bound: true`, the 8 findings / 8
  advisories, status/verification `verified`.
- No 0 anywhere in the costs; neither side is named cheaper.

## §4 The loud-failure path also works

`proposals-same-job.json` (both roles = the excessive row,
same job_id `8504bd53…`) → exit 1, stdout:
*"comparison invalid, no record written: both rows carry
the same job_id '8504bd53-0929-45f1-9312-fca113741c63' — the
same proposal pulled twice, not a pair"*.
`runs/d9-live-pull-same-job/` was never created — no record
written. The guard Green Peas' static check cited (script
line 105) trips live, exactly as designed.

## §5 The known-cost shape — the build tree only yields one shape

The brief asked for one known-cost + one NULL proposal if
both could be produced. **They cannot, through the real
worker path in this tree — record plainly.** Both proposals
are NULL / lower-bound, and that is structural, not a
failure of the pull:

- Every finding-closing cut the worker can build is a
  mapping-table control (cost None, D1). The verified top
  alternative's cuts are all `provenance == "mapping_table"`
  (the integration test asserts this); the writer persists
  only the closest.
- Landed hardening controls (protect-key etc., cost known)
  carry no edge and falsify no atom, so they close 0
  findings alone — the worked example shows this directly
  (protect-key appears only inside 2-cut supersets, never
  as the closest).
- A closest with a numeric cost would need a finding
  closable by landed controls alone, or the upgrade/VEX
  kinds (not built yet, D5). Neither exists in this tree.

So the live proof covers the NULL-cost branch of the
script's cost rules. The numeric branch ("alternative
cheaper" / "equal") stays covered by Green Peas' check 11
(in-memory unit test: 5.0 vs 2.0 → "alternative cheaper",
difference −3.0) and their pickup test — not by a live
pair. A live numeric pair needs a future control kind with
a known weight landing as the closest, or a second
synthesis shape; it is not producible from this build.

## §6 What this does and does not prove

Proves: the endpoint pull path delivers rows in exactly the
shape the script requires (proper JSON types — bool as
true/false, Float as number/null); the script reads two
real rows, enforces distinct job_ids + equal fingerprints,
applies the NULL rule, and writes the comparison record;
the same-row-twice mistake fails loudly with no record.

Does NOT prove: an L5-vs-L7 cost difference. The two rows
here are the same synthesis run twice (roles assigned by
list order, not by lab step) — they close the same 8
findings, so the pair is a path proof, not a policy
comparison. Green Peas' §2 gap stands unchanged: the P9
lab's L5/L7 hand-build their policies and never enter the
worker's Job branch, so no Proposal rows exist for them and
the real second-run comparison still needs the lab/plan
decision MacBook rules on.

## §7 Labels and loose ends in the record (named, not fixed)

- The record's `worker` field reads **"Green Peas (MUSE
  707)"** — hardcoded in `harness/common.py`
  (`base_record`). The live pull and this execution were
  Beta's; the label is the harness's, not the runner's.
  Report only, so it stays as the script wrote it.
- The record's `tree.provenance` points at
  `d9-live-check/eval-tree/provenance.json`, which does not
  exist in this scratch dir — the script records the path
  string, never reads it. In the real P10 work dir that
  file exists; here it is a dangling label.
- The P10 tree is untouched: `p10-research-evaluation/runs/`
  still holds only its three real run dirs; the comparison
  record lives under my scratch dir. The D9 script
  (`measure_d09_policy_pair.py` md5 `e8fb3a91…`) and
  `common.py` (md5 `b466df44…`) were not edited.

YAYAYAY
