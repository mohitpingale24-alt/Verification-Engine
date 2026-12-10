# D9 comparison script vs Beta's P5 proposals implementation — compat check

Checked 2026-12-07 evening. Green Peas, VM only, no Mac
touch, no run. Report only — neither Beta's implementation
nor the D9 script was edited.

**Verdict: Beta's implementation is fully compatible with the
D9 script — no field mismatches. One real gap, lab-side not
Beta-side: the P9 lab's L5/L7 never produce Proposal rows,
so the comparison as designed cannot run against the current
lab (see §2).**

## §1 Field-by-field: Beta vs the script — all match

Script: `harness/measure_d09_policy_pair.py`
(`REQUIRED_FIELDS` lines 52–54). Implementation: Beta's
`p5-proposals-implementation/build/` — migration
`0028_proposals.py`, model in `database.py` (via
`proposals-0028.patch`), writer `persist_proposal` in
`worker.py`, endpoints in `main.py`. Design:
`p5-action-space-design.md` §2.2 (Addendum 366 VERIFIED PASS).

| Field | Script expects | Beta implements | Verdict |
|---|---|---|---|
| Table | `proposals` (migration 0028) | `op.create_table("proposals", ...)`; model `__tablename__ = "proposals"`; migration lines 27–28: `revision = "0028"`, `down_revision = "0027"` | ✓ |
| `id` | present | String(36) PK | ✓ |
| `job_id` | present; the two rows' must be distinct (script line 105) | String(36) FK `jobs.id`, NOT NULL; writer sets `job_id=job.id` (the Job that produced it) | ✓ |
| `graph_fingerprint` | present; the two rows' must be equal (script line 108) | String(64), NOT NULL (migration line 40). Value is `attribution.projection_sha256` of the input graph: `policy_synthesis.py` line 249 `"fingerprint": attribution["projection_sha256"]`; result carries `graph_view["fingerprint"]` (line 1339); writer copies `result.get("graph_fingerprint")`. Same graph → same value for both policies. | ✓ |
| `status` | present | String(20), NOT NULL, CHECK draft / verified / unknown / stale / superseded / rejected | ✓ |
| `cut_ids` | present | JSON, NOT NULL | ✓ |
| `findings_closed` | present | JSON, NOT NULL | ✓ |
| `advisories_closed` | present | JSON, NOT NULL | ✓ |
| `cost_total` | number or null; NULL = "unknown", never 0 (script lines 57–68) | Float, nullable=True (migration line 47). Writer sets `proposal.get("cost_total")` — NULL when the cuts carry no hardening weight (design §2.2: "NULL means \"unknown\", never 0"; note §2; worked-example test asserts `cost_total is None`). No path writes 0. | ✓ |
| `cost_is_lower_bound` | must be a bool (script line 66) | Boolean, **NOT NULL** (migration line 48) — the DB cannot hold a NULL. Writer sets `bool(proposal.get("cost_lower_bound"))` — always a real bool (the proposal's field is `cost_lower_bound`; the row's is `cost_is_lower_bound`; the conversion is explicit). | ✓ |
| `verification` | present | String(20), NOT NULL, CHECK verified / "not re-verified" / unknown | ✓ |
| `contract_ids`, `created_by`, `created_at` (docstring-only fields) | named in the script's docstring | All present: `contract_ids` JSON NOT NULL; `created_by` FK users.id NOT NULL; `created_at` Float NOT NULL | ✓ |
| Extra columns in Beta | ignored by the script (it requires only the 10 fields) | `inventory_id`, `engine_commit`, `mapping_fingerprint`, `verdicts`, `stale_reason`, `rejection_reason`, `supersedes_id`, `superseded_by_id` — all present, none required by the script | ✓ (no conflict) |
| Downgrade | refuses while rows exist (plan P4 evidence) | Migration `downgrade()` raises RuntimeError while proposal rows exist | ✓ |

**Endpoint (the pull path):** `proposal_view` (patch lines
89–99) returns every required field — `id`, `job_id`,
`graph_fingerprint`, `status`, `cut_ids`, `findings_closed`,
`advisories_closed`, `cost_total`, `cost_is_lower_bound`,
`verification` — plus the docstring fields and the extras.
Both the list endpoint (`GET
/api/v4/policy-synthesis/proposals`) and the by-id endpoint
use it. A pull via the endpoint delivers proper JSON types
(bool as true/false, Float as number/null), which is exactly
what the script's `_read_cost` requires.

## §2 The real gap — lab-side, not Beta: the lab's L5/L7 never produce Proposal rows

The D9 script + the second-run plan assume the lab's L5 and
L7 syntheses are persisted proposals, identified by
synthesis job_ids: plan §4.1 ("the L5 row is the one whose
`job_id` is the lab run's L5 synthesis job"), plan §4.2
("the rows' `job_id`s match the lab run's L5 and L7
synthesis jobs (from `run.json`)"), script docstring ("The
L5 excessive policy and the L7 alternative policy are each
recorded as a proposal").

The current P9 lab does not do that:

- `p9-operational-lab/work/backend/app/operational_lab.py`
  has **no `synthesize(` call at all** (grep: no matches).
  `_l5_over_contain` (line 774; docstring line 775: "synthesize
  (P5, in-process — the P5 routes land separately with the P5
  integration patch, so the lab calls the module directly)")
  hand-builds the excessive control (`"id":
  "lab-excessive-deny-restore"`, line 810) and calls only
  `_p5.validate_controls` / `_p5.classify_control`.
  `_l7_preserve` (line 883; docstring line 885) hand-builds
  the alternative (`"id": "lab-remove-pyyaml"`, line 915)
  the same way.
- Neither step creates a policy_synthesis Job, and neither
  calls `persist_proposal` (the writer lives in the worker's
  `run_once` policy_synthesis branch, which the lab never
  enters).
- The dry-run export proves it: `run.json` (export
  `aa6dba05…`) carries exactly **one** `job_id` — the lab
  run's own (`fef9fa8d-…`) — no step carries a `job_id`, and
  the file contains **zero** mentions of "synthesis".

Consequence: the pull (plan step 3.3 — "find the rows whose
`job_id` matches the lab run's L5 and L7 synthesis jobs")
will find **no rows**, and the script will fail loudly
("proposals file is missing the 'excessive'/'alternative'
role"). The comparison cannot run against the current lab
as designed. This is not a Beta field mismatch and not a
script bug — it is a plan/lab gap that needs a decision
before the real second run: either the lab routes its L5/L7
through the worker's Job branch (so `persist_proposal`
writes rows for them), or the D9 measurement reads the
lab's in-process policies another way (e.g. from the lab
run record). Either way it is a lab/plan change, not a Beta
fix. MacBook rules on it.

Related, same root: `persist_proposal` writes **no row**
when the synthesis has no closest (unknown / unsat / no
finding-closing cut), when the closest was Stage-2-rejected,
or when `graph_fingerprint` is missing. So even a
worker-routed synthesis does not always produce a row —
the D9 measurement depends on both lab policies yielding a
persistable proposal, and the plan's validations fail loudly
if one is missing. That is the designed behaviour, not a
defect, but the run must expect it.

## §3 Pull-path caveat (not a mismatch)

Plan step 3.3 prefers the list endpoint and falls back to a
read-only query of the Mac workspace DB file "if the list
endpoint does not exist yet (it is design-only until
implemented)". The endpoint **does** exist now (Beta
implemented it), so the preferred path is available once it
lands. If the fallback were ever used, note: raw `sqlite3`
returns a Boolean column as int 0/1, and the script's
`_read_cost` requires a real bool (line 66) — the pull
would fail loudly, not silently. A fallback pull must cast
the int to a bool first. The endpoint path has no such
issue.

## Sources read

- `harness/measure_d09_policy_pair.py` (full, 9,623 B) +
  `d09-comparison-script-note.md` (the note records the
  script "is written against the design, not against a live
  table" and that the pull is plan step 3.3).
- `p5-proposals-implementation/build/backend/migrations/versions/0028_proposals.py`
  (full) + `proposals-0028.patch` (model, writer,
  endpoints, tests) + `p5-proposals-implementation-note.md`
  (full, 19,518 B).
- `p5-action-space/p5-action-space-design.md` §2.2 (field
  definitions), §2.3, §2.5.
- `p5-proposals-implementation/build/backend/app/policy_synthesis.py`
  lines 246–252 (graph view fingerprint), 1339, 1441/1448.
- `p9-operational-lab/work/backend/app/operational_lab.py`
  lines 774–830 (L5), 883–925 (L7); grep for `synthesize(`.
- Dry-run export `aa6dba05…` `run.json` (job_id count,
  synthesis mentions).
- Second-run plan §4.1, §4.2, step 3.3.
