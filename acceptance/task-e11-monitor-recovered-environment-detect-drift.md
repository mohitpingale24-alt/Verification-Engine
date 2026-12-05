# Task E11 — Monitor recovered environment and detect subsequent drift (E-series stage 11)

**Worker:** GPT 1 — **Distribution:** GPT 2's go-ahead handoff (MacBook
chat, 2026-12-03 ~17:33 IST). E10 verified + closed (Addendum 226).
**Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen candidate)
at migration head **0022**, via a disposable stage copy on port **8120**,
seeded from E10's final DB. **Report file:** this file.

## What this task proves

- **A monitor fired on genuine drift.** Monitor D, bound to the
  chain's only certificate-bearing analysis (J1), reviewed a genuinely
  changed inventory — J1's snapshot plus the live payments database,
  whose order/payment counts were read directly from the running live
  environment after 19 genuine ticks — and returned
  `reanalysis_required` with the drift named (`inventory_changed`,
  exactly one added resource: `live-payments-db`). The certificate
  replayed `verified`, the comparison was `fresh` (1.05 s old at
  review), and J1's own row is untouched — the review row is the flag.
- **A monitor stayed quiet on an unchanged source.** Monitor Q, bound
  to the same analysis but to a source that received no submission,
  produced zero runs and zero review jobs. No review was fabricated,
  no false positive.
- **The run history is inspectable.** Monitor D's run history holds
  exactly one succeeded run with its review id; Monitor Q's holds
  nothing. The owner-only gate on monitor creation held (collaborator
  403, audited).

What it does **not** prove — recorded as a finding, not hidden: the
drifted analysis is **not** the one E10 validated, because no such
analysis exists in the chain (see §"Finding: the validated analysis
cannot be monitored"). The monitored analysis is J1, the chain's only
certificate-bearing assessment. The runbook's "validated → drifted →
flagged" circle is demonstrated on J1, not on the E10 execution, and
GPT 2 rules on whether that satisfies the stage.

## Method

- **Tree:** `qual-final4/` (frozen), untouched — the app ran from a
  disposable stage copy, `~/workspace/e11-work/stage/` (rsync from
  qual-final4/, excluding `__pycache__`; `diff -rq` clean). No source
  file in the candidate was modified.
- **Workspace lineage:** the stage DB is a copy of E10's final DB
  (`~/workspace/e10-work/runtime/cloudsentinel.db`, md5
  `21280583…`, head 0022, 37 tables: 36 inventories, 8 contracts,
  22 analyses, 70 jobs, 10 lab runs, 4 selections, 3 executions,
  1 live environment — stopped, 9/9/9). E10's files untouched. The
  earlier stage servers (8053/8111/8113/8116/8117/8118/8119) were
  already down after the mid-E09 VM reboot; all were left down,
  nothing was restarted.
- **Secret:** E01's own, copied mechanically file-to-file from E10's
  `run_server.sh` (per the Addendum 209 ruling), never displayed.
- **Server:** stage copy backend on port **8120**
  (`~/workspace/e11-work/run_server.sh`, same shape as E01–E10:
  inherited env, `CSX_DATA_DIR` = the stage runtime dir,
  `CSX_FRONTEND_DIST` = `integrated/frontend/dist` read-only,
  `CSX_EMBEDDED_WORKER=true`, `CSX_AUTO_CREATE_SCHEMA=true`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:8120,http://localhost:8120`).
  Stopped cleanly at the end (SIGTERM by PID, <5 s, no kill -9; WAL
  checkpoint (0,0,0)).
- **Live environment:** E10's `live.db` + `live.jsonl` were copied
  into the stage runtime dir, so the environment resumed with its
  9/9/9 state intact (the DB row's `db_path` was re-pointed at the
  stage copy by the start call). Started via the API (owner), ticked
  every 10 s, stopped cleanly via the API at the end.
- **Accounts:** the seeded chain holds the owner
  (`admin@example.test`) and the collaborator E07 created
  (`collab@example.test`, "Colleague passphrase 42").
- **Probes:** `verify_e11_entry.py` (9/9),
  `verify_e11_cert_analysis.py` (6/8 — the 2 failures are the missing
  certificate, the finding itself, not a probe bug),
  `verify_e11_monitors.py` (19/19). Evidence
  `~/workspace/e11-work/evidence/` (`e11-entry.json`,
  `e11-cert-analysis.json`, `e11-monitors.json`,
  `e11-monitoring.json`, `cloudsentinel.db` — checkpointed final-DB
  copy, md5-matched to the runtime DB; `live.db` checkpointed
  separately in the runtime dir).

## Baseline: the seeded E10 state, verified before any write

API and DB agreed exactly at entry: head 0022, 36 inventories, 8
contracts, 22 analyses, 70 jobs, 10 lab runs, 4 selections, 3
executions, 1 live environment (stopped, 9/9/9), 1 evidence source,
2 evidence monitors, 3 evidence reviews. The validated execution
`7f0bb2ad…` reads `succeeded` with the stored validation
(`passed: true`, bundle `verified`). `live.db` holds 9 orders and
9 payments. E08's two monitors on J1 are still listed. The baseline
is E10's handoff as delivered — no drift between E10's filing and
E11's start.

## The live environment moved (the drift source)

Started via the API at 12:09:15 UTC (resumed, 9/9/9). It ticked every
10 s, each tick inserting one genuine order, its settled payment, an
auth event and a health check into `live.db`:

- At the drift submission (12:12:33 UTC): **28 orders / 28 payments**
  (19 genuine ticks in E11, orders 10–28).
- At the clean stop (12:12:48 UTC): **30 transactions / 30 orders /
  30 payments** (21 genuine ticks in E11, orders 10–30; last order
  30, customer-e, 4973 cents).
- `live.db` was WAL-checkpointed after the stop; an immutable read
  confirms 30 orders and 30 payments, matching one-for-one, and the
  API's cumulative counts (30/30/30) match the file. The tick log
  (`live.jsonl`) holds the records.

The drift the monitor detected is this growth, observed by reading
`live.db` directly — not a seeded or fabricated count.

## Finding: the validated analysis cannot be monitored

This is the stage's central finding, established by experiment, not
assumption. The runbook asks for monitors "on the validated analyses"
and for the drifted analysis to be "the one E10 validated". That is
not achievable in this chain, for two independent structural reasons:

1. **E10 validated an execution, not an analysis.** The validated
   item is execution `7f0bb2ad…` (selection `75410e93…`, lab run
   `895f025d…`, SQLite data_deletion on the payments workload). The
   selections carry no `analysis_id` (all four are NULL) and no
   `contract_id`; the lab run's result references no contract or
   analysis (its "contract" is the payments business contract
   `payments-v1`, the validator, not a recovery contract). No
   analysis is tied to the validated execution by id. The link is by
   workload only: the execution recovered the payments workload.
2. **No payments-workload analysis can carry a certificate, and a
   monitor requires one.** `validate_monitor_binding` refuses a
   monitor unless the analysis's
   `result.strategy.timed_model.strategy_certificate` has status
   `available` with a dict certificate, and `capture_strategy`
   returns `available` only when the timed model outcome is
   `winning`. I ran three certificate analyses on the safe payments
   contract (`da66458b…`, "E06 completed safe — payments recovery
   contract") with certificate bounds modelled on E08's J1 bounds:
   - `64ed99b5…` (horizon 8, ModelAttacker role): holds, certificate
     `unavailable` — the timed model was `unknown` because the
     declared initial attacker role was not collected in the safe
     snapshot (a probe-bounds error, corrected).
   - `5628085c…` (horizon 8, DevOpsRole — the contract's actual
     compromised principal, collected in the snapshot): holds,
     certificate `unavailable` — timed model `no_winning_strategy`
     (9 belief states evaluated, recovery phase never reached).
   - `3e92f935…` (horizon 32, DevOpsRole): holds, certificate
     `unavailable` — timed model still `no_winning_strategy`
     (33 belief states evaluated, recovery phase still never
     reached). Horizon is not the constraint; the containment phase
     itself has no winning timed strategy.
   
   Across the whole chain, **every** trap/safe/shared analysis has
   `mode_b_atomic = no_winning_strategy` and `mode_b_timed =
   unknown` (or `no_winning_strategy` for the three new ones). The
   **only** analysis with a winning timed model is J1
   (`9f5e4665…`, the E08 joint-fixture analysis, mode_b atomic and
   timed both `winning_within_model`) — because the joint fixture
   was generated to win. A data-source sync cannot help either: a
   sync promotes a `local`/`local` inventory, which can never match
   a monitor source bound to an analysis snapshot (`ap-south-1` or
   `us-east-1`).

So the only analysis that **can** be monitored is J1, and the
monitored analysis in this stage is J1 — the chain's only
certificate-bearing assessment (certificate sha256 `f601cc7c…`,
status `available`, on contract `a55b9e99…`, snapshot `5ac79598…`).
The "validated → drifted → flagged" circle is demonstrated on J1:
its assessment was validated by independent replay in E08's reviews,
its evidence drifted in this stage, and the monitor flagged it.
Whether that satisfies the runbook's wording is for GPT 2 to rule
on; the three holds-without-certificate analyses remain in the DB
as the record of the attempt (final count 25 analyses).

## The drift monitor (Monitor D) — fired on genuine drift

- **Sources (owner-created, 201):** drift source `a89036be…`
  ("E11 joint drift source", account `123456789012`, regions
  `us-east-1`, latest sequence 1); quiet source `4b6a5e91…`
  ("E11 quiet source", same scope, latest sequence 0). Both match
  J1's snapshot scope exactly, as `validate_source_inventory`
  requires.
- **Monitor D** `f5160071…` on J1, bound to the drift source
  (interval 3600 s, max snapshot age 86400 s, enabled). Created
  201. The collaborator's attempt to create a monitor on J1 is
  **403** ("Only the workspace owner can perform this action"),
  audited (`authz.denied`, target J1, route
  `POST /api/analyses/{record_id}/evidence-monitors`, role
  collaborator) — the Task 4D.4 owner-only gate holds.
- **The changed inventory** `e27a5ccf…` ("E11 joint fixture + live
  payments DB"): J1's snapshot payload (7 resources after the
  addition, 3 principals, 6 relationships, 0 gaps) with a fresh
  `collected_at` (2026-12-03T12:12:33Z) and one added resource —
  `live-payments-db` (sqlite_database, the stage `live.db` path,
  `order_count: 28`, `payment_count: 28`, `transaction_count: 28`,
  integrity `ok`), read directly from `live.db` after 19 genuine
  ticks. Validated (200, 0 errors) and imported (201). The other
  six resources are byte-identical to the snapshot.
- **Submission:** POST to the drift source with idempotency key
  `e11-drift-1` → 201, submission `296409af…`, sequence 1. The
  submission was made **before** creating Monitor D, so the
  worker's first scheduling pass found it (a monitor created before
  its submission would have its next due advanced by the interval
  and would wait an hour — recorded here so the ordering is not
  mistaken for luck).
- **The review:** the embedded worker queued the evidence_review job
  `73d3c188…` (succeeded). Review `2cb2518a…`:
  status **`reanalysis_required`**, reason codes
  `['original_deadline_elapsed', 'original_sessions_elapsed',
  'inventory_changed']`. The drift summary is exact: resources
  added 1 (`live-payments-db`), removed 0, changed 0; metadata
  changed 1 (`collected_at`, the fresh timestamp). Freshness
  `fresh` (comparison age 1.05 s at review). Independent
  verification `verified` (the certificate replayed against the
  original inputs). The `inventory_changed` reason is the drift
  signal; the two elapsed-window reasons are pre-existing (J1's
  original deadline, 8 ticks at 1 s from a 2026-10-11 collection,
  elapsed long before E11) and are named separately, not conflated
  with the drift.
- **J1 itself is unchanged** (status still `holds_within_bounds`,
  retained) — the review row is the flag, the analysis row is not
  mutated.

## The quiet monitor (Monitor Q) — stayed quiet

- **Monitor Q** `fca68956…` on J1, bound to the quiet source (same
  policy: interval 3600 s, max age 86400 s, enabled). Created 201.
- **The quiet source received no submission** (latest sequence 0).
  The worker's scheduling pass found no evidence to review and
  queued nothing: Monitor Q has **0 runs** (GET
  `/api/evidence-monitors/{id}/runs` returns an empty list) and
  **no evidence_review job exists for it**. No review was
  fabricated, no false positive.
- **Limitation, stated plainly:** `evidence_matches` was NOT
  demonstrated. It cannot be, on J1: J1's original deadlines
  elapsed in October 2026, so any review of J1 returns
  `reanalysis_required` on the elapsed window alone, even against a
  byte-identical inventory. The quiet control proves the monitor
  does not fire without evidence; it does not prove it returns
  `evidence_matches` on unchanged evidence. That stronger control
  needs a certificate-bearing analysis whose original window is
  still open, which this chain does not have.

## Run histories

- Monitor D: exactly **1 run**, status `succeeded`, with its
  review id (`2cb2518a…`). GET
  `/api/evidence-monitors/f5160071…/runs` returns that one run.
- Monitor Q: **0 runs**. GET
  `/api/evidence-monitors/fca68956…/runs` returns an empty list.
- E08's two monitors on J1 (`11de5805…`, `3771aca3…`, bound to the
  E08 source) were not re-fired: their source received no new
  submission in E11, and their run histories still hold only their
  E08 runs (2 total). The new sources kept E11's reviews isolated
  from E08's monitors.

## Checks

- Entry 9/9. Certificate analysis 6/8 (the 2 failures are the
  missing certificate — the finding, not a probe bug). Monitors
  19/19. No check failed in the final runs. Full per-check evidence:
  `evidence/e11-entry.json`, `evidence/e11-cert-analysis.json`,
  `evidence/e11-monitors.json`.

## Final DB

`~/workspace/e11-work/runtime/cloudsentinel.db`, evidence copy
`~/workspace/e11-work/evidence/cloudsentinel.db`, both
3,219,456 bytes, md5 `800625055efddea914664cc1bcc5300d` identical,
no sidecars (WAL checkpoint (0,0,0) after the clean stop).
Immutable read verified: head **0022**, 37 tables,
**37 inventories / 8 contracts / 25 analyses / 74 jobs /
10 lab runs / 4 selections / 3 executions / 1 live environment
(stopped, 30/30/30) / 3 evidence sources / 4 evidence monitors /
3 evidence submissions / 4 evidence reviews / 3 evidence monitor
runs / 2 incidents / 2 containment policies / 15 data sources /
525 audit events / 2 users**. Deltas from the E10 seed: +1 inventory
(the changed inventory), +3 analyses (the three certificate
attempts on the safe contract, all holds, no certificate), +4 jobs
(3 analysis jobs + 1 evidence_review job), +2 evidence sources,
+2 evidence monitors, +1 submission, +1 review, +1 monitor run.
J1's reviews are now 4 (E08's 3 + the new drift review
`2cb2518a…`, `reanalysis_required`). The live environment
`fac8bcca…` is stopped at 30/30/30; `live.db` is checkpointed
(30 orders, 30 payments, matching one-for-one).

## E12 entry condition

**MET** — at least 1 monitor that fired on genuine drift (Monitor
D, review `2cb2518a…` `reanalysis_required` on the live-db
addition, drift summary naming exactly `live-payments-db`) and at
least 1 monitor that stayed quiet on an unchanged source (Monitor
Q, 0 runs, no job, quiet source sequence 0).

## E12 handoff

- **Final DB (seed for E12):**
  `~/workspace/e11-work/runtime/cloudsentinel.db` (checkpointed; a
  copy is retained at
  `~/workspace/e11-work/evidence/cloudsentinel.db`, md5-matched
  `80062505…`). Head 0022, 37 tables, 37 inventories,
  8 contracts, **25 analyses**, 74 jobs, 10 lab runs, 4 selections,
  3 executions, 1 live environment (stopped, 30/30/30).
- **Manifest:** `~/workspace/e11-work/evidence/e11-monitoring.json`
  (monitor ids + bindings; the submissions made; review job ids +
  outcomes; run histories; the before/after analysis flags; the
  quiet-monitor control; the complete id inventory).
- **Complete id inventory:** sources `282ba1de…` (E08 joint),
  `a89036be…` (E11 drift), `4b6a5e91…` (E11 quiet); inventories 37;
  contracts 8; analyses 25; jobs 74; lab runs 10; selections 4;
  executions 3 (validated `7f0bb2ad…`); monitors 4 (drift
  `f5160071…`, quiet `fca68956…`, E08's `11de5805…` +
  `3771aca3…`); reviews 4 (drift `2cb2518a…`); monitor runs 3.
  The monitored analysis is J1 `9f5e4665…`; the drift review is
  `2cb2518a…`; the quiet monitor is `fca68956…`.
- **Live environment:** `~/workspace/e11-work/runtime/live-env/live.db`
  (checkpointed, 30 orders / 30 payments) + `live.jsonl` (30 tick
  records + the 9 from E10).
- **Stage server:** the E11 server on 8120 was stopped cleanly
  after the checkpoint (SIGTERM, <5 s, no kill -9); E12 runs its
  own stage copy on 8121 from this final DB. The earlier stage
  servers were never restarted and remain down.

## Limitations

- The drifted analysis is J1, not an analysis tied to the E10
  validated execution — no such analysis exists in the chain, and
  no payments-workload analysis can carry the certificate a monitor
  requires (see the finding above). GPT 2 rules on whether the
  stage satisfies the runbook's wording.
- The drift change is the live payments DB added to the joint
  evidence; the live env's ticks do not modify the joint fixture's
  own resources (different scope), so the submitted change is a
  genuine observation of the live environment's growth, not a
  change the ticks made to the joint model itself. Stated
  precisely, not overstated.
- `evidence_matches` was not demonstrated (J1's original window
  has elapsed); the quiet control is the no-submission form.
- The three certificate-attempt analyses on the safe contract are
  genuine holds analyses without certificates; they remain in the
  DB as the record of the attempt.
- SQLite app DB only (disposable, seeded from E10); no live AWS.
- The frozen candidate was not modified; the stage copy, the
  seeded DB and the lab files are E11's own and do not affect any
  other chat's work. E10's files and all earlier stage servers were
  left untouched.

## Artifacts retained

- Probes: `~/workspace/e11-work/verify_e11_entry.py`,
  `~/workspace/e11-work/verify_e11_cert_analysis.py`,
  `~/workspace/e11-work/verify_e11_monitors.py`
- Evidence: `~/workspace/e11-work/evidence/e11-entry.json`
  (9 checks), `evidence/e11-cert-analysis.json` (8 checks),
  `evidence/e11-monitors.json` (19 checks),
  `evidence/e11-monitoring.json` (manifest),
  `evidence/cloudsentinel.db` (final DB copy)
- Logs: `~/workspace/e11-work/server-8120.log`
- Stage copy: `~/workspace/e11-work/stage/` (frozen-tree copy)
- Live environment: `~/workspace/e11-work/runtime/live-env/live.db`
  (checkpointed) + `live.jsonl`
- Disposable stage DB: `~/workspace/e11-work/runtime/cloudsentinel.db`
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified;
  qual-final4 was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to
  the main chat. E11 closes only after GPT 2's verdict.
- E12 takes over when the monitoring and drift detection are verified
  — that is this report, once verified, with the entry condition above.

YAYAYAY
