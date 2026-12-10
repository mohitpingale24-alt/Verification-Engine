# Increment 0 assignment brief — P1 security-review findings (F1–F6)

Ready-to-send brief for the main agent to dispatch to a worker chat.
Prepared 2026-12-06 ~17:30 IST by the proactivity research run.
Do NOT send to the user as-is — it is a worker assignment, not a user message.

## Why now

- The P1 continuation plan is complete and amended with Increment 0
  (`~/workspace/v4-work/p1-continuation-plan.md`, 54,680 bytes, §3 Increment 0).
- Red Panda's P1 security review is verified (Addendum 313, ACCEPT WITH
  FINDINGS) — F1–F6 all check out from the source; nothing blocks acceptance,
  but F1 and F2 must be fixed before the graph feeds the nine new 4.0 pages.
- The backend baseline landed 2026-12-06 ~14:47 IST (5,457 passed; 470
  non-passes need one file from the Mac). The main chat said the P1 plan
  was "ready for implementation to start once the suite number lands" —
  it has landed, and no implementation has started since (no v4-work file
  changed after the 09:13 UTC baseline log; no message since 09:17 UTC).
- Mohit's Mac has been offline since 2026-12-06 08:44:42 UTC (14:14 IST),
  ~3h at preparation time, and he is out. Everything Mac-side is blocked
  (the Mac full-suite run, fetching `artifacts/validation/baselines/
  engine-1.3.1.zip` for the joint-cache re-run). Increment 0 is the one
  next step that is fully Mac-independent: implement + verify in the VM
  copy only, port to the Mac after verification when he is back.
- This follows Mohit's standing instruction of 2026-12-06 ~14:15 IST:
  "complete everything that you can dont stay idle".

## Base (do not move it)

- Branch `codex/cloudsentinel-v4`, commit `78f723a` ("Add bounded inventory
  evidence graph for CloudSentinel-X 4.0"). P1 initial increment VERIFIED
  (Addendum 312).
- Work ONLY in the VM copy `~/workspace/v4-work/dev-v4/` (byte-identical
  to the Mac's ERI-v4 for the key files; `main.py` md5 `abb03a5b…`).
  Work in an isolated copy if the worker's protocol requires it.
- NEVER touch the Mac (`/Users/mohit/College/ERI-v4`), never touch the
  r6 app (`/Users/mohit/College/ERI`), never commit to `main`.
  No port to the Mac until GPT 2 verifies this increment.

## Scope — close F1–F6, nothing else

Goal: harden the existing route
`GET /api/v4/inventories/{record_id}/security-graph` before any new
scope is added. No new node types, no new endpoints, no new provenance
classes.

- **F1 (Medium):** enforce the 2 MiB cap DURING the build in
  `security_graph.py` — accumulate an estimated byte budget while
  building nodes/edges and raise `GraphLimitError` (→ 422) as soon as
  the estimate exceeds `MAX_RESPONSE_BYTES`, before serialization.
  Estimator must be conservative (over-estimate, never under-estimate):
  per node `len(id) + len(label or "") + len(kind)` + fixed JSON-overhead
  allowance; per edge both endpoint ids + provenance block + allowance.
  The route's post-serialization check (`main.py:2011–2013`) stays
  untouched as a backstop. Budgets unchanged; 422-on-limit behaviour
  unchanged — only WHEN the trip happens moves earlier.
- **F2 (Medium):** apply `redact_text` to every id the projection
  returns — node `id`, edge `source`/`target`, principal ARNs — the
  same function already applied to labels. Redaction applied
  consistently to the same string in nodes and edges, so edges still
  resolve. `collected_at` stays verbatim (timestamp, not a secret
  carrier). Writer-side ARN validation is DEFERRED (touches
  `schemas.py`); the detail endpoint still returns ids verbatim to
  the same callers — this closes the graph's inconsistency, not a new
  exposure class.
- **F3 (Low):** per-record `try/except (KeyError, TypeError,
  AttributeError)` in BOTH loops — resources AND principals (the
  principals loop currently has no guard) — count the skipped record
  in `unprojectable_nodes`. A malformed record never 500s the whole
  graph again.
- **F4 (Low):** add a read-time `unpromoted_relationships` coverage
  counter, no writer change: promoted-declared rows are exactly the
  stored rows with `rel_type` in {CONTAINS, DEPENDS_ON, ENCRYPTED_BY,
  STORED_IN} and `evidence_kind="inventory"` and
  `evidence_id=inventory.id`; `unpromoted = max(0, declared_relationships
  − count(those rows))`. Response documents that the counter families
  are per-universe: declared/payload vs stored/rows.
- **F5 (Low):** pin the post-load gate with a test (0 resources +
  schema-max principals → 422) and document the accepted position
  (pre-load gate cannot cover principals without a stored
  `principal_count` column — a migration, deferred to Increment 5's
  window for GPT 2 to decide; until then the bounded parse — 25 MB
  body cap + schema caps — is the accepted control). No code change
  beyond the test + the note, unless GPT 2 directs the column now.
- **F6 (Low):** count duplicates INDEPENDENTLY — increment
  `duplicate_node_records` when a canonical id is already in `nodes`,
  instead of the residual formula — and record the surviving record's
  raw id on the node as a `source_record_id` field. Collapse stays
  last-wins (payload order is stable, so deterministic) but is now
  pinned, identified, independently counted.
- **Schema version:** bump `schema_version` 1 → 2 (new counter + new
  node field).

## Files — exactly these two

- `backend/app/security_graph.py` (all six fixes)
- `backend/tests/test_v4_security_graph.py` (new tests + ported probes)
- NO `main.py` change. NO writer change. NO migration. NO schemas
  change. NO frontend work.

## Tests to add

- Port ALL 6 of Red Panda's probes from
  `~/workspace/v4-work/p1-probe/test_p1_probe.py` (md5 `36352b66…`)
  into the tree's test file: reviewer/collaborator read 200;
  token-in-name redacted vs token-as-id (now redacted BOTH ways);
  declared-never-stored coverage; duplicate canonical ids;
  invalidated edge projected; malformed payload — now 200 with the
  row counted, not 500.
- Plus: (a) F1 — max-size import (2,048-char ids) trips the 422 via
  the BUDGET, asserted by monkeypatching the budget low so the trip
  is observable without building 24 MB; (b) F4 — an imported inventory
  reconciles (`declared == projected + unpromoted`); (c) F5 — 0
  resources + 10,000 principals → 422; (d) F6 — duplicate test asserts
  `duplicate_node_records == 1` AND the node's `source_record_id`
  names the surviving raw id.
- The existing 2 tests still pass. The token-as-id probe's expectation
  changes from "returned verbatim" to "redacted" — that expectation
  change IS the F2 fix, and the report must say so.

## What stays out (deferred, do not smuggle in)

Writer-side ARN validation; the stored `principal_count` column
(Increment 5's migration window); promotion-time skipped-kind counting;
any new node/edge type, endpoint, or provenance class (Increments 1–2);
any frontend work.

## Verification bar (plan §4 — all four must hold)

1. New tests pass in a fresh disposable workspace, on SQLite, with the
   real collector / worker / import paths — no mocks of the writer, no
   hand-seeded edge rows. Existing 2 graph tests still pass (except the
   F2 expectation change above). The targeted 26-test regression
   (graph + persisted relationships + recoverability) still passes.
2. Diff is exactly the two files named above, verified by `git diff`
   against the base commit. Any `main.py`, schema, or frontend diff
   fails the increment. Full backend suite is NOT required per
   increment (that is P11's job).
3. Invariants GPT 2 checks: no partial graph on limit breach (422,
   no body); no invented edges (every projected edge traces to a
   stored `domain_relationships` row with an existing evidence row;
   counters reconcile, and from this increment declared =
   projected-promoted + unpromoted on the inventory scope); provenance
   classes only from the §2.3 mapping; `assumption` never returned;
   unknown legs explicit. For Increment 0 specifically: each of F1–F6
   re-probed with the FIXED behaviour — malformed payload 200 with
   the row counted, token-as-id redacted, budget trip before
   serialization, declared count reconciles, principals gate trips,
   duplicate test names the surviving record. A finding whose probe
   still shows the old behaviour FAILS the increment.
4. Filing: short report filed with GPT 2 (MacBook chat) — what changed,
   the diff, the test output, the counters. Main-chat completion goes
   out ending YAYAYAY ONLY after GPT 2's verdict. A failed verification
   stops the sequence; the next increment does not start until the
   failure is fixed and re-verified.

## Suggested assignment shape (main agent decides)

- Implementer: a worker chat that has not already verified this work
  (Mocktail wrote the plan; Red Panda wrote the review — either can
  implement, but the verifier must stay independent).
- Verifier: GPT 2 / MacBook, as for the initial increment (Addendum 312)
  and the security review (Addendum 313).
- File ownership: this increment owns `security_graph.py` + its test
  file; no other increment touches them concurrently (plan §3
  ownership rule — increments are sequenced, not parallelized, on
  shared files).

## Still blocked on the Mac (not this increment's job)

- Fetch `artifacts/validation/baselines/engine-1.3.1.zip` from the Mac
  and re-run the joint-cache tests to close the backend baseline
  (expected ~5,946 passing of 5,975). Needs Mohit back + Mac online.
- The Mac full-suite baseline run (~45 min in a new terminal).
  Needs Mohit back + Mac online.

## Sources

- Plan: `~/workspace/v4-work/p1-continuation-plan.md` (§3 Increment 0,
  §4 verification bar) — 54,680 bytes, amended 2026-12-06 ~14:23 IST.
- Review: `~/workspace/v4-work/p1-security-review.md` — ACCEPT WITH
  FINDINGS, verified Addendum 313.
- Probes: `~/workspace/v4-work/p1-probe/test_p1_probe.py` (md5 36352b66…).
- VM copy: `~/workspace/v4-work/dev-v4/` — `backend/app/security_graph.py`
  (122 lines), `backend/tests/test_v4_security_graph.py` (2 tests).
- Register: `~/workspace/v4-work/register.md`.
