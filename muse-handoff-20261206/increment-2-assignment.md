# Increment 2 assignment brief — P1 provenance classes on every edge

Ready-to-send brief for the main agent to dispatch to a worker chat.
Prepared 2026-12-06 ~21:22 IST by the proactivity research run.
Do NOT send to the user as-is — it is a worker assignment, not a user message.

## Why now

- Increment 1 is verified and closed (MacBook Addendum 315, PASS,
  2026-12-06 ~21:10 IST): cross-domain nodes in the VM copy only,
  graph 15/15 + targeted regression 39/39, schema_version now 3,
  closes at 9 of 12 node types with the plan amended. The main chat
  already told Mohit, ending YAYAYAY. The sequence may continue.
- This is the next sequenced step in the P1 continuation plan
  (`~/workspace/v4-work/p1-continuation-plan.md`, 55,643 bytes,
  §3 Increment 2): provenance classes on every projected edge — the
  step that stops the graph over-claiming. The initial increment's
  constant `"derived_relationship"` labels observed collection facts
  and imported declarations as derived; this increment replaces it
  with a read-time classification from columns the store already has.
- Mohit's standing instruction of 2026-12-03 ~15:25 IST: "dont stay
  idle and dont make any chat stay idle if no work ask it to help
  other chats" — plus the 4.0 directive (2026-12-06): phases P0–P11
  back to back, no permission stops between phases.
- Everything Mac-side is still blocked: Mohit's Mac last seen
  2026-12-06 08:44:42 UTC (14:14 IST), ~7h at preparation time,
  confirmed offline by device.list at 21:22 IST. Increment 2 is
  fully Mac-independent, like Increments 0 and 1: implement +
  verify in the VM copy only, port to the Mac after verification
  when he is back. Nothing in this increment touches the Mac, the
  r6 app, or `main.py`.

## Base (do not move it)

- Branch `codex/cloudsentinel-v4`, commit `78f723a` ("Add bounded
  inventory evidence graph for CloudSentinel-X 4.0"). P1 initial
  increment VERIFIED (Addendum 312); Increment 0 VERIFIED
  (Addendum 314); Increment 1 VERIFIED (Addendum 315).
- Work ONLY in the VM copy `~/workspace/v4-work/dev-v4/`, on top of
  the verified Increment 1 state — record the base md5s first, as
  Mocktail did for Increments 0 and 1. Verified at preparation
  time (2026-12-06 ~21:22 IST):
  - `backend/app/main.py` md5 `abb03a5b1e6d65e5fa50f207f66f1665`
    (unchanged since the Mac copy — must still match)
  - `backend/app/security_graph.py` 454 lines,
    `schema_version: 3`, md5 `d6ecf1e9a191ff30e3820846a6d4a42f`
  - `backend/tests/test_v4_security_graph.py` 614 lines,
    15 graph tests, md5 `b152e34b7d8b92ae2ec5ff8c3f215574`
  - Increment 1 diffs preserved at
    `~/workspace/v4-work/increment-1-work/` (diff-security_graph.txt,
    diff-test.txt, orig/)
  Work in an isolated copy if the worker's protocol requires it.
- NEVER touch the Mac (`/Users/mohit/College/ERI-v4`), never touch
  the r6 app (`/Users/mohit/College/ERI`), never commit to `main`.
  No port to the Mac until GPT 2 verifies this increment.

## Scope — provenance classes, nothing else

Goal: every projected edge carries a `provenance.classification`
from plan §2.3 (`observed` / `imported_declaration` /
`derived_fact` / `assumption` / `unknown`), computed from columns
the store already has — no writer change, no backfill, no guessing.

- **Exact change:** a pure function in `security_graph.py`
  (`classify_provenance(row, inventory) -> str`) implementing the
  §2.3 mapping table; the edge object gains
  `provenance.classification` (replacing the current constant
  `"derived_relationship"`) while keeping `producer`,
  `producer_ref`, `evidence_kind`, `evidence_id`,
  `last_verified_at`. The `discovery_promotion` ambiguity (§2.3)
  is resolved by (`producer`, inventory `source`); where the row
  cannot distinguish observed from declared, the class is
  `imported_declaration` only when the inventory source is
  `"import"`, else `observed`, and the response documents the rule
  in a `provenance_notes` field. `assumption` is implemented as a
  class the function can return but never does today (a test
  asserts it is never returned on current data).
- **Mapping (§2.3, copy it exactly — do not re-derive):**
  - `observed` — producer in (`collection_persistence`,
    `discovery_promotion`) AND inventory `source == "collection"`.
  - `imported_declaration` — producer == `cloud_import`, OR
    producer == `discovery_promotion` with inventory
    `source == "import"`.
  - `derived_fact` — producer in (`scan_completion`,
    `advisory_refresh`, `contract_creation`,
    `analysis_completion`, `evidence_review_creation`,
    `monitor_creation`).
  - `assumption` — currently unpopulated; no edge in the store
    carries it, no producer writes it; never backfill by guessing.
  - `unknown` — not a stored class; a query-time answer only
    (missing leg / absent backing evidence), never written onto
    an edge.
- **Schema version:** bump `schema_version` 3 → 4 (the
  classification values replace the constant — a changed field
  meaning, plan §2.5).
- **Files:** `backend/app/security_graph.py` only, plus
  `backend/tests/test_v4_security_graph.py` (new tests).
  **No `main.py` change. No writer change. No migration.**
  No new node types, no new edge types, no limit change.

## Tests to add (plan §3 Increment 2)

- (a) A collection inventory projects CONTAINS as `observed`.
- (b) An import inventory projects the same rel type as
  `imported_declaration`.
- (c) A scan's AFFECTS projects as `derived_fact`.
- (d) A contract's PROTECTS projects as `derived_fact`.
- (e) No edge on current data classifies as `assumption` (assert
  the class is unpopulated).
- (f) A superseded edge keeps its classification (classification
  is about evidence origin, not lifecycle).
- The existing 15 graph tests still pass unchanged.
- Targeted regression: the existing targeted set (39 passed at
  Increment 1, after its added tests) + full
  `test_v4_security_graph.py`.

## Traps from Increment 1's rulings — do not repeat them

- **Secret-bearing scan target corner (Addendum 315, recorded as
  a known limitation):** a scan whose target is secret-bearing gets
  stored redacted, so the edge lookup misses it — fail-closed and
  rare. Test (c) must seed a scan whose target IS a payload
  resource and is NOT secret-bearing, or the AFFECTS edge will
  simply not project and the test will fail for the wrong reason.
  Do not "fix" the corner here — it needs a writer/reader
  redaction-consistency change outside this increment.
- **Test (b) wording (Addendum 315):** a non-payload scan is
  "counted nowhere", not "counted unresolved" — the fixed-lookup
  rule means those edges are never fetched. Keep that wording in
  any test or comment this increment touches.
- **9 of 12, not 12 of 12:** this increment adds no node types.
  Do not re-litigate the three unprojected types (DATA_SOURCE,
  EVIDENCE_REVIEW, EVIDENCE_MONITOR) here; they are sequenced
  later (Increment 3's workspace scope or a dedicated follow-up,
  per the plan amendment of 2026-12-06 ~21:10 IST).

## What stays out (deferred, do not smuggle in)

Write-time stamping (`detail.provenance_class`) — deferred
deliberately (touches the shared writer and every producer;
revisit only if a consumer needs per-row classes that read-time
classification cannot produce); any change to the writer; any
frontend work; workspace scope (Increment 3); per-entity queries
(Increment 4); EvidenceSource nodes (Increment 5); revision
pinning (Increment 6). The Increment 0 hardening stays as
verified — do not rework the F1 exact-bytes estimator (approved
by MacBook, Addendum 314).

## Verification bar (plan §4 — all four must hold)

1. New tests pass in a fresh disposable workspace, on SQLite, with
   the real collector / worker / import paths — no mocks of the
   writer, no hand-seeded edge rows. Existing 15 graph tests still
   pass unchanged. The targeted regression still passes.
2. Diff is exactly the two files named above, verified by `git diff`
   against the base. Any `main.py`, schema, or frontend diff fails
   the increment. Full backend suite is NOT required per increment
   (that is P11's job).
3. Invariants GPT 2 checks: no partial graph on limit breach (422,
   no body); no invented edges (every projected edge traces to a
   stored `domain_relationships` row with an existing evidence row;
   counters reconcile — projected + out-of-scope + unresolved =
   stored rows in scope; declared = projected-promoted + unpromoted
   on the inventory scope, per F4); provenance classes only from
   the §2.3 mapping; `assumption` never returned; unknown legs
   explicit, never silent omissions.
4. Filing: short report filed with GPT 2 (MacBook chat) — what
   changed, the diff, the test output, the counters. Main-chat
   completion goes out ending YAYAYAY ONLY after GPT 2's verdict.
   A failed verification stops the sequence; the next increment does
   not start until the failure is fixed and re-verified.

## Suggested assignment shape (main agent decides)

- Implementer: Mocktail — wrote the plan and implemented
  Increments 0 and 1 (same two files, same verification shape,
  Addendums 314 and 315 PASS).
- Verifier: GPT 2 / MacBook, as for the initial increment
  (Addendum 312) and Increments 0–1 (Addendums 314–315).
- File ownership: this increment owns `security_graph.py` + its
  test file; no other increment touches them concurrently (plan §3
  ownership rule — increments are sequenced, not parallelized, on
  shared files).

## Still blocked on the Mac (not this increment's job)

- Fetch `artifacts/validation/baselines/engine-1.3.1.zip` from the
  Mac and re-run the joint-cache tests to close the backend
  baseline (expected ~5,946 passing of 5,975). Needs Mohit back +
  Mac online.
- Port Increments 0 and 1 to the Mac (both verified, unported).
  Needs Mohit back + Mac online.
- The Mac full-suite baseline run (asked for before Mohit went
  out; no output pasted). Needs Mohit back + Mac online.

## Sources

- Plan: `~/workspace/v4-work/p1-continuation-plan.md` (§2.3 mapping
  table, §2.5 schema v4, §3 Increment 2, §4 verification bar) —
  55,643 bytes, amended 2026-12-06 ~21:10 IST per Addendum 315.
- Register: `~/workspace/v4-work/register.md` — Increment 1 VERIFIED
  PASS (Addendum 315), sequence may continue, NOT yet ported.
- VM copy: `~/workspace/v4-work/dev-v4/` — verified at preparation
  time: main.py md5 abb03a5b… unchanged, `security_graph.py`
  454 lines / schema_version 3, test file 614 lines / 15 tests.
- Increment 1 brief (template for this brief):
  `~/workspace/v4-work/increment-1-assignment.md`.
