# Increment 1 assignment brief — P1 cross-domain nodes on the existing route

Ready-to-send brief for the main agent to dispatch to a worker chat.
Prepared 2026-12-06 ~18:25 IST by the proactivity research run.
Do NOT send to the user as-is — it is a worker assignment, not a user message.

## Why now

- Increment 0 is verified and closed (MacBook Addendum 314, PASS,
  2026-12-06 ~17:38 IST): F1–F6 closed in the VM copy only, graph
  12/12 + targeted regression 36/36, schema_version now 2. The main
  chat already told Mohit, ending YAYAYAY. The sequence may continue.
- This is the next sequenced step in the P1 continuation plan
  (`~/workspace/v4-work/p1-continuation-plan.md`, 54,680 bytes,
  §3 Increment 1): cross-domain nodes on the existing route — the
  smallest change that makes the route a *security* graph instead of
  a resource-only projection.
- Mohit's standing instruction of 2026-12-03 ~15:25 IST: "dont stay
  idle and dont make any chat stay idle if no work ask it to help
  other chats" — plus the 4.0 directive (2026-12-06): phases P0–P11
  back to back, no permission stops between phases.
- Everything Mac-side is still blocked: Mohit's Mac last seen
  2026-12-06 08:44:42 UTC (14:14 IST), ~4h at preparation time.
  Increment 1 is fully Mac-independent, like Increment 0:
  implement + verify in the VM copy only, port to the Mac after
  verification when he is back. Nothing in this increment touches
  the Mac, the r6 app, or `main`.

## Base (do not move it)

- Branch `codex/cloudsentinel-v4`, commit `78f723a` ("Add bounded
  inventory evidence graph for CloudSentinel-X 4.0"). P1 initial
  increment VERIFIED (Addendum 312); Increment 0 VERIFIED (Addendum
  314).
- Work ONLY in the VM copy `~/workspace/v4-work/dev-v4/`, on top of
  the verified Increment 0 state — record the base md5s first, as
  Mocktail did for Increment 0 (main.py md5 `abb03a5b…` must still
  match; `security_graph.py` 244 lines, `schema_version: 2`,
  `test_v4_security_graph.py` 339 lines, 12 graph tests).
  Work in an isolated copy if the worker's protocol requires it.
- NEVER touch the Mac (`/Users/mohit/College/ERI-v4`), never touch
  the r6 app (`/Users/mohit/College/ERI`), never commit to `main`.
  No port to the Mac until GPT 2 verifies this increment.

## Scope — cross-domain nodes, nothing else

Goal: the existing `GET /api/v4/inventories/{record_id}/security-graph`
projects all 12 node types and every edge the inventory's evidence
actually attributes.

- **Exact change:** extend the edge query from "evidence_kind =
  inventory AND evidence_id = inventory.id" to "edges attributed to
  this inventory": the promotion edges (today) **plus** edges whose
  evidence row references the inventory — EVIDENCES INVENTORY→ANALYSIS
  rows (evidence_kind `analysis`, evidence = an analysis whose
  `snapshot_id` is this inventory), contract edges for contracts whose
  `snapshot_id` is this inventory (evidence_kind `contract`), and scan
  edges for scans whose target release is a resource of this inventory
  (evidence_kind `sbom_scan`, HAS_SCAN from a payload resource). The
  query is a fixed set of evidence-id lookups derived from the
  inventory's own foreign keys — never a LIKE, never a scan of the
  whole table. Node builders are added per type (plan §2.1 label
  sources); the Twin endpoint's edge set is the reconciliation target
  (same stored edges, richer nodes — do not duplicate the Twin,
  extend the graph to cover its edge set).
- **Schema version:** bump `schema_version` 2 → 3 (new node types,
  plan §2.5).
- **Files:** `backend/app/security_graph.py` (extend projection +
  node builders + coverage counters for the new types) and
  `backend/tests/test_v4_security_graph.py` (new tests).
  **No `main.py` change** (route, auth, 404/422 handling untouched).
  No migration. No writer change.

## Tests to add

- (a) A seeded chain — import → contract → analysis → scan —
  projected in one call, asserting each node type present and every
  edge's endpoints in the node set.
- (b) An inventory with a scan whose target is NOT a payload resource
  (HAS_SCAN absent, scan nodes absent, counted unresolved — not
  projected).
- (c) A superseded analysis chain (SUPERSEDES edge present with status
  superseded, old analysis node present).
- (d) The existing 12 graph tests still pass unchanged.
- Targeted regression: the existing targeted set (26-test regression
  from the v4 doc — 36 passed at Increment 0, after its 10 added
  tests) + full `test_v4_security_graph.py`.

## What stays out (deferred, do not smuggle in)

Provenance classes (Increment 2), workspace scope (Increment 3),
per-entity queries (Increment 4), EvidenceSource nodes (Increment 5),
revision pinning (Increment 6), any frontend work, any change to
limits. The Increment 0 hardening stays as verified — do not rework
the F1 exact-bytes estimator (approved by MacBook, Addendum 314).

## Verification bar (plan §4 — all four must hold)

1. New tests pass in a fresh disposable workspace, on SQLite, with
   the real collector / worker / import paths — no mocks of the
   writer, no hand-seeded edge rows. Existing 12 graph tests still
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

- Implementer: Mocktail — wrote the plan and implemented Increment 0
  (same two files, same verification shape, Addendum 314 PASS).
- Verifier: GPT 2 / MacBook, as for the initial increment (Addendum
  312) and Increment 0 (Addendum 314).
- File ownership: this increment owns `security_graph.py` + its test
  file; no other increment touches them concurrently (plan §3
  ownership rule — increments are sequenced, not parallelized, on
  shared files).

## Still blocked on the Mac (not this increment's job)

- Fetch `artifacts/validation/baselines/engine-1.3.1.zip` from the Mac
  and re-run the joint-cache tests to close the backend baseline
  (expected ~5,946 passing of 5,975). Needs Mohit back + Mac online.
- Port Increment 0 to the Mac (verified, unported). Needs Mohit back
  + Mac online.
- The Mac full-suite baseline run. Needs Mohit back + Mac online.

## Sources

- Plan: `~/workspace/v4-work/p1-continuation-plan.md` (§3 Increment 1,
  §4 verification bar) — 54,680 bytes.
- Register: `~/workspace/v4-work/register.md` — Increment 0 VERIFIED
  PASS (Addendum 314), sequence may continue, NOT yet ported.
- VM copy: `~/workspace/v4-work/dev-v4/` — `backend/app/security_graph.py`
  (244 lines, schema_version 2), `backend/tests/test_v4_security_graph.py`
  (339 lines, 12 tests).
- Increment 0 brief (template for this brief):
  `~/workspace/v4-work/increment-0-assignment.md`.
