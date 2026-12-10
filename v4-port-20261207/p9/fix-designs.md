# P9 build findings — detailed fix designs (ready to apply once MacBook rules)

Status: **DESIGNS ONLY. NOTHING IS APPLIED.** MacBook has not verified
the P9 build yet, and applying either fix now would change the build
under verification. These designs are the exact changes the landing
hold will apply after MacBook rules on the options. No code in the
VM work tree or on the Mac was changed to write them; every line
number below was read from the files as they stand.

Basis:
- VM build: `~/workspace/v4-work/p9-operational-lab/work/backend/app/operational_lab.py`
  (1,613 lines; the L5/L7 conversion at lines 725-770) and
  `~/workspace/v4-work/p9-operational-lab/work/backend/app/requalification.py`
  (the VM's P8 module — for comparison only; the fix lands on the Mac's file).
- Mac files: `~/workspace/v4-work/p9-operational-lab/mac-current/policy_synthesis.py`
  (75,316 B, read 2026-12-07 ~13:07 UTC) and
  `mac-current/requalification.py` (37,308 B, 748 lines, same read).
  The Mac's `validate_graph` docstring was re-read FRESH from the Mac
  2026-12-07 ~13:56 UTC to confirm the re-pin (see §3) — it now says
  "(schema 7)".
- The rebase plan this corrects:
  `~/workspace/v4-work/p9-operational-lab/rebase-plan.md` (findings A/B).

## Fix A — L5/L7: stamp schema 7 on the P5 conversion

### The failure (exact)

On the Mac, the first P5 call in L5 (`_p5.validate_graph(p5_graph)`,
`operational_lab.py:788`) raises:

```
SynthesisError: Unsupported security-graph schema version: 6
(this synthesis supports 7)
```

(`policy_synthesis.py:211-214`.) `validate_findings` would raise the
same for exposure schema 6 (`policy_synthesis.py:269-272`). L5 and L7
both fail at their first P5 call; the lab run aborts with verdict
`unknown`.

### Why the fix is two literals (the proof, read from the Mac's module)

The Mac's `policy_synthesis.py` differs from the VM base's in exactly
**8 lines**: `SUPPORTED_GRAPH_SCHEMA_VERSION = 7` and
`SUPPORTED_EXPOSURE_SCHEMA_VERSION = 7` (Mac lines 122, 124; the VM
base has 6 for both). The module logic is identical. Everything else
the conversion touches already matches:

- **Scopes match.** `SUPPORTED_GRAPH_SCOPE = "saved_inventory_evidence"`
  (Mac line 123) — the lab passes `"saved_inventory_evidence"`.
  `SUPPORTED_EXPOSURE_SCOPE = "vulnerability_exposure"` (Mac line
  125) — the lab passes `"vulnerability_exposure"`.
- **Caps are far above the lab.** `MAX_GRAPH_NODES = 2_000`,
  `MAX_GRAPH_EDGES = 4_000`, `MAX_FINDINGS = 500` (Mac lines
  108-110). The lab's graph is 8 nodes / 6 edges, 2 findings.
- **The validator only indexes edges by id.** `validate_graph`
  keeps each raw node/edge dict as-is, keyed by its `"id"`
  (`nodes[raw["id"]] = raw`, `edges[raw["id"]] = raw`); it never
  reads `rel_type`, `source_id` or `target_id`. `validate_findings`
  checks each finding's chain edge ids against the edges dict's
  keys only. `classify_control` uses `graph_edges` only as a
  membership dict (`if edge_id not in graph_edges`,
  `policy_synthesis.py:573`). No P5 code reads the converted edge
  fields — so the converted shape (`id`, `rel_type`, `source_id`,
  `target_id`) is accepted at schema 7 exactly as it was at schema 6.
- **The projection envelope itself is schema 7.**
  `security_graph.py:33` sets `SCHEMA_VERSION = 7`, and the envelope
  returns `schema_version: 7`, `scope: "saved_inventory_evidence"`,
  with `attribution.projection_sha256` (via `with_current_attribution`).
  The lab's conversion stamps 6 on a shape the module otherwise
  accepts — the stamp is the only wrong field.

### The exact change

File: `backend/app/operational_lab.py` (the Mac's copy, after the
rebase lands the file). Two literals + the docstring:

```python
# _p5_graph_from_projection, line 731 — BEFORE:
        "schema_version": 6,
# AFTER:
        "schema_version": 7,
```

```python
# _p5_findings, line 763 — BEFORE:
        "schema_version": 6, "scope": "vulnerability_exposure",
# AFTER:
        "schema_version": 7, "scope": "vulnerability_exposure",
```

```python
# _p5_graph_from_projection's docstring, lines 726-730 — BEFORE:
    """The P5 module's schema-6 graph API (a recorded P5 deviation:
    the module supports schema 6 only, while the projection emits
    schema 7). The lab converts the projection envelope to the
    entity-graph shape — same nodes and edges, no new content."""
# AFTER:
    """The P5 module's schema-7 graph API. The lab converts the
    projection envelope to the entity-graph shape — same nodes and
    edges, no new content. (The conversion used to stamp schema 6:
    the VM base's P5 module supported schema 6 only. The Mac's
    module supports schema 7, as the projection emits; the stamp is
    now 7 and the deviation is closed.)"""
```

Nothing else changes: the `attribution.projection_sha256` binding
(`canonical_sha256(graph)`), the `as_of` / `inventory.id`
pass-through, the node/edge id mapping, and the L5/L7 step inputs
(`{"control": excessive["id"]}`) are all version-independent, so no
step record, hash, or expectation moves.

### What NOT to do

- **Do not delete the conversion and pass the projection envelope
  directly.** `validate_graph` would accept the envelope (schema 7,
  right scope, attribution present, nodes/edges keyed by id) — but
  deleting the conversion changes what the lab records (the converted
  shape is the lab's evidence of what P5 was given) and re-opens
  every L5/L7 expectation for re-verification, for no benefit: the
  validator does not care about the edge shape. The minimal fix is
  the stamp.
- **Do not touch `policy_synthesis.py`.** The fix is in the lab, not
  the module. The module is correct at schema 7; the app pin
  (`c7c727d1…`, §3) is unaffected.
- **Do not change the fingerprint binding.** The fingerprint stays
  the projection hash. The converted graph's fingerprint does not
  move when the stamp moves (the fingerprint is the projection's,
  not the conversion's).

### Confirmation probe (on the Mac, after the fix, before the suite)

Run against the rebased tree, in the lab's own terms — build the
frozen L1 graph, convert it, and call the Mac's validators directly:

```python
from backend.app import operational_lab as lab
from backend.app import policy_synthesis as p5
graph = lab.load_lab_graph()          # the frozen L1 projection (8 nodes / 6 edges)
converted = lab._p5_graph_from_projection(graph)
view = p5.validate_graph(converted)   # must return, not raise
assert len(view["nodes"]) == 8 and len(view["edges"]) == 6
assert view["fingerprint"] == lab._manifests.canonical_sha256(graph)
correlated = lab.correlate_exposure(graph)   # the L2 output (2 findings)
findings = p5.validate_findings(lab._p5_findings(correlated), view["edges"])
assert len(findings) == 2
```

Expected: no exception, 8 nodes / 6 edges, the fingerprint is the
projection hash, 2 findings. If `validate_graph` raises, the fix is
wrong — stop and say so; do not proceed to the suite.

### Re-run (on the Mac, after the fix)

1. The full P9 suite: `backend/tests/test_p9_lab.py` — 9 tests, all
   must pass. L5 is inside `test_lab_run_end_to_end`: the assertions
   that must hold on the Mac are `exclusion == "removes_repair_action"`,
   `denied_verdict == "violation_found"`, and the killing set exactly
   `["recovery_authority:rp-a", "recovery_authority:rp-b",
   "recovery_authority:rp-c"]`. L7's assertions (classifier admits
   the alternative, engine holds, ≥ 1 surviving plan) are in the same
   test.
2. The 5 P5 route tests (`test_p5_policy_synthesis.py`) should now
   PASS on the Mac (they failed 405 in the VM because the routes were
   absent from the VM base tree; the Mac has the routes). If they still
   fail, that is a new finding, not the known VM gap.
3. When the fix lands, update the deviation text in the P9 design
   amendment and in `p9-lab-notes.md` (the "schema-6 conversion"
   deviation is superseded by this fix) — the notes describe the build
   as verified in the VM, so they are corrected at landing, not now.

## Fix B — L10: add a `finding` reader to `fetch_current_hashes`

### The failure (exact, traced through the Mac's run loop)

`requalification.py` (Mac), `run_p8_requalification`:

1. The L10 rerun is `recorrelate` on the L2 manifest
   (`record = "finding:<ghsa id>"`, `record_kind = "exposure_finding"`).
   `execute_rerun` returns `{"verdict": "exposed", ...}` on a match
   (`requalification.py`, recorrelate branch).
2. The post-rerun re-check runs, because `"exposed"` is not in
   `{"stale", "unknown", "reassessment_queued", "withdrawn"}`:
   ```python
   live_hashes = fetch_hashes(session_factory, [manifest])
   if any(not live_hashes.get(dep_id)
          or live_hashes[dep_id] != current_hashes.get(dep_id)
          for dep_id in manifest["dependencies"]):
       outcome = {"verdict": "unknown",
                  "output": {"reason": "rerun dependency evidence changed or unreadable"}}
   ```
3. The L2 manifest's dependencies are `edge:e1/e2/e4/e5`,
   `inventory:lab-inv-1`, `scan:scan-1`, and `finding:<ghsa id>`.
   `fetch_current_hashes` has no `"finding"` reader — the dep falls
   through to `else: current[dep_id] = None`. So
   `live_hashes["finding:..."]` is `None`, `not None` is `True`,
   the `any(...)` is `True`, and the outcome flips to `"unknown"`.
4. The Mac's state mapping sends `"unknown"` → `"stale"`
   (`elif outcome["verdict"] in {"stale", "unknown",
   "reassessment_queued"}: state_after = "stale"`). The lab's L10
   assertion `state_after == "requalified"` fails.
5. The fresh manifest is also not recorded (it requires
   `state_after == "requalified"` and every dep hash a string).

The VM has no re-check and maps `"unknown"` → `"requalified"` only
by falling through to the `else` branch, so L10 passed there. The
failure is Mac-only and mechanism-level, not a test artifact.

### Why the ident is not a row id (the lookup must not use `db.get`)

The correlator's finding id is a DERIVED hash, not a row key
(`exposure.py:174-176`):

```python
def _finding_id(advisory_id, component_id, scan_id, release_id):
    material = "|".join(("exposure", advisory_id, component_id, scan_id, release_id))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
```

So `finding:<ident>` in the manifest is
`finding:<sha256("exposure|advisory|component|scan|release")>`.
No table has a row with that id (`VulnerabilityFinding.id` is a
36-char `uid`; the finding id is 64 hex chars). `db.get(
VulnerabilityFinding, ident)` always misses. The reader must resolve
the finding from the manifest's facts — `fetch_current_hashes`
receives `manifest_list`, and the L2 manifest's finding dep carries
the identity as facts (`advisory_id`, `component`, `scan_id`,
`release_id`; `operational_lab.py:647-656`).

### The exact change (recommended option (a))

File: `backend/app/requalification.py` (the Mac's file).
Insert a new `elif kind == "finding":` branch after the `"advisory"`
branch (Mac lines 328-334) and before `elif kind in {"file",
"engine"}:` (line 335). `VulnerabilityFinding` is already imported
at the top of `fetch_current_hashes` (line ~288), and `_m` is the
manifests module (`canonical_sha256`, `DELETED`).

```python
                elif kind == "finding":
                    # ident is the correlator's derived finding id
                    # (sha256("exposure|advisory|component|scan|release")),
                    # NOT a row id -- db.get() by it always misses (see
                    # the DELETED trap below). Resolve via the manifest
                    # facts, which carry the identity (advisory_id,
                    # component, scan_id, release_id) by the P8
                    # convention (fetch_rerun_inputs reads the same
                    # facts). The component in the facts is the graph
                    # component node id (canonical_component_id), not
                    # the row's component_name, so the row is matched
                    # on (scan_id, advisory_id) and the component is
                    # NOT used for the lookup.
                    facts = next((m["dependencies"][dep_id]
                                  for m in manifest_list
                                  if dep_id in m["dependencies"]), None) or {}
                    rows = db.query(VulnerabilityFinding).filter_by(
                        scan_id=facts.get("scan_id"),
                        advisory_id=facts.get("advisory_id")).all()
                    if not rows:
                        # No row matches the identity: the finding's
                        # evidence is gone -- known gone, not unknown.
                        current[dep_id] = _m.DELETED
                    elif len(rows) != 1:
                        # The same advisory can hit two components in
                        # one scan: ambiguous -- fail closed
                        # (unreadable), never guess which row.
                        current[dep_id] = None
                    else:
                        row = rows[0]
                        current[dep_id] = _m.canonical_sha256({
                            "advisory_id": row.advisory_id,
                            "component": facts.get("component"),
                            "scan_id": row.scan_id,
                            "release_id": facts.get("release_id")})
```

Notes on the code as designed:

- **The hash is the identity tuple** — exactly the hash the L2
  manifest records for the finding dep
  (`operational_lab.py:648-652` hashes the same four fields). So
  `check_manifest` sees the finding dep as `current` (hash matches),
  and the fresh manifest written after a successful re-run records
  the same hash. The hash is verified against the row (the row must
  exist with that advisory in that scan); it is not computed from the
  manifest alone.
- **Content drift stays with the change set.** A `fixed_version`
  change (the L9 drift, 5.4 → 5.4.1) does NOT change the identity
  hash — it is detected by `detect_changes` and carried by the
  change set (the S3 entry), which is what plans the rerun. The dep
  hash identifies the evidence; the change set carries its content
  drift. That is the P8 design's own division
  (`manifests.py` docstring: a manifest is "current" while every
  dependency hash matches; the change set is what names drift).
- **The DELETED / None split is exact.** `DELETED` only when the
  facts are present and no row matches (the finding is known gone).
  `None` only when the facts are absent or the match is ambiguous
  (unreadable). `DELETED` is never returned for a live finding.
- **The row lookup does not use `component`.** The facts'
  `component` is the graph node id
  (`canonical_component_id(ecosystem, name, version, purl)`); the
  row has `component_name` / `component_version` but no ecosystem
  or purl, so the node id cannot be reconstructed from the row.
  Matching on `(scan_id, advisory_id)` is unique in the lab (scan-1
  carries GHSA and PYSEC — different advisories) and fails closed
  (None) on ambiguity in general.

### The DELETED trap — the wrong reader passes the test

The naive reader — `db.get(VulnerabilityFinding, ident)` — returns
`None` (the ident is not a row id), and the branch would record
`_m.DELETED`. That reader would make L10's test PASS while corrupting
the evidence:

- The re-check compares `live_hashes` (DELETED) against
  `current_hashes` (DELETED): equal, and `not "deleted"` is False —
  no flip. Verdict stays `"exposed"` → `state_after == "requalified"`.
  The test passes.
- But the finding is recorded as DELETED when it exists. The fresh
  manifest is then NOT recorded (it requires every dep hash to be a
  string not in `("deleted",)`), so the run row carries no manifest
  — and any later check of that manifest reports the finding as
  deleted. A passing test over false evidence is worse than a failing
  test. The design's reader must never return DELETED for a live
  finding, and the re-run's evidence check must include the fresh
  manifest (see § Re-run).

### Side finding: the `"advisory"` reader is broken the same way (latent)

While designing the finding reader, the `"advisory"` branch
(`requalification.py:328-334`) was found to have the same class of
defect:

- The design's scheme is `advisory:<advisory id>`
  (`manifests.py` docstring, line 15) — the ident is the advisory
  id (e.g. `GHSA-8q59-q68h-6hv4`), not a row id. `db.get(
  VulnerabilityFinding, ident)` therefore always misses, and the
  branch always returns `DELETED` for a live advisory.
- Latently, the hash also reads `row.component`
  (`requalification.py:332`) — `VulnerabilityFinding` has no
  `component` attribute (only `component_name` /
  `component_version`, `database.py:456-466`). If a row were ever
  found, that line raises `AttributeError`, swallowed by the
  `except Exception` into `None`. The field name is wrong; the
  correct field is `row.component_name`.
- **It is latent, not live:** no real manifest builder records an
  `advisory:` dep (the only occurrences are the design docstring,
  the change-detection family map, and synthetic tests), so no
  production manifest is affected today. It is recorded here so the
  finding reader does not copy its pattern, and so MacBook can rule
  on whether the one-line fix (`row.component` →
  `row.component_name`, plus a lookup by `advisory_id` instead of
  `db.get` by ident) lands in the same hold as the finding reader
  or separately. Recommended: same hold — same file, same function,
  same defect class, and a future advisory-dep builder would
  otherwise hit it silently.

### How L10 runs with the reader (the trace, to check the design)

1. Run start: `current_hashes` — edge/inventory/scan deps hash
   their rows (unchanged since L2); the finding dep hashes the
   identity tuple, matching the manifest's recorded hash.
2. Planner: `check_preservation` sees the finding dep as `current`.
   The rerun is still planned — the L9 change set's S3 entry names
   `finding:<ghsa id>`, and `affected_records` (reverse index) puts
   the L2 manifest in the affected set. Decision stays
   `"incremental"` (non-empty change set, no engine commit, no
   force-full). The multi-family leg (added S1 principal change,
   only the S3 record affected) is unchanged — the L2 manifest has
   no principal dep.
3. Rerun: `recorrelate` on the drifted graph finds the GHSA finding
   (now fixed_version 5.4.1) → verdict `"exposed"`.
4. Re-check: every dep's live hash equals its start-of-run hash
   (the rerun modifies no rows) → no flip.
5. State: `"exposed"` → `"requalified"`. Fresh manifest recorded
   (all dep hashes are strings). The lab's L10 assertions hold:
   `decision == "incremental"`, the cited row's
   `state_after == "requalified"`.
6. The lab's follow-up (re-correlate the drifted graph, check the
   incremental identity is contained in the complete verdict set)
   is unaffected by the reader.

### Confirmation probe (on the Mac, after the fix, before the suite)

Call the reader directly on the L2 manifest, before and after a
run, and show the dep moves from unreadable to a real hash:

```python
from backend.app import requalification as rq
# manifest = the L2 manifest from a lab run (record "finding:<ghsa id>")
hashes = rq.fetch_current_hashes(session_factory, [manifest])
assert hashes["finding:<ghsa id>"] is not None
assert hashes["finding:<ghsa id>"] != "deleted"
assert hashes["finding:<ghsa id>"] == manifest["dependencies"]["finding:<ghsa id>"]["sha256"]
```

Expected: the finding dep's hash is a 64-hex string equal to the
manifest's recorded identity hash. (Before the fix it is `None`.)
Also probe the DELETED path: delete the finding row in a disposable
copy and confirm the reader returns `"deleted"`, not a hash and not
`None`.

### Re-run (on the Mac, after the fix)

1. The probe above (the reader itself, in isolation).
2. The P8 requalification suite: `backend/tests/test_requalification.py`
   (and `test_p8_change_detection.py`) — the regression gate for the
   changed module. All must pass; the reader is a P8 change, so the
   P8 suite is the gate, not just the P9 suite. No test currently
   covers a `finding:` dep (grep: none in `test_requalification.py`)
   — the probe in (1) is the coverage for the new branch until a
   P8 test is added; recommend MacBook ask for a `finding:`-dep
   test in the same hold (lookup, DELETED, ambiguous → None).
3. The full P9 suite: `backend/tests/test_p9_lab.py` — 9 tests. The
   L10 assertions (`decision == "incremental"`, the cited row's
   `state_after == "requalified"`) are the acceptance. Also check
   the run row's `re_run_output["manifest"]` is present (the fresh
   manifest) — this is the evidence the DELETED-trap reader would
   have destroyed, so it is asserted here, not just the verdict.
4. The P8 pin suite (`test_evidence_*_migration.py`,
   `test_step2a_relationships.py` head-pin tests) — the reader
   changes no pinned file, so the pins do not move; run them as the
   no-drift check.

### Alternatives (from the rebase plan, with tradeoffs)

- **(b) Drop the `finding:` dep from the L2 manifest.** Rejected.
  `fetch_rerun_inputs` needs the dep's facts to rebuild the
  recorrelate inputs (`requalification.py:463-472`: without the
  finding dep it returns `None` → outcome `"withdrawn"` →
  `state_after == "withdrawn"` — L10 fails differently, and worse).
  It would also delete the evidence link (the manifest would no
  longer record which finding the result depends on). The dep is
  load-bearing, not decorative.
- **(c) Weaken L10's expectation** (assert `state_after` in
  `{"requalified", "stale"}` or drop the assertion). Rejected. It
  hides the failure, weakens the evidence, and leaves the real
  defect — an unreadable finding dep — in place for every future
  `exposure_finding` manifest. The next user of the L2 manifest
  hits the same flip.
- **(d) Exempt the finding dep from the re-check** (skip unreadable
  deps in the `any(...)`). Rejected. An unreadable dep is exactly
  what the re-check is for — its fail-closed property is the point.
  Exempting it would let a genuinely changed-or-gone finding pass
  as requalified. The re-check stays as written; the reader makes
  the dep readable.
- **(a2) Row-content hash instead of the identity hash.** The
  reader hashes the row's content —
  `{"id", "advisory_id", "component_name", "component_version",
  "fixed_version"}` (fields that exist — never `row.component`).
  Tradeoff: it does NOT match the lab's recorded identity hash, so
  on the first run after the fix `check_preservation` sees the
  finding dep as `changed` (a preservation failure — the rerun is
  planned anyway via the change set, so L10 still passes), and the
  fresh manifest then records the row hash, so subsequent runs
  compare row-hash vs row-hash consistently. It is more sensitive
  (a `fixed_version` drift changes the hash, not just the change
  set) but it mismatches the recorded hash on day one and diverges
  from the P8 convention that the finding dep's facts ARE the
  identity. Recommended only if MacBook wants content drift visible
  in the dep hash itself. The primary recommendation is the identity
  hash (a1).

## 3. Correction: the re-pin has landed (the plan's stale note)

The rebase plan said the Mac's `validate_graph` docstring "still
says '(schema 6)' at line 201 — the in-flight app-pin re-pin changes
that docstring". That was true when the Mac files were read
(2026-12-07 ~13:07 UTC). It is no longer true: the docstring was
re-read fresh from the Mac 2026-12-07 ~13:56 UTC and now says
**"(schema 7)"** (`policy_synthesis.py:201`). The re-pin landed
(app pin `657eec52…` → `c7c727d1…`); the file is otherwise unchanged
(75,316 B, 1,620 lines — the docstring change is one character, so
the size is identical). The plan's two stale notes are corrected in
place alongside this design (finding A's note and the open item about
the re-pin). Nothing in the plan's substance changes: the rebase
still touches `policy_synthesis.py` not at all, and fix A still
lands in the lab, not the module.

## 4. What happens after MacBook rules

1. MacBook rules on: fix A (stamp 7 — expected to be uncontroversial,
   given the proof in §A), fix B option (a1) vs (a2), the advisory
   side fix (same hold or separate), and the P8 `finding:`-dep test.
2. The landing hold opens (numbered hold + Mohit's explicit go-ahead
   for the Mac touch). Fix A is applied to the Mac's
   `operational_lab.py` (after the rebase lands the file — fix A is
   part of the rebase, not a separate landing). Fix B is applied to
   the Mac's `requalification.py` (a P8 file; the hold covers it as
   part of the P9 landing, since L10 cannot pass on the Mac without
   it).
3. The probe + re-runs in §A and §B are run on the Mac (Mohit pastes
   commands, one at a time). MacBook verifies the re-run before
   anything counts as landed.
4. The P9 design amendment and `p9-lab-notes.md` are updated at
   landing (the schema-6 deviation is superseded by fix A; the
   finding-dep unreadability note is superseded by fix B).
5. The D8 second-agent replay (a second agent re-running the frozen
   inputs) is still owed separately — neither fix closes it.
