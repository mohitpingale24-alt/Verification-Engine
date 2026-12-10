# P3 — Exposure, attack paths, blast radius

Branch `codex/cloudsentinel-v4`, commit `17524095`, migration head `0023`,
graph schema `6`. The unified security graph is complete (inventory,
workspace, entity scopes with fingerprints, provenance, freshness,
coverage accounting). P3 correlates over that graph. It reads stored
evidence only; it never writes edges, never collects live state, never
recomputes an engine verdict.

## Standing rules for all of P3

- **Design §9 holds for the whole of P3.** No inferred edges: no
  transitive DEPENDS_ON, no RELEASE → WORKLOAD, no ADVISORY →
  CONTRACT / ANALYSIS, no COMPROMISED edge. A missing leg is
  `unknown` with a `would_need`, never a guessed edge.
- **No modeled path is ever an observed compromise, and no finding
  is ever a verified attack path.** Every P3 output carries the
  modeled statement: a correlation over stored evidence states
  presence / reachability over stored edges, never that an attack
  happened, a vulnerability was exploited, or a workload is
  compromised. A finding is a *detected exposure* over stored
  evidence; it is NOT a verified modeled attack path, and it says so
  in its statement and its assumptions.
- **B6 stale rule.** A stale edge is always reported, labelled stale,
  with its affected neighbour still listed — never silently dropped.
  Only `superseded` / `invalidated` edges stop forming current chains,
  and they are counted with their status and reason, never dropped
  silently.
- **The `assumption` provenance class stays unpopulated** until a
  later phase introduces assumption-marked edges with a named producer.
  No P3 slice backfills it by guessing, and no P3 output invents a
  provenance class for an edge that carries none (`unknown` is the
  query-time answer for that).
- **No new edge-writing endpoints.** No POST / PUT / DELETE on any
  graph route. The writer stays internal; P3 functions are pure over a
  graph response (or over stored rows read by the route, never written).
- **Bounded and fail-closed.** Every slice caps its output
  (findings / paths / sets) and raises instead of returning a partial
  result when the bound is exceeded. Deterministic ordering everywhere.
- **No live AWS, no paid services, no fabricated findings, no
  hardcoded verdicts.** Severities and fixed versions come from the
  advisory node; when the node carries none, the output carries
  `None`.

## Slice 1 — Vulnerability-to-resource exposure correlation — DONE

- **Goal:** one bounded, read-only function over an inventory
  security-graph response, returning exposure findings.
- **Deliverables (in `~/workspace/v4-work/p3-exposure/`):**
  - `backend/app/exposure.py` (18,092 bytes, 405 lines) —
    `correlate_exposure(graph)`. Chain: ADVISORY —AFFECTS→ COMPONENT
    ←CONTAINS— SBOM_SCAN ←HAS_SCAN— RESOURCE (`release_artifact`).
    Each finding carries affected resource, vulnerability (advisory id
    + component + version, severity and fixed version from the advisory
    node, `None` when absent), evidence ids (the three chain edge ids
    and evidence ids, scan / advisory / component / release node ids),
    freshness (worst of the chain edges; stale forms a finding labelled
    stale), per-edge provenance classifications, assumptions, the
    `release -> workload` unknown leg, and the modeled statement.
    Only `active` edges form chains; superseded / invalidated links are
    counted in `coverage.excluded_chain_links`; unresolved links are
    counted, never guessed. Findings deduplicated on
    (advisory, component, scan, release), sorted, capped at 500
    (fail-closed). Pure stdlib — imports and runs under bare
    `python3`.
  - `backend/tests/test_exposure.py` (17,035 bytes, 381 lines) — 19
    tests, all passing (0.13 s). Fixtures are inventory graph responses
    in the exact shape `inventory_security_graph` emits; advisory /
    component / version data is real, from the genuine E03 OSV scans
    (PyYAML 5.3.1: GHSA-8q59-q68h-6hv4 critical fixed 5.4,
    PYSEC-2021-142 severity unknown; requests 2.31.0:
    GHSA-9wx4-h78v-vm56). Graph assembly is a constructed fixture
    following the projection's output contract; no finding is invented.
  - This plan (`p3-plan.md`).
- **Verified:** 19 passed / 0 failed; module imports under bare system
  `python3` (stdlib only); a hand-built single-chain response produces
  exactly one finding with the expected resource, advisory, evidence,
  freshness, assumptions and unknown leg. Base files untouched
  (read-only).
- **Acceptance bar (met):** every finding cites its three chain edges
  and their evidence ids; no finding names a workload; no finding
  claims a compromise; stale is reported labelled stale; superseded /
  invalidated / unresolved links are counted, not dropped; wrong scope
  or schema version is rejected; the 500-finding bound fails closed.

## Slice 1b — Follow the scan onto the release — DONE

- **Ruling (Mohit; MacBook Addendum 322):** general multi-hop stays
  forbidden; this is ONE typed hop, not traversal. The case: on the
  real P7 graph, the SBOM_SCAN's HAS_SCAN edge comes from an EC2
  instance (`local://ec2_instance/i-web`), not the release artifact —
  so slice 1 returned 0 findings while the page derived 2. The
  widening: when the HAS_SCAN edge's resource is NOT a
  `release_artifact`, follow ONE stored CONTAINS edge from that
  resource to a release artifact and form the finding on that release.
- **Exact change (`backend/app/exposure.py`, 18,092 → 28,326 bytes):**
  HAS_SCAN edges from non-release resources are followed-hop
  candidates, not dead ends. A followed finding's chain is four edges
  (AFFECTS, CONTAINS scan→component, HAS_SCAN, CONTAINS
  scanned-resource→release); the extra edge is in the finding's
  evidence (chain edge ids), freshness (worst of the whole chain,
  including the extra edge), and per-edge provenance
  (`followed_contains`), and the finding labels the hop in
  `followed_hop` (intermediate resource id/kind/label + the CONTAINS
  edge id) plus a fifth assumption naming the hop — never silently
  presented as a direct scan of the release. Direct findings keep
  `followed_hop: null`; a direct and a followed finding for the same
  (advisory, component, scan, release) are one finding, direct wins.
  Boundaries, all hard: exactly one extra hop, exactly CONTAINS, from
  the scanned resource to a `release_artifact`; no other edge types,
  no second hop, no workload hop — the release → workload leg stays
  unknown. Only active edges form chains; superseded / invalidated
  followed hops are counted in `excluded_chain_links`; a scanned
  resource with no CONTAINS to a release is listed in
  `scanned_resources_without_release`; a CONTAINS to a non-release is
  counted in `contains_edges_not_to_release`. New coverage keys:
  `findings_via_followed_hop`, `followed_hop_edges`,
  `scanned_resources_without_release`, `contains_edges_not_to_release`.
- **Tests (`backend/tests/test_exposure.py`, 17,035 → 26,129 bytes):**
  26 tests, all passing — the 19 slice-1 tests unchanged and green,
  plus 7 new: the real P7 graph case; the followed hop labelled (with
  a stale followed hop making the finding stale); fan-out to two
  releases; no CONTAINS to a release (counted, not a finding);
  CONTAINS to a non-release (not followed); superseded CONTAINS
  (counted, not followed); direct finding wins over the followed hop.
- **Verified:** 26 passed / 0 failed. The real P7 graph case
  (`p7-exposure-page/verify/graph-response.json`) returns 2 findings —
  GHSA-8q59-q68h-6hv4 high / 5.4 / fresh and PYSEC-2023-74 medium /
  6.0 / stale — same 2 advisories, severities, fixed versions,
  component (pyyaml 5.3.1), scan (scan-1) and freshness as the page
  derives; both formed on `local://release_artifact/release-artifact-1`
  through followed hop e1 from i-web. Cross-checked from the page's
  side too: the page's own derivation test (`node test-derivation.mjs`
  in `p7-exposure-page/verify/`) passes — DERIVATION TEST PASSED. One
  deliberate difference, recorded: the page names i-web as the
  finding's resource (with the protecting contract); slice 1b names
  the release artifact, with `followed_hop` naming i-web and e1.
- **Acceptance bar (met):** the P7 case returns the same 2 findings
  the page derives; the followed hop is visible in evidence,
  freshness, provenance, `followed_hop` and assumptions; exactly one
  hop of exactly CONTAINS; no second hop; no workload hop; all
  non-followed cases counted, not dropped; all 19 slice-1 tests green.

## Slice 2 — Instance-level and release-level exposure — DONE

- **Directive (Mohit):** widen P3 to support BOTH instance-level and
  release-level vulnerability exposure. This REPLACES the old slice-2
  plan (attack paths — shelved). Addendum 322's multi-hop ruling
  stands: general multi-hop stays forbidden. Slice 2 is not traversal
  — it is two levels over the same single-hop chains (plus the one
  typed hop from slice 1b).
- **The rules, as implemented in `correlate_exposure`:**
  - Follow only edges the graph actually carries and the projection
    actually verifies — never invent a leg. A release is attributed
    ONLY when component identity, version and applicable deployment
    evidence support it: a direct HAS_SCAN edge from the release
    itself, or one stored CONTAINS hop from a scanned resource to the
    release. A scan on an instance that merely sits near a release —
    no edge to it — is NOT release attribution.
  - Every finding has a `level`. `"release"` — the vulnerability is
    attributed to a release artifact. `"instance"` — the vulnerability
    is exposed on the scanned resource itself (whatever its kind).
    An instance finding is emitted exactly when release attribution
    cannot be established for that scanned resource's leg; it stands
    on its own and is never dropped because the release leg is
    missing. When attribution IS established, the finding is the
    release-level one — the same exposure is not reported twice at
    two levels for one leg.
  - Every finding carries `release_attribution` (status `attributed`
    / `unknown` / `ambiguous`, the attributed releases, the candidates
    when ambiguous, the reason, and `would_need`). Missing: the
    scanned resource has no active CONTAINS edge to a release
    (instance finding, status `unknown`). Ambiguous: the deployment
    evidence disagrees — two or more scanned resources for one scan
    yield different release sets, or two or more releases claim the
    same scan directly. Ambiguity is fail-closed: no release is
    guessed; the instance findings are preserved with the ambiguity
    stated, and the ambiguity is also listed response-wide in
    `ambiguous_attributions` (kind `direct` / `followed` / `both`).
    Direct and followed ambiguity are independent: a direct finding
    stands on its own edge even when the followed leg is ambiguous,
    and vice versa.
  - Dedupe: the same (advisory, component, scan, affected) reached
    by two paths is ONE finding — a direct path wins over a followed
    one, and any further path is recorded in `alternate_paths` (capped
    at 10, with `alternate_paths_truncated`) so the merge is
    auditable; `coverage.duplicate_paths_merged` counts them.
    Ordering is deterministic (chain edges sorted by id).
  - Provenance and freshness are preserved throughout: every finding
    carries its full chain evidence, per-edge provenance, and
    worst-of-chain freshness, direct and indirect alike. Evidence now
    also carries `scanned_resource_id` (the HAS_SCAN source) and
    `release_node_id` (the attributed release, `None` on instance
    findings).
  - Every finding states it is a detected exposure, not a verified
    modeled attack path — in its statement and its assumptions.
- **Exact change (`backend/app/exposure.py`, 28,326 → 41,023 bytes):**
  per-scan deployment-ambiguity precomputation; the affects loop now
  emits one finding per scanned resource at the level its leg
  supports; `_build_finding` takes `level` and `release_attribution`;
  `_place_finding` dedupes by tuple with direct-wins replacement and
  alternate-path recording. Coverage keys added: `instance_findings`,
  `release_findings`, `ambiguous_attributions`,
  `duplicate_paths_merged`. Coverage key RENAMED (register quirk,
  2026-12-07): `non_release_has_scan_edges` →
  `has_scan_from_non_release` — same count, honest name (it counted
  hop-producing edges too).
- **Tests (`backend/tests/test_exposure.py`, 26,129 → 39,591 bytes):**
  34 tests, all passing. The 5 required regression tests: direct
  release attribution; indirect (followed-hop) release attribution;
  missing release attribution (instance finding preserved, release
  leg UNKNOWN); ambiguous release attribution (two instances yielding
  different release sets → UNKNOWN, no guessed release; plus two
  releases claiming one scan directly → UNKNOWN); stale release
  attribution (stale advisory → finding labelled stale; stale hop was
  already covered in slice 1b). Plus: duplicate paths deduped to one
  finding with the alternate recorded; both levels in one response
  (one scan on an instance, one on a release); every finding states
  detected exposure, not a verified attack path.
- **One deliberate test update (4 of the 26):** slice 2 supersedes the
  slice-1/1b rule that a non-release HAS_SCAN yields no finding.
  `test_non_release_has_scan_is_counted_not_a_finding`,
  `test_scanned_resource_without_contains_to_release`,
  `test_contains_to_non_release_not_followed` and
  `test_superseded_contains_not_followed` were updated to the required
  slice-2 behavior (an instance finding now stands, release leg
  UNKNOWN); the other 22 tests are unchanged and green. The P7 case
  is unchanged: still exactly 2 release-level findings (level and
  attribution now asserted on them), 0 instance findings.
- **Verified:** 34 passed / 0 failed. Direct-wins replacement probed
  separately (duplicate AFFECTS edge: 1 finding, direct, 3 alternate
  paths merged). Base files untouched (read-only).
- **Acceptance bar (met):** direct and indirect attribution each
  pinned; missing attribution preserves the instance finding with the
  release leg UNKNOWN; ambiguous attribution guesses no release;
  stale attribution labelled stale; duplicates merge to one finding
  with alternates recorded; provenance and freshness on every finding;
  every finding states detected exposure, not a verified attack path.

## Shared evidence contract — P3 and the Exposure page

- **One evidence source.** The page and the correlator consume the
  SAME inventory security-graph response (schema 6, scope
  `saved_inventory_evidence`) — the response `inventory_security_graph`
  emits. Both read: nodes (ADVISORY with severity / fixed_version;
  COMPONENT with name / version / ecosystem / purl; SBOM_SCAN with
  tool / status, label = scan target; RESOURCE with kind / label;
  CONTRACT; PRINCIPAL), edges (AFFECTS, CONTAINS scan→component,
  HAS_SCAN, CONTAINS resource→resource, PROTECTS), per-edge
  provenance, freshness, coverage and attribution. Neither side reads
  anything the other cannot see. P3 does not change the page; the page
  side is wired to this contract next, by the page's owner.
- **What a finding means (shared).** A finding is a detected exposure
  over stored evidence: an advisory affects a component version
  present in a scanned artifact. Instance level names the scanned
  resource; release level names the attributed release. Neither level
  claims a compromise, an exploit, or a verified attack path. Severity
  and fixed version come from the advisory node only. Freshness is
  worst-of-chain. Provenance is per edge. Unknown legs are explicit
  (`unknown`, `release_attribution`, `ambiguous_attributions`).
- **Reconciling the two namings (Addendum 327's acceptable
  difference).** The page's finding names the scanned resource
  (i-web) — that IS the instance-level finding. The correlator's
  finding names the release artifact — that IS the release-level
  finding. Same advisory, component, scan and chain; two levels of
  the same exposure, linked by `followed_hop`. Neither side shrinks:
  the page keeps its instance-level findings (its current derivation,
  2 findings on the P7 graph) and ADDS the release-level view from
  the correlator's findings; the correlator keeps its release-level
  findings and emits instance-level ones where attribution cannot be
  established. The counts differ by design (the P7 graph yields 2
  release-level findings from the correlator and 2 instance-level
  findings from the page's derivation) — the difference is the level,
  not a disagreement about the evidence. The page must not be
  narrowed merely to make the counts match.
- **Fields the page reads when it wires up:** `finding.level`,
  `finding.affected_resource`, `finding.followed_hop`,
  `finding.release_attribution`, `finding.evidence`,
  `finding.freshness`, `finding.provenance`, `ambiguous_attributions`.

## Slice 3 — Cut sets — DONE

- **Directive (Mohit):** build cut sets over the slice-2 correlator,
  stored edges only. The old slice-3 plan was attack paths; that
  stays shelved — multi-hop stays forbidden (Addendum 322), so there
  are no multi-hop attack paths to build.
- **The rules, as implemented in `cut_sets`:**
  - A cut set is a minimal set of stored graph edges whose removal
    eliminates a finding (or a chosen set of findings), verified by
    re-running `correlate_exposure` with exactly those edges removed
    and confirming the finding is gone. A finding that re-forms
    through another path (an alternate path, a followed hop) is NOT
    eliminated — the re-run decides, not the chain reasoning.
  - Minimality is CHECKED, not asserted: `verify_cut_set` re-runs
    every proper subset. The enumerator searches by increasing size
    and prunes supersets of found cut sets, and records the re-run
    outcome of every subset it evaluated, so the minimality check
    reads real re-run results. (One fix found in testing: the first
    minimality check had the condition inverted — it rejected every
    set whose proper subset did NOT eliminate. Caught by the tests,
    fixed, 47 green.)
  - Each cut set names its edges (ids + roles in the chain: affects /
    contains / has_scan / followed_contains), the finding(s) it
    eliminates, and what removing it means in plain terms (which
    evidence goes away). A cut set names EVERY finding it eliminates
    — the target, plus any other finding that shares the cut edges
    (collateral, stated in `finding_ids`, with the requested target in
    `target_finding_ids`). Minimality is judged on the target alone.
  - A cut set is a statement about stored evidence, not a
    recommendation to delete anything — never presented as an action
    to take. The statement is on the envelope and on every set's
    `meaning`.
  - Only active edges can be cut. Superseded / invalidated edges
    never appear in a chain, so they never appear in a set; asking to
    cut one is rejected (ExposureError), as is asking to cut an edge
    that is not a stored edge of the graph, or to target a finding id
    that does not exist.
  - Dedupe is deterministic (candidates sorted by edge id,
    combinations in lexicographic order). Caps fail closed, the
    correlator's 500 discipline: `max_set_size` (default 3) bounds a
    set's size; `max_sets` (default 500) bounds the number returned —
    past it, a `CutSetLimitError` is raised and nothing partial is
    returned; `max_evaluations` (default 10,000) bounds the re-runs.
  - Unknowns stay unknown. If a target finding's attribution is
    UNKNOWN or ambiguous, the cut set says so: it eliminates the
    instance finding only and says nothing about any release — it does
    not cut around the unknown. A chain edge with no id cannot be
    named in a set; such edges are listed as `uncuttable_chain_edges`,
    never silently skipped.
  - The input graph is never mutated: every re-run works on a copy
    with edges removed.
- **Exact change:** `backend/app/cut_sets.py` (17,601 bytes) — a new
  pure module, stdlib only, importing `correlate_exposure` from
  `exposure.py`. The correlator is untouched except for one wording
  fix (below): `exposure.py` 41,023 → 43,394 bytes.
  `cut_sets(graph, *, advisory_id=None, finding_ids=None,
  max_set_size=3, max_sets=500, max_evaluations=10000)` — exactly one
  target: `advisory_id` (every finding for that advisory) or
  `finding_ids` (an explicit list). `verify_cut_set(graph, *,
  target_finding_ids, edge_ids)` — the public verifier: returns
  `eliminates`, `minimal`, `eliminated_finding_ids`,
  `surviving_finding_ids`, `proper_subsets_checked` and
  `non_minimal_witness`.
- **Wording fix folded in (register defect, open since the slice-2
  landing):** instance findings said "scanned release artifact" —
  false, since an instance finding's scanned resource is not a release
  artifact. The statement and assumptions are now level-aware:
  release findings keep the release wording; instance findings say
  "the scanned resource". The envelope assumptions are now neutral
  ("the scanned resource (for a release-level finding, in the
  attributed release artifact)"). Two new tests pin it (release
  wording kept, instance wording fixed); all 34 slice-2 tests still
  green. `test_exposure.py` 39,591 → 41,609 bytes.
- **Files:** `backend/app/cut_sets.py`, `backend/tests/test_cut_sets.py`
  (21,004 bytes, 13 tests). Depends on slices 1–2.
- **Tests (13, all passing):** one-edge cut on a direct finding (3
  size-1 sets, roles cited, meaning checked, independent re-run);
  one-edge cut on a followed-hop finding (cutting the CONTAINS hop
  and cutting the HAS_SCAN edge are different size-1 sets, both
  verified — and cutting the hop leaves the exposure standing at
  instance level, level `instance`, release leg UNKNOWN, asserted);
  a two-edge minimal set where no single edge suffices (two
  independent findings over disjoint chains — different advisories,
  components, scans, releases — 9 size-2 sets, one edge from each
  chain; a second component is needed, since two advisories over the
  same component cross-combine through both scans); a non-minimal
  set correctly rejected (`verify_cut_set` on {affects, contains} →
  eliminates True, minimal False, witness [affects]; a set that does
  not eliminate is not minimal either); a cut that eliminates one
  finding but not another sharing an edge (shared CONTAINS + HAS_SCAN,
  different AFFECTS — cutting one AFFECTS kills one finding, the
  other survives; a cut on the shared edge states the collateral);
  empty cases (unknown advisory, advisory with no findings → no sets,
  "nothing to cut"); unknown attribution (instance finding still gets
  cut sets, each carrying the UNKNOWN note); ambiguous attribution
  (two instances, different release sets — shared AFFECTS edge cuts
  both, the note says AMBIGUOUS and does not resolve it); caps
  fail-closed (`max_sets=1` raises `CutSetLimitError`;
  `max_set_size=1` below the minimal size returns no sets with the
  bound stated); only active edges can be cut (superseded edge
  rejected, never in a set); determinism (two runs byte-identical,
  sets sorted); input never mutated; finding-id targeting (exactly
  one target required, unknown id rejected).
- **Verified:** 49 passed / 0 failed (34 slice-2 + 2 wording-fix + 13
  slice-3). P7 real graph: GHSA release finding → 4 size-1 cut sets
  (hop e1, affects e2, contains e4, has_scan e5), 5 evaluations;
  cutting the hop e1 independently confirmed to remove the release
  finding.
- **Acceptance bar:** every returned set verified minimal by the
  re-run check; sets are smallest-first; the bound fails closed; no
  set is returned for an advisory with no findings; a cut set is never
  presented as a recommendation.
- **What stays out:** ranking cut sets by cost or likelihood (no cost
  model exists in the graph — that would be an invented verdict);
  recommending a fix; touching the engine's killing-set solver.

## Shelved — Attack paths

- Multi-hop traversal stays forbidden (Addendum 322). The old slice-3
  plan (decision first, then code: `attack_paths.py`, paths of stored
  edges from an entry point to a target, GPT 2 rules) is shelved, not
  deleted — if the ruling is ever revisited, the decision is recorded
  before any traversal code is written. No route, no frontend work.
  Slices 3–5 work on single-hop chains (plus the one typed hop) only.

## Slice 4 — Blast radius — DONE

- **Goal:** from one advisory (or component), the set of affected
  releases — and, through stored edges only, the contracts and
  analyses linked to them — with every member citing its evidence.
- **Exact change:** `backend/app/blast_radius.py` — a pure function
  over a graph response: `blast_radius(graph, *, advisory_id)`. It
  starts from slice-1 findings for the advisory (affected releases),
  then follows stored edges from those releases to contracts
  (PROTECTS) and analyses (ASSESSES), one hop at a time, each member
  carrying the edge id that put it in the radius. Workload radius
  stays `unknown` unless a stored release → workload edge exists —
  the radius never infers it. The result carries the same modeled
  statement, the per-member evidence, and the unknown legs.
- **Files:** `backend/app/blast_radius.py`, `backend/tests/test_blast_radius.py`.
  Depends on slices 1–2. Reuses the entity graph's affected-bucket
  vocabulary (`components` / `scans` / `releases` / `workloads` /
  `contracts` / `analyses`) so the two views agree.
- **Tests to add:** (a) one advisory, one release, one protecting
  contract, one assessing analysis → radius lists all four with cited
  edges; (b) a release with no contract → the contract bucket is
  empty and the `advisory -> contract/analysis` leg is `unknown`;
  (c) a release with a workload CONTAINS edge — the workload IS
  listed, because that edge is stored (contrast slices 1–2, where the
  workload is never the affected resource of a finding); a release
  with no workload edge lists the workload leg as `unknown`; (d) a
  stale AFFECTS edge still puts its release in the radius, labelled
  stale; (e) an advisory with no findings has an empty radius, stated
  as such.
- **Acceptance bar:** every radius member cites a stored edge id;
  buckets match the entity graph's vocabulary; workload membership
  only via a stored edge; unknown legs explicit; stale labelled.
- **What stays out:** inferring a workload from a release; inferring
  a contract from an analysis without a stored edge; any impact score
  (no scoring model — a radius is a set with evidence, not a number).
- **Delivered 2026-12-07 (Prestige, VM only):** `blast_radius.py`
  12,355 B, `test_blast_radius.py` 16,383 B — 11 tests, 60 passed
  total (49 slice-2/3 + 11 slice-4). Implementation notes: the
  expansion starts from release-level findings only (instance
  findings contribute component + scan, no release, no contract /
  analysis expansion); workloads are RESOURCE nodes of kind
  `ec2_instance` / `ebs_volume` / `container` (the entity graph's
  `WORKLOAD_KINDS`) with an active CONTAINS/DEPENDS_ON edge to an
  affected release; a stale workload edge lists the member labelled
  stale (the plan's test-(d) principle — stale is labelled, not
  dropped; the entity graph's release-rooted view requires fresh,
  the radius is advisory-rooted and is explicit about stale members);
  contracts are PROTECTS edges to an affected release, analyses are
  ASSESSES edges to a radius contract; unknown legs use the entity
  graph's wording (`release -> workload`, `advisory ->
  contract/analysis`, plus `entity record` when the advisory node is
  absent); the statement follows the radius's content (release
  wording when it has releases or is empty, instance wording when it
  has only instance findings); caps fail closed (`max_members`
  500, `BlastRadiusLimitError`). P7 case: GHSA's release has workload
  i-web but no contract — contract-1 protects i-web, the scanned
  instance, not the release, so it is NOT in the radius.

## Slice 5 — Counterfactuals — DONE

- **Goal:** "what if" over the graph — what would the exposure be if
  a stored edge were invalidated, or if a control edge existed — with
  the hypothetical marked as hypothetical throughout, never stored,
  never presented as saved evidence.
- **Exact change:** `backend/app/counterfactuals.py` — a pure function
  over a graph response plus a hypothetical delta (a list of edge
  removals and/or edge additions, each with its provenance marked
  `assumption` and a named producer for the hypothetical):
  `counterfactual(graph, *, remove_edge_ids, add_edges)`. It applies
  the delta to an in-memory copy of the response, re-runs slice-1/2
  correlation (and, once they exist, slice-3 cut sets and slice-4
  radius) on the copy, and returns the before/after finding sets with
  the delta attached. The response is stamped `counterfactual: true` on
  every finding and on the envelope; nothing is written to the store.
  This follows the `PolicyRecheck` pattern: hypothetical updated
  facts, never a replacement for saved evidence.
- **Files:** `backend/app/counterfactuals.py`,
  `backend/tests/test_counterfactuals.py`. Depends on slices 1–3 (and
  4 once it exists — the counterfactual re-runs whatever correlators
  exist, and says which ones it ran).
- **Tests to add:** (a) removing the AFFECTS edge of the only chain
  yields zero findings after, one before, with the delta recorded;
  (b) adding a hypothetical edge yields a finding stamped
  `counterfactual: true` whose provenance is `assumption` with the
  named hypothetical producer — and the original response is
  unchanged (the input dict is not mutated); (c) a counterfactual
  that changes nothing states that plainly; (d) an added edge with
  no provenance is rejected, not assumed; (e) the output never
  claims the hypothetical is stored evidence.
- **Acceptance bar:** input never mutated; every hypothetical finding
  stamped counterfactual with `assumption` provenance and a named
  producer; before/after both shown; nothing persisted.
- **What stays out:** persisting a counterfactual; presenting one as
  a qualification result; any assumption edge without a named
  producer (the `assumption` class stays unpopulated in stored data —
  it appears here only inside a marked hypothetical, never in the
  store).
- **Delivered 2026-12-07 (Prestige, VM only):** `counterfactuals.py`
  10,782 B, `test_counterfactuals.py` 14,826 B, `p3-plan.md` 33,397 B — 11 tests, 71 passed
  total (60 slice-2/3/4 + 11 slice-5). Implementation notes: the
  delta's producers come from the added edges' own provenance
  (the plan's signature has no producer parameter); a removal names
  a stored edge id (unknown ids rejected, as is an added id that
  shadows a stored edge or appears in both halves of the delta);
  added edges are normalized (status active, freshness fresh by
  default, provenance `assumption` + named producer + evidence_id)
  and recorded in the delta as applied. The before/after payloads
  carry the stamped findings plus per-advisory cut sets and radii
  (the union of advisories with findings in either run), each
  agreeing with a direct re-run on the original and the modified
  graph. `changed` compares the exposure only (finding ids, cut-set
  edge ids, radius member ids) — removing a superseded edge changes
  only the excluded-edge count and correctly reports no change.
  The stamp marks the response as a counterfactual artifact; the
  before findings' own provenance is unchanged stored evidence.
  Caps fail closed (`max_delta_edges` 500, `CounterfactualLimitError`;
  the re-runs' own caps propagate). P7 case: removing e2 (GHSA's
  AFFECTS edge) leaves 1 finding (PYSEC) and empties GHSA's radius.
  Slice 4 is with MacBook for verification; slice 5 was built
  against the slice-4 code as it stands — if MacBook's slice-4
  verdict requires changes, the radius re-run is adjusted
  accordingly.

## Sequencing

1. Slice 1 — done (this task).
2. Slice 1b — done (followed hop onto the release).
3. Slice 2 — done (instance-level + release-level exposure, shared
   evidence contract with the Exposure page).
4. Slice 3 — done (cut sets over the slice-2 correlator).
5. Slice 4 — done (blast radius over the slice-2 correlator).
6. Slice 5 — done (counterfactuals over slices 1–4).

## What stays out of all of P3

- Any inferred edge, any COMPROMISED edge, any writer endpoint.
- Any live collection, any live AWS call, any paid service.
- Any score, ranking, cost model or likelihood — P3 reports sets of
  evidenced members, not numbers.
- Frontend work (P7 owns the exposure page; it consumes these
  functions' outputs, it does not change them).
- Engine changes — the 2.0 recoverability engine, the hardening
  solver and certificate replay are untouched; P3 reads their saved
  rows, it never recomputes their verdicts.
- The `assumption` provenance class in stored data — it appears only
  inside a marked counterfactual (slice 5), never in the store.
