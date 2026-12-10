# P10 research evaluation — first report (run run-20261207-vm1)

Generated 2026-12-07 13:11 UTC. Worker: Green Peas (MUSE 707). Design: `p10-design-amended.md` (SHA-256 3255ad0b3c859644). Acceptance criteria: `acceptance-criteria.md` (SHA-256 9fdcf8849f22f07d).

## Verdict

**OVERALL P10: NOT CLAIMED.** This is a first run, not a pass. Dimensions D7, D10 are awaiting the P9 lab runs; dimensions measured here are VM-only and NOT VERIFIED until MacBook re-runs them on the Mac checkout and rules in an Addendum (D4); the literature review is not yet produced. Nothing in this report is a pass claim for the evaluation as a whole.

## Binding rules

- A claim is stated; its metric is measured with unit, machine, and inputs; it is independently reproduced; its limits are stated. Measured without independent reproduction is NOT VERIFIED, never PASS.
- Pass = measured + reproduced. No numeric thresholds.
- Mac and VM measurements are reported separately, never averaged. This run is VM only.
- No aggregate score, ever. No merged risk score, no likelihood. Counts are counts.
- The predicted 72 ms RTO is never quoted as recovery time. Measured recovery is seconds, from a run.
- ML never touches a verdict, a label, or a restore-time estimate. ML is excluded from the initial evaluation (D9).

## Headline counts

- Dimensions measured (VM only): D0, D1, D2, D3, D4, D5, D6, D8, D9, D11, D12
- Dimensions awaiting the P9 lab: D7, D10
- Dimensions partial (one half measured, one half awaiting): D9
- Dimensions failed: none
- CSX-SRB reference agreement: {'extended_finite_recovery_models': [33, 33], 'independent_finite_recovery_model': [42, 42]} (Mac reference: {'extended_finite_recovery_models': [33, 33], 'independent_finite_recovery_model': [42, 42]}; match: True)
- D1 match rate: 75/75; replay validity: 93/93
- D2 status agreement: 72/72
- D3 explicit complete to 4,096 states; `unknown` first at 4097 states
- D12 independent verification accuracy: confirmation 35/46 (76.1%), correction 11/46 (23.9%); excluded Addenda (verdict not in the register): [318, 339, 341, 342]

## Per-dimension record

### D0 — CSX-SRB benchmark run (source measurement)

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"environment": {"architecture": "x86_64", "platform": "Linux", "python": "3.12.3", "z3": "5.4.1"}, "graph_controls": [{"edges": 9, "exposures": 0, "median_seconds": 0.00012536800022644456, "nodes": 10, "python_traced_peak_bytes": 3384, "runs": 3}, {"edges": 99, "exposures": 0, "median_seconds": 0.00013172699982533231, "nodes": 100, "python_traced_peak_bytes": 8456, "runs": 3}, {"edges": 499, "exposures": 0, "median_seconds": 0.0011984880002273712, "nodes": 500, "python_traced_peak_bytes": 28096, "runs": 3}, {"edges": 999, "exposures": 0, "median_seconds": 0.004013923999991675, "nodes": 1000, "python_traced_peak_bytes": 55744, "runs": 3}, {"edges": 1999, "exposures": 0, "median_seconds": 0.0027331820001563756, "nodes": 2000, "python_traced_peak_bytes": 111040, "runs": 3}], "mac_reference": {"extended_finite_recovery_models": [33, 33], "independent_finite_recovery_model": [42, 42]}, "mac_reference_environment": {"architecture": "arm64", "platform": "Darwin", "python": "3.12.10", "z3": "5.1.0"}, "reference_agreement": {"extended_finite_recovery_models": [33, 33], "independent_finite_recovery_model": [42, 42]}, "reference_agreement_matches_mac_reference": true, "runner_peak_rss_mib": 63.9, "runner_wall_seconds": 11.385, "state_controls": [{"explicit": {"median_seconds": 7.070700030453736e-05, "python_traced_peak_bytes": 4144, "runs": 3}, "explicit_status": "complete", "states": 16}, {"explicit": {"median_seconds": 0.0001132200004576589, "python_traced_peak_bytes": 12848, "runs": 3}, "explicit_status": "complete", "states": 64}, {"explicit": {"median_seconds": 0.0004143609994571307, "python_traced_peak_bytes": 59336, "runs": 3}, "explicit_status": "complete", "states": 256}, {"explicit": {"median_seconds": 0.006137180000223452, "python_traced_peak_bytes": 247296, "runs": 3}, "explicit_status": "complete", "states": 1024}, {"explicit": {"median_seconds": 0.007171772000219789, "python_traced_peak_bytes": 996480, "runs": 3}, "explicit_status": "complete", "states": 4096}, {"explicit": {"median_seconds": 1.4120005289441906e-06, "python_traced_peak_bytes": 108, "runs": 3}, "explicit_status": "unknown", "states": 4097}, {"bounded_smt": {"median_seconds": 0.004892260999440623, "python_traced_peak_bytes": 4944, "runs": 3}, "bounded_status": "counterexample", "states": 4, "transition_bound": 3}, {"bounded_smt": {"median_seconds": 0.03799223499936488, "python_traced_peak_bytes": 12056, "runs": 3}, "bounded_status": "counterexample", "states": 16, "transition_bound": 15}, {"bounded_smt": {"median_seconds": 0.2007243380003274, "python_traced_peak_bytes": 16856, "runs": 3}, "bounded_status": "counterexample", "states": 32, "transition_bound": 31}]}`

**Method:** python -m scripts.benchmark_csx_srb, run from the eval-tree root with the dev venv python; the runner itself runs each reference driver as a subprocess with --timeout 60, and measures state/graph controls as medians of 3 runs with a separate tracemalloc run.

**Limits:** Graph controls measure input scaling with an empty finding set, not populated exposure chains. Memory is Python tracemalloc only, excludes native Z3 allocations. The 42+33 agreement is finite evidence, not general correctness.

**Verification:** Independent re-run: MacBook re-runs the same runner on the Mac checkout and rules in an Addendum (D4). The Mac reference run is already recorded (csx-srb-results.json, pinned 093ce9bf…).

**Notes:** Reference agreement matches the Mac reference exactly (42/42 + 33/33). Timings differ by machine, as expected: 42-case runner 7.998s here vs 1.850s on the Mac reference; graph control at 2,000 nodes 0.002733s here vs 0.000861s there. Compare counts and structure, never bytes.

### D1 — Verification correctness

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"match_rate": "75/75", "matched_33": "33/33", "matched_42": "42/42", "paths_replayed": 93, "paths_returned": 93, "replay_validity": "93/93", "wall_seconds_total": 8.951}`

**Method:** For each of the 42 generated cases and the 33 hand-built cases: run check_recovery_properties (explicit) and bounded_failure_check (symbolic) with the case's own deadline; compare against the case's analytical / hand-computed expectation; replay every returned lasso and failure path.

**Limits:** Finite evidence (42 + 33 cases) is not general correctness. A 100% match rate says nothing about any case not in the record. Gate 17 stays open.

**Verification:** The reference drivers' own matched counts (from the CSX-SRB run record) must equal this script's counts; MacBook re-runs and rules in an Addendum (D4).

**Notes:** Cross-check: the CSX-SRB runner's reference agreement for this run must read 42/42 + 33/33; this script's matched counts are 42/42 + 33/33.

### D2 — Explicit vs symbolic verification

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"agreement_denominator_note": "The 3 expected-error cases in the 33 produce no explicit/symbolic verdict and are excluded from D2's denominator; D1's denominator is still 75.", "path_length_differs": 10, "path_pairs_compared": 24, "status_agreement": "72/72", "status_agreement_percent": 100.0, "wall_seconds_per_case_33_median": 0.003927, "wall_seconds_per_case_42_median": 0.051167}`

**Method:** For each of the 42 generated cases and the 33 hand-built cases: run check_recovery_properties (explicit) and bounded_failure_check (symbolic) with the case's own deadline; compare against the case's analytical / hand-computed expectation; replay every returned lasso and failure path.

**Limits:** A path difference is not a disagreement (Z3 returns any satisfying model; BFS returns the shortest). Only status + replay-validity are evidence. Prior record: path difference in 13 of 24 counterexample cases on the Mac records, 10 on the VM rerun.

**Verification:** The reference drivers' own matched counts (from the CSX-SRB run record) must equal this script's counts; MacBook re-runs and rules in an Addendum (D4).

**Notes:** Path-length differences are the expected Z3-any-model vs BFS-shortest difference, recorded here, not a defect.

### D3 — State-space scalability

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"bounded_smt": [{"median_seconds": 0.004892260999440623, "states": 4, "status": "counterexample", "transition_bound": 3}, {"median_seconds": 0.03799223499936488, "states": 16, "status": "counterexample", "transition_bound": 15}, {"median_seconds": 0.2007243380003274, "states": 32, "status": "counterexample", "transition_bound": 31}], "explicit": [{"median_seconds": 7.070700030453736e-05, "python_traced_peak_bytes": 4144, "states": 16, "status": "complete"}, {"median_seconds": 0.0001132200004576589, "python_traced_peak_bytes": 12848, "states": 64, "status": "complete"}, {"median_seconds": 0.0004143609994571307, "python_traced_peak_bytes": 59336, "states": 256, "status": "complete"}, {"median_seconds": 0.006137180000223452, "python_traced_peak_bytes": 247296, "states": 1024, "status": "complete"}, {"median_seconds": 0.007171772000219789, "python_traced_peak_bytes": 996480, "states": 4096, "status": "complete"}, {"median_seconds": 1.4120005289441906e-06, "python_traced_peak_bytes": 108, "states": 4097, "status": "unknown"}], "fragment_limits": {"states": 4096, "transitions": 32768}, "peak_rss_mib_at_4096_states": 15.48046875, "unknown_first_appears_at_states": 4097}`

**Method:** Chain models of increasing size through check_recovery_properties (explicit) and bounded_failure_check (bounded SMT), medians of 3 runs; peak RSS measured in a separate process at 4,096 states.

**Limits:** The curve stops at the fragment's limits (4,096 / 32,768) by design; `unknown` past them is a resource verdict, not a truth value. No extrapolation past the limits.

**Verification:** MacBook re-runs the same state controls on the Mac checkout and rules in an Addendum (D4). The Mac reference state controls are in reference-benchmark.json.

**Notes:** Explicit checks complete to 4,096 states and return `unknown` at 4,097, exactly at the fragment limit. Peak RSS is the process peak (ru_maxrss), not tracemalloc — it includes native Z3 allocations, unlike the runner's python_traced_peak_bytes.

### D4 — Graph scalability

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"caps": {"cut_set_max_evaluations": 10000, "edges": 4000, "findings": 500, "nodes": 2000, "radius_max_members": 500}, "csx_graph_controls": [{"edges": 9, "exposures": 0, "median_seconds": 0.00012536800022644456, "nodes": 10, "python_traced_peak_bytes": 3384, "runs": 3}, {"edges": 99, "exposures": 0, "median_seconds": 0.00013172699982533231, "nodes": 100, "python_traced_peak_bytes": 8456, "runs": 3}, {"edges": 499, "exposures": 0, "median_seconds": 0.0011984880002273712, "nodes": 500, "python_traced_peak_bytes": 28096, "runs": 3}, {"edges": 999, "exposures": 0, "median_seconds": 0.004013923999991675, "nodes": 1000, "python_traced_peak_bytes": 55744, "runs": 3}, {"edges": 1999, "exposures": 0, "median_seconds": 0.0027331820001563756, "nodes": 2000, "python_traced_peak_bytes": 111040, "runs": 3}], "p8_index_build_existing_point": {"cap_entries": 10000, "headroom": 12.8, "largest_real_chain_entries": 780, "results": 139}, "populated_chains": [{"blast_radius_seconds": 0.000138, "correlate_seconds": 0.000124, "cut_set_evaluations": 5, "cut_sets": 4, "cut_sets_seconds": 0.001508, "cut_sets_target": "GHSA-TEST-0000", "edges": 6, "findings": 2, "nodes": 8, "radius_members": 4, "replicas": 1}, {"blast_radius_seconds": 0.000641, "correlate_seconds": 0.000621, "cut_set_evaluations": 5, "cut_sets": 4, "cut_sets_seconds": 0.011502, "cut_sets_target": "GHSA-TEST-0000", "edges": 60, "findings": 20, "nodes": 80, "radius_members": 4, "replicas": 10}, {"blast_radius_seconds": 0.004337, "correlate_seconds": 0.005073, "cut_set_evaluations": 5, "cut_sets": 4, "cut_sets_seconds": 0.094502, "cut_sets_target": "GHSA-TEST-0000", "edges": 300, "findings": 100, "nodes": 400, "radius_members": 4, "replicas": 50}, {"blast_radius_seconds": 0.013512, "correlate_seconds": 0.013092, "cut_set_evaluations": 5, "cut_sets": 4, "cut_sets_seconds": 0.287556, "cut_sets_target": "GHSA-TEST-0000", "edges": 600, "findings": 200, "nodes": 800, "radius_members": 4, "replicas": 100}, {"blast_radius_seconds": 0.097725, "correlate_seconds": 0.106503, "cut_set_evaluations": 5, "cut_sets": 4, "cut_sets_seconds": 0.773895, "cut_sets_target": "GHSA-TEST-0000", "edges": 1500, "findings": 500, "nodes": 2000, "radius_members": 4, "replicas": 250}]}`

**Method:** Seeded chains of increasing size (1/10/50/100/250 replicas of the P7 fixture structure, distinct ids per replica) through the real correlate_exposure / cut_sets / blast_radius; medians of 3 runs per function per size. CSX-SRB graph controls are the empty-finding-set half.

**Limits:** The seeded chains are generated inputs, not collected evidence; each replica contributes two findings (GHSA + PYSEC), so the finding count grows linearly with size and reaches exactly the 500 cap at 250 replicas. A time without the graph size is meaningless; a time without the caps is unrepeatable.

**Verification:** MacBook re-runs the same seeded chains on the Mac checkout and rules in an Addendum (D4). The chain generator is in this script's driver, deterministic by construction.

**Notes:** The P8 index-build point is cited from the P8 measurement file, not re-measured: largest real chain 780 entries. The populated-chain curve is this run's own measurement.

### D5 — Solver runtime

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"budgets": {"killing_set_per_call_cap_ms": 30000, "r1_deadline_guard": "engine/recoverability.py:497-500"}, "explicit_per_call_ms": {"max": 3.074, "median": 0.081}, "fallback_calls": 0, "fallback_note": "A fallback is a bounded-enumeration return: the solver did not prove an optimum. A timeout is a fallback that consumed its whole budget (deadline passed at exit).", "hardening": {"selected_controls": ["protect-key:key-x"], "status": "verified_candidate", "total_cost": 4.0}, "killing_set_calls": [{"atoms": 2, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.420896, "timeout": false}, {"atoms": 5, "candidates": 3, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.006025, "timeout": false}, {"atoms": 2, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.057987, "timeout": false}, {"atoms": 2, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.010129, "timeout": false}, {"atoms": 2, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.012839, "timeout": false}, {"atoms": 2, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.007502, "timeout": false}, {"atoms": 2, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.009293, "timeout": false}, {"atoms": 1, "candidates": 1, "deadline_passed_at_entry": false, "deadline_passed_at_exit": false, "family_size": 3, "method": "z3_optimal", "seconds": 0.069221, "timeout": false}], "timeouts_hit": 0, "verify_recoverability_verdicts": {"demo-inventory-safe.json": "holds_within_bounds", "demo-inventory-shared-role.json": "violation_found", "demo-inventory.json": "violation_found"}, "z3_bounded_failure_calls": 42, "z3_per_call_ms": {"max": 1696.225, "median": 51.113}}`

**Method:** Per-call wall time for every Z3 bounded-failure call (42 cases) and every killing-set solver call inside real verify_recoverability / harden_recoverability runs on the three demo inventories (timing wrapper around _minimum_cost_killing_set).

**Limits:** A fast solver is not a correct solver. Runtime is reported next to the verdict it produced, never alone. The killing-set cap (30,000 ms) is the design's constant; no call approached it in this run.

**Verification:** MacBook re-runs the same calls on the Mac checkout and rules in an Addendum (D4).

**Notes:** The killing-set solver is Z3 Optimize; the wrapper records the method it returned (proven optimum vs bounded-enumeration fallback). All three demo verdicts reproduced the test file's expectations (trap violation, safe holds, shared-role violation).

### D6 — Memory consumption

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"peak_rss_mib_per_computation": [{"computation": "42-case validator", "peak_rss_mib": 64.1, "wall_seconds": 18.5}, {"computation": "33-case validator", "peak_rss_mib": 56.9, "wall_seconds": 3.301}, {"computation": "CSX-SRB runner", "peak_rss_mib": 64.2, "wall_seconds": 27.349}, {"computation": "verify_recoverability trap", "peak_rss_mib": 58.9, "wall_seconds": 1.48}, {"computation": "D4 populated chains (250 replicas)", "peak_rss_mib": 28.2, "wall_seconds": 9.095}], "tmpfs_limits": "/tmp is a 512M tmpfs; full-suite runs point TMPDIR at /var/tmp (the 2026-12-02 lesson)."}`

**Method:** Peak RSS (ru_maxrss) per computation, each run in its own process with a wrapper that waits for exactly one child, so the peak belongs to that computation alone. GNU time is not installed in this VM.

**Limits:** A peak measured on the VM is not a peak on the Mac. Report both machines separately; never average them. The Mac peaks are unmeasured in this run (D7: the Mac run is a separate measurement).

**Verification:** MacBook re-runs the same computations on the Mac checkout and rules in an Addendum (D4).

### D7 — Recovery-constrained vs unconstrained containment

**Status:** AWAITING — prerequisite does not exist yet

**Value:** `{"precedent": "None \u2014 the L5/L7 pair has never been run.", "status": "awaiting"}`

**Method:** The P9 L5/L7 pair: the excessive policy returns Violation Found (killing set names the denied repair action); the alternative returns Holds Within Bounds with >=1 surviving plan. The comparison is the pair, not a score.

**Limits:** Awaiting the P9 lab run. This is not a failure and not a pass. The precedent below is the 3.0 record, cited as precedent — it is not a P10 measurement.

**Verification:** MacBook rules on the lab run in an Addendum once it exists (D4).

**Notes:** Prerequisite: P9 lab runs L5 (over-contain) + L7 (preserve) on the same chain, same findings. The P9 lab build is in progress (Red Panda); no L5/L7 run record exists yet.

### D8 — Exposure reduction

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"changed": true, "cut_sets": {"GHSA-8q59-q68h-6hv4": [{"collateral_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "edge_ids": ["e1"], "eliminated_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}, {"collateral_finding_ids": [], "edge_ids": ["e2"], "eliminated_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}, {"collateral_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "edge_ids": ["e4"], "eliminated_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}, {"collateral_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "edge_ids": ["e5"], "eliminated_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}], "PYSEC-2023-74": [{"collateral_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "edge_ids": ["e1"], "eliminated_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}, {"collateral_finding_ids": [], "edge_ids": ["e3"], "eliminated_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}, {"collateral_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "edge_ids": ["e4"], "eliminated_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}, {"collateral_finding_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e"], "edge_ids": ["e5"], "eliminated_finding_ids": ["e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"], "eliminates": true, "evaluations": 2, "minimal": true, "rerun_matches_cut_sets": true, "size": 1}]}, "findings_after": 2, "findings_after_ids": ["f72d59f47bd5d4fec8bc91760e4f78320b4e1330bd8fe69c72c93fa8d325f28e", "7b7bbfdafd7fd60c469c356fe84de456774dc79d3c240e9701da09df54642de5"], "findings_after_levels": ["instance"], "findings_before": 2, "findings_before_ids": ["96890b9f0ab03774df67611fe6a64e777596f605bc6f3e378d26b74edbe2b82e", "e235a05b574aa5bf29a56dabf572cb39f13e37ad1ce4749a0fc448ed0d6dd455"]}`

**Method:** Counterfactual before/after on the real P7 fixture graph (remove the CONTAINS hop e1); cut sets verified by re-running correlate_exposure with exactly those edges removed, minimality checked over proper subsets.

**Limits:** A count is not a risk reduction. No score, no likelihood, no 'X% safer'. The finding count is over stored evidence on one fixture graph.

**Verification:** MacBook re-runs the same counterfactual and cut sets on the Mac checkout and rules in an Addendum (D4).

### D9 — Remediation cost

**Status:** PARTIAL — measured in part; awaiting: policy_pair_comparison (P9 lab L5/L7)

**Value:** `{"cost_model": "atom cost = witness-trace length for that atom (atom_costs = {atom: len(witness)}); cheapest set = minimum total trace length, solver-picked (Z3 Optimize) or bounded-enumeration fallback. The engine's cost units are trace steps, not currency, not P3 cut-set counts.", "killing_set_counts": {"demo-inventory-safe.json": 0, "demo-inventory-shared-role.json": 3, "demo-inventory.json": 1}, "minimum_killing_set_per_inventory": {"demo-inventory-safe.json": null, "demo-inventory-shared-role.json": {"atoms": ["key:key-x"], "composed_witness_verified": true, "estimated_cost": 1, "method": "z3_optimal"}, "demo-inventory.json": {"atoms": ["key:key-x"], "composed_witness_verified": true, "estimated_cost": 1, "method": "z3_optimal"}}, "policy_pair_comparison": {"prerequisite": "P9 lab runs L5 (over-contain) + L7 (preserve) on the same chain, same findings \u2014 the P9 lab build is in progress (Red Panda).", "status": "awaiting"}, "verdicts": {"demo-inventory-safe.json": "holds_within_bounds", "demo-inventory-shared-role.json": "violation_found", "demo-inventory.json": "violation_found"}}`

**Method:** verify_recoverability on the three demo inventories (trap / safe / shared-role) via the test file's own fixture helpers; the minimum killing set read from the result.

**Limits:** The engine's cost is not the P3 cut set's cost — no cost model exists for cut sets. Do not compare the two numbers. The policy-pair comparison is awaiting the lab; it is not a failure.

**Verification:** MacBook re-runs the same inventories on the Mac checkout and rules in an Addendum (D4).

### D10 — Recovery preservation

**Status:** AWAITING — prerequisite does not exist yet

**Value:** `{"precedent": {"pg_lab": "19/19", "postgres_measured_ms": 1074, "predicted_rto_ms": 72, "prediction_note": "Recorded separately; never quoted as recovery time (underestimates ~15x).", "rows_lost": 0, "source": "3.0 final acceptance report \u00a73.4 / \u00a72.2 step 6", "sqlite_measured_ms": 1060}, "status": "awaiting"}`

**Method:** P9 L8 runs: measured recovery seconds (wall time from injection to validated restore), rows lost, business-validation pass rate per scenario.

**Limits:** Awaiting the P9 lab run. This is not a failure and not a pass. The precedent below is the 3.0 record, cited as precedent — it is not a P10 measurement.

**Verification:** MacBook rules on the lab run in an Addendum once it exists (D4).

**Notes:** Prerequisite: P9 lab run L8 (recover) on both adapters. The P9 lab build is in progress (Red Panda); no L8 run record exists yet.

### D11 — Full vs incremental verification

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"negative_control": {"decision": "full_rerun", "reason": "preservation_failed_without_change", "would_be_verdicts_differ_from_complete": true}, "noop_drift": {"change_set_size": 0, "noise": true}, "per_case": [{"affected_set_size": 1, "case": "S3 fixed-version drift", "change_families": ["S3"], "change_set_size": 1, "equality": "V_i == V_c'", "preserved": ["prop-1"], "ratio_ti_over_tc": 0.002, "t_complete_seconds": 0.120784, "t_incremental_seconds": 0.000225}, {"affected_set_size": 1, "case": "S3 edge invalidation", "change_families": ["S5"], "change_set_size": 1, "equality": "V_i == V_c'", "preserved": ["prop-1"], "ratio_ti_over_tc": 0.005, "t_complete_seconds": 0.044441, "t_incremental_seconds": 0.000244}, {"affected_set_size": 1, "case": "S6 fingerprint drift", "change_families": ["S6"], "change_set_size": 1, "equality": "V_i == V_c'", "preserved": ["25e35a89758672eca88553a30256777355a3f05120ba366b4cc11bc635ab753b"], "ratio_ti_over_tc": 0.693, "t_complete_seconds": 0.019241, "t_incremental_seconds": 0.013333}, {"affected_set_size": 2, "case": "multi-family drift", "change_families": ["S3", "S6"], "change_set_size": 2, "equality": "V_i == V_c'", "preserved": [], "ratio_ti_over_tc": 1.135, "t_complete_seconds": 0.008303, "t_incremental_seconds": 0.009426}], "pytest_exit": 0, "pytest_stdout_tail": ["......                                                                   [100%]", "6 passed in 0.25s"], "verdict_set_equality": "V_i == V_c' in every drift case (asserted by the test file itself and re-checked by the timing driver)", "wall_seconds": 1.607}`

**Method:** pytest on the P8 §8.3 soundness experiment in the eval tree (the experiment's own assertions), plus a timing driver calling the same helpers: T_i is detect_changes + incremental requalification, T_c is complete verification on the post-drift inputs, timed per drift case with change-set and affected-set sizes.

**Limits:** The experiment runs on the seeded chain in this eval tree, not yet on the P9 lab chain — the lab chain run is the follow-up once the lab exists. The seeded chain is small, so the T_i / T_c ratios are reported as measured, with their sizes, not as a speedup claim — the equality V_i == V_c' is the measurement.

**Verification:** MacBook re-runs the same experiment on the Mac checkout and rules in an Addendum (D4).

**Notes:** All six experiment cases pass, including the negative control: a broken detector is caught (decision full_rerun, reason preservation_failed_without_change). V_i == V_c' holds exactly in every drift case.

### D12 — Independent verification accuracy

**Status:** MEASURED (VM only — not yet independently reproduced, so NOT VERIFIED)

**Value:** `{"caught_addenda": [311, 315, 316, 324, 330, 333, 334, 349, 352, 354, 356], "caught_claims": [{"addendum": 311, "claim": "P1 verification claim uncorroborated (no record GPT 2 performed it); '5,941 passed' baseline unverified (no run log)"}, {"addendum": 315, "claim": "Filing count wrong: 'other 11 existing tests' should be 10"}, {"addendum": 316, "claim": "Plan \u00a72.3 cloud_import mapping cannot produce test (a); corrected"}, {"addendum": 324, "claim": "Security review found 2 Medium + 11 Low genuine findings (V-1, V-2 + 11 Low)"}, {"addendum": 330, "claim": "Design wrongly claimed no consumer pins schema 6 (material finding; +1 more)"}, {"addendum": 333, "claim": "P8 pin needed correction (T1 condition; corrected to a951bc8f\u2026 in 337)"}, {"addendum": 334, "claim": "The three P6 wiring patches are NOT valid patches (bare @@ headers)"}, {"addendum": 349, "claim": "Orphaned D6 fragment contradicting the decided MANUAL; \u00a77 table stale"}, {"addendum": 352, "claim": "Browser check claimed 31/31, script has 30 checks; TI wired ExposureManagement still schema 6; +1 more doc correction"}, {"addendum": 354, "claim": "Lemma 3 '9 + wait' reading wrong (missed sts:AssumeRole); 'ten-template' exactly right"}, {"addendum": 356, "claim": "Walk count 17 vs 18 (inventory counts only passing pages); refresh condition"}], "confirmation_percent": 76.1, "confirmation_rate": "35/46", "correction_percent": 23.9, "correction_rate": "11/46", "excluded_addenda": [318, 339, 341, 342], "excluded_reason": "verdict not recorded in this register"}`

**Method:** Each MacBook verification Addendum in the 4.0 register, classified from its register evidence: confirmed (PASS, no builder claim found false) vs caught (a builder claim found false/wrong/invalid and corrected). The caught claim is named per Addendum.

**Limits:** A high confirmation rate is not proof the verifier is thorough — it may mean the builders stopped overclaiming. The caught claims are reported alongside the rate. Scope is the 4.0 Addenda in the register only; the 3.0 Addenda record (~117-310) is a follow-up run, not counted here.

**Verification:** MacBook rules on this count in an Addendum (D4). The classification table is in this script; every cited Addendum must still be named in the register or the script fails.

**Notes:** Two caught claims are the design's own named examples: the '5,941 passed' figure with no run log (311) and the P1 verification claim that existed only as a doc assertion (311). The other nine are counts, design assertions, patches, a pin, and doc corrections the verifier caught.

## Literature review

Scope decided (D2): the base-paper hierarchy's neighbourhood, 2014–2026, MacBook rules it complete, plus earlier foundational literature where relevant. **The review is not yet produced** (`literature-review-status.md`). No overall P10 pass can be claimed until it is complete and MacBook has ruled it complete.

## Limitations, stated plainly

- The 42+33 agreement is finite evidence, not general correctness. Gate 17 stays open.
- The seeded chains (D4) and the seeded experiment (D11) are generated inputs, not collected evidence.
- All times and peaks in this run are VM measurements. The Mac re-run has not happened yet.
- Dimensions 7 and 10, and the D9 policy-pair half, await the P9 lab runs. They are awaiting, not failures and not passes.
- D12's scope is the 4.0 Addenda in the register only; the 3.0 Addenda record is a follow-up run, not counted here.
- The CSX-SRB dataset (Alpha, verified PASS Addendum 359, landed) is an available benchmark; this run does not measure against it yet.

## Non-claims

This evaluation does not claim originality, publication readiness, or patentability. It does not claim general correctness. It claims nothing about live AWS. It does not quote the predicted 72 ms RTO as recovery time. It does not give an aggregate score.

## Provenance

Eval tree: 35 files, assembled by `harness/assemble_eval_tree.py` from their verified sources (see `eval-tree/provenance.json`). Adaptations: validate_extended_recovery_models.py: imports-only adaptation (see the file entry). No other file is adapted.; test_p8_soundness.py: schema_version 6 -> 7 in _graph (see the file entry).

Run records: `runs/run-20261207-vm1/` (one JSON record per dimension, each naming its tree, machine, inputs, and worker).

## Delivery

Report + run records, VM only. MacBook verifies before anything lands: MacBook re-runs the same commands on the Mac checkout and rules in an Addendum (D4).