# O2 reference checker — verification note (Standard A)

**Honest statement:** the 2.0 oracle is *supported by independent agreement on 118 cases* — this is finite agreement between two independent implementations, **not a proof**.

## Counts (fresh Mac engine d905c69; two independent fresh runs agree)

- **Layer 1 (temporal properties): 75/75 agree** — 42 generated scenarios (explicit + symbolic + bounded) + 33 extended models; 3 tampered lasso replays rejected by both sides.
- **Layer 2 (2.0 oracle): 43/43 checker–engine agree**; engine meets hand expectations 43/43; checker meets hand expectations 43/43.
- **Atom leg: 633 plan-status checks, 0 mismatches** (per-atom status + reasons across every explored attack state of all 43 cases).
- **Validator robustness caveat (MacBook Addendum 380):** the 42-case validator flaked once (40/42 in 1 of 4 MacBook runs) — the two widest cases hit the shared 30 s deadline under load. 42/42 is the normal result; the flake is a validator robustness caveat, not a defect. The validator was not changed to hide it.

## Files

- `reference_checker.py` — the independent checker (spec-only; brute-force/DP hitting sets, never z3; pure BFS exploration, atoms evaluated after).
- `cases_layer2.py` — 43 Layer 2 cases (acceptance trap/safe/shared, raw-trap, O3 fixtures, composition fixtures, trap mutations).
- `compare.py` — comparison harness (engine vs checker vs hand expectations, cross-replay of each side's witness through the other side).
- `compare-results.json` — full per-case results from the final run.

Re-run: `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages:<backend> ERI_DEMO_DIR=/home/hatch/workspace/eri_demo CSX_BACKEND=<backend> CSX_CROSSCHECK_JSON=<record> python3 compare.py`

## Fresh-engine run (Addendum 411 correction, 2026-12-08)

The counts above are no longer provisional. The harness was re-run
on the fresh Mac engine (d905c69) after Addendum 411 found the filed
compare-results.json came from the stale VM engine: `compare.py:35`
hardcoded the stale backend path, which shadowed the fresh tree.
The corrected harness resolves the engine from `CSX_BACKEND`
(default: the checkout's own backend/) and the recorded 42-case
crosscheck from `CSX_CROSSCHECK_JSON`; the fresh run used the
mac-fresh-run tree with the stale property-crosscheck.json as input
data only (that record file was not in the fresh upload).

Fresh run: L1 75/75, L2 43/43, atom leg 633/0 -- the same counts as
the stale-engine run, and layer1/layer2 are byte-equal to MacBook's
independent fresh run (Addendum 411, md5 `2fc6eb7f...`). The filed
compare-results.json (md5 `75f3c314...`) differs from MacBook's file
only in the two labels this correction fixed: `engine` is the actual
fresh path and `provisional` is false. Per-case differences from the
stale run: min-method notes read `bounded_enumeration` (fresh,
`allow_soft_optimizer=False`) instead of `z3_optimal`, plus one
F-TIE-1 tie note (engine `['key:key-x']` vs checker
`['validation_contract:i-payments']`, cost 1, tie agreement).

## Findings

- **F-TIE-1 (engine quirk, not a checker failure):** at a min-cost tie the engine's top-level `witness` may realize a *different* min-cost set than its reported `minimum_killing_set`. trap-putkeypolicy: minimum = `[validation_contract:i-payments]` (composed witness PutKeyPolicy), but top-level witness = DisableKey realizing `[key:key-x]`. Both sets cost 1 and both witnesses replay and falsify all plans. The harness treats this as tie agreement (each witness must realize *some* min-cost set).
- **F-TIE-2:** trap-missing-rp is a 3-way cost-1 tie; engine picks `[association:rp-b, key:key-x]`, checker picks `[key:key-x, recovery_point:rp-b]`. Same treatment.
- **Verdict rule (e′) — corrected this session:** unknown requires BOTH no killing set AND no overall-satisfied plan. The earlier "no satisfied plan → unknown" reading was wrong: comp-2plan-depth1 has no satisfied plan but killing sets exist (not composable within the depth) and the engine answers holds; trap-depth0 has no killing sets but a satisfied plan and answers holds.
- **Destination flags DO falsify** (corrected this session): each false flag is a cost-0 falsification with reason `Destination {flag} is false; no provision/repair workflow was declared`; each absent flag makes the atom unknown. The earlier "no effect" probe reading was wrong. trap-dest-flags is now violation cost 0 via the destination atom.
- **Association:** satisfied iff a `backed_up_by` rel with source == workload and target == RP exists; otherwise unknown (the earlier "no rels → satisfied" probe was wrong).
- **Authority:** RP missing → falsified `Recovery point not collected`; vault association missing → unknown; vault `access_policy_complete` not True → unknown; vault checks precede the SRJ/PassRole authorization.
- **Validation:** unknown dominates deny; unknown-status reasons are deduplicated (first-seen order) across actions; falsified-status reasons are concatenated per action, duplicates kept.
- **Key repair:** unknown reasons are `sorted(...)`; unsupported-key reason is `Unsupported or incompletely described key type: {key_id}`; `Origin` (capital) accepted as well as `origin`; `key_arn` falls back to the resource id.
- **Missing-RP plan:** carries no key atoms at all.
- Bounded counterexample paths are compared by status + max_steps + replay-validity, not exact paths: the engine's symbolic paths are longer but valid (9 of 42 scenarios differ in path, all replay). Killing-set list order differs on several cases (order only).

## Independence boundary

Checker written from `p4-r2-r3-design.md` (§A+§B), `containment-recovery-composition-theorem.md` (§8 R2 row), and engine module/function **docstrings only**. Implementation bodies of `recoverability.py`, `containment.py`, `recovery_properties.py` were never read; no engine code copied. The checker shares only the 1.5.0 `Model` as the transition oracle. Semantic details not in the spec were resolved by black-box probing (recorded above as corrections, not as spec) — see open questions.

## Open spec questions

1. The verdict-precedence order (structural gaps → verified witness → state budget → attack-unknowns → rule e′) was established by probing, not by a spec sentence. A spec should state it explicitly.
2. Reason-string assembly for the destination and validation atoms (ordering, dedup rules) is probe-derived; the spec does not define it.
3. At min-cost ties the engine's minimum vs witness selection is unspecified (F-TIE-1): which set, if any, should the top-level witness realize?
4. `structural_gaps` for a missing RP's keys (keys referenced only by that RP's `encrypted_by` rels): checker includes them; no case in this set distinguishes the readings.
5. The HelperRole/trusted-closure fixture remains excluded (documented expected divergence: engine unknown, direct checker would say falsified).

## Not done here

Tasks 2–5 of the Gate 17 takeover (hard-bound, R3, SHA256SUMS/re-pin, formal verification) — untouched. Re-run on fresh Mac files when they arrive.
