"""Comparison harness: O2 reference checker vs the fresh Mac engine.

Engine: the backend tree named by CSX_BACKEND (default: the
checkout's own backend/, the parent of this file's directory).
The filed compare-results.json is the output of this harness run
on the fresh Mac files (d905c69) -- counts are final for that
engine tree, not provisional.

The recorded 42-case crosscheck (property-crosscheck.json) is input
DATA only, read from CSX_CROSSCHECK_JSON (default: the engine
tree's validation/property-crosscheck.json). The fresh Mac upload
did not include that record file, so a fresh run points it at the
record on file; the engine code it checks is the fresh tree's.

Layers:
  L1  temporal properties: checker vs engine check_recovery_properties /
      bounded_failure_check / replays on the 42 generated scenarios and
      the 33 extended models; also vs the recorded crosscheck files.
  L2  2.0 oracle: checker vs black-box verify_recoverability on the 43
      cases in cases_layer2.py (verdict, plans, killing sets, minimum
      cost, witness, exploration, unknown reasons, unkillable plan),
      plus an atom-level leg (checker eval_atom/plan_status vs the
      engine's plan_status on every explored state, fresh engine model
      per state, AFTER the checker's BFS -- never interleaved), plus
      cross-replay of each side's witness through the other side, plus
      hand expectations from the case set.

The harness may import the engine; the checker may not (independence).
Run:  PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages:<backend>
      ERI_DEMO_DIR=/home/hatch/workspace/eri_demo \
      CSX_BACKEND=<backend> CSX_CROSSCHECK_JSON=<record> python3 compare.py
"""

from __future__ import annotations

import json
import os
import sys
from copy import deepcopy
from pathlib import Path
from time import monotonic

HERE = Path(__file__).resolve().parent
BACKEND = Path(os.environ.get("CSX_BACKEND") or HERE.parent.parent)
CROSSCHECK_JSON = Path(os.environ.get("CSX_CROSSCHECK_JSON")
                      or (BACKEND / "validation/property-crosscheck.json"))
if not (BACKEND / "app/engine/recoverability.py").exists():
    raise SystemExit(f"CSX_BACKEND does not look like a backend tree: {BACKEND}")
if not CROSSCHECK_JSON.exists():
    raise SystemExit(
        f"recorded 42-case crosscheck not found: {CROSSCHECK_JSON} "
        "(set CSX_CROSSCHECK_JSON to the record file)")
for _p in (str(HERE), str(BACKEND),
           "/home/hatch/.local/lib/python3.12/site-packages"):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import reference_checker as rc
from cases_layer2 import build_cases

from app.engine.analysis import Model
from app.engine.recoverability import (
    RecoverabilityModel, _replay, verify_recoverability)
from validation import recovery_properties as eng_rp
from validation.external_recovery_model import (
    build_transition_system, generated_scenarios)
from validation.extended_recovery_models import ALL_CASES

GOOD = monotonic() + 3600
PAST = 0.0

RESULTS = {"provisional": False,
           "engine": str(BACKEND),
           "layer1": {}, "layer2": {}}


def _norm_reasons(detail):
    """plan_status detail -> {atom_id: (status, [reasons])} with lists."""
    return {k: (v[0], list(v[1])) for k, v in detail.items()}


def _step_key(step):
    return (step.get("actor"), step.get("action"), step.get("resource_id"),
            step.get("effect"), step.get("resource_arn"),
            json.dumps(step.get("request_context", {}), sort_keys=True))


def _steps_multiset(steps):
    return sorted(_step_key(s) for s in (steps or []))


def _witness_pair_set(steps):
    return {(s.get("action"), s.get("resource_id")) for s in (steps or [])}


# ---------------------------------------------------------------------------
# Layer 1
# ---------------------------------------------------------------------------
def _compare_explicit(name, ts, eng, chk, recorded=None, expected=None):
    """Compare one explicit check result. Returns (ok, notes list)."""
    notes, ok = [], True

    def fail(msg):
        nonlocal ok
        ok = False
        notes.append(msg)

    for key in ("status", "reachable_states", "non_goal_deadlocks"):
        if eng.get(key) != chk.get(key):
            fail(f"{key}: engine={eng.get(key)!r} checker={chk.get(key)!r}")
    for key in ("possible_recovery", "inevitable_recovery", "avoids_failure"):
        if eng.get(key, {}).get("holds") != chk.get(key, {}).get("holds"):
            fail(f"{key}.holds: engine={eng.get(key, {}).get('holds')!r} "
                 f"checker={chk.get(key, {}).get('holds')!r}")
    # Witnesses / counterexamples: exact match preferred; otherwise both
    # must replay through the other side and have equal length.
    for key, replay in (("possible_recovery", "witness"),
                        ("inevitable_recovery", "counterexample"),
                        ("avoids_failure", "counterexample")):
        e_val = (eng.get(key) or {}).get("witness" if key == "possible_recovery"
                                         else "counterexample")
        c_val = (chk.get(key) or {}).get("witness" if key == "possible_recovery"
                                         else "counterexample")
        if e_val == c_val:
            continue
        if (e_val is None) != (c_val is None):
            fail(f"{key}: one side has a witness/counterexample, the other does not "
                 f"(engine={e_val!r} checker={c_val!r})")
            continue
        if key == "possible_recovery":
            # possible witness = path initial -> goal; verify by hand.
            def _path_ok(p):
                if not p or p[0] != ts.initial or p[-1] not in ts.goal:
                    return False
                return all(b in ts.successors[a] for a, b in zip(p, p[1:]))
            e_ok, c_ok = _path_ok(e_val), _path_ok(c_val)
        elif key == "inevitable_recovery":
            e_ok = rc.replay_liveness_counterexample(ts, e_val)
            c_ok = rc.replay_liveness_counterexample(ts, c_val)
        else:
            e_ok = rc.replay_failure(ts, e_val)
            c_ok = rc.replay_failure(ts, c_val)
        if e_ok and c_ok and len(e_val) == len(c_val):
            notes.append(f"{key}: witness differs but both replay and same "
                         f"length (engine={e_val!r} checker={c_val!r})")
        else:
            fail(f"{key}: engine={e_val!r} (replays={e_ok}) "
                 f"checker={c_val!r} (replays={c_ok})")
    if recorded is not None:
        for key in ("status", "reachable_states", "non_goal_deadlocks"):
            if eng.get(key) != recorded.get(key):
                notes.append(f"ENGINE vs recorded {key}: {eng.get(key)!r} vs "
                             f"{recorded.get(key)!r}")
        for key in ("possible_recovery", "inevitable_recovery", "avoids_failure"):
            if eng.get(key, {}).get("holds") != recorded.get(key, {}).get("holds"):
                notes.append(f"ENGINE vs recorded {key}.holds")
    if expected is not None:
        if eng != expected:
            notes.append("ENGINE vs hand expected: differs "
                         f"(engine={eng!r} expected={expected!r})")
        if chk != expected:
            notes.append("CHECKER vs hand expected: differs")
    return ok, notes


def layer1():
    out = {"scenarios42": [], "extended33": [], "replay_tamper": []}
    recorded42 = {c["scenario"]: c for c in
                  json.loads(CROSSCHECK_JSON.read_text())["cases"]}
    n_ok = n_tot = 0
    for case in generated_scenarios():
        ts = build_transition_system(case)
        eng = eng_rp.check_recovery_properties(ts, deadline=GOOD)
        chk = rc.check_recovery_properties(ts, deadline=GOOD)
        rec = recorded42[case.id]["explicit"]
        ok, notes = _compare_explicit(case.id, ts, eng, chk, recorded=rec)
        # bounded: steps = scenario deadline (established from the record).
        # Symbolic counterexample paths are NOT canonical (only status and
        # replay-validity are meaningful), so compare status + max_steps
        # and replay both paths; a path difference alone is not a failure.
        eng_b = eng_rp.bounded_failure_check(ts, steps=case.deadline, deadline=GOOD)
        chk_b = rc.bounded_failure_check(ts, steps=case.deadline, deadline=GOOD)
        rec_b = recorded42[case.id]["bounded_smt"]
        b_ok = (eng_b.get("status") == chk_b.get("status")
                and eng_b.get("max_steps") == chk_b.get("max_steps"))
        if eng_b.get("status") != chk_b.get("status"):
            notes.append(f"bounded status: engine={eng_b.get('status')!r} "
                         f"checker={chk_b.get('status')!r}")
        if eng_b.get("max_steps") != chk_b.get("max_steps"):
            notes.append(f"bounded max_steps: engine={eng_b.get('max_steps')!r} "
                         f"checker={chk_b.get('max_steps')!r}")
        if eng_b.get("status") == "counterexample":
            if not rc.replay_failure(ts, eng_b.get("states")):
                notes.append("engine bounded path does not replay (checker)")
                b_ok = False
            if not rc.replay_failure(ts, chk_b.get("states")):
                notes.append("checker bounded path does not replay (checker)")
                b_ok = False
            if eng_b.get("states") != chk_b.get("states"):
                notes.append("bounded paths differ but both replay "
                             f"(engine={eng_b.get('states')!r} "
                             f"checker={chk_b.get('states')!r})")
        if eng_b.get("status") != rec_b.get("status"):
            notes.append(f"ENGINE bounded vs recorded: {eng_b.get('status')!r} "
                         f"vs {rec_b.get('status')!r}")
        if chk_b.get("status") != rec_b.get("status"):
            notes.append(f"CHECKER bounded vs recorded: {chk_b.get('status')!r} "
                         f"vs {rec_b.get('status')!r}")
        # cross-replay of each side's lasso / failure path
        for key in ("inevitable_recovery", "avoids_failure"):
            for side, val in (("engine", (eng.get(key) or {}).get("counterexample")),
                              ("checker", (chk.get(key) or {}).get("counterexample"))):
                if val is None:
                    continue
                fn = (rc.replay_liveness_counterexample if key == "inevitable_recovery"
                      else rc.replay_failure)
                if not fn(ts, val):
                    notes.append(f"{key} {side} counterexample does not replay")
                    b_ok = False
        ok = ok and b_ok
        n_tot += 1
        n_ok += int(ok)
        out["scenarios42"].append({"id": case.id, "ok": ok, "notes": notes,
                                   "bounded_ok": b_ok})
    # tamper controls: a lasso / failure path with a non-successor appended
    # must NOT replay under either side.
    tampered = 0
    for case in generated_scenarios():
        ts = build_transition_system(case)
        eng = eng_rp.check_recovery_properties(ts, deadline=GOOD)
        lasso = (eng.get("inevitable_recovery") or {}).get("counterexample")
        if lasso:
            states, cs = lasso["states"], lasso["cycle_start"]
            last = states[-1]
            succs = set(ts.successors[last])
            cand = next((s for s in range(len(ts.successors))
                         if s not in succs and s not in ts.goal
                         and s != states[cs]), None)
            if cand is not None:
                bad = {"states": states + [cand], "cycle_start": cs}
                r1 = rc.replay_liveness_counterexample(ts, bad)
                r2 = eng_rp.replay_liveness_counterexample(ts, bad)
                out["replay_tamper"].append(
                    {"id": case.id, "kind": "lasso", "checker": r1, "engine": r2,
                     "ok": (r1 is False and r2 is False)})
                tampered += 1
                if tampered >= 3:
                    break
    for case in ALL_CASES:
        ts = case.transitions
        deadline = GOOD if case.explicit_deadline == "good" else PAST
        if case.expected_error is not None:
            # Malformed system: both sides must refuse loudly, same message.
            errs = {}
            for side, fn in (("engine", eng_rp.check_recovery_properties),
                             ("checker", rc.check_recovery_properties)):
                try:
                    fn(ts, deadline=deadline)
                    errs[side] = None
                except ValueError as e:
                    errs[side] = str(e)
                except Exception as e:  # noqa: BLE001 - record, don't crash
                    errs[side] = f"{type(e).__name__}: {e}"
            ok = errs["engine"] == case.expected_error and errs["checker"] == case.expected_error
            notes = [] if ok else [f"expected_error: engine={errs['engine']!r} "
                                   f"checker={errs['checker']!r} "
                                   f"expected={case.expected_error!r}"]
            n_tot += 1
            n_ok += int(ok)
            out["extended33"].append({"id": case.id, "ok": ok, "notes": notes,
                                      "symbolic_ok": True})
            continue
        eng = eng_rp.check_recovery_properties(ts, deadline=deadline)
        chk = rc.check_recovery_properties(ts, deadline=deadline)
        ok, notes = _compare_explicit(case.id, ts, eng, chk,
                                      expected=case.expected)
        sym_ok, sym_notes = True, []
        for sym in case.symbolic_checks:
            s_deadline = GOOD if sym["deadline"] == "good" else PAST
            e_b = eng_rp.bounded_failure_check(ts, steps=sym["steps"], deadline=s_deadline)
            c_b = rc.bounded_failure_check(ts, steps=sym["steps"], deadline=s_deadline)
            exp_status, exp_reason = sym["expected_status"], sym["expected_reason"]
            if e_b.get("status") != exp_status or e_b.get("reason") != exp_reason:
                sym_notes.append(f"ENGINE symbolic steps={sym['steps']}: "
                                 f"{e_b!r} vs expected {exp_status}/{exp_reason}")
            if c_b.get("status") != exp_status or c_b.get("reason") != exp_reason:
                sym_notes.append(f"CHECKER symbolic steps={sym['steps']}: "
                                 f"{c_b!r} vs expected {exp_status}/{exp_reason}")
            if e_b.get("status") != c_b.get("status") or e_b.get("reason") != c_b.get("reason"):
                sym_notes.append(f"symbolic steps={sym['steps']}: engine={e_b!r} "
                                 f"checker={c_b!r}")
                sym_ok = False
            if e_b.get("status") == "counterexample" and c_b.get("status") == "counterexample":
                if not rc.replay_failure(ts, e_b.get("states")):
                    sym_notes.append(f"symbolic steps={sym['steps']}: engine path "
                                     "does not replay")
                    sym_ok = False
                if not rc.replay_failure(ts, c_b.get("states")):
                    sym_notes.append(f"symbolic steps={sym['steps']}: checker path "
                                     "does not replay")
                    sym_ok = False
                if e_b.get("states") != c_b.get("states"):
                    sym_notes.append(f"symbolic steps={sym['steps']}: counterexample "
                                     f"paths differ but both replay "
                                     f"(engine={e_b.get('states')!r} "
                                     f"checker={c_b.get('states')!r})")
        if case.expected_error is not None:
            notes.append(f"expected_error recorded: {case.expected_error!r}")
        ok = ok and sym_ok
        n_tot += 1
        n_ok += int(ok)
        out["extended33"].append({"id": case.id, "ok": ok,
                                  "notes": notes + sym_notes,
                                  "symbolic_ok": sym_ok})
    out["summary"] = {"total": n_tot, "agree": n_ok}
    return out


# ---------------------------------------------------------------------------
# Layer 2
# ---------------------------------------------------------------------------
def _min_cost_sets(killing_sets, falsifiable_costs):
    if not killing_sets:
        return None, []
    def cost(s):
        return sum(falsifiable_costs[a] for a in s)
    best = min(cost(s) for s in killing_sets)
    return best, [s for s in killing_sets if cost(s) == best]


def _compare_case(case):
    snap, contract, bounds = case["snapshot"], case["contract"], case["bounds"]
    eng = verify_recoverability(deepcopy(snap), deepcopy(contract), deepcopy(bounds))
    chk = rc.verify(deepcopy(snap), deepcopy(contract), deepcopy(bounds))
    exp = case["expected"]
    diffs, notes = [], []
    agree = True

    def fail(msg):
        nonlocal agree
        agree = False
        diffs.append(msg)

    # verdict
    if eng["verdict"] != chk["verdict"]:
        fail(f"verdict: engine={eng['verdict']!r} checker={chk['verdict']!r}")
    # plans (exact structure)
    if eng["plans"] != chk["plans"]:
        fail("plans differ")
        for ep, cp in zip(eng["plans"], chk["plans"]):
            if ep != cp:
                notes.append(f"plan {ep.get('backup_id')}: engine={ep!r} checker={cp!r}")
    # killing sets: set equality primary, list order secondary
    e_ks = {frozenset(s) for s in eng["killing_sets"]}
    c_ks = {frozenset(s) for s in chk["killing_sets"]}
    if e_ks != c_ks:
        fail(f"killing_sets as sets: engine-only={sorted(e_ks - c_ks)!r} "
             f"checker-only={sorted(c_ks - e_ks)!r}")
    elif eng["killing_sets"] != chk["killing_sets"]:
        notes.append(f"killing_sets list order differs only "
                     f"(engine={eng['killing_sets']!r} checker={chk['killing_sets']!r})")
    # minimum killing set
    e_min, c_min = eng["minimum_killing_set"], chk["minimum_killing_set"]
    min_tie = False
    min_cost_sets = []
    if (e_min is None) != (c_min is None):
        fail(f"minimum_killing_set presence: engine={e_min!r} checker={c_min!r}")
    elif e_min is not None:
        if e_min["estimated_cost"] != c_min["estimated_cost"]:
            fail(f"min cost: engine={e_min['estimated_cost']!r} "
                 f"checker={c_min['estimated_cost']!r}")
        # All sets at the minimum cost (from either side's killing sets;
        # the two lists already matched as sets above).
        costs = {}
        for plan in chk["plans"]:
            for a in plan["requirements"]:
                if a["falsifiable_within_bound"]:
                    costs[a["id"]] = a["falsification_cost"]
        _best, min_cost_sets = _min_cost_sets(chk["killing_sets"], costs)
        if e_min["atoms"] != c_min["atoms"]:
            if (sorted(e_min["atoms"]) in [sorted(s) for s in min_cost_sets]
                    and sorted(c_min["atoms"]) in [sorted(s) for s in min_cost_sets]):
                min_tie = True
                notes.append(f"min atoms differ on a tie (cost {_best}): "
                             f"engine={e_min['atoms']!r} checker={c_min['atoms']!r}")
            else:
                fail(f"min atoms: engine={e_min['atoms']!r} checker={c_min['atoms']!r}")
        notes.append(f"min method: engine={e_min['method']!r} checker={c_min['method']!r}")
        if not min_tie and _steps_multiset(e_min.get("composed_witness")) != _steps_multiset(c_min.get("composed_witness")):
            fail(f"composed witness steps differ: engine={e_min.get('composed_witness')!r} "
                 f"checker={c_min.get('composed_witness')!r}")
        if e_min.get("composed_witness_verified") != c_min.get("composed_witness_verified"):
            fail("composed_witness_verified differs")
    # witness: when several sets share the minimum cost, the two sides may
    # legitimately realize different min sets -- and the engine itself does
    # (trap-putkeypolicy: its minimum is [validation] while its top-level
    # witness realizes [key:key-x]).  Each witness must then realize SOME
    # min-cost set (and replay, checked below); otherwise exact.
    witness_tie = len(min_cost_sets) > 1
    e_w, c_w = eng["witness"], chk["witness"]
    if (e_w is None) != (c_w is None):
        fail(f"witness presence: engine={e_w is not None} checker={c_w is not None}")
    elif e_w is not None:
        if min_tie or witness_tie:
            for side, w in (("engine", e_w), ("checker", c_w)):
                if sorted(w["realized_killing_set"]) not in [sorted(s) for s in min_cost_sets]:
                    fail(f"{side} witness realizes {w['realized_killing_set']!r}, "
                         "not a min-cost set")
            notes.append("witnesses realize different min-cost sets (tie); "
                         "each realizes a min-cost set")
        else:
            if _steps_multiset(e_w["steps"]) != _steps_multiset(c_w["steps"]):
                fail(f"witness steps differ: engine={e_w['steps']!r} checker={c_w['steps']!r}")
            if sorted(e_w["realized_killing_set"]) != sorted(c_w["realized_killing_set"]):
                fail("witness realized_killing_set differs")
        if not e_w.get("replay_verified") or not c_w.get("replay_verified"):
            fail("witness replay_verified False on a side")
    # exploration / unknown reasons / unkillable
    if eng["exploration"] != chk["exploration"]:
        fail(f"exploration: engine={eng['exploration']!r} checker={chk['exploration']!r}")
    if eng["unknown_reasons"] != chk["unknown_reasons"]:
        fail(f"unknown_reasons: engine={eng['unknown_reasons']!r} "
             f"checker={chk['unknown_reasons']!r}")
    if eng["unkillable_plan"] != chk["unkillable_plan"]:
        fail(f"unkillable_plan: engine={eng['unkillable_plan']!r} "
             f"checker={chk['unkillable_plan']!r}")

    # cross-replay of each side's witness through the other side
    for side, w in (("engine", e_w), ("checker", c_w)):
        if w is None:
            continue
        steps = w["steps"]
        if side == "engine":
            # replay through the checker
            payload = rc._payload(deepcopy(snap))
            model = Model(payload, deepcopy(contract), deepcopy(bounds))
            state, ok_r = model.initial, True
            for step in steps:
                nxt = None
                for cand_step, cand_state in model.attacks(state):
                    if cand_step == step:
                        nxt = cand_state
                        break
                if nxt is None:
                    ok_r = False
                    break
                state = nxt
            if ok_r:
                ctx = rc._Ctx(model, payload, deepcopy(contract))
                plans = rc.build_plans(payload, deepcopy(contract))
                if any(rc.plan_status(ctx, state, p)[0] != "falsified" for p in plans):
                    ok_r = False
            if not ok_r:
                fail("engine witness does not replay through the checker")
        else:
            rmodel = RecoverabilityModel(deepcopy(snap), deepcopy(contract),
                                         deepcopy(bounds))
            end = _replay(rmodel, deepcopy(steps))
            if end is None:
                fail("checker witness does not replay through the engine")
            elif any(rmodel.plan_status(end, p)[0] != "falsified"
                     for p in rmodel.plans):
                fail("checker witness replay end-state does not falsify every plan (engine)")

    # hand expectations (each side separately)
    exp_diffs = {"engine": [], "checker": []}
    for side, res in (("engine", eng), ("checker", chk)):
        d = exp_diffs[side]
        if "verdict" in exp and res["verdict"] != exp["verdict"]:
            d.append(f"verdict {res['verdict']!r} != expected {exp['verdict']!r}")
        if "min_cost" in exp:
            got = res["minimum_killing_set"]["estimated_cost"] if res["minimum_killing_set"] else None
            if got != exp["min_cost"]:
                d.append(f"min_cost {got!r} != expected {exp['min_cost']!r}")
        if exp.get("min_atoms") is not None:
            got = res["minimum_killing_set"]["atoms"] if res["minimum_killing_set"] else None
            if got != exp["min_atoms"]:
                d.append(f"min_atoms {got!r} != expected {exp['min_atoms']!r}")
        if "killing_sets" in exp:
            if [sorted(s) for s in res["killing_sets"]] != [sorted(s) for s in exp["killing_sets"]]:
                d.append(f"killing_sets {res['killing_sets']!r} != expected {exp['killing_sets']!r}")
        if "killing_sets_contains" in exp:
            have = {frozenset(s) for s in res["killing_sets"]}
            for want in exp["killing_sets_contains"]:
                if frozenset(want) not in have:
                    d.append(f"killing_sets missing expected {want!r}")
        if "unkillable_plan" in exp and res["unkillable_plan"] != exp["unkillable_plan"]:
            d.append(f"unkillable_plan {res['unkillable_plan']!r} != expected {exp['unkillable_plan']!r}")
        if "attack_states" in exp and res["exploration"]["attack_states"] != exp["attack_states"]:
            d.append(f"attack_states {res['exploration']['attack_states']!r} != expected {exp['attack_states']!r}")
        if "exhausted" in exp and res["exploration"]["exhausted"] != exp["exhausted"]:
            d.append(f"exhausted {res['exploration']['exhausted']!r} != expected {exp['exhausted']!r}")
        if "witness_len" in exp:
            got = len(res["witness"]["steps"]) if res["witness"] else None
            if got != exp["witness_len"]:
                d.append(f"witness_len {got!r} != expected {exp['witness_len']!r}")
        if "witness_step" in exp and res["witness"]:
            step = res["witness"]["steps"][0] if len(res["witness"]["steps"]) == 1 else None
            want = exp["witness_step"]
            if (step is None or step.get("action") not in want["actions"]
                    or step.get("resource_id") != want["resource_id"]):
                d.append(f"witness step {step!r} != expected {want!r}")
        if "witness_step_set" in exp and res["witness"]:
            got = _witness_pair_set(res["witness"]["steps"])
            want = {(a, r) for (a, r) in exp["witness_step_set"]}
            got_actions = {a for (a, _r) in got}
            want_actions = {a for (a, _r) in want}
            got_res = {r for (_a, r) in got if r is not None}
            want_res = {r for (_a, r) in want if r is not None}
            if got_actions != want_actions or got_res != want_res:
                d.append(f"witness step set {got!r} != expected {want!r}")
        if "unknown_contains" in exp:
            for sub in exp["unknown_contains"]:
                if not any(sub in r for r in res["unknown_reasons"]):
                    d.append(f"unknown_reasons missing {sub!r} (got {res['unknown_reasons']!r})")
        if "falsifiable_superset" in exp:
            got = {a["id"] for plan in res["plans"] for a in plan["requirements"]
                   if a["falsifiable_within_bound"]}
            if not exp["falsifiable_superset"] <= got:
                d.append(f"falsifiable {got!r} missing {exp['falsifiable_superset'] - got!r}")
    return {"name": case["name"], "agree": agree, "diffs": diffs, "notes": notes,
            "exp_diffs": exp_diffs,
            "engine_verdict": eng["verdict"], "checker_verdict": chk["verdict"],
            "engine_mode_a": eng.get("mode_a"),
            "note": case.get("note", "")}


def _atom_leg(case):
    """Checker eval_atom/plan_status vs engine plan_status, every explored
    state, fresh engine model per state, after the checker's BFS."""
    snap, contract, bounds = case["snapshot"], case["contract"], case["bounds"]
    payload = rc._payload(deepcopy(snap))
    model = Model(deepcopy(payload), deepcopy(contract), deepcopy(bounds))
    ctx = rc._Ctx(model, deepcopy(payload), deepcopy(contract))
    plans = rc.build_plans(deepcopy(payload), deepcopy(contract))
    states, _exh = rc.explore(ctx, deepcopy(bounds))
    mismatches, checked = [], 0
    for state, _depth, _path in states:
        rmodel = RecoverabilityModel(deepcopy(snap), deepcopy(contract),
                                     deepcopy(bounds))
        for idx, plan in enumerate(plans):
            e_status, e_detail = rmodel.plan_status(state, rmodel.plans[idx])
            c_status, c_detail = rc.plan_status(ctx, state, plan)
            checked += 1
            if e_status != c_status:
                mismatches.append({"state": repr(state)[:120], "plan": plan["backup_id"],
                                   "field": "plan_status",
                                   "engine": e_status, "checker": c_status})
                continue
            e_n, c_n = _norm_reasons(e_detail), _norm_reasons(c_detail)
            if set(e_n) != set(c_n):
                mismatches.append({"state": repr(state)[:120], "plan": plan["backup_id"],
                                   "field": "atom_ids",
                                   "engine": sorted(e_n), "checker": sorted(c_n)})
                continue
            for atom_id in e_n:
                if e_n[atom_id] != c_n[atom_id]:
                    mismatches.append({"state": repr(state)[:120],
                                       "plan": plan["backup_id"], "atom": atom_id,
                                       "engine": e_n[atom_id], "checker": c_n[atom_id]})
    return {"name": case["name"], "states": len(states), "plan_status_checks": checked,
            "mismatches": mismatches[:25], "n_mismatches": len(mismatches)}


def layer2():
    cases = build_cases()
    out = {"cases": [], "atom_leg": []}
    n_ok = n_exp_eng = n_exp_chk = 0
    for case in cases:
        r = _compare_case(case)
        out["cases"].append(r)
        n_ok += int(r["agree"])
        n_exp_eng += int(not r["exp_diffs"]["engine"])
        n_exp_chk += int(not r["exp_diffs"]["checker"])
        a = _atom_leg(case)
        out["atom_leg"].append(a)
    out["summary"] = {
        "cases": len(cases),
        "checker_engine_agree": n_ok,
        "engine_meets_hand_expectations": n_exp_eng,
        "checker_meets_hand_expectations": n_exp_chk,
        "atom_plan_status_checks": sum(a["plan_status_checks"] for a in out["atom_leg"]),
        "atom_mismatches": sum(a["n_mismatches"] for a in out["atom_leg"]),
    }
    return out


def main():
    print(f"engine: {BACKEND}")
    print("Layer 1: temporal properties ...")
    RESULTS["layer1"] = layer1()
    print(f"  L1: {RESULTS['layer1']['summary']['agree']}/"
          f"{RESULTS['layer1']['summary']['total']} explicit+symbolic agree")
    print("Layer 2: 2.0 oracle ...")
    RESULTS["layer2"] = layer2()
    s = RESULTS["layer2"]["summary"]
    print(f"  L2: {s['checker_engine_agree']}/{s['cases']} checker-engine agree; "
          f"engine meets hand expectations {s['engine_meets_hand_expectations']}/{s['cases']}; "
          f"checker meets hand expectations {s['checker_meets_hand_expectations']}/{s['cases']}; "
          f"atom leg {s['atom_plan_status_checks']} checks, {s['atom_mismatches']} mismatches")
    with open(HERE / "compare-results.json", "w") as f:
        json.dump(RESULTS, f, indent=1, default=str)
    print("wrote compare-results.json")
    for r in RESULTS["layer2"]["cases"]:
        if not r["agree"] or r["exp_diffs"]["engine"] or r["exp_diffs"]["checker"]:
            print(f"  !! {r['name']}: agree={r['agree']} diffs={r['diffs']} "
                  f"notes={r['notes']} exp={r['exp_diffs']}")
    for r in RESULTS["layer1"]["scenarios42"] + RESULTS["layer1"]["extended33"]:
        if not r["ok"]:
            print(f"  !! L1 {r['id']}: notes={r['notes']}")
    for a in RESULTS["layer2"]["atom_leg"]:
        if a["n_mismatches"]:
            print(f"  !! atom {a['name']}: {a['n_mismatches']} mismatches, "
                  f"first={a['mismatches'][:3]}")


if __name__ == "__main__":
    main()
