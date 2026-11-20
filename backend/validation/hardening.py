"""Exhaustive finite-cost cross-check, independent of Z3 and CEGIS ordering.

This checks optimizer selection, not AWS semantics: candidate generation,
boundary application and the bounded property evaluator are shared with the
application. No credentials, network calls or application storage are used.
"""
from __future__ import annotations

from itertools import combinations
from math import isfinite
from time import perf_counter

from backend.app.engine import analyze_inventory, synthesize_hardening
from backend.app.engine.hardening import apply_controls, candidate_controls, operational_checks


def compare_hardening(snapshot: dict, contract: dict, bounds: dict,
                      controls: list[str], weights: dict[str, float]) -> dict:
    """Enumerate every subset and compare the optimizer's minimum-cost claim."""
    started = perf_counter()
    available = {item["id"]: item for item in candidate_controls(snapshot, contract)}
    if len(controls) != len(set(controls)) or set(controls) - available.keys():
        raise ValueError("Controls must be unique generated candidate IDs")
    if len(controls) > 12:
        raise ValueError("Exhaustive validation is limited to twelve controls")
    choices = [dict(available[identity], cost=weights.get(identity, available[identity]["cost"]))
               for identity in controls]
    if any(not isfinite(item["cost"]) or item["cost"] <= 0 for item in choices):
        raise ValueError("Weights must be positive finite numbers")
    rows = []
    for count in range(len(choices) + 1):
        for subset in combinations(choices, count):
            proposed = apply_controls(snapshot, list(subset))
            operations, _ = operational_checks(proposed, contract)
            if operations == "violation":
                status = "required_operations_violated"
            elif operations == "unknown":
                status = "unknown"
            else:
                status = analyze_inventory(proposed, contract, bounds)["status"]
            rows.append({"controls": sorted(item["id"] for item in subset),
                         "cost": sum(item["cost"] for item in subset), "status": status})
    feasible = [row for row in rows if row["status"] == "holds_within_bounds"]
    minimum = min((row["cost"] for row in feasible), default=None)
    unknowns = [row for row in rows if row["status"] == "unknown"]
    # An unknown cheaper subset prevents independently establishing optimality.
    complete = not unknowns or (minimum is not None and
                               all(row["cost"] >= minimum for row in unknowns))
    result = synthesize_hardening(snapshot, contract, bounds, controls=controls, weights=weights)
    hardening = result["hardening"]
    selected = sorted(item["id"] for item in hardening["selected_controls"])
    if not complete:
        agreement = None
    elif minimum is None:
        agreement = (hardening["status"] == "no_feasible_candidate" and
                     not hardening["optimal_within_candidates"])
    else:
        valid_minima = [row["controls"] for row in feasible if row["cost"] == minimum]
        agreement = (hardening["optimal_within_candidates"] and
                     hardening["total_cost"] == minimum and selected in valid_minima)
    return {"enumeration_complete": True, "optimality_complete": complete,
            "semantics_complete": not unknowns, "subsets": rows,
            "feasible_subsets": len(feasible), "unknown_subsets": len(unknowns),
            "reference_minimum_cost": minimum if complete else None,
            "best_known_feasible_cost": minimum, "optimizer_cost": hardening["total_cost"],
            "optimizer_status": hardening["status"], "optimizer_selected": selected,
            "agreement": agreement, "elapsed_seconds": perf_counter() - started,
            "scope": "Independent exhaustive subset/cost enumeration; shared candidate, boundary and Mode A semantics"}
