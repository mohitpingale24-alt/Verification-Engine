"""Dimension 9 (remediation cost), policy-pair half: compare the two
policies' costs as read from the persisted proposals table.

The P5 action-space design (§2.2, verified PASS Addendum 366)
defines the `proposals` table: one row per synthesis result (the
`closest` proposal of each run; alternatives live in the result
JSON, not as rows). Migration 0028 (down_revision 0027). The L5
excessive policy and the L7 alternative policy are each recorded
as a proposal; this script compares the two rows' costs.

Input: a proposals JSON file pulled from the Mac (second-run plan
step 3.3), of the shape:
    {"lab_run_id": "<lab run id>",
     "source": "GET /api/v4/policy-synthesis/proposals | sqlite read-only",
     "excessive": {<proposal row>},
     "alternative": {<proposal row>}}
Each row carries the §2.2 fields: id, job_id, graph_fingerprint,
status, cut_ids, findings_closed, advisories_closed, cost_total,
cost_is_lower_bound, verification, contract_ids, created_by,
created_at. The roles ("excessive" / "alternative") are assigned
at pull time by matching each row's job_id against the lab run's
L5 / L7 synthesis jobs; this script checks the two job_ids are
present and distinct (a same-row-twice mistake is caught here),
and that the fingerprints match.

The cost rules (design §2.2 + plan §4):
- cost_total NULL means "unknown", never 0.
- cost_is_lower_bound True means the number is a lower bound, not
  a total — a lower bound is never compared as a total.
- A numeric comparison ("cheaper" / "equal") is asserted ONLY
  when both costs are numbers AND neither is a lower bound.
  Otherwise the outcome is "not comparable" with the reason
  named.
- The comparison is the pair, not a score.

Validations (fail loudly, write no record): the file must hold
exactly the two roles; every required field must be present;
the two graph_fingerprints must be equal (a mismatch invalidates
the comparison — different chain / findings); cost_total must be
a number or null; cost_is_lower_bound must be a bool.

Usage: python3 measure_d09_policy_pair.py <work-dir> <run-id> <proposals-json>
Writes runs/<run-id>/d09-policy-pair-comparison.json.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common

REQUIRED_FIELDS = ("id", "job_id", "graph_fingerprint", "status",
                   "cut_ids", "findings_closed", "advisories_closed",
                   "cost_total", "cost_is_lower_bound", "verification")


def _read_cost(row, role):
    """A proposal's cost as the comparison sees it.

    Returns (cost, is_lower_bound) where cost is a number or the
    string "unknown". NULL is "unknown", never 0.
    """
    cost_total = row["cost_total"]
    flag = row["cost_is_lower_bound"]
    if not isinstance(flag, bool):
        raise ValueError("%s: cost_is_lower_bound is not a bool: %r"
                         % (role, flag))
    if cost_total is None:
        return "unknown", flag
    if isinstance(cost_total, bool) or not isinstance(cost_total, (int, float)):
        raise ValueError("%s: cost_total is not a number or null: %r"
                         % (role, cost_total))
    return cost_total, flag


def _summarise(row, role):
    cost, is_lower_bound = _read_cost(row, role)
    return {
        "proposal_id": row["id"],
        "job_id": row["job_id"],
        "cost": cost,
        "cost_is_lower_bound": is_lower_bound,
        "findings_closed": list(row["findings_closed"]),
        "advisories_closed": list(row["advisories_closed"]),
        "status": row["status"],
        "verification": row["verification"],
    }


def compare_proposals(excessive, alternative):
    """Compare the two proposal rows. Pure function — no files.

    Returns the comparison dict. Raises ValueError on any invalid
    input (missing field, fingerprint mismatch, bad cost shape).
    A NULL cost is "unknown", never 0; a lower-bound cost is never
    compared as a total.
    """
    for role, row in (("excessive", excessive),
                      ("alternative", alternative)):
        missing = [f for f in REQUIRED_FIELDS if f not in row]
        if missing:
            raise ValueError("%s proposal is missing fields: %s"
                             % (role, ", ".join(missing)))
    if excessive["job_id"] == alternative["job_id"]:
        raise ValueError("both rows carry the same job_id %r — "
                         "the same proposal pulled twice, not a pair"
                         % excessive["job_id"])
    if excessive["graph_fingerprint"] != alternative["graph_fingerprint"]:
        raise ValueError(
            "graph_fingerprint mismatch — different chain / findings, "
            "the comparison is invalid: excessive %r vs alternative %r"
            % (excessive["graph_fingerprint"],
               alternative["graph_fingerprint"]))
    exc = _summarise(excessive, "excessive")
    alt = _summarise(alternative, "alternative")
    comparison = {
        "same_chain": True,
        "graph_fingerprint": excessive["graph_fingerprint"],
        "excessive": exc,
        "alternative": alt,
        "findings_closed": {
            "excessive": exc["findings_closed"],
            "alternative": alt["findings_closed"],
        },
    }
    exc_cost, alt_cost = exc["cost"], alt["cost"]
    if exc_cost == "unknown" or alt_cost == "unknown":
        unknown_side = ("excessive" if exc_cost == "unknown"
                        else "alternative")
        comparison["cost_comparison"] = {
            "outcome": "not comparable",
            "reason": ("cost_total is NULL (unknown) on the %s side; "
                       "NULL means unknown, never 0" % unknown_side),
        }
    elif exc["cost_is_lower_bound"] or alt["cost_is_lower_bound"]:
        bound_side = ("excessive" if exc["cost_is_lower_bound"]
                      else "alternative")
        comparison["cost_comparison"] = {
            "outcome": "not comparable",
            "reason": ("cost_total is a lower bound on the %s side "
                       "(cost_is_lower_bound true); a lower bound is "
                       "never compared as a total" % bound_side),
        }
    elif alt_cost < exc_cost:
        comparison["cost_comparison"] = {
            "outcome": "alternative cheaper",
            "cheaper": "alternative",
            "difference": alt_cost - exc_cost,
        }
    elif exc_cost < alt_cost:
        comparison["cost_comparison"] = {
            "outcome": "excessive cheaper",
            "cheaper": "excessive",
            "difference": exc_cost - alt_cost,
        }
    else:
        comparison["cost_comparison"] = {
            "outcome": "equal",
            "cheaper": None,
            "difference": 0,
        }
    return comparison


def main():
    work_dir, run_id, proposals_path = sys.argv[1], sys.argv[2], sys.argv[3]
    work_dir = os.path.abspath(work_dir)
    runs_dir = os.path.join(work_dir, "runs", run_id)
    with open(proposals_path) as handle:
        pulled = json.load(handle)
    for role in ("excessive", "alternative"):
        if role not in pulled:
            print("proposals file is missing the %r role" % role)
            return 1
    try:
        comparison = compare_proposals(pulled["excessive"],
                                       pulled["alternative"])
    except ValueError as err:
        print("comparison invalid, no record written: %s" % err)
        return 1
    tree = os.path.join(work_dir, "eval-tree")
    tree_info = {"name": "eval-tree (disposable, see provenance.json)",
                 "provenance": os.path.join(tree, "provenance.json")}
    inputs = {
        "proposals_json": os.path.abspath(proposals_path),
        "lab_run_id": pulled.get("lab_run_id"),
        "source": pulled.get("source"),
        "excessive_job_id": comparison["excessive"]["job_id"],
        "alternative_job_id": comparison["alternative"]["job_id"],
        "graph_fingerprint": comparison["graph_fingerprint"],
        "proposals_table": ("proposals (migration 0028, P5 action-space "
                            "design §2.2, Addendum 366)"),
    }
    record = common.base_record(9, "policy-pair-comparison", "proposals",
                                tree_info, inputs)
    record["value"] = comparison
    record["method"] = ("Read the L5 excessive and L7 alternative "
                        "proposals from the persisted proposals table "
                        "(rows identified by job_id at pull time) and "
                        "compare their cost_total values. NULL is "
                        "unknown, never 0; a lower-bound cost is never "
                        "compared as a total.")
    record["limits"] = ("The comparison is the pair, not a score. "
                        "A numeric comparison is asserted only when "
                        "both costs are known totals; otherwise the "
                        "outcome is 'not comparable' with the reason "
                        "named. The engine's cost units are trace "
                        "steps, not currency, not P3 cut-set counts.")
    record["verification"] = ("MacBook re-runs the same comparison "
                              "on the Mac checkout and rules in an "
                              "Addendum (D4).")
    common.finish(record)
    path = common.write_record(runs_dir, record)
    outcome = comparison["cost_comparison"]["outcome"]
    print("D9 policy-pair: %s (same chain %s)"
          % (outcome, comparison["graph_fingerprint"][:16]))
    print("record: %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
