"""Offline payments recovery admission over operator-pinned manifests.

Callers provide the trust store separately from candidate observations.
The returned decision is pre-execution evidence, never business validation.
"""
from datetime import datetime, timedelta
from hashlib import sha256
from itertools import product


def evaluate_pairs(releases, points, *, pins, advisories, now: datetime,
                   max_advisory_age: timedelta, deadline_seconds: float,
                   objective="shortest_restore", manifest_approval=True):
    if objective not in {"shortest_restore", "freshest_backup"}:
        raise ValueError("Unsupported recovery objective")
    decisions = []
    for release, point in product(releases, points):
        identity = release["id"]
        manifest = pins.get(identity)
        observed = sha256(release["artifact"]).hexdigest()
        checks = {}

        def check(name, value):
            checks[name] = {True: "verified", False: "failed", None: "unknown"}[value]

        check("manifest_approval", manifest_approval)
        check("artifact", observed == manifest["sha256"] if manifest else None)
        check("schema", point.get("schema") in manifest["schemas"]
              if manifest and point.get("schema") is not None else None)
        check("migration", point.get("migration") in manifest["migrations"]
              if manifest and point.get("migration") is not None else None)
        check("backup_integrity", point.get("integrity"))
        check("restore_authority", point.get("authorized"))
        check("infrastructure", point.get("infrastructure_ready"))
        duration = point.get("restore_seconds")
        check("deadline_estimate", 0 <= duration <= deadline_seconds if duration is not None else None)
        advisory = advisories.get(observed)
        coverage = bool(manifest and advisory and advisory.get("source") and advisory.get("version")
                        and isinstance(advisory.get("collected_at"), datetime)
                        and advisory["collected_at"].tzinfo and now.tzinfo
                        and timedelta(0) <= now - advisory["collected_at"] <= max_advisory_age
                        and set(manifest["components"]) <= set(advisory.get("covered_components", [])))
        check("vulnerability_policy", advisory["blocking"] is False
              if coverage and type(advisory.get("blocking")) is bool else None)
        outcome = ("rejected" if "failed" in checks.values() else
                   "inconclusive" if "unknown" in checks.values() else "eligible")
        decisions.append({"release": identity, "point": point["id"], "requirements": checks,
                          "decision": outcome, "observed_sha256": observed,
                          "expected_sha256": manifest["sha256"] if manifest else None,
                          "observed_at": now.isoformat(), "restore_seconds": duration,
                          "backup_timestamp": point["created_at"].timestamp()})
    eligible = [row for row in decisions if row["decision"] == "eligible"]

    def rank(row):
        speed, freshness = row["restore_seconds"], -row["backup_timestamp"]
        return (*( (speed, freshness) if objective == "shortest_restore" else (freshness, speed)),
                row["release"], row["point"])

    selected = min(eligible, key=rank) if eligible else None
    return {"pairs": decisions, "selected": selected, "objective": objective,
            "status": "selected" if selected else "inconclusive" if any(
                r["decision"] == "inconclusive" for r in decisions) else "no_eligible_path"}
