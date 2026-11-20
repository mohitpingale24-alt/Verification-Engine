"""Qualify saved model evidence against immutable, explicitly chosen facts.

This is a review, never an execution gate. Every review replays the certificate
against its original inputs. Any full inventory or contract change requires a
new assessment; neither a newer collection nor a review resets the original
absolute model clock. Fingerprints bind content, not its provenance.

Malformed inputs and an exhausted review budget produce unknown. Otherwise an
established change, stale collection, expired original window or invalid policy
requires reanalysis even if the independent replay is unsupported/unknown.
Only exact, fresh, unexpired evidence with a complete independent replay can
match. Unknown JSON fields and list order participate in content binding.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from math import isfinite
from time import monotonic

from backend.validation.certificates import canonical_sha256, verify_strategy_certificate


EVIDENCE_REVIEWER_VERSION = "1.0.0"
_INVENTORY_GROUPS = ("resources", "principals", "relationships", "gaps")


class _Malformed(ValueError):
    pass


def _require(condition, reason):
    if not condition:
        raise _Malformed(reason)


def _utc_text(value):
    return value.astimezone(timezone.utc).isoformat()


def _timestamp(value):
    _require(isinstance(value, str) and value, "Collection timestamps must be nonempty timezone-aware ISO strings")
    try:
        parsed = datetime.fromisoformat(value)
        _require(parsed.tzinfo is not None and parsed.utcoffset() is not None,
                 "Collection timestamps must include a timezone")
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        raise _Malformed("Collection timestamps must be valid timezone-aware ISO strings") from None


def _json_value(value, check_time):
    """Validate JSON without coercing keys, nonfinite numbers or input types."""
    pending = [(value, 0)]
    while pending:
        check_time()
        item, depth = pending.pop()
        _require(depth <= 100, "JSON nesting exceeds the review's supported depth")
        if item is None or type(item) in (str, bool, int):
            continue
        if type(item) is float:
            _require(isfinite(item), "Review inputs must contain finite JSON numbers")
        elif type(item) is dict:
            _require(all(type(key) is str for key in item), "JSON object keys must be strings")
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
        else:
            raise _Malformed("Review inputs must contain only JSON values")


def _snapshot(value, check_time):
    _require(type(value) is dict, "Inventories must be JSON objects")
    _require(isinstance(value.get("account_id"), str) and value["account_id"]
             and isinstance(value.get("source"), str) and value["source"]
             and isinstance(value.get("regions"), list)
             and all(isinstance(region, str) for region in value["regions"]),
             "Inventories require account, source and region metadata")
    for group in _INVENTORY_GROUPS:
        _require(type(value.get(group)) is list and all(type(item) is dict for item in value[group]),
                 "Inventory " + group + " must contain object records")
    for group, field in (("resources", "id"), ("principals", "arn")):
        identifiers = []
        for item in value[group]:
            check_time()
            identity = item.get(field)
            _require(type(identity) is str and identity, "Inventory identifiers must be nonempty strings")
            identifiers.append(identity)
            if group == "resources":
                _require("properties" not in item or type(item["properties"]) is dict,
                         "Resource properties must be objects")
            else:
                for policies in ("identity_policies", "session_policies"):
                    _require(policies not in item or (type(item[policies]) is list
                             and all(type(policy) is dict for policy in item[policies])),
                             "Principal policies must be lists of objects")
                for policy in ("permissions_boundary", "trust_policy"):
                    _require(policy not in item or item[policy] is None or type(item[policy]) is dict,
                             "Principal boundary and trust policies must be objects or null")
        _require(len(identifiers) == len(set(identifiers)), "Inventory identifiers must be unique")
    for item in value["relationships"]:
        _require(all(type(item.get(field)) is str and item[field] for field in ("source", "target", "kind")),
                 "Relationships require source, target and kind strings")
    for item in value["gaps"]:
        _require(all(type(item.get(field)) is str for field in ("service", "operation", "message")),
                 "Coverage gaps require service, operation and message strings")
    return _timestamp(value.get("collected_at"))


def _drift(before, after, old_contract, new_contract, maximum, check_time):
    """Count all drift, disclosing at most maximum identifiers across groups.

    Relationships and gaps use full-record canonical multisets, retaining
    duplicates. Their summary identifiers are content hashes, never policies
    or free-form coverage messages. Sequence reordering remains hash drift.
    """
    remaining = maximum
    total = 0
    reported = 0
    result = {"max_changes": maximum, "total_changes": 0, "reported_changes": 0,
              "truncated": False, "ordering_changed": []}

    def section(added, removed, changed):
        nonlocal remaining, total, reported
        counts = {"added": len(added), "removed": len(removed), "changed": len(changed)}
        output = {"counts": counts, "total_changes": sum(counts.values())}
        for name, values in (("added", added), ("removed", removed), ("changed", changed)):
            check_time()
            take = min(remaining, len(values))
            output[name] = values[:take]
            remaining -= take
            reported += take
        total += output["total_changes"]
        output["reported_changes"] = sum(len(output[name]) for name in ("added", "removed", "changed"))
        output["truncated"] = output["reported_changes"] < output["total_changes"]
        return output

    for group, identity in (("resources", "id"), ("principals", "arn")):
        check_time()
        left = {item[identity]: canonical_sha256(item) for item in before[group]}
        right = {item[identity]: canonical_sha256(item) for item in after[group]}
        result[group] = section(sorted(right.keys() - left.keys()), sorted(left.keys() - right.keys()),
                                sorted(key for key in left.keys() & right.keys() if left[key] != right[key]))
        if Counter(item[identity] for item in before[group]) == Counter(item[identity] for item in after[group]) \
                and [item[identity] for item in before[group]] != [item[identity] for item in after[group]]:
            result["ordering_changed"].append(group)
    for group in ("relationships", "gaps"):
        check_time()
        left = Counter(canonical_sha256(item) for item in before[group])
        right = Counter(canonical_sha256(item) for item in after[group])
        # One identifier per occurrence preserves accurate duplicate counts.
        added = sorted((right - left).elements())
        removed = sorted((left - right).elements())
        result[group] = section(added, removed, [])
        if left == right and [canonical_sha256(item) for item in before[group]] != \
                [canonical_sha256(item) for item in after[group]]:
            result["ordering_changed"].append(group)
    for name, left, right in (
            ("inventory_metadata", {key: value for key, value in before.items() if key not in _INVENTORY_GROUPS},
             {key: value for key, value in after.items() if key not in _INVENTORY_GROUPS}),
            ("contract", old_contract, new_contract)):
        check_time()
        result[name] = section(sorted(right.keys() - left.keys()), sorted(left.keys() - right.keys()),
                               sorted(key for key in left.keys() & right.keys()
                                      if canonical_sha256(left[key]) != canonical_sha256(right[key])))
    result.update(total_changes=total, reported_changes=reported, truncated=reported < total)
    return result


def qualify_evidence(certificate, original_snapshot, frozen_contract, bounds,
                     comparison_snapshot, current_contract, *, saved_contract_version: int,
                     current_contract_version: int, checked_at: datetime,
                     max_snapshot_age_seconds: int, timeout_seconds=2.0, max_states=20000,
                     max_changes=100):
    """Review exact evidence freshness and independently replay the old policy.

    ``checked_at`` is the caller's trusted server clock. Collection timestamps
    remain untrusted declarations; no result authenticates or authorizes AWS.
    Age and original-window boundaries are inclusive. Every content change,
    including timestamps, metadata, unknown fields and sequence order, requires
    reanalysis. The bounded drift summary never replaces full input binding.
    """
    started = monotonic()
    result = {"schema_version": 1, "reviewer_version": EVIDENCE_REVIEWER_VERSION,
              "status": "unknown", "review_only": True, "execution_authorized": False,
              "live_cloud_verified": False, "provider_conformance_verified": False,
              "certificate_authenticity_verified": False,
              "reason_codes": [], "reasons": [], "checked_at": None,
              "max_snapshot_age_seconds": max_snapshot_age_seconds if type(max_snapshot_age_seconds) is int else None,
              "saved_contract_version": saved_contract_version if type(saved_contract_version) is int else None,
              "current_contract_version": current_contract_version if type(current_contract_version) is int else None,
              "freshness": {"status": "unknown", "baseline_collected_at": None,
                            "comparison_collected_at": None, "baseline_age_seconds": None,
                            "comparison_age_seconds": None},
              "original_timing": {"origin": None, "deadline_at": None,
                                  "sessions_valid_through_at": None, "original_window_elapsed": None},
              "input_fingerprints": {}, "independent_verification": None,
              "drift": None,
              "scope": "Matching immutable evidence and original finite-model policy only; never execution authorization or a refreshed schedule"}
    changed = False
    malformed = False
    budget_exhausted = False
    future_collection = False

    def reason(code, message):
        if code not in result["reason_codes"]:
            result["reason_codes"].append(code)
            result["reasons"].append(message)

    def check_time():
        if monotonic() - started > timeout_seconds:
            raise TimeoutError("Evidence review time limit reached")

    try:
        _require(type(timeout_seconds) in (int, float) and isfinite(timeout_seconds) and timeout_seconds > 0,
                 "Review timeout must be finite and positive")
        _require(type(max_states) is int and max_states > 0, "Review state limit must be a positive integer")
        _require(type(max_changes) is int and max_changes > 0, "Drift summary limit must be a positive integer")
        _require(type(max_snapshot_age_seconds) is int and max_snapshot_age_seconds > 0,
                 "Snapshot age limit must be an explicit positive integer")
        _require(type(saved_contract_version) is int and saved_contract_version > 0
                 and type(current_contract_version) is int and current_contract_version > 0,
                 "Contract versions must be positive integers")
        _require(isinstance(checked_at, datetime) and checked_at.tzinfo is not None
                 and checked_at.utcoffset() is not None, "Review time must be timezone-aware")
        now = checked_at.astimezone(timezone.utc)
        result["checked_at"] = _utc_text(now)
        for name, value in (("baseline_snapshot", original_snapshot), ("comparison_snapshot", comparison_snapshot),
                            ("frozen_contract", frozen_contract), ("current_contract", current_contract),
                            ("bounds", bounds), ("certificate", certificate)):
            _json_value(value, check_time)
            result["input_fingerprints"][name] = canonical_sha256(value)
            check_time()
        _require(type(frozen_contract) is dict and type(current_contract) is dict and type(bounds) is dict,
                 "Contracts and bounds must be JSON objects")
        baseline = _snapshot(original_snapshot, check_time)
        comparison = _snapshot(comparison_snapshot, check_time)
        ages = result["freshness"]
        ages.update(baseline_collected_at=_utc_text(baseline), comparison_collected_at=_utc_text(comparison),
                    baseline_age_seconds=(now - baseline).total_seconds(),
                    comparison_age_seconds=(now - comparison).total_seconds())
        if baseline > now or comparison > now:
            future_collection = True
            ages["status"] = "future"
            reason("collection_in_future", "A declared collection time is later than the review clock")
        elif comparison < baseline:
            ages["status"] = "older_than_baseline"
            reason("comparison_older_than_baseline", "The comparison collection predates the original collection")
        elif ages["comparison_age_seconds"] > max_snapshot_age_seconds:
            ages["status"] = "stale"
            changed = True
            reason("comparison_stale", "The comparison collection exceeds the explicit maximum age")
        else:
            ages["status"] = "fresh"
        timing = bounds.get("containment_timing")
        recovery = timing.get("recovery") if type(timing) is dict else None
        _require(type(timing) is dict and type(recovery) is dict, "Original joint recovery timing is required")
        tick = timing.get("tick_seconds")
        deadline_ticks, session_ticks = recovery.get("deadline_ticks"), recovery.get("sessions_valid_through_tick")
        _require(type(tick) in (int, float) and isfinite(tick) and tick > 0
                 and type(deadline_ticks) is int and deadline_ticks > 0
                 and type(session_ticks) is int and session_ticks >= 0,
                 "Original tick, deadline and session bounds must be finite and correctly typed")
        deadline = baseline + timedelta(seconds=tick * deadline_ticks)
        session_end = baseline + timedelta(seconds=tick * session_ticks)
        result["original_timing"].update(origin=_utc_text(baseline), deadline_at=_utc_text(deadline),
                                         sessions_valid_through_at=_utc_text(session_end),
                                         original_window_elapsed=now > deadline or now > session_end)
        if now > deadline:
            changed = True
            reason("original_deadline_elapsed", "The original absolute restore deadline has elapsed; review cannot reset it")
        if now > session_end:
            changed = True
            reason("original_sessions_elapsed", "The original declared credential validity window has elapsed")
        hashes = result["input_fingerprints"]
        if hashes["baseline_snapshot"] != hashes["comparison_snapshot"]:
            changed = True
            reason("inventory_changed", "Full inventory content differs from the original certificate inputs")
        if hashes["frozen_contract"] != hashes["current_contract"]:
            changed = True
            reason("contract_changed", "Current contract content differs from the frozen assessment contract")
        if saved_contract_version != current_contract_version:
            changed = True
            reason("contract_version_changed", "The current contract version differs from the frozen assessment version")
        result["drift"] = _drift(original_snapshot, comparison_snapshot, frozen_contract,
                                 current_contract, max_changes, check_time)
    except TimeoutError:
        budget_exhausted = True
        reason("review_budget_exhausted", "The evidence review exceeded its local time budget")
    except (_Malformed, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        malformed = True
        reason("malformed_evidence", "Review metadata or input structure is malformed or unsupported")

    # Replay ORIGINAL facts every review. Never trust a stored verified flag,
    # a replacement comparison snapshot or a new timing origin. The remaining
    # total budget is passed through, and checked again after independent work.
    try:
        valid_timeout = type(timeout_seconds) in (int, float) and isfinite(timeout_seconds) and timeout_seconds > 0
        valid_states = type(max_states) is int and max_states > 0
        remaining = timeout_seconds - (monotonic() - started) if valid_timeout else 0.000001
        verification = verify_strategy_certificate(
            certificate, original_snapshot, frozen_contract, bounds,
            timeout_seconds=max(0.000001, remaining), max_states=max_states if valid_states else 1)
        result["independent_verification"] = verification
        _require(type(verification) is dict, "Independent verification result must be a mapping")
        independent_status = verification.get("status")
        if independent_status == "invalid":
            changed = True
            reason("certificate_invalid", "Independent replay rejects the original selected policy or input binding")
        elif independent_status == "unsupported":
            reason("certificate_unsupported", "Original evidence is outside the independent verifier's supported fragment")
        elif independent_status != "verified" or not all(verification.get(flag) is True for flag in (
                "verified", "complete", "supported", "model_policy_verified",
                "model_recovery_strategy_verified", "model_overall_restore_deadline_verified")):
            reason("certificate_unknown", "Independent replay did not complete a verified policy check")
        if valid_timeout:
            check_time()
    except TimeoutError:
        budget_exhausted = True
        reason("review_budget_exhausted", "The evidence review exceeded its local time budget")
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        malformed = True
        reason("certificate_unknown", "Independent replay could not safely inspect the original policy")

    if budget_exhausted or malformed or future_collection:
        result["status"] = "unknown"
    elif changed:
        result["status"] = "reanalysis_required"
    elif result["reason_codes"]:
        result["status"] = "unknown"
    else:
        result["status"] = "evidence_matches"
        reason("evidence_matches", "Evidence exactly matches the original verified inputs within their unchanged declared time window")
    result["duration_seconds"] = round(monotonic() - started, 6)
    return result
