"""Incremental requalification (P8 design §4, §5, §6, §7, §8).

Pure functions over plain dicts -- no database, no app import.
The worker (worker.py, job kind p8_requalification) fetches rows,
calls these functions, executes the re-runs they plan, and records
the run rows they shape. Nothing here writes, notifies, or re-reads
live inputs.

Decision summary (§8.2): the plan is "incremental" unless the
change set cannot be bounded (no baseline) or the dependency
index cannot be built within its bound -- then "full_rerun".
An engine-commit advance is also a full re-run (ruling 1: weekly
full re-run AND on every engine-commit advance; the weekly half is
the scheduler's job, the commit half is decided here, T7).

The worker may pass a job_deadline (a monotonic deadline for the
whole job) and a rerun_runner (a bounded per-action runner); both
are optional and the direct path is unchanged without them.
"""

from backend.validation import manifests as _manifests

# Starting default for the index-build bound (ruling 2: the bound
# is derived from measurement; 10,000 is the starting default).
INDEX_BOUND_DEFAULT = 10_000

# Signal family -> the trigger it fires (design §5). A change fires
# exactly one family trigger; the kind trigger (M5/M6/M7/M8) is
# added by the re-run action for the affected result's kind.
FAMILY_TRIGGERS = {
    "S1": "M1",
    "S2": "M2",
    "S3": "M3",
    "S4": "M4",
    "S5": "M9",  # S5 removals are evidence deletion; see _trigger_for
    "S6": "M5",
}

# Result kind -> re-run action (design §6.3) and its kind trigger.
RERUN_ACTIONS = {
    "exposure_finding": ("recorrelate", None),
    "formal_property": ("recrosscheck", "M5"),
    "policy_certificate": ("replay_certificate", "M6"),
    "recovery_dependency": ("reverify_recoverability", "M8"),
    "analysis_verdict": ("reassess", "M7"),
    "monitor_verdict": ("next_monitor_run", "M6"),
}

# Re-run actions that touch a solver and therefore run through a
# bounded child when the worker supplies a rerun_runner. A future
# action defaults to direct and must be deliberately added here.
_BOUNDED_RERUN_ACTIONS = {"reverify_recoverability", "recrosscheck", "replay_certificate"}


def _trigger_for(change):
    """The trigger one change fires. S5 is split: a removal is
    evidence deletion (M9); any other S5 change is attribution
    drift, which the caller flags as M10 via
    projection_digest_changed (the digest is not a dependency id,
    so the detector cannot name it)."""
    family = change["family"]
    if family == "S5" and change["change"] != "removed":
        return None  # attribution drift; M10 only via the digest flag
    return FAMILY_TRIGGERS.get(family)


def build_reverse_index(manifest_list, *, bound=INDEX_BOUND_DEFAULT):
    """Invert manifests into {dep_id: [record ids]}. Raises
    IndexBoundExceeded when the manifest-entry count exceeds the
    bound -- the caller must fail closed to a full re-run, never
    build a partial index and pretend it is complete."""
    total = sum(len(m["dependencies"]) for m in manifest_list)
    if total > bound or len(manifest_list) > bound:
        raise IndexBoundExceeded(f"{total} manifest entries exceed bound {bound}")
    index = {}
    for manifest in manifest_list:
        for dep_id in manifest["dependencies"]:
            index.setdefault(dep_id, []).append(manifest["record"])
    return index


class IndexBoundExceeded(Exception):
    pass


def affected_records(change_set, manifest_list, index):
    """The affected set, closed under dependents (§3, §6.2).
    A record is affected when any changed dependency id is in its
    manifest; a dependent is affected when its manifest lists an
    affected record id as a "record:<id>" dependency. Returns the
    sorted record ids."""
    return sorted(_dependent_closure(
        (record for change in change_set
         for record in index.get(change["dependency_id"], ())), index))


def _dependent_closure(records, index):
    affected = set(records)
    pending = list(affected)
    while pending:
        for dependent in index.get(f"record:{pending.pop()}", ()):
            if dependent not in affected:
                affected.add(dependent)
                pending.append(dependent)
    return affected


def check_preservation(manifest, current_hashes, *, now=None):
    """The §4 preservation check, positively established. Returns
    {"preserved": bool, "failed": [condition numbers], "detail":
    {...}}. The four conditions: (1) no dependency hash changed;
    (2) no trigger fired for its scope -- true by construction for
    a record outside the affected set, so the caller passes
    scope_triggered=False; (3) freshness windows hold; (4) the
    evidence still exists with the same identity. A manifest that
    cannot be checked at all (unknown) is NOT preserved."""
    failed = []
    check = _manifests.check_manifest(manifest, current_hashes)
    if check["state"] == "unknown":
        return {"preserved": False, "failed": [1, 4],
                "detail": {"manifest_check": check}}
    if check["state"] == "stale":
        failed.append(1)
    if check["deleted"]:
        failed.append(4)
    if now is not None:
        expired = [dep_id for dep_id, facts in manifest["dependencies"].items()
                   if facts.get("expires_at") and facts["expires_at"] <= now]
        if expired:
            failed.append(3)
    return {"preserved": not failed, "failed": sorted(set(failed)),
            "detail": {"manifest_check": check}}


def requalify(change_set, manifest_list, current_hashes, *, now=None,
              bound=INDEX_BOUND_DEFAULT, projection_digest_changed=False,
              force_full=False, force_full_reason=None):
    """The §6 incremental algorithm. Returns the plan:
    {"decision": "incremental"|"full_rerun", "reason", "triggers",
    "affected": [...], "preserved": [...], "reruns": [...]}.
    Each rerun is {"record", "record_kind", "action", "triggers"}.
    Affected records are marked stale BEFORE any re-run -- the
    worker executes the reruns in the order returned."""
    try:
        index = build_reverse_index(manifest_list, bound=bound)
    except IndexBoundExceeded as exc:
        return {"decision": "full_rerun", "reason": "index_bound_exceeded",
                "detail": str(exc), "triggers": [], "affected": [], "preserved": [], "reruns": []}
    if force_full:
        return {"decision": "full_rerun",
                "reason": force_full_reason or "forced",
                "triggers": [], "affected": [], "preserved": [],
                "reruns": []}
    if not change_set:
        # No changes at all: everything is preserved (checked, not
        # assumed -- the caller still passes current_hashes).
        preserved = []
        for manifest in manifest_list:
            result = check_preservation(manifest, current_hashes, now=now)
            if not result["preserved"]:
                return {"decision": "full_rerun",
                        "reason": "preservation_failed_without_change",
                        "triggers": [], "affected": [], "preserved": [],
                        "reruns": []}
            preserved.append(manifest["record"])
        return {"decision": "incremental", "reason": "no_change",
                "triggers": [], "affected": [],
                "preserved": sorted(preserved), "reruns": []}
    if any(c["dependency_id"] == "engine:engine_commit" for c in change_set):
        # Ruling 1 + §8.2.2: an engine-commit advance is a full
        # re-run, not an incremental one (T7).
        return {"decision": "full_rerun", "reason": "engine_commit_advanced",
                "triggers": ["M5"], "affected": [], "preserved": [],
                "reruns": []}
    affected = affected_records(change_set, manifest_list, index)
    preservation_failures = {
        manifest["record"] for manifest in manifest_list
        if not check_preservation(manifest, current_hashes, now=now)["preserved"]
    }
    affected_set = _dependent_closure(set(affected) | preservation_failures, index)
    triggers = set()
    for change in change_set:
        trigger = _trigger_for(change)
        if trigger:
            triggers.add(trigger)
    if projection_digest_changed:
        triggers.add("M10")
    preserved, reruns = [], []
    for manifest in manifest_list:
        record = manifest["record"]
        if record in affected_set:
            action, kind_trigger = RERUN_ACTIONS[manifest["record_kind"]]
            record_triggers = set()
            for change in change_set:
                if change["dependency_id"] in manifest["dependencies"]:
                    trigger = _trigger_for(change)
                    if trigger:
                        record_triggers.add(trigger)
                    if (projection_digest_changed
                            and change["dependency_id"].startswith("edge:")):
                        record_triggers.add("M10")
            if kind_trigger:
                record_triggers.add(kind_trigger)
            reruns.append({"record": record,
                           "record_kind": manifest["record_kind"],
                           "action": action,
                           "triggers": sorted(record_triggers)})
            continue
        preserved.append(record)
    return {"decision": "incremental",
            "reason": "incremental",
            "triggers": sorted(triggers),
            "affected": sorted(affected_set),
            "preserved": sorted(preserved),
            "reruns": sorted(reruns, key=lambda r: r["record"])}


def build_run_row(*, trigger, result_id, result_kind, state_before,
                  state_after, re_run_inputs_sha256, re_run_output,
                  verdict_changed, actor, job_id, duration_ms=None):
    """Shape one p8_requalification_runs row (design §7.1). The
    row is history: it is never edited after it is written."""
    return {
        "trigger": trigger,
        "result_id": result_id,
        "result_kind": result_kind,
        "state_before": state_before,
        "state_after": state_after,
        "re_run_inputs_sha256": re_run_inputs_sha256,
        "re_run_output": re_run_output,
        "verdict_changed": bool(verdict_changed),
        "actor": actor,
        "job_id": job_id,
        "duration_ms": duration_ms,
    }


def current_results(results, run_rows):
    """Ruling 3: no stale result may ever appear in a current count.
    results is [{... "id": ...}]; run_rows is the p8 run history
    (each {"result_id", "state_after", "created_at"}). A result is
    current iff its LATEST run row (if any) has state_after
    "requalified" -- a latest row of "stale" or "withdrawn" excludes
    it, and a result with no rows at all is current (it was verified
    and never requalified). The history itself is never filtered:
    this function only answers what counts as current."""
    latest = {}
    for row in sorted(run_rows, key=lambda r: r["created_at"]):
        latest[row["result_id"]] = row["state_after"]
    return [r for r in results
            if latest.get(r["id"], "requalified") == "requalified"]


def notification_for(*, result_id, state_before, state_after,
                     verdict_changed, day):
    """Who is told (§7.2, ruling 3): the owner, and only when the
    verdict changed or the result was withdrawn. An unchanged
    requalification notifies nobody. Returns None or the
    notification dict (kind p8.verdict_changed, deduped once per
    result per day)."""
    if not (verdict_changed or state_after == "withdrawn"):
        return None
    return {
        "kind": "p8.verdict_changed",
        "title": f"P8 requalification: {result_id} {state_before} -> {state_after}",
        "record_id": result_id,
        "dedupe_key": f"p8.verdict_changed:{result_id}:{day}",
    }


# ---------------------------------------------------------------------------
# Worker-side execution (job kind p8_requalification, §6.4). These
# functions touch the database; the plan functions above do not.
# The worker branch is a thin dispatcher that calls
# run_p8_requalification and reports its job_message.
# ---------------------------------------------------------------------------

def frozen_inputs_sha256(change_set, manifest_list) -> str:
    """The inputs_sha256 binding for a p8 job's frozen params: the
    canonical hash of the change set + manifests as queued."""
    return _manifests.canonical_sha256({"change_set": change_set,
                                         "manifests": manifest_list})


def advisory_finding_hash(row):
    """Fingerprint the stored advisory facts used for drift detection."""
    from backend.validation.manifests import canonical_sha256

    return canonical_sha256({
        "advisory_id": row.advisory_id,
        "scan_id": row.scan_id,
        "component": row.component_name,
        "version": row.component_version,
        "severity": row.severity,
        "fixed_version": row.fixed_version,
    })


def fetch_current_hashes(session_factory, manifest_list):
    """Read the current sha256 for every dependency id named by the
    manifests. Returns {dep_id: sha256 | "deleted" | None} -- None
    when the row cannot be read at all (unknown), "deleted" when
    the row is known gone. Kind readers:
    edge -> domain_relationships row; inventory -> payload hash;
    contract -> body+version hash; record -> collection_run /
    evidence_review row; scan -> sbom_scan row; advisory ->
    advisory row; file -> file hash; principal -> the citing
    contract's principals hash; ti -> cache-row hash; engine ->
    the engine fact (commit / fingerprint / z3 version)."""
    from .database import (Analysis, CollectionRun, DomainRelationship,
                           EvidenceReview, Inventory, RecoveryContract,
                           SbomScan, VulnerabilityFinding)
    from backend.validation import manifests as _m
    wanted = {}
    for manifest in manifest_list:
        for dep_id in manifest["dependencies"]:
            wanted.setdefault(dep_id, None)
    current = {}
    with session_factory() as db:
        for dep_id in sorted(wanted):
            kind, _, ident = dep_id.partition(":")
            try:
                if kind == "edge":
                    row = db.get(DomainRelationship, ident)
                    current[dep_id] = (_m.canonical_sha256(
                        {"id": row.id, "status": row.status,
                         "evidence_id": row.evidence_id,
                         "evidence_kind": row.evidence_kind,
                         "producer": row.producer}) if row is not None
                        else _m.DELETED)
                elif kind == "inventory":
                    row = db.get(Inventory, ident)
                    current[dep_id] = (_m.canonical_sha256(row.payload)
                                       if row is not None else _m.DELETED)
                elif kind == "contract":
                    row = db.get(RecoveryContract, ident)
                    current[dep_id] = (_m.canonical_sha256(
                        {"body": row.body, "version": row.version})
                        if row is not None else _m.DELETED)
                elif kind == "record":
                    row = (db.get(CollectionRun, ident)
                           or db.get(EvidenceReview, ident))
                    current[dep_id] = (_m.canonical_sha256(
                        {"id": row.id, "status": getattr(row, "status", None)})
                        if row is not None else _m.DELETED)
                elif kind == "scan":
                    row = db.get(SbomScan, ident)
                    current[dep_id] = (_m.canonical_sha256(
                        {"id": row.id, "status": row.status})
                        if row is not None else _m.DELETED)
                elif kind == "finding":
                    row = db.get(VulnerabilityFinding, ident)
                    current[dep_id] = advisory_finding_hash(row) if row else _m.DELETED
                elif kind == "advisory":
                    # ident is the advisory id (manifests.py: the
                    # scheme is advisory:<advisory id>), NOT a row
                    # id -- db.get() by it always misses, so every
                    # advisory dep read DELETED for a live advisory
                    # (the DELETED trap: a passing re-check over
                    # false evidence). Resolve via the manifest
                    # facts, which carry the identity by the P8
                    # convention (the finding dep carries
                    # advisory_id, component, scan_id, release_id).
                    # The row is matched on (scan_id, advisory_id)
                    # when the manifest carries a scan_id, else on
                    # advisory_id alone. Unique-or-None: exactly
                    # one row hashes it; zero rows means the
                    # advisory is gone (DELETED); more than one
                    # means ambiguous (None -- never guess).
                    facts = next((m["dependencies"][dep_id]
                                  for m in manifest_list
                                  if dep_id in m["dependencies"]), None) or {}
                    query = db.query(VulnerabilityFinding).filter_by(
                        advisory_id=ident)
                    if facts.get("scan_id"):
                        query = query.filter_by(scan_id=facts["scan_id"])
                    rows = query.all()
                    if not rows:
                        current[dep_id] = _m.DELETED
                    elif len(rows) != 1:
                        current[dep_id] = None
                    else:
                        current[dep_id] = advisory_finding_hash(rows[0])
                elif kind in {"file", "engine"}:
                    from .requalification_schedule import PROFILE_FILE, profile_manifest

                    if dep_id in {f"file:{PROFILE_FILE}", "engine:refinement_model"}:
                        profile = profile_manifest()
                        current[dep_id] = profile["dependencies"][dep_id]["sha256"]
                    else:
                        current[dep_id] = None
                else:
                    current[dep_id] = None
            except Exception:
                current[dep_id] = None
    return current


def execute_rerun(action, *, inputs):
    """Execute one re-run action. inputs carries what the action
    needs (graph_response + finding_identity for recorrelate;
    snapshot/contract/bounds for reverify_recoverability; scenarios
    + timeout for recrosscheck; certificate/snapshot/contract/
    bounds for replay_certificate). Returns {"verdict": <new
    verdict string>, "output": <JSON record>}. A re-run that
    cannot produce a verdict returns verdict "unknown" -- never a
    partial verdict, never a guess."""
    if action == "recorrelate":
        from .exposure import correlate_exposure
        result = correlate_exposure(inputs["graph_response"])
        identity = inputs["finding_identity"]
        match = [f for f in result["findings"]
                 if (f["vulnerability"]["advisory_id"],
                     f["vulnerability"]["component"]["id"],
                     f["evidence"]["scan_id"],
                     f["evidence"]["release_node_id"]) == identity]
        if not match:
            return {"verdict": "withdrawn",
                    "output": {"findings": result["findings"], "match": None}}
        return {"verdict": "exposed", "output": match[0]}
    if action == "recrosscheck":
        # The crosscheck logic mirrors the qualification validator
        # (validate_recovery_properties.py): explicit + symbolic
        # checks per scenario, matched iff every case matches.
        # inputs["scenarios"] is the loaded model (an iterable of
        # RecoveryScenario); inputs["timeout"] bounds the run.
        from time import monotonic
        from backend.validation.external_recovery_model import (
            build_transition_system)
        from backend.validation.recovery_properties import (
            bounded_failure_check, check_recovery_properties,
            replay_liveness_counterexample)
        started = monotonic()
        deadline = started + float(inputs.get("timeout", 30))
        cases, matched, all_complete = 0, True, True
        for scenario in inputs["scenarios"]:
            model = build_transition_system(scenario)
            explicit = check_recovery_properties(model, deadline=deadline)
            symbolic = bounded_failure_check(model, steps=scenario.deadline,
                                             deadline=deadline)
            complete = (explicit["status"] == "complete"
                        and symbolic["status"] != "unknown")
            if not complete:
                all_complete = False
            else:
                lasso = explicit["inevitable_recovery"]["counterexample"]
                failure = explicit["avoids_failure"]["counterexample"]
                within_bound = (failure is not None
                                and len(failure) - 1 <= scenario.deadline)
                case_matched = (
                    explicit["inevitable_recovery"]["holds"] == scenario.expected
                    and (symbolic["status"] == "counterexample") == within_bound
                    and (lasso is None
                         or replay_liveness_counterexample(model, lasso)))
                matched = matched and case_matched
            cases += 1
        verdict = "matched" if matched and all_complete and cases else "unknown"
        if not matched:
            verdict = "mismatched"
        return {"verdict": verdict,
                "output": {"matched": verdict == "matched", "cases": cases}}
    if action == "replay_certificate":
        from backend.validation.certificates import verify_strategy_certificate
        replay = verify_strategy_certificate(inputs["certificate"],
                                             inputs["snapshot"], inputs["contract"],
                                             inputs.get("bounds") or {})
        if replay["verified"] is True:
            verdict = "certificate_valid"
        elif replay["status"] in {"unknown", "unsupported"}:
            verdict = "unknown"
        else:
            verdict = "certificate_invalid"
        return {"verdict": verdict,
                "output": {"valid": replay["verified"], "status": replay["status"]}}
    if action == "reverify_recoverability":
        from .engine.recoverability import verify_recoverability
        result = verify_recoverability(inputs["snapshot"], inputs["contract"],
                                       inputs.get("bounds"), hard_bound=True)
        return {"verdict": result.get("verdict", "unknown"), "output": result}
    if action == "reassess":
        return {"verdict": "reassessment_queued",
                "output": {"analysis_id": inputs.get("analysis_id")}}
    if action == "next_monitor_run":
        return {"verdict": "stale",
                "output": {"deferred": "next scheduled monitor run"}}
    raise ValueError(f"Unknown re-run action: {action!r}")


def _execute_verification_rerun(action, inputs, *, deadline):
    from time import monotonic

    remaining = deadline - monotonic()
    if remaining <= 0:
        return {"verdict": "unknown", "output": {"reason": "verification deadline"}}
    if action == "recrosscheck":
        inputs = {**inputs, "timeout": remaining}
    if action == "reverify_recoverability":
        inputs = {**inputs, "bounds": {**(inputs.get("bounds") or {}),
                                       "timeout_seconds": remaining}}
    return execute_rerun(action, inputs=inputs)


def fetch_rerun_inputs(session_factory, rerun, manifest, *, now=None):
    """Load the inputs one re-run action needs, from the current
    database rows and the manifest's recorded facts. Returns the
    inputs dict, or None when the inputs are gone (the evidence
    the result depended on no longer exists -- the caller records
    the result withdrawn, it does not guess). Conventions the
    manifest builder must honour: an exposure_finding manifest
    carries the finding identity (advisory_id, component, scan_id,
    release_id) in its finding dep's facts; a recovery_dependency
    / policy_certificate manifest carries its bounds in its facts.
    """
    import time as _time
    from .database import Analysis, Inventory, RecoveryContract
    action = rerun["action"]
    deps = manifest["dependencies"]
    now = now if now is not None else _time.time()

    def _dep(kind):
        for dep_id, facts in deps.items():
            if dep_id.startswith(kind + ":"):
                return dep_id[len(kind) + 1:], facts
        return None, None

    if action == "next_monitor_run":
        return {}
    if action == "reassess":
        return {"analysis_id": manifest["record"]}
    with session_factory() as db:
        if action == "recorrelate":
            inventory_id, _ = _dep("inventory")
            finding_id, facts = _dep("finding")
            if inventory_id is None or finding_id is None or not facts:
                return None
            inventory = db.get(Inventory, inventory_id)
            if inventory is None:
                return None
            from .security_graph import inventory_security_graph
            graph = inventory_security_graph(db, inventory, now=now)
            return {"graph_response": graph,
                    "finding_identity": (facts["advisory_id"], facts["component"],
                                         facts["scan_id"], facts["release_id"])}
        if action == "reverify_recoverability":
            inventory_id, _ = _dep("inventory")
            contract_id, facts = _dep("contract")
            if inventory_id is None or contract_id is None:
                return None
            inventory = db.get(Inventory, inventory_id)
            contract = db.get(RecoveryContract, contract_id)
            if inventory is None or contract is None:
                return None
            return {"snapshot": inventory.payload, "contract": contract.body,
                    "bounds": (facts or {}).get("bounds")}
        if action == "replay_certificate":
            contract_id, facts = _dep("contract")
            inventory_id, _ = _dep("inventory")
            if contract_id is None or inventory_id is None:
                return None
            analysis = db.get(Analysis, manifest["record"])
            inventory = db.get(Inventory, inventory_id)
            contract = db.get(RecoveryContract, contract_id)
            if analysis is None or inventory is None or contract is None:
                return None
            certificate = (analysis.result or {}).get("strategy", {}).get(
                "timed_model", {}).get("strategy_certificate")
            if not isinstance(certificate, dict):
                return None
            return {"certificate": certificate,
                    "snapshot": inventory.payload,
                    "contract": contract.body,
                    "bounds": (facts or {}).get("bounds") or {}}
        if action == "recrosscheck":
            file_id, facts = _dep("file")
            if file_id not in {"external_recovery_model.py", "validation/external_recovery_model.py"}:
                return None
            from backend.validation.external_recovery_model import generated_scenarios

            scenarios = tuple(generated_scenarios())
            return {"scenarios": scenarios,
                    "timeout": (facts or {}).get("timeout", 30)}
    return None


def run_p8_requalification(session_factory, user, params, *, job_id,
                           now=None, day=None, fetch_hashes=None,
                           guard=None, verification_checkpoint=None,
                           rerun_runner=None, job_deadline=None):
    """Execute one p8_requalification job. params (frozen at queue
    time): {"change_set", "manifests", "inputs_sha256", "trigger",
    "force_full", "force_full_reason"}. Returns {"job_message",
    "decision", "rows": [run-row dicts]}. Raises RuntimeError on a
    frozen-input mismatch -- the job fails unknown, it never
    re-reads live inputs to reconstruct the frozen plan. Never
    queues another p8_requalification job (no loop)."""
    import time as _time
    from .database import Analysis as _Analysis
    from .database import P8RequalificationRun as _Run
    from .database import RecoveryContract as _Contract
    from .database import audit as _audit
    from .gaps_notify import notify as _notify
    now = now if now is not None else _time.time()
    day = day or _time.strftime("%Y-%m-%d", _time.gmtime(now))
    change_set = params.get("change_set") or []
    manifest_list = params.get("manifests") or []
    try:
        build_reverse_index(manifest_list)
        if len(change_set) > INDEX_BOUND_DEFAULT:
            raise IndexBoundExceeded("Change set exceeds the requalification bound")
    except IndexBoundExceeded:
        with session_factory() as db:
            if guard:
                guard(db)
            _audit(db, user, "p8.requalification.full_run_required", job_id,
                   {"reason": "requalification_input_bound_exceeded"})
            db.commit()
        raise
    expected = frozen_inputs_sha256(change_set, manifest_list)
    if params.get("inputs_sha256") != expected:
        with session_factory() as db:
            _audit(db, user, "p8.requalification.blocked", job_id,
                   {"reason": "frozen_inputs_changed"})
            db.commit()
        raise RuntimeError(
            "P8 frozen inputs changed after queueing; failing unknown "
            "(never re-reading live inputs to reconstruct the plan)")
    if fetch_hashes is None:
        fetch_hashes = fetch_current_hashes
    current_hashes = fetch_hashes(session_factory, manifest_list)
    plan = requalify(change_set, manifest_list, current_hashes, now=now,
                     force_full=bool(params.get("force_full")),
                     force_full_reason=params.get("force_full_reason"))
    if plan["decision"] == "full_rerun":
        trigger = plan["triggers"][0] if plan["triggers"] else "M5"
        with session_factory() as db:
            if guard:
                guard(db)
            for manifest in manifest_list:
                db.add(_Run(**build_run_row(
                    trigger=trigger, result_id=manifest["record"],
                    result_kind=manifest["record_kind"], state_before="unknown",
                    state_after="stale", re_run_inputs_sha256=expected,
                    re_run_output={"reason": plan["reason"], "full_rerun_required": True},
                    verdict_changed=False, actor=user, job_id=job_id)))
            _audit(db, user, "p8.requalification.full_run_required", job_id,
                   {"decision": "full_rerun", "reason": plan["reason"],
                    "triggers": plan["triggers"]})
            db.commit()
        return {"job_message":
                f"Incremental requalification not attempted: full re-run required ({plan['reason']})",
                "decision": "full_rerun", "rows": []}
    with session_factory() as db:
        if guard:
            guard(db)
        for rerun in plan["reruns"]:
            trigger = rerun["triggers"][0] if rerun["triggers"] else "M3"
            _audit(db, user, "p8.result.stale", job_id,
                   {"result_id": rerun["record"], "triggers": rerun["triggers"]})
        _audit(db, user, "p8.requalification.started", job_id,
               {"triggers": plan["triggers"],
                "affected": plan["affected"],
                "preserved": plan["preserved"]})
        db.commit()
    rows, messages = [], []
    by_record = {m["record"]: m for m in manifest_list}
    for rerun in plan["reruns"]:
        manifest = by_record[rerun["record"]]
        started = _time.time()
        queued_formal_profile = (params.get("scheduled_profile") == rerun["record"]
                                 and rerun["action"] == "recrosscheck")
        profile_changed = queued_formal_profile and any(
            current_hashes.get(dep_id) != facts["sha256"]
            for dep_id, facts in manifest["dependencies"].items()
        )
        capped = job_deadline is not None and _time.monotonic() >= job_deadline
        inputs = None if (capped or profile_changed) else fetch_rerun_inputs(
            session_factory, rerun, manifest, now=now)
        if capped:
            # The whole-job cap tripped: this and every remaining
            # rerun record unknown without fetching inputs or
            # spawning, and the loop continues through its normal
            # recording path for each of them.
            outcome = {"verdict": "unknown",
                       "output": {"reason": "Job time limit; no completed verification"}}
        elif profile_changed:
            outcome = {"verdict": "unknown", "output": {"reason": "queued formal inputs changed"}}
        elif inputs is None:
            # The inputs the re-run needs are gone: the evidence is
            # gone and cannot be re-established -- withdrawn, not
            # guessed at (M9).
            outcome = {"verdict": "withdrawn",
                       "output": {"inputs": "unavailable"}}
        else:
            action = rerun["action"]
            if action in _BOUNDED_RERUN_ACTIONS and rerun_runner is not None:
                outcome = rerun_runner(action, inputs)
            elif action in _BOUNDED_RERUN_ACTIONS:
                from .verification_deadline import VerificationLimit, run_with_deadline

                budget = (inputs.get("timeout", 30) if action == "recrosscheck" else
                          10 if action == "replay_certificate" else
                          (inputs.get("bounds") or {}).get("timeout_seconds", 60))
                try:
                    outcome = run_with_deadline(_execute_verification_rerun, (action, inputs),
                                                timeout_seconds=budget,
                                                checkpoint=verification_checkpoint)
                except VerificationLimit as exc:
                    outcome = {"verdict": "unknown", "output": {"reason": str(exc)}}
            else:
                outcome = execute_rerun(action, inputs=inputs)
            if action == "reassess":
                # The fresh analysis goes through the reassessment
                # path (the reassessment branch queues the analysis
                # job); the p8 job itself never re-queues p8 work.
                from sqlalchemy import func, select
                from .database import Job as _Job2
                from .job_admission import reserve_job_admission
                with session_factory() as db:
                    reserve_job_admission(db)
                    if guard:
                        guard(db)
                    analysis = db.get(_Analysis, rerun["record"])
                    if analysis is not None:
                        contract = db.get(_Contract, analysis.contract_id)
                        active = db.scalar(select(func.count()).select_from(_Job2)
                                           .where(_Job2.status.in_(["queued", "running"])))
                        if active >= 50:
                            raise RuntimeError("Reassessment queue is full")
                        key = f"p8:reassessment:{job_id}:{analysis.id}"
                        existing = db.scalar(select(_Job2.id).where(_Job2.dedupe_key == key,
                            _Job2.status.in_(["queued", "running", "succeeded"])).limit(1))
                        if existing:
                            outcome["output"]["reassessment_job_id"] = existing
                        else:
                            new_job = _Job2(kind="reassessment", dedupe_key=key, params={
                                "analysis_id": analysis.id,
                                "advisory_id": "p8:dependency_drift",
                                "advisory_version": job_id,
                                "contract_id": analysis.contract_id,
                                "contract_version": analysis.contract_version,
                                "snapshot_id": analysis.snapshot_id,
                                "contract": contract.body if contract else None,
                                "bounds": analysis.bounds,
                                "reassessment_of": analysis.id,
                                "trigger_chain": rerun["triggers"]},
                                created_by=user)
                            analysis.summary = {**(analysis.summary or {}),
                                                "reassessment_needed": True}
                            db.add(new_job)
                            db.commit()
                            outcome["output"]["reassessment_job_id"] = new_job.id
        if outcome["verdict"] not in {"stale", "unknown", "reassessment_queued", "withdrawn"}:
            live_hashes = fetch_hashes(session_factory, [manifest])
            if any(not live_hashes.get(dep_id)
                   or live_hashes[dep_id] != current_hashes.get(dep_id)
                   for dep_id in manifest["dependencies"]):
                outcome = {"verdict": "unknown",
                           "output": {"reason": "rerun dependency evidence changed or unreadable"}}
        verdict_changed = outcome["verdict"] != manifest.get("verdict")
        # The re-run's outcome decides the state: withdrawn when the
        # evidence is gone or the verdict is refuted; stale when the
        # re-run defers the verdict (a monitor verdict waits for the
        # monitor's next run -- it is NOT requalified by being
        # deferred); requalified otherwise.
        if outcome["verdict"] in ("withdrawn", "certificate_invalid", "mismatched"):
            state_after = "withdrawn"
        elif outcome["verdict"] in {"stale", "unknown", "reassessment_queued"}:
            state_after = "stale"
        else:
            state_after = "requalified"
        trigger = rerun["triggers"][0] if rerun["triggers"] else "M3"
        # The fresh manifest (§7.1): the dependencies re-hashed from
        # the current inputs as fetched at the start of this run.
        # When a dependency is gone or unreadable there is no fresh
        # manifest to record -- the row says so instead of inventing
        # one.
        fresh_manifest = None
        if all(isinstance(current_hashes.get(dep_id), str)
               and current_hashes[dep_id] not in ("deleted",)
               for dep_id in manifest["dependencies"]):
            fresh_manifest = _manifests.build_manifest(
                rerun["record"], rerun["record_kind"],
                dependencies={dep_id: {**facts,
                                       "sha256": current_hashes[dep_id]}
                              for dep_id, facts in manifest["dependencies"].items()},
                engine_commit=manifest.get("engine_commit"),
                engine_fingerprint=manifest.get("engine_fingerprint"))
        row = build_run_row(
            trigger=trigger, result_id=rerun["record"],
            result_kind=rerun["record_kind"], state_before="stale",
            state_after=state_after,
            re_run_inputs_sha256=params.get("inputs_sha256", ""),
            re_run_output={"verdict": outcome["verdict"],
                           "triggers": rerun["triggers"],
                           "action": rerun["action"],
                           "manifest": fresh_manifest,
                           "output": outcome["output"]},
            verdict_changed=verdict_changed, actor=user, job_id=job_id,
            duration_ms=(_time.time() - started) * 1000)
        with session_factory() as db:
            if guard:
                guard(db)
            db.add(_Run(**row))
            _audit(db, user,
                   f"p8.result.{state_after}", job_id,
                   {"result_id": rerun["record"],
                    "verdict_changed": verdict_changed})
            note = notification_for(result_id=rerun["record"],
                                    state_before="stale",
                                    state_after=state_after,
                                    verdict_changed=verdict_changed, day=day)
            if note is not None:
                _notify(db, kind=note["kind"], title=note["title"],
                        body=f"Requalification of {rerun['record']} changed its verdict.",
                        link="#/exposure", record_id=note["record_id"],
                        dedupe_key=note["dedupe_key"], user_id=user)
            db.commit()
        rows.append(row)
        messages.append(f"{rerun['record']}: {state_after}")
    qualified = sum(row["state_after"] == "requalified" for row in rows)
    with session_factory() as db:
        if guard:
            guard(db)
        _audit(db, user, "p8.requalification.completed", job_id,
               {"decision": "incremental", "triggers": plan["triggers"],
                "checked": len(rows), "requalified": qualified})
        db.commit()
    return {"job_message": (
                f"Checked {len(rows)} result(s), {qualified} requalified: " + "; ".join(messages)
                if messages else "No results required requalification"),
            "decision": "incremental", "rows": rows}
