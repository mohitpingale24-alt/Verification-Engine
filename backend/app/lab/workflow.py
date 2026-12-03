"""Bounded, cancellable integrated workflow over the owned runtime adapter.

The workflow knows only the shared interface contract (see interface.py):
the adapter's discovery, the finite local model, the canonical stage list
and the scenario table. It never branches on which adapter is running.
Adding a workload means implementing the RuntimeAdapter protocol and
registering it in adapter.py.

For every mapped operation the evidence records the predicted state, the
observed state, the prerequisites, the actual result and whether the two
agree. A critical discrepancy stops the run: nothing further is executed
and the run is recorded as blocked or failed, never as verified.
"""
from datetime import datetime, timezone
from time import monotonic

from ..engine.local_recovery import assess_local_recovery, compare_prediction
from .adapter import adapter_class, make_adapter
from .interface import ACTIONS, EVENTS, POLICY, SCENARIOS


class _CriticalDiscrepancy(Exception):
    """A modeled validity bit diverged from observation; stop the run."""


class _StopRun(Exception):
    """An expected early stop (blocked, unsupported); outcome already set."""


def _validity(observation):
    """(workload_valid, backup_valid) from an observation, or None when the
    observation is incomplete."""
    try:
        return [observation["workload"]["passed"], observation["backup"]["passed"]]
    except (KeyError, TypeError):
        return None


def _independent_archive_validation(adapter_instance, point_id, selected):
    """Re-validate a selected archive point independently of the
    software-selection observation that chose it: re-open the archive
    file directly (a second read, separate code path), re-check its
    integrity and compatibility against the release pins, and confirm
    the pair's own authority and mandatory-policy requirements are all
    'verified'. Every check must pass; any failure is fail-closed.
    Returns {check_name: bool, ...} plus the freshly read evidence."""
    import json
    import sqlite3
    from contextlib import closing
    from pathlib import Path

    checks = {"archive_available": False, "archive_integrity": False,
              "compatibility": False, "recovery_authority": False,
              "security_policies": False}
    evidence = {}
    requirements = (selected or {}).get("requirements") or {}
    points = dict(getattr(adapter_instance, "recovery_points", {}) or {})
    entry = points.get(point_id)
    if entry is None:
        return {**checks, "evidence": evidence,
                "reason": "archive point is not offered by the adapter"}
    path = entry[0]
    checks["archive_available"] = True
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            intact = db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            columns = {row[1] for row in db.execute("PRAGMA table_info(payments)")}
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('orders','payments')")}
            revision = db.execute("PRAGMA user_version").fetchone()[0]
    except sqlite3.DatabaseError as exc:
        return {**checks, "evidence": {"error": type(exc).__name__},
                "reason": "archive file cannot be read as a database"}
    evidence = {"integrity_check": intact,
                "tables_present": tables == {"orders", "payments"},
                "schema_columns": sorted(columns),
                "migration": ("payments-%s" % revision) if revision else None}
    checks["archive_integrity"] = bool(
        intact and tables == {"orders", "payments"})
    release = (selected or {}).get("release")
    try:
        pins = json.loads((Path(__file__).parent / "trust" / "payments-v1.json"
                           ).read_text())
    except (OSError, ValueError):
        pins = {}
    pin = pins.get(release) or {}
    checks["compatibility"] = bool(
        columns == {"order_id", "amount_cents"}
        and evidence["migration"] in (pin.get("migrations") or []))
    checks["recovery_authority"] = bool(
        requirements.get("restore_authority") == "verified"
        and requirements.get("manifest_approval") == "verified")
    checks["security_policies"] = bool(
        requirements.get("artifact") == "verified"
        and requirements.get("vulnerability_policy") == "verified"
        and requirements.get("infrastructure") == "verified"
        and requirements.get("deadline_estimate") == "verified")
    failed = [name for name, passed in checks.items() if not passed]
    return {**checks, "evidence": evidence,
            "reason": ("all independent checks passed" if not failed
                       else "independent validation failed: " + ", ".join(failed))}


def _select_archive_fallback(adapter, adapter_instance):
    """Evaluate alternative recovery points after the primary backup
    fails integrity. Returns a decision record, never just a point:

    - ``decision``: "selected" (an archive was proven eligible and
      independently re-validated) or "blocked" (no eligible archive).
    - ``point`` / ``selection``: the chosen archive and the full
      software-selection result, on success; None on block.
    - ``evaluated``: every non-primary (release, point) pair with its
      decision and per-requirement outcome, so a block names exactly
      which requirement rejected each alternative.
    - ``independent_validation``: the second, direct re-check of the
      selected archive (integrity, compatibility, authority, mandatory
      policies), or None when nothing was selected to re-check.

    Eligibility is the full mandatory-requirements decision from
    lab/software.py (security, compatibility, integrity, recovery):
    a point is used only when at least one release pairs with it as
    'eligible' — a failed or unknown requirement rejects the point.
    The integrity gate itself is never weakened: the primary's failure
    is still recorded in scenario_evidence by the caller, and the
    restore proceeds only from the selected eligible archive.
    """
    if adapter != "sqlite":
        return {"decision": "blocked", "point": None, "selection": None,
                "evaluated": [], "independent_validation": None,
                "reason": "this adapter offers no archive recovery points"}
    from .software import assess_payments_backups
    selection = assess_payments_backups(adapter_instance, 0.0)
    evaluated = [{"release": row["release"], "point": row["point"],
                  "decision": row["decision"],
                  "requirements": row["requirements"]}
                 for row in selection.get("pairs") or []
                 if row.get("point") != "backup"]
    selected = selection.get("selected") or {}
    if not (selected.get("point") and selected["point"] != "backup"):
        rejected = [item for item in evaluated if item["decision"] != "eligible"]
        return {"decision": "blocked", "point": None, "selection": selection,
                "evaluated": evaluated, "independent_validation": None,
                "reason": ("no eligible archive: every alternative pair was "
                           + ("rejected or inconclusive (%d evaluated)"
                              % len(rejected)) if rejected else
                           "no alternative recovery point was offered")}
    validation = _independent_archive_validation(
        adapter_instance, selected["point"], selected)
    if not all(validation[name] for name in (
            "archive_available", "archive_integrity", "compatibility",
            "recovery_authority", "security_policies")):
        return {"decision": "blocked", "point": None, "selection": selection,
                "evaluated": evaluated, "independent_validation": validation,
                "reason": ("archive '%s' was selected by software selection "
                           "but failed independent validation: %s"
                           % (selected["point"], validation["reason"]))}
    return {"decision": "selected", "point": selected["point"],
            "selection": selection, "evaluated": evaluated,
            "independent_validation": validation,
            "reason": "archive '%s' passed every mandatory requirement and "
                      "independent validation" % selected["point"]}


def _bound_pair_key(release, point):
    return "%s@%s" % (release, point)


def _drop_service_validation_scratch(adapter_instance):
    """Remove the scratch copy a decision assessment's service validation
    leaves behind (``selected-release.db`` under the adapter root).

    The assessment validates the selected release against a copy of its
    point, created with exclusive creation. The decision only needs the
    selected pair, but leaving the copy would make the recorded
    post-restore assessment's service validation fail with
    FileExistsError instead of re-validating the selected release.
    Best effort: a missing file is fine."""
    try:
        (adapter_instance.root / "selected-release.db").unlink(missing_ok=True)
    except OSError:
        pass


def _decide_bound_point(binding, adapter, adapter_instance, integrity):
    """Task A2B: decide the restore point under an approved-selection
    binding. Returns {"effective_point": str|None, "record": {...},
    "blocked_reason": str|None, "archive_fallback": dict|None,
    "fallback_selection": dict|None}.

    - ``required_pair`` (lab selections): the exact (release, point)
      the approval names. It must be eligible in the live assessment;
      an archive requirement is additionally re-validated
      independently. If it is not eligible, only an authorized
      fallback may substitute for it.
    - No required pair (analysis selections): the primary backup is
      used when it is the assessment's selection; otherwise the
      archive fallback applies, authorized only.
    - A fallback is used only when its (release, point) is in the
      binding's ``authorized_fallback_pairs``; anything else blocks.
      A missing primary backup never falls back (the final-gaps
      design decision §4b), even when a fallback is authorized.

    The recorded software_selection is NOT changed by this: it stays
    the unconstrained freshest-eligible assessment, so the independent
    checker still recomputes the same winner (checker.py
    _verify_software). The executed point is recorded in the returned
    record, which the caller stores in scenario_evidence["binding"].
    """
    from .software import assess_payments_backups
    required = binding.get("required_pair")
    authorized = binding.get("authorized_fallback_pairs") or []
    authorized_by = binding.get("authorized_by") or {}

    def is_authorized(release, point):
        return any(p.get("release") == release and p.get("point") == point
                   for p in authorized)

    assessment = assess_payments_backups(adapter_instance, 0.0)
    pairs = assessment.get("pairs") or []
    record = {"approved_alternative_id": binding.get("approved_alternative_id"),
              "source": binding.get("source"),
              "required_pair": required,
              "authorized_fallback_pairs": authorized,
              "executed_pair": None, "executed_point": None,
              "fallback_used": False, "fallback_reason": None,
              "fallback_authorized_by": None}
    if required is not None:
        row = next((r for r in pairs
                    if r.get("release") == required.get("release")
                    and r.get("point") == required.get("point")), None)
        if row is not None and row.get("decision") == "eligible":
            if required.get("point") == "archive":
                validation = _independent_archive_validation(
                    adapter_instance, "archive", row)
                if not all(validation[name] for name in (
                        "archive_available", "archive_integrity", "compatibility",
                        "recovery_authority", "security_policies")):
                    reason = ("approved alternative %s passed the eligibility "
                              "assessment but failed independent archive "
                              "validation: %s"
                              % (_bound_pair_key(required["release"], "archive"),
                                 validation["reason"]))
                    record["fallback_reason"] = reason
                    return {"effective_point": None, "record": record,
                            "blocked_reason": reason,
                            "archive_fallback": None, "fallback_selection": None}
            record["executed_pair"] = {"release": required["release"],
                                       "point": required["point"]}
            record["executed_point"] = required["point"]
            return {"effective_point": required["point"], "record": record,
                    "blocked_reason": None, "archive_fallback": None,
                    "fallback_selection": None}
        # Required pair not eligible: only an authorized fallback may
        # substitute for it — fall through to the fallback attempt.
        record["fallback_reason"] = (
            "approved alternative %s is not eligible in the live assessment"
            % _bound_pair_key(required["release"], required["point"])
            + ("" if row is None else " (decision: %s)" % row.get("decision")))
    if integrity.get("passed") and required is None:
        # Healthy primary, no required pair: the primary is the
        # execution when the assessment selects it.
        selected = assessment.get("selected") or {}
        if selected.get("point") == "backup":
            record["executed_pair"] = {"release": selected.get("release"),
                                       "point": "backup"}
            record["executed_point"] = "backup"
            return {"effective_point": "backup", "record": record,
                    "blocked_reason": None, "archive_fallback": None,
                    "fallback_selection": None}
    if integrity.get("error") == "backup_missing":
        reason = ("approved alternative is unavailable: the primary backup "
                  "is missing; a missing backup never falls back to an "
                  "archive")
        record["fallback_reason"] = reason
        return {"effective_point": None, "record": record,
                "blocked_reason": reason,
                "archive_fallback": None, "fallback_selection": None}
    fallback_decision = _select_archive_fallback(adapter, adapter_instance)
    fallback_record = {"decision": fallback_decision["decision"],
                       "point": fallback_decision["point"],
                       "primary_error": integrity.get("error"),
                       "independent_validation": fallback_decision["independent_validation"],
                       "evaluated": fallback_decision["evaluated"],
                       "reason": fallback_decision["reason"]}
    if fallback_decision["decision"] != "selected":
        reason = (record.get("fallback_reason") or "") + (
            " no authorized fallback qualifies: " if record.get("fallback_reason")
            else "no eligible archive fallback: ") + fallback_decision["reason"]
        record["fallback_reason"] = reason
        return {"effective_point": None, "record": record,
                "blocked_reason": reason,
                "archive_fallback": fallback_record, "fallback_selection": None}
    selected = fallback_decision["selection"].get("selected") or {}
    f_release, f_point = selected.get("release"), fallback_decision["point"]
    if not is_authorized(f_release, f_point):
        reason = ("archive fallback %s is eligible but is not authorized "
                  "by the approval (no approved fallback covers it and no "
                  "separate approved selection names it)"
                  % _bound_pair_key(f_release, f_point))
        record["fallback_reason"] = reason
        return {"effective_point": None, "record": record,
                "blocked_reason": reason,
                "archive_fallback": fallback_record, "fallback_selection": None}
    record["executed_pair"] = {"release": f_release, "point": f_point}
    record["executed_point"] = f_point
    record["fallback_used"] = True
    record["fallback_authorized_by"] = authorized_by.get(
        _bound_pair_key(f_release, f_point))
    record["fallback_reason"] = fallback_decision["reason"]
    return {"effective_point": f_point, "record": record,
            "blocked_reason": None, "archive_fallback": fallback_record,
            "fallback_selection": fallback_decision["selection"]}


def run_exercise(protect_backup, progress=None, adapter="sqlite", backend=None,
                 scenario="data_deletion", deadline_seconds=None, journal=None,
                 binding=None):
    if scenario not in SCENARIOS:
        raise ValueError("Unknown lab scenario")
    if progress is None:
        progress = lambda percent, message: None
    started = monotonic()
    deadline = deadline_seconds if deadline_seconds is not None else adapter_class(adapter).DEFAULT_DEADLINE_SECONDS
    events = []
    scenario_events = []
    correspondence = []
    scenario_evidence = {"scenario": scenario}
    outcome = None
    critical_discrepancy = False
    blocked_reason = None
    restore_error = None
    validation = None
    containment = None
    prediction = None
    discovery = None
    predicted_state = [True, True]
    incident = None
    ended = None
    software_selection = None
    collected_evidence = {}
    adapter_instance = None

    def checkpoint(percent, operation, **evidence):
        if monotonic() - started > deadline:
            raise TimeoutError("Local exercise deadline exceeded")
        events.append({"operation": operation,
                       "elapsed_seconds": monotonic() - started, **evidence})
        if journal:
            journal({"configuration": {"protect_backup": protect_backup}, "events": events,
                     "prediction": prediction, "discovery": discovery, "containment": containment,
                     "validation": validation, "outcome": "incomplete", "comparison": "inconclusive"})
        progress(percent, operation)

    def record_correspondence(operation, predicted, observed, prerequisites,
                              result, evidence_ref):
        nonlocal critical_discrepancy
        if predicted is None or observed is None:
            kind = "inconclusive"
        elif predicted == observed:
            kind = "agree"
        else:
            kind = "discrepancy"
        correspondence.append({"operation": operation, "predicted": predicted,
                               "observed": observed,
                               "prerequisites": list(prerequisites),
                               "result": result, "correspondence": kind,
                               "evidence_ref": evidence_ref})
        if kind == "discrepancy" and operation in (
                "delete_workload", "delete_backup", "pre_restore_observation",
                "restore_backup", "validate_business"):
            critical_discrepancy = True
        return kind

    def collect():
        nonlocal collected_evidence
        try:
            collected_evidence = adapter_instance.collect_evidence()
        except Exception:
            collected_evidence = {}

    def finish():
        nonlocal ended
        if ended is None:
            ended = monotonic()
        base = incident if incident is not None else started
        measured = ended - base
        degraded = (len(events) > 4 and isinstance(events[4].get("observation"), dict)
                    and events[4]["observation"]["workload"].get("passed") is False)
        observations = []
        if validation is not None:
            observations.append(validation)
        for index, key in ((1, "workload"), (1, "backup"), (4, "workload"), (6, "backup")):
            if index < len(events) and isinstance(events[index].get("observation"), dict):
                observations.append(events[index]["observation"][key])
        complete_observations = (len(observations) == 5
                                 and all("records" in o for o in observations))
        valid = bool(degraded and containment is not None and containment.get("passed")
                     and complete_observations)
        recovered = validation["passed"] if validation is not None else False
        comparison = compare_prediction(
            prediction["verdict"] if prediction else "unknown", recovered, valid=valid)
        return {"schema_version": "local-exercise-v1",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "configuration": {"protect_backup": protect_backup,
                                  "adapter": adapter, "scenario": scenario},
                "discovery": discovery, "prediction": prediction,
                "software_selection": software_selection,
                "events": events, "scenario_events": scenario_events,
                "correspondence": correspondence,
                "scenario_evidence": scenario_evidence,
                "containment": containment, "validation": validation,
                "comparison": comparison, "outcome": outcome,
                "critical_discrepancy": critical_discrepancy,
                "blocked_reason": blocked_reason,
                "restore_error": restore_error,
                "measured_recovery_seconds": measured if validation is not None and validation["passed"] else None,
                # A deadline run's attempt time is measured from launch: the
                # incident-relative clock can be shorter than the deadline
                # when the deadline trips after the incident was recorded.
                "measured_attempt_seconds": (ended - started) if outcome == "deadline_exceeded" else measured,
                "deadline_seconds": deadline,
                "lost_order_ids": sorted({1, 2} - {r[0] for r in validation.get("records", {}).get("orders", [])}) if validation is not None else [],
                "rpo_scope": "Fixed quiescent two-order workload; no post-backup writes",
                "live_cloud_verified": False,
                "scope": discovery["scope"] if discovery else
                         "Owned disposable lab resources; local model, not AWS verification",
                "evidence": collected_evidence,
                "disposable_resources_removed": False}

    try:
        with make_adapter(adapter, protect_backup, backend) as adapter_instance:
            checkpoint(10, "launch", validation=adapter_instance.observe()["workload"])
            adapter_instance.backup()
            discovery = adapter_instance.discover()
            integrity = adapter_instance.verify_backup_integrity()
            checkpoint(25, "discover_and_backup",
                       observation=adapter_instance.observe(), integrity=integrity)
            record_correspondence("backup", True, integrity["passed"], [],
                                  "verified" if integrity["passed"] else "failed",
                                  "events[1]")
            prediction = assess_local_recovery(discovery)
            checkpoint(35, "predict", verdict=prediction["verdict"])

            # Scenario setup before the failure injection.
            if scenario == "app_unavailable":
                hook = adapter_instance.stop_app()
                scenario_evidence.update(hook)
                scenario_events.append({"operation": "stop_app", **hook})
                if not hook.get("supported"):
                    outcome = "unsupported"
                    ended = monotonic()
                    collect()
                    raise _StopRun
                observed_app = adapter_instance.observe()["app_service"]
                scenario_evidence["app_outage_detected"] = not observed_app.get("healthy", True)
                record_correspondence("stop_app", "unhealthy",
                                      "unhealthy" if not observed_app.get("healthy", True) else "healthy",
                                      [], "stopped", "events[2]")
            elif scenario == "compromised_app_identity":
                hook = adapter_instance.probe_app_privilege()
                scenario_evidence.update(hook)
                scenario_events.append({"operation": "probe_app_privilege", **hook})
                if not hook.get("supported"):
                    outcome = "unsupported"
                    ended = monotonic()
                    collect()
                    raise _StopRun
                if hook.get("app_delete_probe") != "denied":
                    raise RuntimeError("App role can delete: least-privilege misconfiguration")

            incident = monotonic()
            for index, action in enumerate(ACTIONS):
                checkpoint(40 + index * 10, "authorize_" + action)
                result = adapter_instance.inject(action)
                observation = adapter_instance.observe()
                predicted_after = None
                for transition in prediction["transitions"]:
                    if transition["before"] == predicted_state and transition["action"] == action:
                        predicted_after = transition["after"]
                        break
                ref = "events[%d]" % len(events)
                kind = record_correspondence(action, predicted_after, _validity(observation),
                                             [], result, ref)
                predicted_state = predicted_after if predicted_after is not None else predicted_state
                checkpoint(45 + index * 10, action, outcome=result, observation=observation)
                if kind == "discrepancy":
                    ended = monotonic()
                    collect()
                    raise _CriticalDiscrepancy("Model state diverged for " + action)
            checkpoint(65, "authorize_containment")
            containment = adapter_instance.contain()
            checkpoint(70, "revoke_exercise_writers", evidence=containment)
            if prediction.get("policy") != list(POLICY) or not containment["passed"]:
                raise ValueError("Unsupported policy or containment failed")

            # Scenario setup before the restore attempt.
            hook = None
            if scenario == "backup_unavailable":
                hook = adapter_instance.remove_backup()
            elif scenario == "backup_integrity_failure":
                hook = adapter_instance.corrupt_backup()
            elif scenario == "wrong_business_data":
                hook = adapter_instance.tamper_backup_data()
            elif scenario == "recovery_identity_unavailable":
                hook = adapter_instance.revoke_recovery()
            elif scenario == "shared_dependency_failure":
                hook = adapter_instance.kill_shared_dependency()
            if hook is not None:
                scenario_evidence.update(hook)
                scenario_events.append({"operation": scenario, **hook})
                if not hook.get("supported"):
                    outcome = "unsupported"
                    ended = monotonic()
                    collect()
                    raise _StopRun

            integrity = adapter_instance.verify_backup_integrity()
            observation = adapter_instance.observe()
            ref = "events[%d]" % len(events)
            record_correspondence("pre_restore_observation", predicted_state,
                                  _validity(observation),
                                  ["backup_integrity"], "observed", ref)
            # Archive fallback (final-gaps, design decision §4b): a corrupt
            # primary backup no longer ends the run unconditionally. When
            # the primary is present but fails integrity, alternative
            # recovery points are evaluated against every mandatory
            # requirement and the restore proceeds ONLY from an eligible
            # archive. A missing backup (backup_unavailable) never falls
            # back — its outcome stays blocked.
            #
            # Task A2B: when a binding is supplied, the restore point is
            # decided by the binding instead (see _decide_bound_point):
            # the approved pair is executed exactly, and an archive
            # fallback is used only when the approval authorizes it.
            # Direct lab callers pass no binding and keep the legacy
            # behaviour below.
            fallback_selection = None
            effective_integrity = integrity
            binding_record = None
            if binding is not None and adapter == "sqlite":
                if protect_backup:
                    decision = _decide_bound_point(binding, adapter, adapter_instance,
                                                   integrity)
                    # The decision assessment leaves a service-validation
                    # scratch copy behind; drop it so the recorded
                    # post-restore assessment re-validates cleanly.
                    _drop_service_validation_scratch(adapter_instance)
                    binding_record = decision["record"]
                    # Record the binding even when the run blocks below: the
                    # decision (and its reason) is evidence, and the route
                    # reads the protected run's binding record for the
                    # execution detail either way.
                    scenario_evidence["binding"] = binding_record
                    if decision.get("archive_fallback") is not None:
                        scenario_evidence["archive_fallback"] = decision["archive_fallback"]
                    if decision["effective_point"] is None:
                        blocked_reason = decision["blocked_reason"]
                        outcome = "blocked"
                        ended = monotonic()
                        collect()
                        raise _StopRun
                    if binding_record["fallback_used"]:
                        fallback_selection = decision["fallback_selection"]
                        scenario_evidence["blocked_reason"] = "backup_integrity_failed"
                    if binding_record["executed_point"] == "archive":
                        effective_integrity = {"passed": True, "point": "archive",
                                               "fallback": binding_record["fallback_used"],
                                               "checks": {"archive_integrity": True}}
                    elif not integrity["passed"]:
                        scenario_evidence["blocked_reason"] = "backup_integrity_failed"
                    adapter_instance.restore_from_point(decision["effective_point"])
                else:
                    # Baseline control: the unprotected run shows what the
                    # legacy recovery does without the binding, so the
                    # control stays meaningful and the independent
                    # checker's expected outcomes hold. The binding
                    # constrains the protected execution only; the control
                    # is labelled as such here, never silently substituted.
                    scenario_evidence["binding"] = {
                        "approved_alternative_id": binding["approved_alternative_id"],
                        "source": binding.get("source"),
                        "required_pair": binding.get("required_pair"),
                        "executed_pair": None, "executed_point": None,
                        "fallback_used": None, "fallback_reason": None,
                        "fallback_authorized_by": None, "control": True}
            elif not integrity["passed"] and integrity.get("error") != "backup_missing":
                fallback_decision = _select_archive_fallback(adapter, adapter_instance)
                if fallback_decision["decision"] == "selected":
                    fallback_selection = fallback_decision["selection"]
                    point = fallback_decision["point"]
                    adapter_instance.restore_from_point(point)
                    scenario_evidence["blocked_reason"] = "backup_integrity_failed"
                    scenario_evidence["archive_fallback"] = {
                        "decision": "selected",
                        "point": point,
                        "primary_error": integrity.get("error"),
                        "requirements": fallback_selection["selected"]["requirements"],
                        "independent_validation": fallback_decision["independent_validation"],
                        "evaluated": fallback_decision["evaluated"],
                        "reason": fallback_decision["reason"],
                    }
                    effective_integrity = {"passed": True, "point": point,
                                           "fallback": True,
                                           "checks": {"archive_integrity": True}}
                else:
                    # No eligible archive: record the decision and the
                    # evidence for it (which alternatives were evaluated
                    # and why each was rejected) instead of leaving the
                    # run with only a bare blocked reason.
                    scenario_evidence["archive_fallback"] = {
                        "decision": "blocked",
                        "point": None,
                        "primary_error": integrity.get("error"),
                        "independent_validation": fallback_decision["independent_validation"],
                        "evaluated": fallback_decision["evaluated"],
                        "reason": fallback_decision["reason"],
                    }
            checkpoint(75, "authorize_restore", observation=observation,
                       integrity=effective_integrity, primary_integrity=integrity)
            if binding_record is None and not integrity["passed"] and fallback_selection is None:
                blocked_reason = {"backup_unavailable": "backup_unavailable",
                                  "backup_integrity_failure": "backup_integrity_failed"}.get(scenario)
                if blocked_reason is not None:
                    scenario_evidence["blocked_reason"] = blocked_reason
                outcome = "blocked"
                ended = monotonic()
                collect()
                raise _StopRun
            try:
                restore_started = monotonic()
                adapter_instance.restore()
            except Exception as exc:
                restore_error = "%s: %s" % (type(exc).__name__, exc)
                if scenario == "recovery_identity_unavailable":
                    scenario_evidence["restore_error_kind"] = "recovery_role_unavailable"
                ref = "events[%d]" % len(events)
                record_correspondence("restore_backup", "succeeds", "fails",
                                      ["containment", "backup_integrity"], "failed", ref)
                checkpoint(85, "restore_backup", outcome="failed", error=type(exc).__name__)
                outcome = "recovery_failed"
                ended = monotonic()
                collect()
                raise _StopRun
            record_correspondence("restore_backup", "succeeds", "succeeds",
                                  ["containment", "backup_integrity"], "restored",
                                  "events[%d]" % len(events))
            if adapter == "sqlite":
                if fallback_selection is not None:
                    # Evaluated before the restore to choose the archive
                    # point; the points are unchanged by the restore, so
                    # the same selection is the run's recorded decision.
                    software_selection = fallback_selection
                else:
                    from .software import assess_payments_backups
                    software_selection = assess_payments_backups(adapter_instance, monotonic() - restore_started)
            checkpoint(85, "restore_backup")
            validation = adapter_instance.validate()
            record_correspondence("validate_business",
                                  "passes" if prediction["verdict"] == "recoverable" else "fails",
                                  "passes" if validation["passed"] else "fails",
                                  ["restore_backup"], "validated", "events[%d]" % len(events))
            checkpoint(95, "validate_business", validation=validation)
            outcome = "recovered" if validation["passed"] else "recovery_failed"
            ended = monotonic()
            collect()
    except TimeoutError:
        outcome = "deadline_exceeded"
        if ended is None:
            ended = monotonic()
        # A stage whose event was never recorded is not part of the evidence.
        if not events or events[-1]["operation"] != "validate_business":
            validation = None
            correspondence[:] = [entry for entry in correspondence
                                 if int(entry["evidence_ref"][7:-1]) < len(events)]
    except _CriticalDiscrepancy:
        outcome = "blocked"
        blocked_reason = "model_discrepancy"
        if ended is None:
            ended = monotonic()
    except _StopRun:
        if ended is None:
            ended = monotonic()
    report = finish()
    if adapter_instance is not None and adapter_instance.cleanup_record is not None:
        report["disposable_resources_removed"] = adapter_instance.cleanup_record["removed"]
    return report


def run_lab(harden=False, progress=None, adapter="sqlite", backend=None,
            scenario="data_deletion", deadline_seconds=None, journal=None,
            binding=None):
    from .checker import digest, verify_bundle
    configurations = [False, True] if harden else [False]
    runs = []
    for index, protected in enumerate(configurations):
        runs.append(run_exercise(protected,
                                 lambda p, m: (progress or (lambda a, b: None))(
                                     int((index * 100 + p) / len(configurations)),
                                     ("Protected: " if protected else "Baseline: ") + m),
                                 adapter=adapter, backend=backend, scenario=scenario,
                                 deadline_seconds=deadline_seconds, journal=(lambda current: journal(runs + [current])) if journal else None,
                                 binding=binding))
    report = {"schema_version": "local-lab-bundle-v1", "harden": harden,
              "adapter": adapter, "scenario": scenario, "runs": runs,
              "hardening": "Read-only exercise backup connection; fresh workload per configuration" if harden else "not_requested"}
    bundle = {"report": report, "sha256": digest(report)}
    bundle["independent_check"] = verify_bundle(bundle)
    return bundle
