"""Durable database job claims, leases, cancellation, and evidence persistence."""
from __future__ import annotations

import importlib
import logging
import multiprocessing
import secrets
import threading
import time
from datetime import datetime, timezone

from sqlalchemy import select, update

from .config import Settings
from .database import (LabRun, Analysis, Inventory, Job, Proposal, RecoveryContract, SbomScan, audit,
                       make_database, migrate_database)
from .gaps_notify import notify, notify_lab_outcome
from .schemas import InventoryPayload
from .secrets import unseal

logger = logging.getLogger("cloudsentinel.worker")

# O4 — orphan-scan grace period (seconds). A scan row is committed
# before its job is created (POST /api/sbom-scans: scan commit, then
# save_job in a second session), so a scan is briefly jobless by
# construction. One lease length (60s) is far beyond that sub-second
# window and matches the job-lease horizon the expired sweep above
# already uses.
ORPHAN_SCAN_GRACE_SECONDS = 60


def evidence_monitor_time():
    """Execution time is independent of the earlier scheduling reservation."""
    return datetime.now(timezone.utc)


class Cancelled(Exception):
    pass


class CloudAccessDisabled(Exception):
    pass


class CloudCostPolicyChanged(Exception):
    pass


def _analysis_compute(kind, snapshot, params, *, deadline):
    """Run each solver job with its own process and Z3 context."""
    from .engine import analyze_inventory, synthesize_hardening

    bounds = params["bounds"]
    if kind == "recoverability":
        from .engine.recoverability import verify_recoverability
        return verify_recoverability(snapshot, params["contract"], bounds,
                                     harden=bool(params.get("harden")))
    if kind == "analysis":
        result = analyze_inventory(snapshot, params["contract"], bounds)
        envelope = result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
        if envelope.get("status") == "available":
            from backend.validation.certificates import verify_strategy_certificate
            envelope["verification"] = verify_strategy_certificate(
                envelope["certificate"], snapshot, params["contract"], bounds,
                timeout_seconds=min(2.0, max(0.001, deadline - time.monotonic())), max_states=20000)
        return result
    return synthesize_hardening(snapshot, params["contract"], bounds,
                                controls=params.get("controls"), weights=params.get("weights"))


def _resolve_dotted(dotted):
    """Import "module.attr" and return the callable, or None. TEST-ONLY
    seam: production call sites never set a dotted compute/runner;
    the value is a Python argument, never read from job params."""
    if not dotted:
        return None
    module_name, _, attr = dotted.rpartition(".")
    module = importlib.import_module(module_name)
    return getattr(module, attr)


def _policy_synthesis_entry(connection, payload):
    """Child target for a bounded policy-synthesis run: pure computation
    only. Receives only picklable plain data (snapshot, contract
    {id, body} rows, graph, findings_output, bounds, plus the
    parent-phase fingerprints / upgrades / upgrade exclusions);
    returns the synthesis result dict. No DB access here -- the parent
    loads every input and persists the result. A dotted compute (the
    test-only seam) takes exactly the five plan args; the default
    compute also takes the parent-phase extras as keywords."""
    try:
        from types import SimpleNamespace
        contracts = [SimpleNamespace(id=c["id"], body=c.get("body") or {})
                     for c in payload["contracts"]]
        dotted = payload.get("compute")
        compute = _resolve_dotted(dotted) or _policy_synthesis_compute
        args = (payload["snapshot"], contracts, payload["graph"],
                payload["findings_output"], payload["bounds"])
        if dotted:
            result = compute(*args)
        else:
            result = compute(*args,
                             fingerprints=payload.get("fingerprints"),
                             upgrades=payload.get("upgrades") or [],
                             upgrade_exclusions=payload.get("upgrade_exclusions") or [])
        connection.send((True, result))
    except Exception:  # noqa: BLE001 - returned, asserted by the parent
        try:
            connection.send((False, "worker_failed"))
        except Exception:
            pass
    finally:
        connection.close()


def _p8_rerun_entry(connection, payload):
    """Child target for one bounded P8 re-run action. Pure computation
    only: receives (action, inputs); returns the outcome dict. No DB
    access here -- the parent fetches inputs and records the outcome."""
    try:
        from .requalification import execute_rerun
        run = _resolve_dotted(payload.get("runner")) or execute_rerun
        outcome = run(payload["action"], inputs=payload["inputs"])
        connection.send((True, outcome))
    except Exception:  # noqa: BLE001 - returned, asserted by the parent
        try:
            connection.send((False, "worker_failed"))
        except Exception:
            pass
    finally:
        connection.close()


def _policy_synthesis_unknown(reason: str, stage: str) -> dict:
    """The synthesis result shape for a job that could not run the
    solver: unknown with its reason and stage, never a ranked
    proposal, never a fabricated core."""
    from .policy_synthesis import MODELED_STATEMENT
    return {
        "status": "unknown", "reason": reason, "stage": stage,
        "method": "fallback_estimate", "fallback": None,
        "alternatives": [], "conflict": None, "closest": None,
        "available_controls": [], "excluded_controls": [],
        "graph_fingerprint": None, "statement": MODELED_STATEMENT,
        "coverage": {}, "workspace": None,
    }


def _rejected_by_required_operations(result: dict) -> bool:
    """True when every Stage-2 rejection in this result is a
    required-operations rejection: each rejected entry's contract
    verdicts all read ``holds_within_bounds``. A candidate is
    rejected only when some verdict is ``violation_found``; the
    synthesis overwrites a verdict to ``violation_found`` for a
    required-operations violation while the entry's own verdict
    stays ``holds`` — so all-holds contract verdicts on a rejected
    entry can only mean the required operations failed. Pure
    presentation: it reads the stored result, it changes nothing."""
    rejected = result.get("rejected") or []
    if not rejected:
        return False
    for entry in rejected:
        verdicts = (entry.get("contract_verdicts") or {}).values()
        if not verdicts or any(v != "holds_within_bounds" for v in verdicts):
            return False
    return True


def _policy_synthesis_completion_message(result: dict) -> str:
    """The Job message for a completed policy-synthesis run: the
    execution outcome and the formal verification outcome, stated
    separately. The job status stays ``succeeded`` — the run
    completed — but the message must never let a run that verified
    nothing read as a verified proposal. Unknown is named with its
    reason and stage; a verified run names its rejected/unknown
    remainder, so a mixed result is never presented as clean. Pure
    presentation: the result dict, the persisted row and the job
    status are untouched."""
    status = result.get("status")
    reason = result.get("reason")
    if status == "verified":
        message = "Policy synthesis completed: verified proposal"
        parts = []
        rejected = len(result.get("rejected") or [])
        unknown = len(result.get("unknown_candidates") or [])
        not_attempted = len(result.get("not_attempted") or [])
        if rejected:
            parts.append(f"{rejected} rejected")
        if unknown:
            parts.append(f"{unknown} unknown")
        if not_attempted:
            parts.append(f"{not_attempted} not attempted")
        if parts:
            message += " — " + ", ".join(parts)
        return message
    if status == "stage1_only":
        return "Policy synthesis completed: stage 1 only, not re-verified"
    if status == "no_verified_proposal":
        labels = {
            "stage2_rejected_all": "all candidates rejected in Stage 2",
            "stage2_unknown_all": "Stage 2 unknown",
            "unsat": "unsatisfiable",
            "no_finding_closing_cut": "no finding-closing cut",
        }
        message = ("Policy synthesis completed: no verified proposal — "
                   + labels.get(reason, reason or "no verified proposal"))
        if reason == "stage2_rejected_all" and _rejected_by_required_operations(result):
            message += " (required legitimate operations violated)"
        return message
    if status == "unknown":
        message = "Policy synthesis completed: unknown"
        if reason:
            message += f" — {reason}"
        stage = result.get("stage")
        if stage:
            message += f" (stage: {stage})"
        return message
    if reason:
        return f"Policy synthesis completed: {status} — {reason}"
    return f"Policy synthesis completed: {status}"


def _policy_synthesis_trusted_principals(contracts) -> set:
    """The trusted team for C3: the recovery principals and the
    destination restore role named by the contracts."""
    trusted = set()
    for contract in contracts:
        body = contract.body or {}
        for key in ("recovery_principal_arn", "independent_recovery_principal_arn"):
            if body.get(key):
                trusted.add(body[key])
        destination = body.get("destination") or {}
        if destination.get("restore_role_arn"):
            trusted.add(destination["restore_role_arn"])
    return trusted


def _policy_synthesis_mapping_controls(findings_output: dict, graph: dict) -> list[dict]:
    """One mapping-table control per distinct CONTAINS chain edge: it
    invalidates that stored edge. The control id names the component
    and the release it is removed from, in the worked-example shape
    (``remove-component:<component>@<release>``); a followed hop
    names the scanned resource as the component side. Cost is None:
    mapping-table controls carry no hardening weight, so they sort
    after weighted controls and the total is a lower bound."""
    edges = {}
    for raw in graph.get("edges") or []:
        if isinstance(raw, dict) and isinstance(raw.get("id"), str):
            edges[raw["id"]] = raw
    controls: dict[str, dict] = {}
    for finding in findings_output.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        affected = (finding.get("affected_resource") or {}).get("id")
        for edge_id in (finding.get("evidence") or {}).get("edge_ids") or []:
            edge = edges.get(edge_id)
            if edge is None or edge.get("type") != "CONTAINS" or edge.get("status") != "active":
                continue
            source = edge.get("source") or {}
            target = edge.get("target") or {}
            if source.get("type") == "SBOM_SCAN":
                component_id, release_id = target.get("id"), affected
                title = f"Remove {component_id} from {release_id}"
            else:
                # RESOURCE -> RESOURCE followed hop: the scanned
                # resource's content moves into the release. The
                # control undeploys the release from the scanned
                # resource — say so (Addendum 366 §iii), so the
                # operator is never misled about what the
                # top-ranked alternative does.
                component_id, release_id = source.get("id"), target.get("id")
                title = f"Undeploy {release_id} from {component_id}"
            if not isinstance(component_id, str) or not isinstance(release_id, str):
                continue
            control_id = f"remove-component:{component_id}@{release_id}"
            if control_id in controls:
                continue
            controls[control_id] = {
                "id": control_id, "kind": "remove_component" if source.get("type") == "SBOM_SCAN" else "undeploy",
                "provenance": "mapping_table",
                "title": title,
                "edge_ids": [edge_id], "denies_actions": [], "falsifies_atoms": [],
                "cost": None,
            }
    return list(controls.values())


def upgrade_target_admissible(fixed_version: str | None, target_version: str, *, ecosystem="pypi") -> str | None:
    """Only propose targets whose package version ordering we understand."""
    if not fixed_version:
        return "no_fixed_version"
    if ecosystem.casefold() != "pypi":
        return "unsupported_version_ordering"
    from packaging.version import InvalidVersion, Version

    try:
        fixed, target = Version(fixed_version), Version(target_version)
    except InvalidVersion:
        return "invalid_package_version"
    if target < fixed:
        return "target_below_fixed_version"
    return None


def _policy_synthesis_upgrades(db, findings_output):
    """Use fixed versions from the exact scan/component finding, never a global advisory label."""
    from packaging.version import Version
    from sqlalchemy import tuple_
    from .database import VulnerabilityFinding

    groups = {}
    keys = set()
    for finding in findings_output["findings"]:
        evidence = finding["evidence"]
        release = evidence["release_node_id"]
        scan = evidence["scan_id"]
        component = finding["vulnerability"]["component"]
        key = (scan, finding["vulnerability"]["advisory_id"], component["name"], component["version"])
        if release and all(isinstance(value, str) and value for value in key):
            groups.setdefault((release, component["id"]), []).append((finding, key))
            keys.add(key)
    fixes = {}
    keys = sorted(keys)
    record = VulnerabilityFinding
    identity = (record.scan_id, record.advisory_id, record.component_name, record.component_version)
    for start in range(0, len(keys), 128):
        rows = db.execute(select(*identity, record.fixed_version).where(
            tuple_(*identity).in_(keys[start:start + 128])).limit(1025)).all()
        if len(rows) > 1024:
            return [], [{"control_id": "upgrade-component", "reason": "ambiguous_fixed_version"}]
        for *key, fixed in rows:
            fixes.setdefault(tuple(key), set()).add(fixed)
    controls, excluded = [], []
    for (release, component), matches in sorted(groups.items()):
        fixed_matches = []
        for finding, key in matches:
            variants = fixes.get(key, set())
            fixed = next(iter(variants)) if len(variants) == 1 else None
            ecosystem = finding["vulnerability"]["component"]["ecosystem"] or ""
            reason = ("ambiguous_fixed_version" if len(variants) > 1 else
                      upgrade_target_admissible(fixed, fixed or "", ecosystem=ecosystem))
            if reason:
                excluded.append({"control_id": f"upgrade-component:{component}:{key[1]}@{release}",
                                 "reason": reason})
                continue
            edges = finding["evidence"]["edge_ids"]
            if edges:
                # Correlator shape: AFFECTS is the first edge. The stage-1
                # classifier independently checks edge type and release scope.
                fixed_matches.append((Version(fixed), fixed, edges[0]))
        if fixed_matches:
            _, target, _ = max(fixed_matches)
            controls.append({"id": f"upgrade-component:{component}->{target}@{release}",
                             "kind": "upgrade_component", "provenance": "mapping_table",
                             "title": f"Upgrade {component} to {target} in {release}",
                             "release_id": release, "target_version": target,
                             "rescan_required": True,
                             "edge_ids": sorted({edge for _, _, edge in fixed_matches}),
                             "denies_actions": [], "falsifies_atoms": [], "cost": None})
    return controls, excluded


def _policy_synthesis_landed_controls(snapshot: dict, contract) -> tuple[list[dict], dict]:
    """The landed candidate controls for one contract, mapped to the
    synthesis control shape. The original hardening control is kept
    alongside (by id) so Stage 2 can apply it to a snapshot copy
    with ``apply_controls``. Resource scope is not evaluated by the
    synthesis (it checks action + principal only), so one denied
    action carries the first resource ARN."""
    from .engine.hardening import candidate_controls
    controls: list[dict] = []
    by_id: dict[str, dict] = {}
    for raw in candidate_controls(snapshot, contract.body or {}):
        resource_arns = raw.get("resource_arns") or []
        controls.append({
            "id": raw["id"], "kind": raw.get("kind") or "permissions_boundary_deny",
            "provenance": "landed", "title": raw.get("title"), "edge_ids": [],
            "denies_actions": [{"action": action, "principal_arn": raw.get("principal_arn"),
                                "resource_arn": resource_arns[0] if resource_arns else None}
                               for action in raw.get("actions") or []],
            "falsifies_atoms": [], "cost": raw.get("cost"),
        })
        by_id[raw["id"]] = raw
    return controls, by_id


def _policy_synthesis_plan_sets(snapshot: dict, contracts, bounds: dict) -> list[dict]:
    """One plan set per contract, from a baseline engine run: the
    exported plans (``requirements`` mapped to the synthesis atom
    shape), the baseline verdict, the engine-resolved bounds, and
    the contract's validation required actions (C2)."""
    from .engine.recoverability import verify_recoverability
    plan_sets = []
    for contract in contracts:
        body = contract.body or {}
        baseline = verify_recoverability(snapshot, body, bounds, hard_bound=True)
        plan_sets.append({
            "resource_id": body.get("workload_id") or contract.id,
            "contract_id": contract.id,
            "baseline_verdict": baseline.get("verdict"),
            "bounds": baseline.get("bounds") or bounds,
            "plans": [{"backup_id": plan["backup_id"],
                       "atoms": [{"id": atom["id"], "kind": atom["kind"],
                                  "resource_id": atom.get("resource_id")}
                                 for atom in plan.get("requirements") or []]}
                      for plan in baseline.get("plans") or []],
            "validation_actions": ((body.get("validation") or {}).get("required_actions") or []),
        })
    return plan_sets


def _policy_synthesis_reverify(snapshot: dict, contracts_by_id: dict, bounds: dict,
                               landed_by_id: dict):
    """Stage 2 (the verdict): apply a candidate's landed controls to
    a copy of the snapshot — never the stored snapshot, never a live
    system — and run the real 2.0 engine under the same bounds, plus
    the legitimate-operation check (C4). Mapping-table controls
    invalidate stored evidence, not snapshot state, so they need no
    snapshot change: recovery is unaffected by an edge cut."""
    from copy import deepcopy

    from .engine.hardening import apply_controls, operational_checks
    from .engine.recoverability import verify_recoverability

    def reverify(candidate, plan_sets):
        contracts_out = {}
        for plan_set in plan_sets:
            contract = contracts_by_id[plan_set["contract_id"]]
            copied = deepcopy(snapshot)
            selected = [landed_by_id[cid] for cid in candidate["cut_ids"]
                        if cid in landed_by_id]
            if selected:
                copied = apply_controls(copied, selected)
            result = verify_recoverability(copied, contract.body or {}, bounds, hard_bound=True)
            ops_status, _checks = operational_checks(copied, contract.body or {})
            realized = (result.get("witness") or {}).get("realized_killing_set") or []
            falsified = []
            if realized:
                realized_set = set(realized)
                for plan in result.get("plans") or []:
                    atom_ids = {atom["id"] for atom in plan.get("requirements") or []}
                    if atom_ids and atom_ids <= realized_set:
                        falsified.append(plan["backup_id"])
            contracts_out[plan_set["contract_id"]] = {
                "verdict": result.get("verdict", "unknown"),
                "witness": result.get("witness"),
                "unknown_reasons": list(result.get("unknown_reasons") or []),
                "required_operations": ops_status,
                "falsified_plans": falsified,
            }
        return {"contracts": contracts_out}

    return reverify


def _policy_synthesis_inputs(session_factory, params: dict):
    """Parent phase: DB reads + correlate_exposure only. No solver call
    lives here (correlate_exposure and inventory_security_graph are
    pure), so this stays in-process. Returns (snapshot, contracts,
    graph, findings_output, bounds, fingerprints, upgrades,
    upgrade_exclusions): the five plan values first, then the three
    parent-phase products the fresh code computes from the same DB
    session -- the input fingerprints need the ORM contracts'
    versions, and the upgrade controls need the stored fixed
    versions, so neither can be recomputed in the child. Returns the
    unknown result dict itself for a missing correlator or an
    ExposureError, exactly as run_policy_synthesis does today; the
    bounded wrapper passes it through before any spawn."""
    from .proposal_evidence import proposal_input_fingerprints
    from .security_graph import begin_projection_read, inventory_security_graph

    inventory_id = params["inventory_id"]
    contract_ids = params["contract_ids"]
    bounds = params.get("bounds") or {}
    try:
        from .exposure import ExposureError, correlate_exposure
    except ImportError:
        return _policy_synthesis_unknown(
            "exposure correlator unavailable in this build", "findings")
    with session_factory() as db:
        begin_projection_read(db)
        inventory = db.get(Inventory, inventory_id)
        if inventory is None:
            raise RuntimeError("The inventory for this job is no longer available")
        snapshot = inventory.payload
        graph = inventory_security_graph(db, inventory, now=time.time())
        contracts = []
        for contract_id in contract_ids:
            contract = db.get(RecoveryContract, contract_id)
            if contract is None:
                raise RuntimeError(f"Recovery contract {contract_id} is no longer available")
            contracts.append(contract)
        fingerprints = proposal_input_fingerprints(snapshot, contracts)
        try:
            findings_output = correlate_exposure(graph)
        except ExposureError as exc:
            return _policy_synthesis_unknown(str(exc), "findings")
        upgrades, upgrade_exclusions = _policy_synthesis_upgrades(db, findings_output)
    return snapshot, contracts, graph, findings_output, bounds, fingerprints, upgrades, upgrade_exclusions


def _policy_synthesis_compute(snapshot, contracts, graph, findings_output, bounds,
                              *, fingerprints=None, upgrades=None, upgrade_exclusions=None):
    """Compute phase: plan sets + controls + synthesize. Pure
    computation over plain dicts and contract rows; runs in the
    child under M6 and in-process when called directly. The
    parent-phase extras (fingerprints, upgrades, upgrade_exclusions)
    arrive as keywords -- the child cannot recompute them (the
    fingerprints need the ORM contracts' versions; the upgrades need
    the stored fixed versions)."""
    from .policy_synthesis import synthesize

    plan_sets = _policy_synthesis_plan_sets(snapshot, contracts, bounds)
    controls: list[dict] = []
    landed_by_id: dict[str, dict] = {}
    for contract in contracts:
        landed, by_id = _policy_synthesis_landed_controls(snapshot, contract)
        controls.extend(landed)
        landed_by_id.update(by_id)
    controls.extend(_policy_synthesis_mapping_controls(findings_output, graph))
    controls.extend(upgrades or [])
    contracts_by_id = {contract.id: contract for contract in contracts}
    reverify = _policy_synthesis_reverify(snapshot, contracts_by_id, bounds, landed_by_id)
    result = synthesize(
        graph, findings_output, plan_sets, controls,
        trusted_principals=_policy_synthesis_trusted_principals(contracts),
        reverify=reverify)
    result.setdefault("excluded_controls", []).extend(upgrade_exclusions or [])
    result["input_fingerprints"] = fingerprints
    return result


def run_policy_synthesis(session_factory, params: dict) -> dict:
    """Run one policy-synthesis job from stored data: the inventory
    graph, the correlator's findings, the contracts' recovery plans,
    and the candidate controls (landed + mapping-table). Returns the
    synthesis result; the caller stores it in the Job row's params.

    The exposure correlator is absent from this build (dev-v4): the
    job then completes with an unknown result stating so, never a
    ranked proposal. Where the landed correlator exists (stage tree,
    Mac), the real path runs."""
    loaded = _policy_synthesis_inputs(session_factory, params)
    if isinstance(loaded, dict):
        return loaded
    snapshot, contracts, graph, findings_output, bounds = loaded[:5]
    fingerprints, upgrades, upgrade_exclusions = (
        (loaded[5], loaded[6], loaded[7]) if len(loaded) > 5 else (None, [], []))
    return _policy_synthesis_compute(
        snapshot, contracts, graph, findings_output, bounds,
        fingerprints=fingerprints, upgrades=upgrades,
        upgrade_exclusions=upgrade_exclusions)


def persist_proposal(db, job, params: dict, result: dict) -> str | None:
    """Persist one synthesis result's proposal as a Proposal row.

    One row per run (the ``closest`` proposal); alternatives stay in
    the Job result JSON — they are ranked candidates, not proposals.
    Returns the proposal id, or None when the result carries no
    proposal. The caller writes the Job result and the proposal row
    in the same transaction: a Job that completes without its
    proposal row is a partial write.

    Status mapping (design §2.3): Stage 1 only is a ``draft`` with
    verification ``"not re-verified"``; a Stage-2-verified top
    candidate is ``verified`` with the per-contract verdicts in
    ``verdicts``; a candidate Stage 2 left unknown is ``unknown``.
    A closest Stage 2 *rejected* is not a proposal at all — it is
    proven to break recovery — so it gets no row (the rejection,
    witness and falsified plans already live in the Job result
    JSON's ``rejected`` list). A result with no closest (unknown,
    unsat, no finding-closing cut) gets no row either. Cost is NULL
    with ``cost_is_lower_bound`` True whenever the cuts carry no
    hardening weight (D1: cost unknown for v1, no invented weights).
    """
    from .policy_synthesis import mapping_table_fingerprint

    status = result.get("status")
    proposal = None
    if status == "stage1_only":
        proposal = result.get("closest")
        row_status, verification, verdicts = "draft", "not re-verified", {}
    elif status == "verified":
        alternatives = result.get("alternatives") or []
        proposal = alternatives[0] if alternatives else None
        row_status, verification = "verified", "verified"
        verdicts = ((proposal or {}).get("verification") or {}).get("contracts") or {}
    elif status == "no_verified_proposal":
        proposal = result.get("closest")
        if proposal is None:
            return None
        cut_ids = tuple(proposal.get("cut_ids") or [])
        rejected = {tuple((entry.get("candidate") or {}).get("cut_ids") or [])
                    for entry in result.get("rejected") or []}
        if cut_ids in rejected:
            return None
        unknown = {tuple((entry.get("candidate") or {}).get("cut_ids") or [])
                   for entry in result.get("unknown_candidates") or []}
        if cut_ids in unknown:
            row_status, verification, verdicts = "unknown", "unknown", {}
        else:
            # Not attempted (deadline): Stage 2 never ran on it.
            row_status, verification, verdicts = "draft", "not re-verified", {}
    else:
        return None
    if proposal is None:
        return None
    graph_fingerprint = result.get("graph_fingerprint")
    if not graph_fingerprint:
        return None
    workspace = result.get("workspace") or {}
    manifest = (workspace.get("supporting_evidence") or {}).get("manifest") or {}
    row = Proposal(
        job_id=job.id,
        inventory_id=params["inventory_id"],
        contract_ids=list(params.get("contract_ids") or []),
        graph_fingerprint=graph_fingerprint,
        engine_commit=manifest.get("engine_commit"),
        mapping_fingerprint=mapping_table_fingerprint(),
        status=row_status,
        cut_ids=list(proposal.get("cut_ids") or []),
        findings_closed=list(proposal.get("findings_closed") or []),
        advisories_closed=list(proposal.get("advisories_closed") or []),
        cost_total=proposal.get("cost_total"),
        cost_is_lower_bound=bool(proposal.get("cost_lower_bound")),
        verification=verification,
        verdicts=verdicts,
        created_by=job.created_by,
    )
    db.add(row)
    db.flush()
    return row.id




def persist_hardening_recommendations(db, analysis, result: dict) -> int:
    """Persist selected hardening controls as real rows (Step 2a / P2).

    Called by the worker after an Analysis row is flushed. Only the
    controls the engine actually selected are stored; an empty or
    missing selection stores nothing. Idempotent per (analysis, control).
    """
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    from .database import HardeningRecommendation
    hardening = (result or {}).get("hardening") or {}
    selected = hardening.get("selected_controls") or []
    if not isinstance(selected, list):
        return 0
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
    insert = (pg_insert if dialect == "postgresql" else sqlite_insert)(
        HardeningRecommendation.__table__)
    count = 0
    for control in selected:
        if isinstance(control, dict):
            control_id, cost = control.get("id"), control.get("cost")
        else:
            control_id, cost = str(control), None
        if not control_id:
            continue
        try:
            cost_value = float(cost) if cost is not None else None
        except (TypeError, ValueError):
            cost_value = None
        db.execute(insert.values(
            analysis_id=analysis.id, control_id=str(control_id), cost=cost_value,
            status="proposed", detail={}, created_at=time.time()).on_conflict_do_nothing(
            index_elements=["analysis_id", "control_id"]))
        count += 1
    return count


def write_analysis_edges(db, analysis, user_id: str) -> None:
    """Step 2a (P1) — producer analysis_completion: ASSESSES analysis ->
    contract, EVIDENCES snapshot -> analysis, SUPERSEDES analysis ->
    previous analysis of the same contract. Best-effort within the
    worker's completion transaction: a writer rejection must not lose
    the analysis row, so failures are audited, not raised.
    """
    from .database import Analysis as AnalysisModel
    from .relationships import RelationshipError, write_relationships
    try:
        edges = [
            {"source_type": "ANALYSIS", "source_id": analysis.id,
             "rel_type": "ASSESSES", "target_type": "CONTRACT",
             "target_id": analysis.contract_id},
            {"source_type": "INVENTORY", "source_id": analysis.snapshot_id,
             "rel_type": "EVIDENCES", "target_type": "ANALYSIS",
             "target_id": analysis.id},
        ]
        previous = db.scalars(select(AnalysisModel).where(
            AnalysisModel.contract_id == analysis.contract_id,
            AnalysisModel.id != analysis.id).order_by(
            AnalysisModel.created_at.desc(), AnalysisModel.id.desc()).limit(1)).first()
        if previous is not None:
            edges.append({"source_type": "ANALYSIS", "source_id": analysis.id,
                          "rel_type": "SUPERSEDES", "target_type": "ANALYSIS",
                          "target_id": previous.id})
        write_relationships(db, producer="analysis_completion",
                            producer_ref=analysis.id, evidence_id=analysis.id,
                            evidence_kind="analysis", edges=edges, actor=user_id)
    except RelationshipError as exc:
        audit(db, user_id, "relationship.analysis_edges_failed", analysis.id,
              {"error": str(exc)[:200]})


class Worker:
    def __init__(self, session_factory, settings: Settings):
        self.session_factory = session_factory
        self.settings = settings
        self.identity = "worker-" + secrets.token_hex(8)
        self.stopping = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self):
        self.thread = threading.Thread(target=self.loop, name="cloudsentinel-jobs", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread:
            self.thread.join(timeout=3)

    def _progress(self, job_id: str, progress: int, message: str):
        with self.session_factory() as db:
            job = db.get(Job, job_id)
            if not job or job.cancel_requested or self.stopping.is_set():
                raise Cancelled()
            # gaps-retry late-publication guard: a retry whose parent job
            # was cancelled after the retry was queued must not run or
            # publish results. Same cooperative-cancel mechanism as the
            # job's own cancel_requested flag, checked here so a
            # mid-run cancellation stops the run promptly.
            from .gaps_retry import retry_parent_cancelled
            if retry_parent_cancelled(db, job):
                raise Cancelled()
            if job.status != "running" or job.worker_id != self.identity:
                raise Cancelled()
            job.progress = max(job.progress, min(99, max(0, int(progress))))
            job.message = str(message)[:500]
            job.lease_until = time.time() + 60
            db.commit()

    def _should_cancel(self, job_id: str):
        """Throttled cancel check for long discovery/scan stretches between
        progress checkpoints; safe to call frequently from walk loops."""
        state = {"checked_at": 0.0, "cancelled": False}

        def check():
            now = time.monotonic()
            if now - state["checked_at"] < 0.2:
                return state["cancelled"]
            state["checked_at"] = now
            try:
                with self.session_factory() as db:
                    job = db.get(Job, job_id)
                    state["cancelled"] = job is None or bool(job.cancel_requested) \
                        or job.status != "running" or self.stopping.is_set()
            except Exception:
                state["cancelled"] = False
            return state["cancelled"]

        return check

    def _heartbeat(self, job_id: str, done: threading.Event):
        while not done.wait(10):
            with self.session_factory() as db:
                db.execute(update(Job).where(Job.id == job_id, Job.worker_id == self.identity,
                                             Job.status == "running").values(lease_until=time.time() + 60))
                db.commit()

    def claim(self) -> str | None:
        with self.session_factory() as db:
            expired = db.execute(update(Job).where(Job.status == "running", Job.lease_until < time.time()).values(
                status="failed", finished_at=time.time(), lease_until=None,
                message="Worker stopped before the job completed",
                error="The job was interrupted. Start a new job to obtain a complete result."
            ).returning(Job.id, Job.created_by)).all()
            for expired_id, actor_id in expired:
                from .evidence_monitoring import complete_monitor_run
                complete_monitor_run(db, db.get(Job, expired_id), status="failed")
                audit(db, actor_id, "job.interrupted", expired_id)
                # Final-gaps (worker C): an interrupted job is a failed
                # job — notify alongside the audit row, once per job.
                notify(db, kind="job_failed", title="Job interrupted",
                       body=("A running job was interrupted when its worker "
                             "lease expired. Start a new job to obtain a "
                             "complete result."),
                       link="#/assessments?tab=jobs", record_id=expired_id,
                       dedupe_key=f"job_failed:{expired_id}", user_id=actor_id)
                from .database import finish_collection_job
                finish_collection_job(db, db.get(Job, expired_id), "failed")
            # O4 — orphan-scan reaper. The expired-lease sweep above
            # reconciles a scan whose job died mid-run, but only while
            # the job row is still "running". A scan can also be left
            # "queued" with NO live job at all: its job went terminal
            # without the scan being marked (e.g. the DB died between
            # the job-failed write and the scan-failed write, so
            # _fail_scan could not persist), its job was never created
            # (scan commit, then save_job in a second session — a 429
            # queue-full there leaves a jobless scan), or the scan was
            # driven outside the worker. Such a scan can never run and
            # would sit queued forever. Reconcile it here, in the same
            # claim transaction: a queued scan older than the grace
            # period with no queued/running sbom_scan job referencing
            # it is failed with an honest error. The grace period
            # covers the sub-second scan-then-job creation window, so a
            # scan created moments ago is never touched; a scan with a
            # queued or running job is never touched either. This runs
            # on every claim cycle, including worker startup, so
            # reconciliation after a DB recovery needs no operator step
            # — only a live DB and a running worker.
            live_scan_ids = {
                (job.params or {}).get("scan_id")
                for job in db.scalars(select(Job).where(
                    Job.kind == "sbom_scan",
                    Job.status.in_(("queued", "running")))).all()
            }
            orphans = db.scalars(select(SbomScan).where(
                SbomScan.status == "queued",
                SbomScan.created_at < time.time() - ORPHAN_SCAN_GRACE_SECONDS
            ).order_by(SbomScan.created_at).limit(100)).all()
            for scan in orphans:
                if scan.id in live_scan_ids:
                    continue
                scan.status = "failed"
                scan.finished_at = time.time()
                scan.error = ("SBOM scan has no live job; it can no longer run. "
                              "Re-run the scan to obtain a result.")
                audit(db, scan.created_by, "sbom_scan.orphaned", scan.id,
                      {"error": scan.error})
            db.commit()
            candidate = db.scalar(select(Job.id).where(Job.status == "queued").order_by(Job.created_at).limit(1))
            if not candidate:
                return None
            claim = db.execute(update(Job).where(Job.id == candidate, Job.status == "queued").values(
                status="running", started_at=time.time(), worker_id=self.identity,
                lease_until=time.time() + 60, message="Starting job", progress=1))
            db.commit()
            return candidate if claim.rowcount == 1 else None

    def _verification_checkpoint(self, job_id, progress, message):
        last = float("-inf")

        def check():
            nonlocal last
            now = time.monotonic()
            if self.stopping.is_set():
                raise Cancelled()
            if now - last >= 0.25:
                self._progress(job_id, progress, message)
                last = now

        return check

    def _analyze(self, job_id, kind, snapshot, params):
        from .verification_deadline import VerificationLimit, run_with_deadline

        try:
            return run_with_deadline(
                _analysis_compute, (kind, snapshot, params),
                timeout_seconds=params["bounds"]["timeout_seconds"],
                checkpoint=self._verification_checkpoint(
                    job_id, 20, "Exploring bounded recovery and containment states"))
        except VerificationLimit as exc:
            reason = str(exc)
            if kind == "recoverability":
                return {"version": "2.0.0", "verdict": "unknown",
                        "label": "Unknown: the check did not complete",
                        "plans": [], "killing_sets": [], "minimum_killing_set": None,
                        "witness": None, "unkillable_plan": None,
                        "exploration": {"attack_states": 0, "exhausted": False},
                        "bounds": params["bounds"],
                        "hardening": {"status": "unknown", "selected_controls": [], "total_cost": 0.0},
                        "unknown_reasons": [reason],
                        "mode_a": {"status": None, "agreement": None},
                        "live_cloud_verified": False}
            return {"status": "unknown", "summary": {"message": reason},
                    "bounds": params["bounds"],
                    "coverage": [{"component": "analysis", "status": "unknown", "details": reason}],
                    "findings": [], "recovery_plans": [], "attack_sequences": [],
                    "strategy": {"status": "unknown"}, "hardening": None,
                    "evidence": {"reason": reason}}

    def _run_policy_synthesis_bounded(self, job_id, params, *, _compute=None):
        """Parent phase in-process, compute phase in a spawned child
        with the same hard bound _analyze gives the recoverability
        jobs (timeout_seconds + 5, then unknown + kill)."""
        loaded = _policy_synthesis_inputs(self.session_factory, params)
        if isinstance(loaded, dict):
            # _policy_synthesis_inputs returns the unknown result
            # itself for a missing correlator / ExposureError; pass
            # it through before any spawn.
            return loaded
        snapshot, contracts, graph, findings_output, bounds = loaded[:5]
        fingerprints, upgrades, upgrade_exclusions = (
            (loaded[5], loaded[6], loaded[7]) if len(loaded) > 5 else (None, [], []))
        context = multiprocessing.get_context("spawn")
        receiving, sending = context.Pipe(duplex=False)
        payload = {
            "snapshot": snapshot,
            "contracts": [{"id": c.id, "body": c.body or {}} for c in contracts],
            "graph": graph,
            "findings_output": findings_output,
            "bounds": bounds,
            "fingerprints": fingerprints,
            "upgrades": upgrades,
            "upgrade_exclusions": upgrade_exclusions,
        }
        if _compute is not None:  # test-only seam
            payload["compute"] = _compute
        process = context.Process(target=_policy_synthesis_entry,
                                  args=(sending, payload), daemon=True)
        process.start()
        sending.close()
        timeout = max(.01, min(float((bounds or {}).get("timeout_seconds", 60)), 300))
        deadline = time.monotonic() + timeout + 5
        try:
            while not receiving.poll(0.5):
                self._progress(job_id, 20, "Synthesising recovery-aware policy")
                if time.monotonic() >= deadline:
                    return _policy_synthesis_unknown(
                        "Worker time limit; no completed verification", "synthesis")
                if not process.is_alive():
                    raise RuntimeError("Policy synthesis process stopped")
            success, result = receiving.recv()
            if not success:
                raise RuntimeError("Policy synthesis process failed")
            return result
        finally:
            receiving.close()
            if process.is_alive():
                process.terminate()
            process.join(timeout=2)
            if process.is_alive():
                process.kill()
                process.join(timeout=1)

    def _run_p8_rerun_bounded(self, job_id, action, inputs, *, _runner=None):
        """One P8 re-run action in a spawned child with a hard bound.
        Solver-touching actions only; the caller routes the pure
        actions direct. Timeout -> outcome unknown (the module's own
        rule: a re-run that cannot produce a verdict returns unknown).
        Child failure -> RuntimeError, exactly as _analyze."""
        if action == "recrosscheck":
            timeout = float(inputs.get("timeout", 30))
        else:
            timeout = float((inputs.get("bounds") or {}).get("timeout_seconds", 60))
        timeout = max(.01, min(timeout, 300))
        context = multiprocessing.get_context("spawn")
        receiving, sending = context.Pipe(duplex=False)
        payload = {"action": action, "inputs": inputs}
        if _runner is not None:  # test-only seam
            payload["runner"] = _runner
        process = context.Process(target=_p8_rerun_entry,
                                  args=(sending, payload), daemon=True)
        process.start()
        sending.close()
        deadline = time.monotonic() + timeout + 5
        try:
            while not receiving.poll(0.5):
                self._progress(job_id, 20, f"Re-running {action}")
                if time.monotonic() >= deadline:
                    return {"verdict": "unknown",
                            "output": {"reason": "Worker time limit; no completed verification",
                                       "action": action}}
                if not process.is_alive():
                    raise RuntimeError("Requalification process stopped")
            success, outcome = receiving.recv()
            if not success:
                raise RuntimeError("Requalification process failed")
            return outcome
        finally:
            receiving.close()
            if process.is_alive():
                process.terminate()
            process.join(timeout=2)
            if process.is_alive():
                process.kill()
                process.join(timeout=1)

    def run_once(self) -> bool:
        if self.stopping.is_set():
            return False
        from .evidence_monitoring import queue_due_monitors, execute_monitor_review, complete_monitor_run
        queue_due_monitors(self.session_factory, now=evidence_monitor_time().timestamp())
        from .data_collection.service import queue_due_collections
        queue_due_collections(self.session_factory, now=evidence_monitor_time().timestamp())
        if self.settings.p8_requalification_schedule:
            now = evidence_monitor_time().timestamp()
            if now >= getattr(self, "_next_requalification_poll", 0):
                from .requalification_schedule import (
                    queue_due_formal_backstop, queue_recovery_contract_drift)

                self._next_requalification_poll = now + 60
                queue_due_formal_backstop(self.session_factory, now=now)
                queue_recovery_contract_drift(self.session_factory, now=now)
        job_id = self.claim()
        if not job_id:
            return False
        done = threading.Event()
        heartbeat = threading.Thread(target=self._heartbeat, args=(job_id, done), daemon=True)
        heartbeat.start()
        try:
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                params, kind, user = job.params, job.kind, job.created_by
            self._progress(job_id, 3, "Reading job inputs")
            if kind == "scan":
                if not self.settings.cloud_access_enabled:
                    raise CloudAccessDisabled()
                from .aws_cost_guard import policy_status
                saved_policy = params.get("cloud_cost_policy")
                if "cloud_cost_policy" in params and (
                    not isinstance(saved_policy, dict) or saved_policy.get("id") != policy_status()["id"]
                ):
                    raise CloudCostPolicyChanged()
                from .aws_collector import collect_inventory
                external = unseal(params["external_id_sealed"], self.settings.secret) if params.get("external_id_sealed") else None
                payload = collect_inventory(params.get("profile"), params["regions"], params.get("role_arn"), external,
                                            progress=lambda p, message: self._progress(job_id, p, message))
                payload = InventoryPayload.model_validate(payload).model_dump(mode="json")
                record = Inventory(name=f"AWS {payload['account_id']} · {', '.join(payload['regions'])}",
                                   account_id=payload["account_id"], regions=payload["regions"], source="live_aws",
                                   payload=payload, resource_count=len(payload["resources"]),
                                   gap_count=len(payload["gaps"]), created_by=user)
            elif kind == "local_lab":
                from .lab.workflow import run_lab
                if params.get("authorize_disposable_failure") is not True:
                    raise RuntimeError("Disposable exercise authorization missing")
                adapter = params.get("adapter", "sqlite")
                if adapter != "sqlite" and not (adapter == "postgres" and self.settings.local_postgres_lab):
                    raise ValueError("Unsupported local recovery adapter")
                from .lab.checker import digest
                def journal(runs):
                    report = {"schema_version": "local-lab-journal-v1", "job_id": job_id, "runs": runs}
                    partial = {"report": report, "sha256": digest(report),
                               "independent_check": {"status": "inconclusive", "scope": "Incomplete execution journal"}}
                    with self.session_factory() as db:
                        claim = db.execute(update(Job).where(Job.id == job_id, Job.worker_id == self.identity,
                            Job.status == "running").values(result_id=job_id))
                        if claim.rowcount != 1:
                            raise Cancelled()
                        db.merge(LabRun(id=job_id, status="incomplete", result=partial, created_by=user))
                        db.commit()
                journal([])
                from .lab.software import approved_manifest
                token = approved_manifest.set(params.get("approved_manifest"))
                try:
                    result = run_lab(bool(params.get("harden")), journal=journal,
                                     progress=lambda p, m: self._progress(job_id, p, m),
                                     adapter=adapter,
                                     backend="local" if adapter == "postgres" else None,
                                     scenario=params.get("scenario", "data_deletion"))
                finally:
                    approved_manifest.reset(token)
                record = LabRun(id=job_id, status=result["independent_check"]["status"], result=result, created_by=user)
            elif kind == "evidence_review":
                self._progress(job_id, 15, "Reviewing the captured evidence source and original assessment")
                record = execute_monitor_review(params, checked_at=evidence_monitor_time())
                self._progress(job_id, 90, "Saving the independent evidence review")
            elif kind == "collection":
                from .data_collection.service import run_collection
                from .database import CollectionRun
                self._progress(job_id, 10, "Collecting from the data source")
                run_id = run_collection(self.session_factory, params["source_id"], user, self.settings.secret,
                                        progress=lambda p, m: self._progress(job_id, p, m),
                                        settings=self.settings, on_cancel=self._should_cancel(job_id))
                self._progress(job_id, 90, "Saving the collection run")
                with self.session_factory() as db:
                    record = db.get(CollectionRun, run_id)
                if record is None:
                    raise RuntimeError("Collection run was removed before it could be saved")
                if record.status == "failed":
                    raise RuntimeError(record.error or "Collection failed")
            elif kind == "sbom_scan":
                from .data_collection.service import run_sbom_scan
                from .database import SbomScan
                self._progress(job_id, 10, "Scanning software components")
                scan_id = run_sbom_scan(self.session_factory, params["scan_id"], user, self.settings.secret,
                                        progress=lambda p, m: self._progress(job_id, p, m),
                                        offline=bool(params.get("offline")), settings=self.settings,
                                        on_cancel=self._should_cancel(job_id))
                self._progress(job_id, 90, "Saving the SBOM scan")
                with self.session_factory() as db:
                    record = db.get(SbomScan, scan_id)
                if record is None:
                    raise RuntimeError("SBOM scan was removed before it could be saved")
                if record.status == "failed":
                    raise RuntimeError(record.error or "SBOM scan failed")
            elif kind == "requalification":
                # Step 2a (P2): the wired requalification workflow.
                # requalify_osv_scans resets defective OSV scans and
                # invalidates their AFFECTS / CONTAINS edges.
                from .data_collection.service import requalify_osv_scans
                self._progress(job_id, 50, "Requalifying stored OSV scans")
                requalified = requalify_osv_scans(self.session_factory, user)
                record = None
                job_message = f"Requalified {len(requalified)} stored OSV scan(s)"
            elif kind == "threat_intel_refresh":
                # P6 wiring: refresh the threat-intel cache from the feeds.
                # refresh_all is fail-closed per source; a failed source
                # stores nothing and the last-good rows survive stale.
                from .threat_intel.refresh import refresh_all
                self._progress(job_id, 10, "Refreshing threat-intel sources")
                def checkpoint():
                    self._progress(job_id, 10, "Refreshing threat-intel sources")

                result = refresh_all(
                    self.session_factory,
                    sources=params.get("sources"),
                    cve_ids=params.get("cve_ids"),
                    actor=user,
                    checkpoint=checkpoint,
                    progress=lambda source, index, total, status: self._progress(
                        job_id, 10 + int(80 * index / max(total, 1)),
                        f"Refreshing {source}: {status}"))
                record = None
                refreshed = [s for s, r in result["sources"].items()
                             if r["status"] == "refreshed"]
                failed = [s for s, r in result["sources"].items()
                          if r["status"] == "failed"]
                job_message = f"Refreshed {len(refreshed)} threat-intel source(s)"
                if failed:
                    job_message += f"; failed: {', '.join(failed)}"
                if result["cve_limit_reached"]:
                    job_message += "; CVE refresh limit reached"
            elif kind == "p8_requalification":
                # P8 (design §6.4): dependency-scoped incremental
                # requalification. The job's params are frozen at
                # queue time (change set + manifests + inputs_sha256);
                # run_p8_requalification verifies the binding, plans
                # the incremental run, executes the per-result re-runs
                # and records the run rows. It never queues another
                # p8_requalification job (no loop); a full re-run
                # decision is reported, not run inline. The job
                # itself completes with record None (its outcome
                # lives in p8_requalification_runs + the audit rows).
                from .requalification import run_p8_requalification
                self._progress(job_id, 10, "Planning incremental requalification")
                def guard_requalification_write(db):
                    if self.stopping.is_set():
                        raise Cancelled()
                    owned = db.execute(update(Job).where(
                        Job.id == job_id, Job.status == "running",
                        Job.worker_id == self.identity, Job.cancel_requested.is_(False),
                    ).values(lease_until=time.time() + 60))
                    if owned.rowcount != 1:
                        raise Cancelled()

                outcome = run_p8_requalification(
                    self.session_factory, user, params, job_id=job_id,
                    guard=guard_requalification_write,
                    rerun_runner=lambda action, inputs: self._run_p8_rerun_bounded(
                        job_id, action, inputs),
                    job_deadline=time.monotonic() + 300,
                    verification_checkpoint=self._verification_checkpoint(
                        job_id, 40, "Verifying affected results"))
                self._progress(job_id, 90, "Recording requalification history")
                record = None
                job_message = outcome["job_message"]
            elif kind == "p9_lab_run":
                from .operational_lab import run_isolated_lab

                if not self.settings.local_postgres_lab and "postgres" in params.get("adapters", ()):
                    raise RuntimeError("Local PostgreSQL exercises are disabled")

                def lab_checkpoint():
                    self._progress(job_id, 20, "Running disposable lab")

                def guard_lab_publication(db, run_id, message):
                    if self.stopping.is_set():
                        raise Cancelled()
                    owned = db.execute(update(Job).where(
                        Job.id == job_id, Job.status == "running",
                        Job.worker_id == self.identity, Job.cancel_requested.is_(False),
                    ).values(result_id=run_id, status="succeeded", progress=100,
                             message=message, finished_at=time.time(), lease_until=None))
                    if owned.rowcount != 1:
                        raise Cancelled()

                lab_checkpoint()
                run_isolated_lab(self.session_factory, user, params, job_id=job_id,
                                 checkpoint=lab_checkpoint, guard=guard_lab_publication)
                return True
            elif kind == "reassessment":
                # Step 2a (P2): an authorized reassessment job. It re-runs
                # the assessment for the flagged analysis's contract by
                # queueing a fresh analysis job — it never re-queues
                # itself, so no reassessment loop can form.
                from .database import Analysis as _Analysis
                self._progress(job_id, 50, "Reassessing flagged analysis")
                with self.session_factory() as db:
                    analysis_id = params.get("analysis_id")
                    if analysis_id is None:
                        # Task R05: an orphaned legacy row — it never
                        # named an analysis, so it cannot be executed.
                        # Record the specific cause in the audit trail
                        # (the generic job.failed row does not carry
                        # it) and fail with a distinct error instead of
                        # the misleading "no longer available".
                        audit(db, user, "reassessment.orphan_failed", job_id,
                              {"advisory_id": params.get("advisory_id"),
                               "advisory_version": params.get("advisory_version")})
                        db.commit()
                        raise RuntimeError(
                            "Reassessment job has no analysis_id; cannot "
                            "execute (incomplete parameters)")
                    analysis = db.get(_Analysis, analysis_id)
                    if analysis is None:
                        raise RuntimeError("The analysis for this reassessment is no longer available")
                    contract = db.get(RecoveryContract, analysis.contract_id)
                    if contract is None:
                        raise RuntimeError("The contract for this reassessment is no longer available")
                    summary = dict(analysis.summary or {})
                    if summary.get("reassessment_needed") is not True:
                        record = None
                        job_message = "Analysis is no longer stale; nothing to reassess"
                    else:
                        # Task R05: duplicate legacy rows. Two live
                        # reassessment jobs can share one triple (both
                        # pre-date migration 0016's index, or one is an
                        # ambiguous leftover). The EARLIER row wins; a
                        # later twin stands down and records itself
                        # superseded, so one reassessment runs exactly
                        # once. "Earlier" (not "already succeeded") is
                        # deterministic when two workers claim twins
                        # concurrently. If the earlier twin later fails,
                        # the next refresh re-queues (failed never
                        # blocks), so the reassessment is delayed, not
                        # lost.
                        from .data_collection.service import _earlier_live_reassessment_twin
                        twin = _earlier_live_reassessment_twin(
                            self.session_factory, job_id, params)
                        if twin is not None:
                            audit(db, user, "reassessment.duplicate_skipped", job_id,
                                  {"analysis_id": analysis.id,
                                   "advisory_id": params.get("advisory_id"),
                                   "advisory_version": params.get("advisory_version"),
                                   "superseded_by": twin})
                            db.commit()
                            record = None
                            job_message = (f"Superseded by duplicate reassessment {twin}")
                        else:
                            from .job_admission import reserve_job_admission
                            reserve_job_admission(db)
                            new_job = Job(kind="analysis", params={
                                "contract_id": contract.id, "contract_version": contract.version,
                                "snapshot_id": contract.snapshot_id, "contract": contract.body,
                                "bounds": analysis.bounds, "reassessment_of": analysis.id,
                                "reassessment_trigger": params.get("trigger_chain", [])},
                                created_by=user)
                            db.add(new_job)
                            db.flush()
                            audit(db, user, "reassessment.analysis_queued", new_job.id,
                                  {"analysis_id": analysis.id,
                                   "advisory_id": params.get("advisory_id"),
                                   "advisory_version": params.get("advisory_version")})
                            db.commit()
                            record = None
                            job_message = f"Reassessment queued as analysis job {new_job.id}"
            elif kind == "release_rebuild":
                # Step 2a (P3): rebuild a lab release. Docker absent in
                # this VM -> the rebuild row records `unsupported`
                # (fail closed); the job itself completes normally.
                from .lab.rebuild import rebuild_release
                self._progress(job_id, 50, "Rebuilding lab release")
                rebuild_id = rebuild_release(self.session_factory, params["release_version"], user)
                record = None
                job_message = f"Release rebuild recorded as {rebuild_id}"
            elif kind == "policy_synthesis":
                # The result and any proposal are admitted together at job completion.
                self._progress(job_id, 15, "Synthesizing recovery-aware policy proposals")
                result = self._run_policy_synthesis_bounded(job_id, params)
                self._progress(job_id, 90, "Saving the synthesis result")
                with self.session_factory.begin() as db:
                    from .gaps_retry import retry_parent_cancelled

                    job = db.get(Job, job_id)
                    if job is None or self.stopping.is_set() or retry_parent_cancelled(db, job):
                        raise Cancelled()
                    updated = db.execute(update(Job).where(
                        Job.id == job_id, Job.worker_id == self.identity,
                        Job.status == "running", Job.cancel_requested.is_(False),
                    ).values(params={**params, "result": result}, status="succeeded", progress=100,
                             message=_policy_synthesis_completion_message(result),
                             finished_at=time.time(), lease_until=None))
                    if updated.rowcount != 1:
                        raise Cancelled()
                    proposal_id = persist_proposal(db, job, params, result)
                    audit(db, user, "job.policy_synthesis.completed", job_id, {"proposal_id": proposal_id})
                return True
            else:
                with self.session_factory() as db:
                    inventory = db.get(Inventory, params["snapshot_id"])
                    if not inventory:
                        raise RuntimeError("The inventory for this job is no longer available")
                    snapshot = inventory.payload
                self._progress(job_id, 15, "Checking recovery dependencies and current authority")
                if kind not in ("analysis", "hardening", "recoverability"):
                    raise RuntimeError("Unsupported job type")
                result = self._analyze(job_id, kind, snapshot, params)
                self._progress(job_id, 90, "Saving findings and verification evidence")
                if kind == "recoverability":
                    verdict = result.get("verdict", "unknown")
                    record = Analysis(
                        contract_id=params["contract_id"], snapshot_id=params["snapshot_id"],
                        contract_version=params["contract_version"], contract_snapshot=params["contract"],
                        bounds=params["bounds"],
                        status={"violation_found": "violation"}.get(verdict, verdict), result=result,
                        summary={"mode": "2.0", "verdict": verdict, "label": result.get("label"),
                                 "finding_count": 1 if verdict == "violation_found" else 0,
                                 "violation_count": 1 if verdict == "violation_found" else 0,
                                 "analysis_complete": bool(result.get("exploration", {}).get("exhausted")),
                                 "live_cloud_verified": False},
                        coverage=[{"component": "recoverability (2.0)", "status": verdict,
                                   "details": result.get("claim_scope")}],
                        finding_count=1 if verdict == "violation_found" else 0,
                        created_by=user)
                else:
                    record = Analysis(contract_id=params["contract_id"], snapshot_id=params["snapshot_id"],
                                      contract_version=params["contract_version"], contract_snapshot=params["contract"],
                                      bounds=params["bounds"], status=result.get("status", "unknown"), result=result,
                                      summary=result.get("summary", {}), coverage=result.get("coverage", []),
                                      finding_count=len(result.get("findings", [])),
                                      created_by=user)
            self._progress(job_id, 99, "Completing job")
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job.cancel_requested or job.status != "running" or job.worker_id != self.identity:
                    raise Cancelled()
                # gaps-retry late-publication guard (see _progress): a
                # retry whose parent job was cancelled must not publish
                # results, even if the cancellation landed after the
                # last progress checkpoint. The Cancelled handler below
                # marks the job cancelled and writes no result row.
                from .gaps_retry import retry_parent_cancelled
                if retry_parent_cancelled(db, job):
                    raise Cancelled()
                if record is None:
                    # Requalification / reassessment / release-rebuild jobs
                    # record their outcome in their own rows (scan rows,
                    # queued analysis job, rebuild row); there is no
                    # result record to attach to this job.
                    completed = db.execute(update(Job).where(Job.id == job_id, Job.status == "running",
                        Job.worker_id == self.identity, Job.cancel_requested.is_(False)).values(
                        result_id=None, status="succeeded", progress=100,
                        message=job_message if 'job_message' in dir() else "Completed",
                        finished_at=time.time(), lease_until=None))
                    if completed.rowcount != 1:
                        db.rollback()
                        raise Cancelled()
                    complete_monitor_run(db, job, status="succeeded")
                    audit(db, user, f"job.{kind}.completed", job_id, {})
                    # Final-gaps (worker C): a reassessment job finishing
                    # is a reassessment result — notify alongside the
                    # audit row, once per job.
                    if kind == "reassessment":
                        notify(db, kind="reassessment_completed",
                               title="Reassessment completed",
                               body=job_message if 'job_message' in dir() else "Completed",
                               link="#/assessments?tab=jobs", record_id=job_id,
                               dedupe_key=f"reassessment_completed:{job_id}",
                               user_id=user)
                    db.commit()
                    return True
                if kind == "local_lab":
                    record = db.merge(record)
                else:
                    db.add(record)
                db.flush()
                if kind in ("analysis", "hardening", "recoverability"):
                    # Step 2a (P1/P2): analysis edges + hardening rows,
                    # in the same transaction as the analysis row.
                    persist_hardening_recommendations(db, record, result)
                    write_analysis_edges(db, record, user)
                completed = db.execute(update(Job).where(Job.id == job_id, Job.status == "running",
                    Job.worker_id == self.identity, Job.cancel_requested.is_(False)).values(
                    result_id=record.id, status="succeeded", progress=100, message="Completed",
                    finished_at=time.time(), lease_until=None))
                if completed.rowcount != 1:
                    db.rollback()
                    raise Cancelled()
                complete_monitor_run(db, job, review_id=record.id if kind == "evidence_review" else None,
                                     status="succeeded")
                audit(db, user, f"job.{kind}.completed", job_id, {"result_id": record.id})
                # Final-gaps (worker C): a lab run whose restore failed
                # is a recovery failure, not a job failure — notify
                # alongside the audit row (no worker-A hook exists, so
                # the lab outcome is the signal; see gaps_notify).
                notify_lab_outcome(db, job_id, user, kind,
                                   result if "result" in dir() else None)
                db.commit()
        except Cancelled:
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job and job.worker_id == self.identity and job.status == "running":
                    job.status, job.message, job.finished_at = "cancelled", "Cancelled", time.time()
                    job.lease_until = None
                    from .database import finish_collection_job
                    finish_collection_job(db, job, "cancelled")
                    complete_monitor_run(db, job, status="cancelled")
                    audit(db, job.created_by, "job.cancelled", job.id)
                    db.commit()
        except Exception as exc:
            # External SDK/config errors may contain identifiers or credential material.
            # Preserve error class and a useful sanitized category, never raw request text.
            category = type(exc).__name__
            safe = {"CloudAccessDisabled": "Free local mode blocks live AWS calls. Import an existing inventory instead.",
                    "CloudCostPolicyChanged": "The free AWS request policy changed. Queue a new collection under the current policy.",
                    "AWSCollectionError": "AWS connection unavailable. Check an existing supported static credential profile and commercial AWS region; no paid service is enabled.",
                    "AWSRequestCostBlocked": "The free AWS request policy blocked this connection. No paid or unverified-cost request is permitted.",
                    "ProfileNotFound": "AWS profile not found on the service host.",
                    "NoCredentialsError": "AWS credentials unavailable. Sign in to the selected local AWS profile.",
                    "UnauthorizedSSOTokenError": "AWS SSO session expired. Sign in to the selected AWS profile.",
                    "EndpointConnectionError": "AWS could not be reached from the service host.",
                    "ValidationError": "Collected data did not meet the inventory contract; review collector coverage.",
                    "ValueError": "The configuration could not be processed; review the connection and contract."}.get(
                        category, f"Job failed ({category}). Review configuration and service logs.")
            logger.error("Job %s failed with %s", job_id, category)
            with self.session_factory() as db:
                job = db.get(Job, job_id)
                if job and job.worker_id == self.identity and job.status == "running":
                    job.status, job.message, job.error = "failed", "Job failed", safe
                    job.finished_at, job.lease_until = time.time(), None
                    from .database import finish_collection_job
                    finish_collection_job(db, job, "failed")
                    complete_monitor_run(db, job, status="failed")
                    audit(db, job.created_by, "job.failed", job.id, {"category": category})
                    # Final-gaps (worker C): notify alongside the audit
                    # row, once per job. A failed reassessment job is
                    # reported as a reassessment failure (not also as a
                    # generic job failure) so one event is one alert.
                    # ("kind" is bound just after the job is fetched;
                    # guard the vanishingly early failure window.)
                    failed_kind = kind if "kind" in dir() else ""
                    if failed_kind == "reassessment":
                        notify(db, kind="reassessment_failed",
                               title="Reassessment failed", body=safe,
                               link="#/assessments?tab=jobs", record_id=job.id,
                               dedupe_key=f"reassessment_failed:{job.id}",
                               user_id=job.created_by)
                    else:
                        notify(db, kind="job_failed",
                               title=f"Job failed ({failed_kind or 'job'})", body=safe,
                               link="#/assessments?tab=jobs", record_id=job.id,
                               dedupe_key=f"job_failed:{job.id}",
                               user_id=job.created_by)
                    db.commit()
        finally:
            done.set()
            heartbeat.join(timeout=1)
        return True

    def loop(self):
        while not self.stopping.is_set():
            try:
                if not self.run_once():
                    self.stopping.wait(1)
            except Exception as exc:
                logger.error("Worker loop error: %s", type(exc).__name__)
                self.stopping.wait(2)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    settings = Settings.from_environment()
    engine, sessions = make_database(settings.database_url)
    if settings.auto_create_schema:
        migrate_database(settings.database_url)
    worker = Worker(sessions, settings)
    try:
        worker.loop()
    except KeyboardInterrupt:
        worker.stop()
