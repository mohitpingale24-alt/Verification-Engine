"""Recovery-aware policy synthesis (P5). Pure, no DB, no I/O, no live AWS.

Joins the two questions the unified graph already answers separately:
what is exposed (P3 exposure findings over stored evidence) and what can
still be recovered (2.0 engine plans over AND/OR recovery requirements).
Given the exposure findings for one inventory and the recovery plans
that protect its resources, propose containment policies that maximise
exposure closed subject to preserving every required recovery plan.

A proposal is a draft. Nothing here applies a policy, touches a live
system, writes an edge, or edits a contract. Application, if it ever
happens, is a separate, human-owned step outside P5.

Two stages, solver then verifier (design section 4):

* Stage 1 — a Z3 Optimize over Booleans, one per candidate control,
  under the hard constraints C1-C5 (design section 2.3). The solver is
  a filter. It never certifies a proposal.
* Stage 2 — re-verification with the real 2.0 engine, supplied by the
  caller as a ``reverify`` callable that applies a candidate's controls
  to a copy of the snapshot and runs ``verify_recoverability`` under
  the same bounds. The re-verification is the verdict.

Every solver call carries an explicit timeout (design section 4.2) and
every result carries a ``method`` tag: ``"proven_optimum"`` only when
the solver returned ``sat`` and the objective's lower bound equals its
upper bound within the deadline, otherwise ``"fallback_estimate"``.

WORKED EXAMPLE — a control mapping to a graph edge (Addendum 325).
The landed candidate sources name no graph edge, so the mapping from
a control to a chain edge is defined here, from the control's own
definition and the engine's atom evaluation, and pinned by
``test_worked_example_control_maps_to_graph_edge``:

  Control ``remove-component:requests-2.28.0@<release-id>`` (kind
  ``"mapping_table"``, provenance ``"mapping_table"``) invalidates the
  stored CONTAINS edge from SBOM scan ``<scan-id>`` to component
  ``requests 2.28.0`` — one chain edge of the exposure finding for
  advisory ``GHSA-9hjg-9r4m-mvj7`` on that release. Breaking that edge
  closes the finding: the chain no longer forms (the finding's
  ``evidence.edge_ids`` name the edge, and the control names the same
  id).

  The control touches no recovery atom. Derivation, atom kind by atom
  kind, from ``recoverability.py``:

  * ``recovery_point`` (``_point_status``): needs the backup resource
    present, status COMPLETED/AVAILABLE, type EBS/EC2, RPO met. The
    control deletes no backup, disables no storage, and removes no
    restore path; a scan-to-component edge is none of those things.
  * ``key`` (``_key_status``): needs the KMS key usable, or Disabled /
    PendingDeletion with the trusted team's repair (``kms:CancelKeyDeletion``
    / ``kms:EnableKey`` via ``trusted_closure``) available. The control
    performs no KMS action and denies no action, so it removes no
    repair path.
  * ``recovery_authority`` (``_authority_status``): needs a trusted
    principal able to ``backup:StartRestoreJob`` and ``iam:PassRole``
    the restore role. The control touches no principal and no role.
  * ``association`` (``_association_status``): needs the recovery point
    associated with the declared workload (a stored ``backed_up_by``
    fact or a matching resource ARN). A scan chain edge records no
    workload association.
  * ``destination`` / ``validation_contract`` (shared, C2): the control
    names no destination edge and no validation edge; a chain edge is
    never a destination or validation edge, so C2 is satisfied by
    construction.

  Second worked case — a landed control, for contrast:
  ``protect-key:key-x`` (``candidate_controls``, ``hardening.py``)
  denies ``kms:DisableKey``, ``kms:ScheduleKeyDeletion`` and
  ``kms:PutKeyPolicy`` for the compromised principal on key-x. In the
  E06 trap the engine's witness is a single ``kms:DisableKey`` on
  key-x and the minimum killing set is ``["key:key-x"]``; denying that
  action removes the falsifying step while leaving the trusted team's
  repair (``kms:EnableKey`` / ``kms:CancelKeyDeletion``, which the
  control does not deny, and which belong to the trusted principal,
  not the compromised one) intact — so the control protects the
  ``key`` atom. It names NO graph edge and closes NO finding: it is an
  atom control, listed under ``available_controls`` with
  ``findings_closed == []``. That is the Addendum 325 finding made
  visible in the output: no landed control names a graph edge.

Mapping-table controls are never presented as landed controls: every
control carries a ``provenance`` field (``"landed"`` or
``"mapping_table"``), and every proposal records the provenance of
each of its cuts.
"""

from __future__ import annotations

import hashlib
import json
from time import monotonic

try:
    import z3
except ImportError:  # The packaged project installs z3-solver; bounded
    z3 = None  # enumeration provides estimates when it is absent.

# --- Named constants (design section 5.4) -----------------------------------

SOLVER_PER_CALL_TIMEOUT_MS = 30_000
SYNTHESIS_DEADLINE_CAP_SECONDS = 300
REVERIFY_CAP = 5
ALTERNATIVES_RETURNED = 5
PREVIEW_DEADLINE_SECONDS = 10

MAX_GRAPH_NODES = 2_000
MAX_GRAPH_EDGES = 4_000
MAX_FINDINGS = 500
MAX_KILLING_SETS = 64  # Engine-owned (recoverability.MAX_KILLING_SETS); reference only.

# Bounded-enumeration fallback (section 4.2): the most subsets the
# fallback ever evaluates before it stops and says so.
MAX_FALLBACK_SUBSETS = 65_536

# Stage 2 stops starting new re-verifications when less than this
# remains of the overall deadline; the un-attempted candidates are
# reported as not_attempted with reason "deadline".
STAGE2_RESERVE_SECONDS = 1.0

SUPPORTED_GRAPH_SCHEMA_VERSION = 7
SUPPORTED_GRAPH_SCOPE = "saved_inventory_evidence"
SUPPORTED_EXPOSURE_SCHEMA_VERSION = 7
SUPPORTED_EXPOSURE_SCOPE = "vulnerability_exposure"

# Repair / required actions of the engine's atom evaluation. A cut that
# denies one of these for a trusted actor removes the trusted team's
# repair path (C3) or breaks a shared atom (C2, for validation
# required actions). Derived from recoverability.py: _key_status
# (kms:CancelKeyDeletion, kms:EnableKey), trusted_closure (role
# acquisition via sts:AssumeRole), _authority_status
# (backup:StartRestoreJob, iam:PassRole), _validation_status
# (the contract's required_actions, supplied per plan set).
REPAIR_ACTIONS = frozenset({
    "kms:CancelKeyDeletion",
    "kms:EnableKey",
    "sts:AssumeRole",
    "backup:StartRestoreJob",
    "iam:PassRole",
})

SHARED_ATOM_KINDS = frozenset({"destination", "validation_contract"})

# Chain-edge roles of an exposure finding (P3 slice 1 + slice 1b). A
# finding's chain is three edges, or four with a followed hop.
CHAIN_ROLES = ("affects", "contains", "has_scan", "followed_contains")

COST_NOTE = (
    "Estimated remediation cost in control-weight units. Not a monetary "
    "quote, not a time estimate, not a commitment. The weights are the "
    "hardening weights; changing them changes the ranking's last "
    "tie-break only, never the hard constraints."
)

MODELED_STATEMENT = (
    "Modeled correlation over stored evidence — not an observed compromise. "
    "A proposal closes a finding by invalidating a stored chain edge; it "
    "does not state that a vulnerability was reached, exploited, or that "
    "any workload is compromised."
)

_WOULD_NEED_WORKLOAD = (
    "CONTAINS or DEPENDS_ON edge from a workload to this release"
)


class SynthesisError(ValueError):
    """The synthesis inputs are inconsistent or unsupported."""


class SynthesisLimitError(SynthesisError):
    """A synthesis input exceeds its bound; nothing partial is returned."""


class _Unknown(Exception):
    """Internal: a stage returned unknown with its reason."""

    def __init__(self, reason: str, stage: str):
        super().__init__(reason)
        self.reason = reason
        self.stage = stage


# --- Input validation --------------------------------------------------------


def _require_str(value, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise SynthesisError(f"{field} must be a non-empty string")
    return value


def _require_list(value, field: str) -> list:
    if not isinstance(value, list):
        raise SynthesisError(f"{field} must be a list")
    return value


def validate_graph(graph: dict) -> dict:
    """Validate an inventory security-graph response (schema 7).

    Returns a normalised view: nodes and edges indexed by id, plus the
    graph fingerprint. Raises SynthesisError on a wrong schema/scope
    or a malformed record, SynthesisLimitError over the caps. A
    malformed individual record is skipped and counted, exactly as the
    projection and the correlator treat one.
    """
    if not isinstance(graph, dict):
        raise SynthesisError("Synthesis needs an inventory security-graph response object")
    if graph.get("schema_version") != SUPPORTED_GRAPH_SCHEMA_VERSION:
        raise SynthesisError(
            f"Unsupported security-graph schema version: {graph.get('schema_version')!r} "
            f"(this synthesis supports {SUPPORTED_GRAPH_SCHEMA_VERSION})")
    if graph.get("scope") != SUPPORTED_GRAPH_SCOPE:
        raise SynthesisError(
            f"Unsupported security-graph scope: {graph.get('scope')!r} "
            f"(this synthesis takes an inventory security graph, scope "
            f"{SUPPORTED_GRAPH_SCOPE!r})")
    nodes_in = graph.get("nodes")
    edges_in = graph.get("edges")
    if not isinstance(nodes_in, list) or not isinstance(edges_in, list):
        raise SynthesisError("Inventory security-graph response needs list 'nodes' and 'edges'")
    if len(nodes_in) > MAX_GRAPH_NODES or len(edges_in) > MAX_GRAPH_EDGES:
        raise SynthesisLimitError("Inventory security-graph response exceeds the synthesis bounds")
    attribution = graph.get("attribution")
    if not isinstance(attribution, dict) or not isinstance(attribution.get("projection_sha256"), str):
        raise SynthesisError(
            "Inventory security-graph response needs attribution.projection_sha256: "
            "every proposal records the fingerprint of the graph it was computed from")

    nodes: dict[str, dict] = {}
    unparsable_nodes = 0
    for raw in nodes_in:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            unparsable_nodes += 1
            continue
        nodes[raw["id"]] = raw
    edges: dict[str, dict] = {}
    unparsable_edges = 0
    for raw in edges_in:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            unparsable_edges += 1
            continue
        edges[raw["id"]] = raw
    return {
        "nodes": nodes,
        "edges": edges,
        "fingerprint": attribution["projection_sha256"],
        "as_of": graph.get("as_of"),
        "inventory_id": (graph.get("inventory") or {}).get("id") if isinstance(graph.get("inventory"), dict) else None,
        "unparsable_nodes": unparsable_nodes,
        "unparsable_edges": unparsable_edges,
    }


def validate_findings(output: dict, edges: dict) -> list[dict]:
    """Validate a correlate_exposure output against the graph's edges.

    A finding's chain is three edges, or four with a followed hop
    (slice 1b); every chain edge id must be a real edge in the graph,
    and a followed hop's edge id must be the fourth chain edge.
    Raises SynthesisError on an inconsistent finding, SynthesisLimitError
    over MAX_FINDINGS. Findings carry no invented severity, fixed
    version, or provenance: absent values stay absent.
    """
    if not isinstance(output, dict):
        raise SynthesisError("Synthesis needs a correlate_exposure output object")
    if output.get("schema_version") != SUPPORTED_EXPOSURE_SCHEMA_VERSION:
        raise SynthesisError(
            f"Unsupported exposure schema version: {output.get('schema_version')!r} "
            f"(this synthesis supports {SUPPORTED_EXPOSURE_SCHEMA_VERSION})")
    if output.get("scope") != SUPPORTED_EXPOSURE_SCOPE:
        raise SynthesisError(
            f"Unsupported exposure scope: {output.get('scope')!r} "
            f"(this synthesis takes exposure findings, scope "
            f"{SUPPORTED_EXPOSURE_SCOPE!r})")
    findings_in = output.get("findings")
    if not isinstance(findings_in, list):
        raise SynthesisError("Exposure output needs a list 'findings'")
    if len(findings_in) > MAX_FINDINGS:
        raise SynthesisLimitError(
            f"Exposure output holds {len(findings_in)} findings, above the "
            f"{MAX_FINDINGS} bound; nothing partial is returned")

    findings: list[dict] = []
    for raw in findings_in:
        if not isinstance(raw, dict):
            raise SynthesisError("Exposure finding must be an object")
        finding_id = _require_str(raw.get("id"), "finding.id")
        evidence = raw.get("evidence")
        if not isinstance(evidence, dict):
            raise SynthesisError(f"Finding {finding_id} needs an 'evidence' object")
        edge_ids = _require_list(evidence.get("edge_ids"), f"finding {finding_id} evidence.edge_ids")
        if len(edge_ids) not in (3, 4) or not all(isinstance(e, str) for e in edge_ids):
            raise SynthesisError(
                f"Finding {finding_id} needs a chain of 3 edges, or 4 with a followed hop")
        for edge_id in edge_ids:
            if edge_id not in edges:
                raise SynthesisError(
                    f"Finding {finding_id} names chain edge {edge_id!r}, "
                    "which is not an edge in the graph response")
        followed_hop = raw.get("followed_hop")
        if followed_hop is not None:
            if not isinstance(followed_hop, dict) or not isinstance(followed_hop.get("edge_id"), str):
                raise SynthesisError(f"Finding {finding_id} has a malformed followed_hop")
            if len(edge_ids) != 4 or followed_hop["edge_id"] != edge_ids[3]:
                raise SynthesisError(
                    f"Finding {finding_id} has a followed hop whose edge id is not "
                    "the fourth chain edge")
        elif len(edge_ids) != 3:
            raise SynthesisError(
                f"Finding {finding_id} has a 4-edge chain with no followed_hop")
        vulnerability = raw.get("vulnerability")
        if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("advisory_id"), str):
            raise SynthesisError(f"Finding {finding_id} needs vulnerability.advisory_id")
        affected = raw.get("affected_resource")
        if not isinstance(affected, dict) or not isinstance(affected.get("id"), str):
            raise SynthesisError(f"Finding {finding_id} needs affected_resource.id")
        findings.append(raw)
    return findings


def validate_plan_sets(plan_sets: list) -> list[dict]:
    """Validate the recovery-plan input: one entry per protected resource.

    Each entry carries the contract id, the baseline verdict, the engine
    bounds the re-verification must inherit, and the exported plans
    (each plan's atoms, shared atoms included). A resource with zero
    plans is a legitimate input — its C1 constraint is unsatisfiable
    and the conflict explainer says so — not a validation error.
    """
    if not isinstance(plan_sets, list):
        raise SynthesisError("Synthesis needs a list of plan sets, one per protected resource")
    validated: list[dict] = []
    for entry in plan_sets:
        if not isinstance(entry, dict):
            raise SynthesisError("A plan set must be an object")
        resource_id = _require_str(entry.get("resource_id"), "plan set resource_id")
        contract_id = _require_str(entry.get("contract_id"), "plan set contract_id")
        bounds = entry.get("bounds")
        if not isinstance(bounds, dict):
            raise SynthesisError(f"Plan set for {resource_id} needs a 'bounds' object")
        for key in ("attack_depth", "recovery_depth", "max_states", "timeout_seconds"):
            if key not in bounds:
                raise SynthesisError(f"Plan set for {resource_id} needs bounds.{key}")
        plans = _require_list(entry.get("plans"), f"plan set for {resource_id} plans")
        norm_plans = []
        for plan in plans:
            if not isinstance(plan, dict):
                raise SynthesisError(f"Plan set for {resource_id} holds a malformed plan")
            backup_id = _require_str(plan.get("backup_id"), "plan backup_id")
            atoms = _require_list(plan.get("atoms"), f"plan {backup_id} atoms")
            norm_atoms = []
            for atom in atoms:
                if not isinstance(atom, dict):
                    raise SynthesisError(f"Plan {backup_id} holds a malformed atom")
                atom_id = _require_str(atom.get("id"), "atom id")
                kind = _require_str(atom.get("kind"), f"atom {atom_id} kind")
                norm_atoms.append({
                    "id": atom_id, "kind": kind,
                    "resource_id": atom.get("resource_id"),
                })
            norm_plans.append({"backup_id": backup_id, "atoms": norm_atoms})
        validation_actions = entry.get("validation_actions") or []
        if not isinstance(validation_actions, list):
            raise SynthesisError(f"Plan set for {resource_id} needs validation_actions as a list")
        validated.append({
            "resource_id": resource_id,
            "contract_id": contract_id,
            "baseline_verdict": entry.get("baseline_verdict"),
            "bounds": bounds,
            "plans": norm_plans,
            "validation_actions": validation_actions,
        })
    return validated


def validate_controls(controls: list) -> list[dict]:
    """Validate the candidate-control input shape.

    Every control names its provenance (``"landed"`` or
    ``"mapping_table"``), the graph edge ids it removes or invalidates
    (possibly empty for an atom control), the IAM actions it denies
    (possibly empty), the atoms it directly falsifies as declared from
    the mapping table (possibly empty), and its hardening cost (a number
    or None when the weight is absent). A duplicate id or a missing
    provenance is an input error, not a silent default.
    """
    if not isinstance(controls, list):
        raise SynthesisError("Synthesis needs a list of candidate controls")
    seen: set[str] = set()
    validated: list[dict] = []
    for raw in controls:
        if not isinstance(raw, dict):
            raise SynthesisError("A candidate control must be an object")
        control_id = _require_str(raw.get("id"), "control id")
        if control_id in seen:
            raise SynthesisError(f"Duplicate control id: {control_id}")
        seen.add(control_id)
        provenance = raw.get("provenance")
        if provenance not in ("landed", "mapping_table"):
            raise SynthesisError(
                f"Control {control_id} needs provenance 'landed' or 'mapping_table'")
        edge_ids = raw.get("edge_ids") or []
        if not isinstance(edge_ids, list) or not all(isinstance(e, str) for e in edge_ids):
            raise SynthesisError(f"Control {control_id} needs edge_ids as a list of strings")
        denies = raw.get("denies_actions") or []
        if not isinstance(denies, list):
            raise SynthesisError(f"Control {control_id} needs denies_actions as a list")
        norm_denies = []
        for deny in denies:
            if not isinstance(deny, dict) or not isinstance(deny.get("action"), str):
                raise SynthesisError(f"Control {control_id} holds a malformed denied action")
            norm_denies.append({
                "action": deny["action"],
                "principal_arn": deny.get("principal_arn"),
                "resource_arn": deny.get("resource_arn"),
            })
        falsifies = raw.get("falsifies_atoms") or []
        if not isinstance(falsifies, list) or not all(isinstance(a, str) for a in falsifies):
            raise SynthesisError(f"Control {control_id} needs falsifies_atoms as a list of strings")
        cost = raw.get("cost")
        if cost is not None and not isinstance(cost, (int, float)):
            raise SynthesisError(f"Control {control_id} needs cost as a number or None")
        validated.append({
            "id": control_id,
            "kind": raw["kind"] if isinstance(raw.get("kind"), str) else None,
            "provenance": provenance,
            "title": raw.get("title"),
            "release_id": raw.get("release_id"),
            "target_version": raw.get("target_version"),
            "edge_ids": list(edge_ids),
            "denies_actions": norm_denies,
            "falsifies_atoms": list(falsifies),
            "cost": cost,
        })
    return validated


# --- Atom-to-cut mapping (design section 3.2) --------------------------------
#
# The table is the bridge between the solver's Booleans and the engine's
# states. It is conservative by construction: a cut touches an atom when
# it MAY falsify it or remove its repair path. Over-approximation only
# ever rejects a proposal (fail closed); under-approximation would
# certify a proposal that breaks recovery.
#
# The table as data: for each atom kind, the engine function that
# evaluates it and the ways a cut can touch it. A cut touches an atom
# in exactly two ways:
#
#   * "falsifies" — the cut directly falsifies the atom (it deletes the
#     key, deletes the recovery point, removes the workload
#     association, removes the authority path). Declared by the caller
#     from the table (``falsifies_atoms``); the module checks each
#     named atom exists in the plans, and refuses a cut that names a
#     shared atom (C2).
#   * "removes_repair" — the cut denies a repair / required action for
#     a trusted actor (C3). Derived by the module from the control's
#     denied actions against REPAIR_ACTIONS plus the contract's
#     validation required actions. Resource scope is NOT evaluated: a
#     deny of a repair action for a trusted principal (or an unknown
#     principal set) counts as touching the repair path regardless of
#     resource. This over-approximates; it can only reject controls,
#     never certify a breaking one.
#
# Breaking a chain edge touches no atom (the worked example above):
# a chain edge (AFFECTS / CONTAINS / HAS_SCAN / followed CONTAINS) is
# scan evidence, not a recovery requirement, and no atom evaluation
# reads one. A control that names only chain edges therefore has
# ``touches == set()`` unless it also declares falsifies_atoms or
# denies a repair action.
#
# The table itself is a pinned artifact (design section 9.1): its
# content is hashed with the module, so a mapping change is a
# fingerprint change.

# atom kind -> (engine evaluator, falsifying cut, repair actions removed)
MAPPING_TABLE = {
    "recovery_point": {
        "evaluator": "recoverability._point_status",
        "falsified_by": "deletes, disables, or makes unrestorable the recovery point or its storage; removes the restore path for its resource type",
        "repair_actions": (),
    },
    "key": {
        "evaluator": "recoverability._key_status",
        "falsified_by": "deletes the key",
        "repair_actions": ("kms:CancelKeyDeletion", "kms:EnableKey"),
    },
    "recovery_authority": {
        "evaluator": "recoverability._authority_status",
        "falsified_by": "removes the trusted principal's assume-role path or the service-role trust the restore needs",
        "repair_actions": ("sts:AssumeRole", "backup:StartRestoreJob", "iam:PassRole"),
    },
    "association": {
        "evaluator": "recoverability._association_status",
        "falsified_by": "removes the workload association (the association is a stored fact; a cut that deletes it kills the plan)",
        "repair_actions": (),
    },
    "destination": {
        "evaluator": "recoverability._destination_status",
        "falsified_by": "never admissible (C2: shared atom)",
        "repair_actions": (),
    },
    "validation_contract": {
        "evaluator": "recoverability._validation_status",
        "falsified_by": "never admissible (C2: shared atom)",
        "repair_actions": (),
    },
}


def mapping_table_fingerprint() -> str:
    """Hash of the mapping table as pinned data (design section 9.1)."""
    material = json.dumps(MAPPING_TABLE, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _denies_repair_action(control: dict, trusted_principals, validation_actions: list) -> str | None:
    """Name the repair / required action a control removes, if any.

    Returns a plain-words reason, or None. A deny counts when its
    action is a repair action (or a validation required action) and its
    principal is a trusted actor — or the trusted set is unknown, in
    which case the deny is treated as touching the repair path (fail
    closed). A deny aimed at a principal outside the trusted set does
    not remove the trusted team's repair path: the boundary applies to
    the principal it names, not to the recovery team.
    """
    repair_actions = set(REPAIR_ACTIONS)
    for required in validation_actions:
        if isinstance(required, dict) and isinstance(required.get("action"), str):
            repair_actions.add(required["action"])
    for deny in control["denies_actions"]:
        action = deny["action"]
        if action not in repair_actions:
            continue
        principal = deny.get("principal_arn")
        if trusted_principals is None:
            return (f"denies repair action {action} and the trusted principal set "
                    "is unavailable, so the repair path cannot be shown intact")
        if principal is None or principal in trusted_principals:
            return f"denies repair action {action} for a trusted actor"
    return None


def classify_control(control: dict, *, graph_edges: dict, findings: list[dict],
                     plan_atoms: dict[str, dict], trusted_principals,
                     validation_actions: list) -> dict:
    """Classify one candidate control against the mapping table.

    Returns the control with its grounding: the findings its edges
    close, the atoms it touches, and an exclusion reason (or None when
    it is admissible). Exclusions are recorded, never silent:
    ``unknown_edge`` (names an edge id absent from the graph),
    ``closes_no_finding`` (names only edges in no finding chain),
    ``unmappable_effect`` (declares an atom that is not in the plans),
    ``touches_shared_atom`` (C2: names a shared atom, or denies a
    validation required action), ``removes_repair_action`` (C3),
    ``repair_action_not_a_cut`` (a defender repair action, which
    restores an atom rather than removing or invalidating evidence),
    ``no_effect`` (names no edge, denies nothing, falsifies nothing).
    """
    control_id = control["id"]
    edge_ids = control["edge_ids"]

    if control.get("kind") == "defender_repair":
        return _classified(control, [], set(), "repair_action_not_a_cut")

    # Grounding: every named edge must be a real graph edge, and at
    # least one named edge must belong to a finding chain — otherwise
    # the control closes nothing and is not a cut.
    for edge_id in edge_ids:
        if edge_id not in graph_edges:
            return _classified(control, [], set(), "unknown_edge")
    if control.get("kind") == "upgrade_component" and (
            not isinstance(control.get("release_id"), str) or
            not isinstance(control.get("target_version"), str) or
            any(graph_edges[edge_id].get("type") != "AFFECTS" for edge_id in edge_ids)):
        return _classified(control, [], set(), "invalid_upgrade_scope")
    findings_closed: list[str] = []
    if edge_ids:
        for finding in findings:
            evidence = finding.get("evidence") or {}
            if control.get("kind") == "upgrade_component" and evidence.get("release_node_id") != control["release_id"]:
                continue
            chain = evidence.get("edge_ids") or []
            if any(edge_id in chain for edge_id in edge_ids):
                findings_closed.append(finding["id"])
        if not findings_closed:
            return _classified(control, [], set(), "closes_no_finding")

    # Atom touches, declared and derived.
    touches: set[str] = set()
    for atom_id in control["falsifies_atoms"]:
        atom = plan_atoms.get(atom_id)
        if atom is None:
            return _classified(control, findings_closed, set(), "unmappable_effect")
        if atom["kind"] in SHARED_ATOM_KINDS:
            return _classified(control, findings_closed, set(), "touches_shared_atom")
        touches.add(atom_id)

    repair_reason = _denies_repair_action(control, trusted_principals, validation_actions)
    if repair_reason is not None:
        # A deny of a validation required action breaks the shared
        # validation atom (C2); any other repair action is C3.
        denied = {deny["action"] for deny in control["denies_actions"]}
        validation_names = {a.get("action") for a in validation_actions
                            if isinstance(a, dict)}
        if denied & validation_names:
            return _classified(control, findings_closed, set(), "touches_shared_atom")
        return _classified(control, findings_closed, set(), "removes_repair_action")

    if not edge_ids and not control["denies_actions"] and not control["falsifies_atoms"]:
        return _classified(control, [], set(), "no_effect")

    return _classified(control, findings_closed, touches, None)


def _classified(control: dict, findings_closed: list, touches: set, excluded_reason) -> dict:
    return {
        "control": control,
        "edge_ids": list(control["edge_ids"]),
        "findings_closed": findings_closed,
        "touches": touches,
        "excluded_reason": excluded_reason,
    }


# --- Stage 1: Z3 Optimize over the Boolean encoding (design section 4) -------


CONTROL_PREFERENCE = {"upgrade_component": 0, "remove_component": 1, "undeploy": 2}


def _ranking_key(candidate: dict) -> tuple:
    """The design section 2.2 order: findings closed (desc), advisories
    closed (desc), cuts (asc), estimated cost (asc, unknown cost sorts
    last), sorted cut-id list (lexicographic)."""
    cost = candidate["cost_total"]
    cost_key = (0, cost) if cost is not None else (1, 0)
    return (-len(candidate["findings_closed"]), -len(candidate["advisories_closed"]),
            len(candidate["cut_ids"]), cost_key,
            sum(CONTROL_PREFERENCE.get(cut.get("kind"), 1) for cut in candidate.get("cuts", [])),
            sorted(candidate["cut_ids"]))


def _tie_information(ranked: list[dict]) -> dict | None:
    """Tie facts for a ranked candidate list (D2 spec section 3.4).

    The list is already sorted by _ranking_key. A genuine tie is two
    or more candidates sharing the top hard key: findings closed,
    advisories closed, cut count, cost (ranking-key elements 0-3).
    The tie is broken by the kind preference (element 4) when the
    tied candidates' preference sums differ, else by the
    lexicographic cut-id order (element 5). Returns None when the
    top candidate is strictly ahead on the hard criteria, or when
    fewer than two candidates are ranked. The field names match the
    D2 spec's structured form (tie_broken_by,
    tied_alternative_count); cost is None when unknown. Pure: reads
    the records, changes nothing. Called by _stage1_result (the
    Stage-1 ranking) and by synthesize (the verified population,
    overriding the Stage-1 tie) — D2 Hold 35.
    """
    if len(ranked) < 2:
        return None
    hard = _ranking_key(ranked[0])[:4]
    tied = [c for c in ranked if _ranking_key(c)[:4] == hard]
    if len(tied) < 2:
        return None
    preference_sums = {_ranking_key(c)[4] for c in tied}
    return {
        "tied_alternative_count": len(tied),
        "findings_closed_count": len(ranked[0]["findings_closed"]),
        "advisories_closed_count": len(ranked[0]["advisories_closed"]),
        "cost": ranked[0]["cost_total"],
        "tie_broken_by": "kind_preference" if len(preference_sums) > 1 else "lexicographic",
    }


def _candidate_record(cut_ids: list[str], classified: dict, findings: list[dict],
                      findings_closed: set[str]) -> dict:
    """One Stage-1 candidate in the ranking shape of section 5.2."""
    finding_by_id = {f["id"]: f for f in findings}
    advisories_closed: list[str] = []
    by_advisory: dict[str, list[str]] = {}
    for finding in findings:
        advisory = (finding.get("vulnerability") or {}).get("advisory_id")
        by_advisory.setdefault(advisory, []).append(finding["id"])
    for advisory, ids in by_advisory.items():
        if ids and all(i in findings_closed for i in ids):
            advisories_closed.append(advisory)
    cuts = []
    for control_id in cut_ids:
        entry = classified[control_id]
        cuts.append({
            "control_id": control_id,
            "provenance": entry["control"]["provenance"],
            "kind": entry["control"].get("kind"),
            **({"release_id": entry["control"]["release_id"],
                "target_version": entry["control"]["target_version"],
                "rescan_required": True} if entry["control"].get("kind") == "upgrade_component" else {}),
            "edge_ids": sorted(entry["edge_ids"]),
            "findings_closed": sorted(
                f for f in entry["findings_closed"] if f in findings_closed),
        })
    cost = estimate_cost([classified[c]["control"] for c in cut_ids])
    touches: set[str] = set()
    for control_id in cut_ids:
        touches.update(classified[control_id]["touches"])
    return {
        "cut_ids": sorted(cut_ids),
        "cuts": cuts,
        "touches": sorted(touches),
        "findings_closed": sorted(findings_closed),
        "advisories_closed": sorted(advisories_closed),
        "cost_total": cost["total_weight"],
        "cost_lower_bound": cost["lower_bound"],
        "cost": cost,
        "verification": "not re-verified",
    }


def _evaluate_subset(cut_ids: list[str], classified: dict, plan_sets: list[dict],
                     findings: list[dict]) -> dict | None:
    """Pure-Boolean evaluation of one cut set: None when it violates C1
    or closes no finding, else its candidate record."""
    selected = set(cut_ids)
    findings_closed: set[str] = set()
    for control_id in selected:
        findings_closed.update(classified[control_id]["findings_closed"])
    if not findings_closed:
        return None
    touched: set[str] = set()
    for control_id in selected:
        touched.update(classified[control_id]["touches"])
    for plan_set in plan_sets:
        survives = False
        for plan in plan_set["plans"]:
            if all(atom["id"] not in touched for atom in plan["atoms"]):
                survives = True
                break
        if not survives:
            return None
    return _candidate_record(cut_ids, classified, findings, findings_closed)


def _fallback_enumeration(classified: dict, plan_sets: list[dict], findings: list[dict],
                          cap: int) -> tuple[list[dict], str, bool]:
    """Bounded enumeration over the candidate subsets (section 4.2).

    Exhaustive when the subset count fits the cap; otherwise a greedy
    construction (repeatedly add the single control with the best
    marginal ranking gain while C1 holds) plus the subsets found along
    the greedy path. Either way the result is labelled
    ``fallback_estimate`` — it is never presented as optimal.
    """
    control_ids = sorted(classified)
    total_subsets = 1 << len(control_ids)
    candidates: list[dict] = []
    exhaustive = total_subsets <= cap
    if exhaustive:
        subsets = []
        for mask in range(total_subsets):
            subsets.append([control_ids[i] for i in range(len(control_ids))
                            if mask & (1 << i)])
    else:
        # Greedy path: start empty, add the best marginal control while
        # the findings closed still grow and C1 holds.
        subsets = [[]]
        current: list[str] = []
        while True:
            best = None
            best_record = None
            for control_id in control_ids:
                if control_id in current:
                    continue
                record = _evaluate_subset(current + [control_id], classified, plan_sets, findings)
                if record is None:
                    continue
                key = _ranking_key(record)
                if best_record is None or key < _ranking_key(best_record):
                    best, best_record = control_id, record
            if best is None:
                break
            current = sorted(current + [best])
            subsets.append(list(current))
    for subset in subsets:
        record = _evaluate_subset(subset, classified, plan_sets, findings)
        if record is not None:
            candidates.append(record)
    candidates.sort(key=_ranking_key)
    return candidates[:ALTERNATIVES_RETURNED], "bounded_enumeration", exhaustive


def _solve_with_z3(classified: dict, plan_sets: list[dict], findings: list[dict],
                   *, deadline: float, solver_timeout_ms: int) -> tuple[list[dict], str]:
    """Stage 1 via Z3 Optimize: sequential lexicographic optimisation
    (design section 4.1), then blocking-constraint enumeration of the
    top candidates (section 4.3).

    Returns (candidates, method). Raises _Unknown on a solver timeout
    or an inconclusive answer; the caller falls back to bounded
    enumeration. The optimisation levels, in order: findings closed,
    advisories closed, cuts, controls with unknown weight, known-weight
    sum, lexicographically smallest sorted cut-id list. The two cost
    sub-levels implement "lowest estimated remediation cost" with
    unknown weights sorting after known weights.
    """
    if z3 is None:
        raise _Unknown("Z3 is unavailable", "stage1")
    control_ids = sorted(classified)
    variables = {c: z3.Bool(f"cut_{i}") for i, c in enumerate(control_ids)}

    # Per-finding closure: a finding is closed when at least one of its
    # chain edges is cut by a selected control.
    finding_closed_var: dict[str, object] = {}
    for finding in findings:
        closers = [variables[c] for c in control_ids
                   if finding["id"] in classified[c]["findings_closed"]]
        finding_closed_var[finding["id"]] = z3.Or(closers) if closers else z3.BoolVal(False)
    # z3.Sum([]) is the Python int 0, not an expression, and Optimize
    # rejects it; every level keeps an expression even when its term
    # list is empty (all controls weighted, no advisories, and so on).
    def _sum(terms, zero):
        return z3.Sum(terms) if terms else zero

    findings_total = _sum([z3.If(v, 1, 0) for v in finding_closed_var.values()],
                          z3.IntVal(0))

    by_advisory: dict[str, list[str]] = {}
    for finding in findings:
        advisory = (finding.get("vulnerability") or {}).get("advisory_id")
        by_advisory.setdefault(advisory, []).append(finding["id"])
    advisory_closed_var: dict[str, object] = {}
    for advisory, ids in by_advisory.items():
        advisory_closed_var[advisory] = z3.And([finding_closed_var[i] for i in ids])
    advisories_total = _sum([z3.If(v, 1, 0) for v in advisory_closed_var.values()],
                            z3.IntVal(0))

    cuts_total = _sum([z3.If(v, 1, 0) for v in variables.values()], z3.IntVal(0))
    unknown_weight_total = _sum([
        z3.If(variables[c], 1, 0) for c in control_ids
        if classified[c]["control"]["cost"] is None], z3.IntVal(0))
    known_cost_total = _sum([
        z3.If(variables[c], z3.RealVal(str(classified[c]["control"]["cost"])), 0)
        for c in control_ids
        if classified[c]["control"]["cost"] is not None], z3.RealVal(0))

    preference_total = _sum([
        z3.If(variables[c], CONTROL_PREFERENCE.get(classified[c]["control"].get("kind"), 1), 0)
        for c in control_ids], z3.IntVal(0))

    def _remaining_ms() -> int:
        return int((deadline - monotonic()) * 1000)

    def _call_timeout_ms() -> int:
        return min(_remaining_ms(), solver_timeout_ms)

    # Hard constraints, each guarded by an assumption literal so an
    # UNSAT answer names the blocking set (section 5.1).
    opt = z3.Optimize()
    assumptions: dict[str, object] = {}
    opt.add(z3.Implies(
        assumptions.setdefault("closure", z3.Bool("assume_closure")),
        findings_total >= 1))
    for plan_set in plan_sets:
        name = f"c1_{plan_set['resource_id']}"
        literal = z3.Bool(f"assume_{name}")
        assumptions[name] = literal
        survivors = []
        for plan in plan_set["plans"]:
            touchers = [variables[c] for c in control_ids
                        if any(atom["id"] in classified[c]["touches"]
                               for atom in plan["atoms"])]
            survivors.append(z3.And([z3.Not(v) for v in touchers]) if touchers
                             else z3.BoolVal(True))
        opt.add(z3.Implies(literal, z3.Or(survivors) if survivors else z3.BoolVal(False)))

    timeout_ms = _call_timeout_ms()
    if timeout_ms < 1:
        raise _Unknown("solver timeout: no time remains in the deadline", "stage1")
    opt.set(timeout=timeout_ms)
    answer = opt.check(list(assumptions.values()))
    if answer == z3.unknown:
        raise _Unknown("solver inconclusive", "stage1")
    if answer == z3.unsat:
        core = {str(literal) for literal in opt.unsat_core()}
        raise _Unsat(core)
    # The core check is done; enforce the guarded constraints for the
    # optimisation by asserting every assumption literal.
    for literal in assumptions.values():
        opt.add(literal)

    candidates: list[dict] = []
    proven = True
    for _round in range(REVERIFY_CAP):
        if _remaining_ms() < 1:
            if candidates:
                return candidates, "fallback_estimate"
            raise _Unknown("solver timeout: no time remains in the deadline", "stage1")
        opt.push()
        try:
            level_values = _optimise_levels(
                opt, findings_total, advisories_total, cuts_total,
                unknown_weight_total, known_cost_total, preference_total,
                _call_timeout_ms)
            chosen = _lex_smallest_cut_ids(
                opt, variables, control_ids, level_values["cuts"].as_long(),
                _call_timeout_ms)
            timeout_ms = _call_timeout_ms()
            if timeout_ms < 1:
                raise _Unknown("solver timeout: no time remains in the deadline", "stage1")
            opt.set(timeout=timeout_ms)
            if opt.check() != z3.sat:
                raise _Unknown("solver could not confirm the selected cut set", "stage1")
            closed_ids: set[str] = set()
            for control_id in chosen:
                closed_ids.update(classified[control_id]["findings_closed"])
            record = _candidate_record(chosen, classified, findings, closed_ids)
        except _Unknown:
            opt.pop()
            if candidates:
                return candidates, "fallback_estimate"
            raise
        except _NoMoreCandidates:
            # The blocking constraints exhausted the feasible set: every
            # remaining assignment was already enumerated.
            opt.pop()
            return candidates, ("proven_optimum" if proven and candidates
                                else "fallback_estimate")
        opt.pop()
        candidates.append(record)
        # Block this exact assignment and enumerate the next candidate.
        opt.add(z3.Or([z3.Not(variables[c]) if c in chosen else variables[c]
                       for c in control_ids]))
    return candidates, ("proven_optimum" if proven else "fallback_estimate")


def _optimise_levels(opt, findings_total, advisories_total, cuts_total,
                     unknown_weight_total, known_cost_total, preference_total, call_timeout_ms):
    """Sequential lexicographic optimisation, one level at a time.

    Each level fixes its objective to its proven optimum before the
    next level runs. Raises _Unknown when a level cannot be proven
    within its timeout; returns the fixed level values. An UNSAT answer
    here means the blocking constraints exhausted the feasible set.
    """
    level_values: dict[str, object] = {}
    for label, objective, sense in (
            ("findings", findings_total, "max"),
            ("advisories", advisories_total, "max"),
            ("cuts", cuts_total, "min"),
            ("unknown_weight", unknown_weight_total, "min"),
            ("known_cost", known_cost_total, "min"),
            ("control_preference", preference_total, "min")):
        timeout_ms = call_timeout_ms()
        if timeout_ms < 1:
            raise _Unknown("solver timeout: no time remains in the deadline", "stage1")
        opt.set(timeout=timeout_ms)
        handle = opt.maximize(objective) if sense == "max" else opt.minimize(objective)
        answer = opt.check()
        if answer == z3.unknown:
            raise _Unknown("solver inconclusive", "stage1")
        if answer == z3.unsat:
            raise _NoMoreCandidates()
        if not handle.lower().eq(handle.upper()):
            raise _Unknown("solver could not prove the optimum within the deadline", "stage1")
        value = handle.value()
        level_values[label] = value
        opt.add(objective == value)
    return level_values


class _NoMoreCandidates(Exception):
    """Internal: the blocking constraints exhausted the feasible set."""


def _lex_smallest_cut_ids(opt, variables, control_ids, target_count, call_timeout_ms):
    """Lexicographically smallest sorted cut-id list, by a positional
    greedy over solver checks. Position j fixes the smallest id that
    keeps the fixed levels feasible, with every id between the previous
    choice and the trial id excluded (so the trial id is the j-th
    smallest selected). The fixed cut count makes the chosen ids the
    whole selected set."""
    chosen: list[str] = []
    previous = None
    for _position in range(target_count):
        found = None
        for control_id in control_ids:
            if control_id in chosen or (previous is not None and control_id <= previous):
                continue
            opt.push()
            opt.add(variables[control_id])
            for other in control_ids:
                if (other not in chosen and other != control_id
                        and other < control_id
                        and (previous is None or other > previous)):
                    opt.add(z3.Not(variables[other]))
            timeout_ms = call_timeout_ms()
            if timeout_ms < 1:
                opt.pop()
                raise _Unknown("solver timeout: no time remains in the deadline", "stage1")
            opt.set(timeout=timeout_ms)
            answer = opt.check()
            opt.pop()
            if answer == z3.unknown:
                raise _Unknown("solver inconclusive", "stage1")
            if answer == z3.sat:
                found = control_id
                break
        if found is None:
            raise _Unknown("solver could not complete the cut-id ordering", "stage1")
        chosen.append(found)
        opt.add(variables[found])
        for other in control_ids:
            if other not in chosen and other < found:
                opt.add(z3.Not(variables[other]))
        previous = found
    return chosen


class _Unsat(Exception):
    """Internal: Stage 1 is UNSAT; carries the assumption-literal core."""

    def __init__(self, core: set[str]):
        super().__init__("Stage 1 found no assignment")
        self.core = core


def explain_conflict(core: set[str], *, classified: dict, plan_sets: list[dict],
                     findings: list[dict], excluded: list[dict]) -> dict:
    """Map an UNSAT core to the plain-words blocking subset (section 5.1).

    The core names assumption literals: ``assume_closure`` (the
    requirement to close at least one finding) and ``assume_c1_<id>``
    (one surviving plan per protected resource). The explanation names
    the cut, the plan, and the atom — never a bare literal. Z3 does
    not guarantee the returned set is subset-minimal, so the core is
    reported as a blocking subset and no stronger claim is made.
    """
    lines: list[str] = []
    blocking: list[str] = []
    if "assume_closure" in core:
        closers = [c for c in classified if classified[c]["findings_closed"]]
        if not closers:
            lines.append(
                "No candidate control names a chain edge of any finding: "
                "the action space contains no finding-closing cut.")
            blocking.append("no_finding_closing_cut")
        else:
            lines.append(
                "Every control that would close a finding was refused before solving:")
            for control_id in sorted(closers):
                entry = classified[control_id]
                lines.append(
                    f"Cut {control_id} would close finding(s) "
                    f"{', '.join(sorted(entry['findings_closed']))} but was refused: "
                    f"{_exclusion_words(entry['excluded_reason'])}.")
                blocking.append(control_id)
        for entry in excluded:
            control = entry["control"]
            if entry["excluded_reason"] in ("removes_repair_action", "touches_shared_atom"):
                lines.append(
                    f"Cut {control['id']} was refused ({entry['excluded_reason']}): "
                    f"it {_exclusion_detail(entry)}.")
                blocking.append(control["id"])
    for plan_set in plan_sets:
        name = f"assume_c1_{plan_set['resource_id']}"
        if name not in core:
            continue
        plans = plan_set["plans"]
        if not plans:
            lines.append(
                f"Resource {plan_set['resource_id']} has no recovery plan in the "
                "exported plans; at least one surviving plan is required (C1), "
                "so no assignment satisfies the recovery floor.")
            blocking.append(f"c1_{plan_set['resource_id']}")
            continue
        # Name the cuts that falsify an atom of every plan.
        for control_id in sorted(classified):
            touches = classified[control_id]["touches"]
            if not touches:
                continue
            hit_plans = [p["backup_id"] for p in plans
                         if any(a["id"] in touches for a in p["atoms"])]
            if len(hit_plans) == len(plans):
                atoms = sorted({a["id"] for p in plans for a in p["atoms"]
                                if a["id"] in touches})
                lines.append(
                    f"Cut {control_id} would falsify the "
                    f"{', '.join(a.split(':')[0] for a in atoms)} atom(s) "
                    f"{', '.join(atoms)} of every surviving plan for resource "
                    f"{plan_set['resource_id']} (plans "
                    f"{', '.join(hit_plans)}); no plan survives without "
                    "the atom, so closing a finding with this cut breaks "
                    "the recovery floor (C1).")
                blocking.append(control_id)
    return {
        "blocking_subset": lines,
        "core_literals": sorted(core),
        "blocking_controls": sorted(set(blocking)),
        "note": ("The core is reported as a blocking subset: Z3 does not "
                 "guarantee the returned set is subset-minimal, so no "
                 "stronger claim is made."),
    }


def _exclusion_words(reason) -> str:
    return {
        "unknown_edge": "it names an edge id absent from the graph",
        "closes_no_finding": "its edges belong to no finding chain",
        "unmappable_effect": "its declared atom effect names no atom in the plans",
        "touches_shared_atom": "it touches a shared atom (destination or validation contract)",
        "removes_repair_action": "it removes a trusted repair action",
        "repair_action_not_a_cut": "it is a defender repair action, not a cut",
        "no_effect": "it names no edge, denies nothing, and falsifies nothing",
    }.get(reason or "", "it was excluded")


def _exclusion_detail(entry: dict) -> str:
    control = entry["control"]
    reason = entry["excluded_reason"]
    if reason == "removes_repair_action":
        denied = ", ".join(d["action"] for d in control["denies_actions"])
        return f"it denies {denied}"
    if reason == "touches_shared_atom":
        if control["falsifies_atoms"]:
            return f"it declares falsifying shared atom(s) {', '.join(control['falsifies_atoms'])}"
        return "it denies a validation required action"
    return _exclusion_words(reason)


# --- Cost (design section 6) ---------------------------------------------------


def estimate_cost(controls: list[dict]) -> dict:
    """Estimated remediation cost in control-weight units, never money.

    The weights are the hardening weights (the control's ``cost``
    field). A control with no weight contributes None and the total is
    reported as a lower bound; when every control is unweighted the
    total is unknown. The effort class comes from the control
    definition; it is never invented, so it is None unless the control
    carries one.
    """
    breakdown = []
    total = 0
    lower_bound = False
    any_weight = False
    for control in controls:
        weight = control.get("cost")
        if weight is None:
            lower_bound = True
        else:
            any_weight = True
            total += weight
        breakdown.append({
            "control_id": control["id"],
            "weight": weight,
            "effort_class": control.get("effort_class"),
        })
    return {
        "total_weight": total if any_weight else None,
        "lower_bound": lower_bound,
        "breakdown": breakdown,
        "note": COST_NOTE,
    }


# --- Ranking (design section 5.2) ----------------------------------------------


def rank_candidates(candidates: list[dict]) -> list[dict]:
    """Rank verified alternatives by the section 2.2 order."""
    return sorted(candidates, key=_ranking_key)


# --- Workspace (design section 7.2) --------------------------------------------


def build_workspace(*, alternative: dict | None, graph_fingerprint: str,
                    graph_as_of, original_controls: list | None = None,
                    policy_document=None, conflict: dict | None = None,
                    formal_verification: dict | None = None,
                    engine_commit=None, engine_fingerprint=None,
                    coverage: dict | None = None) -> dict:
    """One workspace record: the original configuration against the
    proposed one, with removed and reduced exposures at finding and
    advisory level, affected dependencies, surviving recovery
    alternatives, formal verification results, estimated cost,
    supporting evidence, and state.

    ``alternative`` is None for a synthesis that found no verified
    proposal: the record is then a draft carrying the conflict, never
    a proposal. Edges are invalidated, never removed: P5 never deletes
    a stored row, so ``edges_removed`` is empty in v1 and removal
    happens only on application plus a re-scan, outside P5.
    """
    proposed_ids = list(alternative["cut_ids"]) if alternative else []
    original_ids = list(original_controls or [])
    findings_closed = list(alternative["findings_closed"]) if alternative else []
    advisories_closed = list(alternative["advisories_closed"]) if alternative else []
    edges = sorted({e for cut in (alternative["cuts"] if alternative else [])
                    for e in cut["edge_ids"]})
    state = "verified" if alternative else "draft"
    if alternative and alternative.get("verification") == "not re-verified":
        state = "draft"
    return {
        "original_config": {
            "controls": original_ids,
            "policy_document": policy_document,
            "graph_fingerprint": graph_fingerprint,
            "as_of": graph_as_of,
        },
        "proposed_config": {
            "controls": proposed_ids,
            "diff": {
                "added": sorted(set(proposed_ids) - set(original_ids)),
                "removed": sorted(set(original_ids) - set(proposed_ids)),
            },
        },
        "removed_exposures": {
            "findings_closed": findings_closed,
            "advisories_closed": advisories_closed,
        },
        "reduced_exposures": {
            "advisories_partly_closed": list(
                alternative.get("advisories_partly_closed", [])) if alternative else [],
        },
        "affected_dependencies": {
            "edges_removed": [],
            "edges_invalidated": edges,
            "nodes_affected": [],
            "contracts_with_changed_evidence": [],
        },
        "surviving_recovery_alternatives": (
            alternative.get("preserves", {}) if alternative else {}),
        "formal_verification_results": formal_verification or {},
        "estimated_remediation_cost": (
            alternative["cost"] if alternative else
            {"total_weight": None, "lower_bound": False, "breakdown": [], "note": COST_NOTE}),
        "supporting_evidence": {
            "finding_ids": findings_closed,
            "edge_ids": edges,
            "evidence_ids": list(alternative.get("evidence_ids", [])) if alternative else [],
            "provenance": dict(alternative.get("provenance", {})) if alternative else {},
            "graph_fingerprint": graph_fingerprint,
            "manifest": {
                "engine_commit": engine_commit,
                "engine_fingerprint": engine_fingerprint,
            },
        },
        "state": state,
        "conflict": conflict,
        "statement": MODELED_STATEMENT,
        "coverage": coverage or {},
    }


def check_stale(record: dict, *, graph_fingerprint: str,
                engine_fingerprint: str | None = None) -> dict:
    """Staleness (design section 7.4): a record is bound to the graph
    fingerprint it was computed from and to the engine fingerprint in
    its manifest. A change to either makes it stale, never silently
    still valid; re-verification is an explicit user action that
    produces a new record."""
    reasons = []
    supporting = (record.get("supporting_evidence") or {})
    if supporting.get("graph_fingerprint") != graph_fingerprint:
        reasons.append("graph fingerprint changed")
    manifest = supporting.get("manifest") or {}
    if engine_fingerprint is not None and manifest.get("engine_fingerprint") is not None:
        if manifest["engine_fingerprint"] != engine_fingerprint:
            reasons.append("engine fingerprint changed")
    if reasons:
        return {"state": "stale", "reasons": reasons}
    return {"state": "current", "reasons": []}


# --- Temporal checker (design section 7.3) ---------------------------------------


def temporal_fields(transition_system=None, *, checker=None,
                    deadline_seconds: float = 5.0, steps: int = 32) -> dict:
    """The temporal checker's fields for one contract.

    Where no explicit transition system exists, every field is
    ``unknown`` with reason ``no transition system`` — never omitted,
    never defaulted. Where a system exists but no checker was supplied,
    the reason is ``checker unavailable``. Where both exist, the fields
    carry the checker's own outputs on that system (possible recovery
    EF goal, inevitable recovery AF goal, avoids failure AG not
    failure, reachable non-goal deadlocks, and the bounded failure
    check EF<=k failure). The checker is a second leg, never the
    verdict: the 2.0 engine's re-verification is the verdict.
    """
    unknown = lambda reason: {"status": "unknown", "reason": reason}
    if transition_system is None:
        return {
            "possible_recovery": unknown("no transition system"),
            "inevitable_recovery": unknown("no transition system"),
            "avoids_failure": unknown("no transition system"),
            "non_goal_deadlocks": unknown("no transition system"),
            "bounded_failure_check": unknown("no transition system"),
        }
    if checker is None:
        return {
            "possible_recovery": unknown("checker unavailable"),
            "inevitable_recovery": unknown("checker unavailable"),
            "avoids_failure": unknown("checker unavailable"),
            "non_goal_deadlocks": unknown("checker unavailable"),
            "bounded_failure_check": unknown("checker unavailable"),
        }
    check_fn, bounded_fn = checker
    deadline = monotonic() + max(0.0, deadline_seconds)
    result = check_fn(transition_system, deadline=deadline)
    if not isinstance(result, dict) or result.get("status") != "complete":
        reason = result.get("reason", "checker inconclusive") if isinstance(result, dict) else "checker inconclusive"
        return {
            "possible_recovery": unknown(reason),
            "inevitable_recovery": unknown(reason),
            "avoids_failure": unknown(reason),
            "non_goal_deadlocks": unknown(reason),
            "bounded_failure_check": unknown(reason),
        }
    bounded = bounded_fn(transition_system, steps=steps, deadline=monotonic() + max(0.0, deadline_seconds))
    return {
        "possible_recovery": result["possible_recovery"],
        "inevitable_recovery": result["inevitable_recovery"],
        "avoids_failure": result["avoids_failure"],
        "non_goal_deadlocks": result["non_goal_deadlocks"],
        "bounded_failure_check": bounded,
    }


# --- Drivers ----------------------------------------------------------------------


def _deadline_seconds(plan_sets: list[dict], requested) -> float:
    if requested is not None:
        return max(0.0, float(requested))
    timeouts = [p["bounds"]["timeout_seconds"] for p in plan_sets
                if isinstance(p["bounds"].get("timeout_seconds"), (int, float))]
    if not timeouts:
        return float(SYNTHESIS_DEADLINE_CAP_SECONDS)
    return max(0.0, min(min(timeouts), SYNTHESIS_DEADLINE_CAP_SECONDS))


def _classify_all(controls: list[dict], *, graph_edges: dict, findings: list[dict],
                  plan_sets: list[dict], trusted_principals) -> tuple[dict, list[dict]]:
    plan_atoms: dict[str, dict] = {}
    for plan_set in plan_sets:
        for plan in plan_set["plans"]:
            for atom in plan["atoms"]:
                plan_atoms[atom["id"]] = atom
    validation_actions: list = []
    for plan_set in plan_sets:
        validation_actions.extend(plan_set.get("validation_actions") or [])
    classified: dict[str, dict] = {}
    excluded: list[dict] = []
    for control in controls:
        entry = classify_control(
            control, graph_edges=graph_edges, findings=findings,
            plan_atoms=plan_atoms, trusted_principals=trusted_principals,
            validation_actions=validation_actions)
        if entry["excluded_reason"] is not None:
            excluded.append({
                "control_id": control["id"],
                "provenance": control["provenance"],
                "reason": entry["excluded_reason"],
            })
        else:
            classified[control["id"]] = entry
    return classified, excluded


def _stage1_result(graph_view: dict, findings: list[dict], plan_sets: list[dict],
                   controls: list[dict], *, trusted_principals,
                   deadline: float, solver_timeout_ms: int) -> dict:
    classified, excluded = _classify_all(
        controls, graph_edges=graph_view["edges"], findings=findings,
        plan_sets=plan_sets, trusted_principals=trusted_principals)
    available = [{
        "control_id": c["id"],
        "provenance": c["provenance"],
        "kind": c.get("kind"),
        "edge_ids": list(c["edge_ids"]),
        "findings_closed": list(classified[c["id"]]["findings_closed"]) if c["id"] in classified else [],
        "touches": sorted(classified[c["id"]]["touches"]) if c["id"] in classified else [],
        "excluded_reason": next(
            (e["reason"] for e in excluded if e["control_id"] == c["id"]), None),
    } for c in controls]
    base = {
        "graph_fingerprint": graph_view["fingerprint"],
        "available_controls": available,
        "excluded_controls": excluded,
        "statement": MODELED_STATEMENT,
    }
    try:
        candidates, method = _solve_with_z3(
            classified, plan_sets, findings,
            deadline=deadline, solver_timeout_ms=solver_timeout_ms)
    except _Unsat as exc:
        conflict = explain_conflict(
            exc.core, classified=classified, plan_sets=plan_sets,
            findings=findings, excluded=[
                {"control": c, "excluded_reason": e["reason"]}
                for c in controls for e in excluded if e["control_id"] == c["id"]])
        return {**base, "status": "no_verified_proposal", "reason": "unsat",
                "method": "proven_optimum", "fallback": None,
                "alternatives": [], "conflict": conflict, "closest": None,
                "tie_information": None}
    except _Unknown as exc:
        # A solver call that exceeds its timeout returns the fallback,
        # never a partial optimum presented as optimal (section 4.2).
        # Only when no time remains at all is the result unknown.
        if monotonic() < deadline:
            candidates, fallback_name, exhaustive = _fallback_enumeration(
                classified, plan_sets, findings, MAX_FALLBACK_SUBSETS)
            if candidates:
                return {**base, "status": "stage1_only", "method": "fallback_estimate",
                        "fallback": {"name": fallback_name, "exhaustive": exhaustive},
                        "alternatives": candidates, "conflict": None,
                        "closest": candidates[0],
                        "tie_information": _tie_information(candidates)}
        return {**base, "status": "unknown", "reason": exc.reason, "stage": exc.stage,
                "method": "fallback_estimate",
                "fallback": {"name": "bounded_enumeration", "exhaustive": False},
                "alternatives": [], "conflict": None, "closest": None,
                "tie_information": None}
    if not candidates:
        # The solver found no candidate: no admissible control closes a
        # finding (the closure requirement cannot be met). Report it as
        # a conflict, not as an empty success.
        conflict = explain_conflict(
            {"assume_closure"}, classified=classified, plan_sets=plan_sets,
            findings=findings, excluded=[
                {"control": c, "excluded_reason": e["reason"]}
                for c in controls for e in excluded if e["control_id"] == c["id"]])
        return {**base, "status": "no_verified_proposal", "reason": "no_finding_closing_cut",
                "method": method, "fallback": None,
                "alternatives": [], "conflict": conflict, "closest": None,
                "tie_information": None}
    return {**base, "status": "stage1_only", "method": method,
            "fallback": None, "alternatives": candidates,
            "conflict": None, "closest": candidates[0],
            "tie_information": _tie_information(candidates)}


def synthesize_stage1(graph: dict, findings_output: dict, plan_sets: list[dict],
                      controls: list[dict], *, trusted_principals=None,
                      deadline_seconds=None,
                      solver_timeout_ms: int = SOLVER_PER_CALL_TIMEOUT_MS) -> dict:
    """Stage 1 only (the what-if preview): the solver's ranked
    candidates, labelled ``not re-verified``. No proposal here is
    verified; Stage 2 is the verdict and it has not run."""
    graph_view = validate_graph(graph)
    findings = validate_findings(findings_output, graph_view["edges"])
    plan_sets = validate_plan_sets(plan_sets)
    controls = validate_controls(controls)
    deadline = monotonic() + _deadline_seconds(plan_sets, deadline_seconds)
    result = _stage1_result(
        graph_view, findings, plan_sets, controls,
        trusted_principals=trusted_principals, deadline=deadline,
        solver_timeout_ms=solver_timeout_ms)
    result["coverage"] = _coverage(findings_output, findings, result)
    return result


def synthesize(graph: dict, findings_output: dict, plan_sets: list[dict],
               controls: list[dict], *, trusted_principals=None,
               deadline_seconds=None,
               solver_timeout_ms: int = SOLVER_PER_CALL_TIMEOUT_MS,
               reverify=None, checker=None, transition_systems: dict | None = None,
               original_controls: list | None = None, policy_document=None,
               engine_commit=None, engine_fingerprint=None) -> dict:
    """Full synthesis: Stage 1, then Stage 2 re-verification.

    ``reverify`` is a caller-supplied callable taking a candidate
    record and the plan sets and returning, per contract id,
    ``{"verdict", "witness", "unknown_reasons",
    "required_operations", "falsified_plans"}``. It applies the
    candidate's controls to a copy of the snapshot (never the stored
    snapshot, never a live system) and runs ``verify_recoverability``
    under the same bounds, plus the legitimate-operation check (C4).
    With ``reverify`` absent the result is Stage 1 only, labelled
    ``not re-verified``.
    """
    graph_view = validate_graph(graph)
    findings = validate_findings(findings_output, graph_view["edges"])
    plan_sets = validate_plan_sets(plan_sets)
    controls = validate_controls(controls)
    deadline = monotonic() + _deadline_seconds(plan_sets, deadline_seconds)
    stage1 = _stage1_result(
        graph_view, findings, plan_sets, controls,
        trusted_principals=trusted_principals, deadline=deadline,
        solver_timeout_ms=solver_timeout_ms)
    stage1["coverage"] = _coverage(findings_output, findings, stage1)
    if stage1["status"] != "stage1_only":
        stage1["workspace"] = build_workspace(
            alternative=None, graph_fingerprint=graph_view["fingerprint"],
            graph_as_of=graph_view["as_of"], conflict=stage1.get("conflict"),
            engine_commit=engine_commit, engine_fingerprint=engine_fingerprint,
            coverage=stage1["coverage"])
        return stage1
    if reverify is None:
        stage1["workspace"] = build_workspace(
            alternative=None, graph_fingerprint=graph_view["fingerprint"],
            graph_as_of=graph_view["as_of"], conflict=None,
            engine_commit=engine_commit, engine_fingerprint=engine_fingerprint,
            coverage=stage1["coverage"])
        return stage1

    # Stage 2: re-verify the solver's top candidates in rank order.
    verified: list[dict] = []
    rejected: list[dict] = []
    unknown_candidates: list[dict] = []
    not_attempted: list[dict] = []
    formal: dict = {}
    for candidate in stage1["alternatives"][:REVERIFY_CAP]:
        if monotonic() > deadline - STAGE2_RESERVE_SECONDS:
            not_attempted.append({"candidate": candidate, "reason": "deadline"})
            continue
        try:
            outcome = reverify(candidate, plan_sets)
        except Exception as exc:  # A re-verifier fault is unknown, not a verdict.
            unknown_candidates.append({
                "candidate": candidate,
                "unknown_reasons": [f"reverification error: {type(exc).__name__}"]})
            continue
        contracts = (outcome or {}).get("contracts") or {}
        verdicts = []
        unknown_reasons: list[str] = []
        witness = None
        falsified_plans: list = []
        for plan_set in plan_sets:
            entry = contracts.get(plan_set["contract_id"]) or {}
            verdict = entry.get("verdict")
            verdicts.append(verdict)
            if entry.get("witness") is not None and witness is None:
                witness = entry["witness"]
            falsified_plans.extend(entry.get("falsified_plans") or [])
            unknown_reasons.extend(entry.get("unknown_reasons") or [])
            required = entry.get("required_operations")
            if required == "violation":
                verdicts[-1] = "violation_found"
            elif required != "holds":
                if verdicts[-1] != "violation_found":
                    verdicts[-1] = "unknown"
                unknown_reasons.append(
                    f"required legitimate operations unverified for {plan_set['contract_id']}")
        if verdicts and all(v == "holds_within_bounds" for v in verdicts):
            candidate = dict(candidate)
            candidate["verification"] = {
                "contracts": contracts,
                "required_operations": "holds",
            }
            candidate["preserves"] = _preserves(candidate, plan_sets, verdicts)
            verified.append(candidate)
        elif any(v == "violation_found" for v in verdicts):
            rejected.append({
                "candidate": candidate,
                "reason": "stage2_rejected",
                "witness": witness,
                "falsified_plans": falsified_plans,
                "contract_verdicts": {
                    p["contract_id"]: (contracts.get(p["contract_id"]) or {}).get("verdict")
                    for p in plan_sets},
            })
        else:
            unknown_candidates.append({
                "candidate": candidate,
                "unknown_reasons": sorted(set(unknown_reasons)) or ["unknown re-verification outcome"],
            })
        for plan_set in plan_sets:
            system = (transition_systems or {}).get(plan_set["contract_id"])
            formal[plan_set["contract_id"]] = {
                "verdict": (contracts.get(plan_set["contract_id"]) or {}).get("verdict"),
                "method": stage1["method"],
                "witness": (contracts.get(plan_set["contract_id"]) or {}).get("witness"),
                "unknown_reasons": sorted(set(
                    (contracts.get(plan_set["contract_id"]) or {}).get("unknown_reasons") or [])),
                "temporal": temporal_fields(system, checker=checker),
            }

    result = {k: v for k, v in stage1.items() if k != "workspace"}
    if verified:
        ranked = rank_candidates(verified)
        top = ranked[0]
        top["advisories_partly_closed"] = _partly_closed(findings, top["findings_closed"])
        top["evidence_ids"] = sorted({
            e for f in findings if f["id"] in top["findings_closed"]
            for e in ((f.get("evidence") or {}).get("evidence_ids") or []) if e})
        top["provenance"] = {
            f["id"]: (f.get("provenance") or {}) for f in findings
            if f["id"] in top["findings_closed"]}
        result.update({
            "status": "verified",
            "alternatives": ranked,
            "rejected": rejected,
            "unknown_candidates": unknown_candidates,
            "not_attempted": not_attempted,
            "conflict": None,
            "closest": None,
            # D2 (Hold 35): tie facts over the verified population
            # only — rejected, unknown and not-attempted candidates
            # are never counted as verified alternatives. This
            # overrides the Stage-1 tie (all ranked candidates)
            # carried in from stage1.
            "tie_information": _tie_information(ranked),
        })
        result["workspace"] = build_workspace(
            alternative=top, graph_fingerprint=graph_view["fingerprint"],
            graph_as_of=graph_view["as_of"], original_controls=original_controls,
            policy_document=policy_document, conflict=None,
            formal_verification=formal,
            engine_commit=engine_commit, engine_fingerprint=engine_fingerprint,
            coverage=result["coverage"])
        return result

    closest = stage1["alternatives"][0] if stage1["alternatives"] else None
    reason = "stage2_rejected_all" if rejected else "stage2_unknown_all"
    result.update({
        "status": "no_verified_proposal",
        "reason": reason,
        "alternatives": [],
        "rejected": rejected,
        "unknown_candidates": unknown_candidates,
        "not_attempted": not_attempted,
        "conflict": None,
        "closest": closest,
    })
    result["workspace"] = build_workspace(
        alternative=None, graph_fingerprint=graph_view["fingerprint"],
        graph_as_of=graph_view["as_of"], conflict=None,
        engine_commit=engine_commit, engine_fingerprint=engine_fingerprint,
        coverage=result["coverage"])
    return result


def _preserves(candidate: dict, plan_sets: list[dict], verdicts: list) -> dict:
    """Per protected resource, the surviving plans with their
    re-verified verdicts and bounds (design section 5.2)."""
    touched: set[str] = set(candidate.get("touches") or [])
    preserves: dict = {}
    for plan_set, verdict in zip(plan_sets, verdicts):
        surviving = []
        for plan in plan_set["plans"]:
            if all(atom["id"] not in touched for atom in plan["atoms"]):
                surviving.append({
                    "plan": plan["backup_id"],
                    "verdict": verdict,
                    "bounds": plan_set["bounds"],
                })
        preserves[plan_set["resource_id"]] = surviving
    return preserves


def _partly_closed(findings: list[dict], closed_ids: list[str]) -> list[dict]:
    """Advisories with some findings closed and others remaining."""
    closed = set(closed_ids)
    by_advisory: dict[str, list[str]] = {}
    for finding in findings:
        advisory = (finding.get("vulnerability") or {}).get("advisory_id")
        by_advisory.setdefault(advisory, []).append(finding["id"])
    partly = []
    for advisory, ids in sorted(by_advisory.items()):
        done = [i for i in ids if i in closed]
        if done and len(done) < len(ids):
            partly.append({"advisory_id": advisory, "findings_closed": len(done),
                           "findings_remaining": len(ids) - len(done)})
    return partly


def _coverage(findings_output: dict, findings: list[dict], result: dict) -> dict:
    """The coverage the proposal was computed from (the correlator's,
    passed through with the slice-1b counters intact) plus the
    synthesis's own counts, so a reader can see what was excluded or
    unresolved."""
    coverage = dict((findings_output.get("coverage") or {}))
    coverage["synthesis"] = {
        "findings_in_scope": len(findings),
        "controls_available": len(result.get("available_controls", [])),
        "controls_excluded": len(result.get("excluded_controls", [])),
        "graph_unparsable_nodes": 0,
        "graph_unparsable_edges": 0,
    }
    return coverage
