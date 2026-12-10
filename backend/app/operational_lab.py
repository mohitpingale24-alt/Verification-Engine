"""Run the disposable P9 fixture and its independently checked recovery drills."""

from __future__ import annotations

import hashlib
import json
import time
import zipfile
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace

from sqlalchemy import select, text
from sqlalchemy.orm import make_transient

from backend.validation import manifests as _manifests
from backend.validation.refinement_scope import extended_refinement_fingerprint
from backend.validation.recovery_properties import (
    bounded_failure_check,
    check_recovery_properties,
    replay_failure,
    replay_liveness_counterexample,
)

from . import policy_synthesis as _p5
from .change_detection import detect_changes
from .database import (
    Job,
    User,
    make_database,
    migrate_database,
    Inventory,
    P9LabRun,
    RecoveryContract,
    SbomComponent,
    SbomScan,
    VulnerabilityFinding,
    Workspace,
    audit,
    uid,
)
from .engine.recoverability import verify_recoverability
from .exposure import correlate_exposure
from .lab.interface import SCENARIO_OUTCOMES
from .lab.workflow import run_lab
from .relationships import write_relationships
from .requalification import (
    frozen_inputs_sha256,
    run_p8_requalification,
)
from .security_graph import inventory_security_graph

# ---------------------------------------------------------------------------
# Frozen identity
# ---------------------------------------------------------------------------

LAB_CHAIN_ID = "p9-lab-chain-v1"
LAB_INVENTORY_ID = "lab-inv-1"
LAB_SCAN_ID = "scan-1"
LAB_CONTRACT_ID = "contract-1"
LAB_RUN_SCENARIO = "lab-series"


def _engine_fingerprint() -> str:
    return extended_refinement_fingerprint(Path(__file__).resolve().parents[1])


# D2(b) minimal v1 — the five discriminating scenarios. Each entry
# is (scenario, protect_backup): the workload-deletion case runs
# both configurations (contained vs unprotected — the pair is what
# separates genuine recovery from a byte-copy), the other four run
# contained. Expected outcomes come from the allowlisted 3.0 table
# (SCENARIO_OUTCOMES), never from the lab's own guess.
LAB_SCENARIOS = [
    ("data_deletion", True),            # delete-workload, contained
    ("data_deletion", False),           # delete-backup, unprotected lifecycle
    ("compromised_app_identity", True),
    ("backup_integrity_failure", True),
    ("wrong_business_data", True),
]
LAB_ADAPTERS = ("sqlite", "postgres")

# Adapter capability, not a lab guess: the SQLite adapter has no
# app role, so it cannot run the compromised-identity probe at all
# (backend/app/lab/adapter.py:280-281 — probe_app_privilege returns
# {'supported': False, 'reason': 'no app role in the SQLite
# fixture'}), and the 3.0 workflow records outcome "unsupported"
# for that combination (workflow.py:451-465). The Postgres adapter
# runs it (test_postgres_lab.py:223 — [recovery_failed, recovered]).
# L8 expects "unsupported" there and records it as the adapter's
# honest report — it is not a recovery outcome and carries no
# measured seconds.
LAB_ADAPTER_UNSUPPORTED = {
    ("compromised_app_identity", "sqlite"): "unsupported",
}

# The lab's predicted RTO, recorded separately and NEVER quoted as
# the result. The 3.0 lab's predicted 72 ms underestimates measured
# recovery ~15x (SQLite ~1,060 ms, Postgres ~1,074 ms).
LAB_PREDICTED_RTO_MS = 72

# The 2.0 engine bounds the L5/L7 verification runs under (the
# same bounds the recoverability acceptance test uses).
LAB_RECOVERY_BOUNDS = {
    "attack_depth": 4,
    "recovery_depth": 8,
    "max_states": 20000,
    "timeout_seconds": 120,
}

# The P4 fragment the lab may claim within (design §6): the finite
# explicit model, its limits, and Gate 17 stated open.
LAB_FRAGMENT = "finite explicit model, 4,096 states / 32,768 transitions, Gate 17 open"

# ---------------------------------------------------------------------------
# The L3 model — hand-built, hand-computed (T6)
# ---------------------------------------------------------------------------
# States: 0 initial; 1 a non-progress cycle (self-loop, never reaches
# goal); 2 leads to goal; 3 goal (stutters); 4 failure (unreachable).
# Hand-computed expectations: possible_recovery HOLDS (0 -> 2 -> 3);
# inevitable_recovery does NOT hold (0 -> 1 -> 1 ... never reaches
# goal — the lasso counterexample is [0, 1] cycling at 1);
# avoids_failure HOLDS (no transition into 4); no non-goal deadlocks
# (every non-goal state has a successor).
LAB_L3_SUCCESSORS = [[1, 2], [1], [3], [3], [4]]
LAB_L3_INITIAL = 0
LAB_L3_GOAL = {3}
LAB_L3_FAILURE = {4}
LAB_L3_EXPECTED = {
    "possible_recovery": True,
    "inevitable_recovery": False,
    "avoids_failure": True,
    "non_goal_deadlocks": [],
}


def lab_l3_model():
    """The L3 transition system, as the checkers consume it."""
    return SimpleNamespace(
        successors=[list(options) for options in LAB_L3_SUCCESSORS],
        initial=LAB_L3_INITIAL,
        goal=set(LAB_L3_GOAL),
        failure=set(LAB_L3_FAILURE),
    )


# ---------------------------------------------------------------------------
# Frozen inputs (P8 §6.4 pattern: hash at queue time, verify at run)
# ---------------------------------------------------------------------------

def frozen_inputs(*, chain_id=LAB_CHAIN_ID, scenarios=None, adapters=None,
                  chain_sha256=None, demo_sha256=None) -> dict:
    """The frozen inputs one lab run binds at queue time."""
    return {
        "chain_id": chain_id,
        "scenarios": [list(entry) for entry in (scenarios or LAB_SCENARIOS)],
        "adapters": list(adapters or LAB_ADAPTERS),
        "chain_sha256": chain_sha256,
        "demo_sha256": demo_sha256,
    }


def lab_inputs_sha256(inputs: dict) -> str:
    """The binding hash over the frozen inputs (canonical JSON)."""
    return _manifests.canonical_sha256(inputs)


def demo_snapshot_sha256() -> str:
    """Hash of the frozen 2.0 demo snapshot the L5/L7 steps use."""
    path = Path(__file__).resolve().parents[2] / "demo-inventory-safe.json"
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# The exposure chain seed — the P7 fixture's real data
# ---------------------------------------------------------------------------
# The chain is the P7 / P8 worked-example chain (the projection's
# output for it is ~/workspace/v4-work/p7-exposure-page/verify/
# graph-response.json: schema 7, 8 nodes, 6 edges). Advisory /
# component / version data is REAL, from the genuine E03 OSV scans:
# PyYAML 5.3.1 carries GHSA-8q59-q68h-6hv4 (high, fixed 5.4) and
# PYSEC-2023-74 (medium, fixed 6.0). The graph assembly — which scan
# contains which component, which release the scan ran against — is
# the P7 fixture's, reproduced here by the app's own writers.
# No finding in here is invented, and no finding claims a real-world
# compromise.

def seed_exposure_chain_payload() -> dict:
    """The frozen seed payload for the exposure chain."""
    return {
        "inventory": {
            "id": LAB_INVENTORY_ID,
            "name": "P9 lab chain (payments exposure)",
            "account_id": "123456789012",
            "regions": ["ap-south-1"],
            "source": "lab",
            "resources": [
                {"id": "i-web", "type": "ec2_instance", "name": "i-web"},
                {"id": "release-artifact-1", "type": "release_artifact",
                 "name": "release-artifact-1"},
            ],
            "principals": [
                {"arn": "arn:aws:iam::123456789012:user/deployer",
                 "name": "deployer"},
            ],
        },
        "scan": {
            "id": LAB_SCAN_ID, "target": "release-artifact-1",
            "tool": "syft", "status": "completed",
        },
        "components": [
            {"name": "pyyaml", "version": "5.3.1", "ecosystem": "pypi",
             "purl": "pkg:pypi/pyyaml@5.3.1"},
        ],
        "findings": [
            {"advisory_id": "GHSA-8q59-q68h-6hv4", "component_name": "pyyaml",
             "component_version": "5.3.1", "severity": "high",
             "fixed_version": "5.4", "summary": ""},
            {"advisory_id": "PYSEC-2023-74", "component_name": "pyyaml",
             "component_version": "5.3.1", "severity": "medium",
             "fixed_version": "6.0", "summary": ""},
        ],
        "contract": {
            "id": LAB_CONTRACT_ID, "name": "P9 lab contract", "version": 1,
            "body": {
                "name": "P9 lab contract (protects the payments workload)",
                "workload_id": "i-web",
                "snapshot_id": LAB_INVENTORY_ID,
                "recovery_principal_arn":
                    "arn:aws:iam::123456789012:role/RecoveryRole",
            },
        },
        # The six stored edges of the P7 fixture (e1–e6), in the
        # writer's input shape. Each group carries its own producer
        # + evidence, because write_relationships takes one
        # producer/evidence pair per call.
        "edges": [
            {"id": "e1", "rel_type": "CONTAINS",
             "source": {"type": "RESOURCE", "id": "local://ec2_instance/i-web"},
             "target": {"type": "RESOURCE",
                        "id": "local://release_artifact/release-artifact-1"},
             "producer": "cloud_import", "evidence_kind": "inventory",
             "evidence_id": LAB_INVENTORY_ID},
            {"id": "e2", "rel_type": "AFFECTS",
             "source": {"type": "ADVISORY", "id": "GHSA-8q59-q68h-6hv4"},
             "target": {"type": "COMPONENT", "id": "pkg:pypi/pyyaml@5.3.1"},
             "producer": "advisory_refresh", "evidence_kind": "sbom_scan",
             "evidence_id": LAB_SCAN_ID},
            {"id": "e3", "rel_type": "AFFECTS",
             "source": {"type": "ADVISORY", "id": "PYSEC-2023-74"},
             "target": {"type": "COMPONENT", "id": "pkg:pypi/pyyaml@5.3.1"},
             "producer": "advisory_refresh", "evidence_kind": "sbom_scan",
             "evidence_id": LAB_SCAN_ID},
            {"id": "e4", "rel_type": "CONTAINS",
             "source": {"type": "SBOM_SCAN", "id": LAB_SCAN_ID},
             "target": {"type": "COMPONENT", "id": "pkg:pypi/pyyaml@5.3.1"},
             "producer": "scan_completion", "evidence_kind": "sbom_scan",
             "evidence_id": LAB_SCAN_ID},
            {"id": "e5", "rel_type": "HAS_SCAN",
             "source": {"type": "RESOURCE", "id": "local://ec2_instance/i-web"},
             "target": {"type": "SBOM_SCAN", "id": LAB_SCAN_ID},
             "producer": "scan_completion", "evidence_kind": "sbom_scan",
             "evidence_id": LAB_SCAN_ID},
            {"id": "e6", "rel_type": "PROTECTS",
             "source": {"type": "CONTRACT", "id": LAB_CONTRACT_ID},
             "target": {"type": "RESOURCE", "id": "local://ec2_instance/i-web"},
             "producer": "contract_creation", "evidence_kind": "contract",
             "evidence_id": LAB_CONTRACT_ID},
        ],
    }


def seed_exposure_chain(db, *, user_id: str, now: float) -> dict:
    """Seed the disposable exposure chain by the app's own writers.

    Writes the inventory, scan, components, findings and contract
    rows, then the six stored edges via write_relationships (the
    app's own relationship writer — never a hand-edited row).
    Ids are lab-prefixed / frozen, so the chain never collides with
    a production inventory and is removable afterwards except for
    its run record. Returns {"inventory_id", "graph", "chain_sha256"}.
    """
    payload = seed_exposure_chain_payload()
    inv = payload["inventory"]
    db.add(Inventory(
        id=inv["id"], name=inv["name"], account_id=inv["account_id"],
        regions=inv["regions"], source=inv["source"],
        payload={"resources": inv["resources"], "principals": inv["principals"]},
        resource_count=len(inv["resources"]), gap_count=0, created_by=user_id))
    db.flush()  # The contract below references this inventory by FK.
    # The collected resources, the way the collection service writes
    # them (service.py:696-777): a DataSource row, then one
    # CollectedResource per resource with the app's own stable id,
    # and the canonical ids passed to the writer as the known set.
    # The writer resolves RESOURCE endpoints against these rows;
    # without them the edges cannot be written at all.
    from .data_collection.service import content_hash, stable_id
    from .database import CollectedResource, DataSource
    from .relationships import canonical_resource_id
    source_id = "lab-source-1"
    db.add(DataSource(id=source_id, name="P9 lab source", kind="lab",
                      config={}, created_by=user_id))
    db.flush()
    known_resource_ids = set()
    for resource in inv["resources"]:
        kind, external_id = resource["type"], resource["id"]
        db.add(CollectedResource(
            id=stable_id(kind, source_id, external_id),
            source_id=source_id, kind=kind, external_id=external_id,
            name=resource["name"],
            content_sha256=content_hash({"kind": kind,
                                         "external_id": external_id}),
            first_seen_at=now, last_seen_at=now, last_change="new",
            details={"kind": kind, "external_id": external_id}))
        known_resource_ids.add(canonical_resource_id(kind, external_id))
    db.flush()
    scan = payload["scan"]
    db.add(SbomScan(
        id=scan["id"], target=scan["target"], tool=scan["tool"],
        status=scan["status"], component_count=len(payload["components"]),
        finding_count=len(payload["findings"]), created_by=user_id))
    # Flush the scan before its children: a bare ForeignKey column
    # (no relationship()) creates no unit-of-work dependency, so a
    # single flush of scan + components can insert the component
    # first and trip the FK. The app's own writers flush the scan
    # first too. (SQLAlchemy 2.1.9, minimal repro confirmed.)
    db.flush()
    for component in payload["components"]:
        db.add(SbomComponent(
            scan_id=scan["id"], name=component["name"],
            version=component["version"], ecosystem=component["ecosystem"],
            purl=component["purl"]))
    for finding in payload["findings"]:
        db.add(VulnerabilityFinding(
            scan_id=scan["id"], advisory_id=finding["advisory_id"],
            component_name=finding["component_name"],
            component_version=finding["component_version"],
            severity=finding["severity"],
            fixed_version=finding["fixed_version"],
            summary=finding["summary"]))
    contract = payload["contract"]
    db.add(RecoveryContract(
        id=contract["id"], name=contract["name"],
        snapshot_id=inv["id"], body=contract["body"],
        version=contract["version"], created_by=user_id))
    db.flush()
    # The edges, one write_relationships call per producer/evidence
    # pair (the writer takes one pair per call). Edge ids are frozen
    # (e1–e6) so the L10 manifest's edge deps resolve to these rows.
    grouped: dict[tuple, list] = {}
    for edge in payload["edges"]:
        key = (edge["producer"], edge["evidence_kind"], edge["evidence_id"])
        grouped.setdefault(key, []).append({
            "id": edge["id"], "source_type": edge["source"]["type"],
            "source_id": edge["source"]["id"], "rel_type": edge["rel_type"],
            "target_type": edge["target"]["type"],
            "target_id": edge["target"]["id"]})
    for (producer, evidence_kind, evidence_id), edges in grouped.items():
        write_relationships(
            db, producer=producer, producer_ref=f"p9-lab:{LAB_CHAIN_ID}",
            evidence_id=evidence_id, evidence_kind=evidence_kind,
            edges=edges, known_resource_ids=known_resource_ids,
            actor=user_id)
    db.flush()
    # The writer generates row ids (the caller's "id" is a label, not
    # the row id): resolve each frozen label to its stored row by the
    # edge's natural key, so the L2 manifest cites real rows.
    from .database import DomainRelationship
    edge_row_ids: dict[str, str] = {}
    for edge in payload["edges"]:
        row = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_type == edge["source"]["type"],
            DomainRelationship.source_id == edge["source"]["id"],
            DomainRelationship.rel_type == edge["rel_type"],
            DomainRelationship.target_type == edge["target"]["type"],
            DomainRelationship.target_id == edge["target"]["id"]).limit(1)).first()
        if row is None:
            raise RuntimeError(
                f"L1 edge row missing for {edge['id']}: "
                f"{edge['source']['type']}:{edge['source']['id']} "
                f"-{edge['rel_type']}-> "
                f"{edge['target']['type']}:{edge['target']['id']}")
        edge_row_ids[edge["id"]] = row.id
    inventory = db.get(Inventory, inv["id"])
    graph = inventory_security_graph(db, inventory, now=now)
    chain_sha256 = _manifests.canonical_sha256(payload)
    return {"inventory_id": inv["id"], "graph": graph,
            "chain_sha256": chain_sha256, "edge_row_ids": edge_row_ids}


# ---------------------------------------------------------------------------
# The 2.0 demo snapshot for L5/L7 (the app's own evidence)
# ---------------------------------------------------------------------------
# The snapshot + contract are the 2.0 recoverability acceptance
# fixtures (demo-inventory-safe.json + the test's complete_evidence /
# make_contract helpers, backend/tests/test_recoverability.py).
# The safe-separation snapshot holds within bounds under the
# contract; L5 denies a repair action in it (Violation Found) and
# L7 closes a finding without touching any plan atom (still Holds).
# The helpers are reimplemented here — tests are not a library —
# faithfully, and the file is a frozen input (hashed at queue time).

_ACCOUNT = "123456789012"
_DEVOPS = f"arn:aws:iam::{_ACCOUNT}:role/DevOpsRole"
_RECOVERY = f"arn:aws:iam::{_ACCOUNT}:role/RecoveryRole"


def _complete_evidence(payload: dict) -> dict:
    payload = deepcopy(payload)
    root = f"arn:aws:iam::{_ACCOUNT}:root"
    for principal in payload["principals"]:
        principal["coverage"] = {
            "identity_policies_complete": True, "boundary_complete": True,
            "session_policies": "absent", "scp": "absent", "rcp": "absent",
            "trust_complete": True}
    recovery = next(p for p in payload["principals"] if p["name"] == "RecoveryRole")
    devops = next(p for p in payload["principals"] if p["name"] == "DevOpsRole")
    trust = [{"Effect": "Allow", "Action": "sts:AssumeRole",
              "Principal": {"Service": "backup.amazonaws.com"}}]
    recovery["trust_policy"] = {"Version": "2012-10-17", "Statement": trust}
    devops["trust_policy"] = {"Version": "2012-10-17", "Statement": []}
    recovery["identity_policies"][0]["Statement"].append(
        {"Sid": "RestoreSubmission", "Effect": "Allow",
         "Action": ["backup:StartRestoreJob"], "Resource": ["*"]})
    recovery["identity_policies"][0]["Statement"].append(
        {"Sid": "PassRestoreRole", "Effect": "Allow",
         "Action": ["iam:PassRole"], "Resource": [recovery["arn"]]})
    for resource in payload["resources"]:
        props = resource.setdefault("properties", {})
        if resource["type"] == "kms_key":
            props.update({
                "state": "Enabled", "multi_region": False, "origin": "AWS_KMS",
                "key_spec": "SYMMETRIC_DEFAULT", "key_policy_complete": True,
                "grants": [], "grants_complete": True,
                "key_policy": {"Version": "2012-10-17", "Statement": [
                    {"Sid": "EnableIamPolicies", "Effect": "Allow",
                     "Principal": {"AWS": root}, "Action": "kms:*",
                     "Resource": "*"}]}})
        elif resource["type"] == "recovery_point":
            props.update({
                "resource_type": "EBS", "encrypted": True,
                "created_at": "2026-11-19T10:00:00Z",
                "restore_metadata": {"availabilityZone": "ap-south-1a"}})
            payload["relationships"].append(
                {"source": "i-payments", "target": resource["id"],
                 "kind": "backed_up_by"})
        elif resource["type"] == "backup_vault":
            props.update({"access_policy_complete": True})
    return payload


def _lab_contract(required_key_ids, decrypt_key_arns) -> dict:
    return {
        "name": "P9 lab contract (2.0 verification fixture)",
        "snapshot_id": "demo-snapshot",
        "workload_id": "i-payments",
        "compromised_principal_arn": _DEVOPS,
        "recovery_principal_arn": _RECOVERY,
        "backup_ids": ["rp-a", "rp-b", "rp-c"],
        "required_key_ids": required_key_ids,
        "rpo_minutes": 1440,
        "incident_at": "2026-11-20T09:00:00Z",
        "destination": {"account_id": _ACCOUNT, "region": "ap-south-1",
                        "network_available": True,
                        "provisioning_available": True, "compatible": True,
                        "restore_role_arn": _RECOVERY,
                        "restore_metadata": {"availabilityZone": "ap-south-1a"}},
        "validation": {
            "description": "Restore one recovery point and confirm the "
                           "payments application responds",
            "evidence_status": "declared",
            "required_actions": [
                {"principal_arn": _RECOVERY, "action": "kms:Decrypt",
                 "resource_arn": arn} for arn in decrypt_key_arns],
            "required_operations": [
                {"principal_arn": _RECOVERY,
                 "action": "backup:StartRestoreJob",
                 "resource_arn": f"arn:aws:backup:ap-south-1:{_ACCOUNT}:"
                                 "recovery-point:rp-c"}],
        },
    }


def _key_arn(suffix: str) -> str:
    return f"arn:aws:kms:ap-south-1:{_ACCOUNT}:key/{suffix}"


def load_lab_snapshot() -> tuple[dict, dict]:
    """The frozen safe-separation snapshot + its contract."""
    path = Path(__file__).resolve().parents[2] / "demo-inventory-safe.json"
    data = json.loads(path.read_text())
    snapshot = {"payload": _complete_evidence(data["payload"])}
    contract = _lab_contract(
        ["key-y", "key-c"],
        [_key_arn("33333333-3333-3333-3333-333333333333"),
         _key_arn("22222222-2222-2222-2222-222222222222")])
    return snapshot, contract


def deny_repair_action(snapshot: dict, *, action: str) -> dict:
    """Apply a denial: remove the named repair action from the
    RecoveryRole's identity policies (a deepcopy — the frozen
    snapshot is never mutated)."""
    denied = deepcopy(snapshot)
    recovery = next(
        p for p in denied["payload"]["principals"]
        if p["name"] == "RecoveryRole")
    for policy in recovery["identity_policies"]:
        policy["Statement"] = [
            statement for statement in policy["Statement"]
            if action not in (statement.get("Action") or [])]
    return denied


# ---------------------------------------------------------------------------
# Step recording (§5.1)
# ---------------------------------------------------------------------------

def _step(step: str, function: str, inputs, output, *, verdict: str,
          started: float) -> dict:
    """One step record: function, inputs hash, output hash, seconds."""
    return {
        "step": step,
        "function": function,
        "inputs_sha256": _manifests.canonical_sha256(inputs),
        "output_sha256": _manifests.canonical_sha256(output),
        "measured_seconds": round(monotonic() - started, 3),
        "verdict": verdict,
        "output": output,
    }


def _is_owner(session_factory, user_id: str) -> bool:
    """The owner gate (D4): the workspace owner, as require_owner
    checks it — workspace "primary".admin_id == user id."""
    with session_factory() as db:
        workspace = db.get(Workspace, "primary")
        return bool(workspace) and workspace.admin_id == user_id


# ---------------------------------------------------------------------------
# L1–L11
# ---------------------------------------------------------------------------

def _l1_collect(db, *, user_id: str, now: float) -> tuple[dict, dict]:
    """L1 — Collect: seed the disposable chain by the app's own
    writers, then project it. The projection must reproduce the
    P7 fixture exactly (8 nodes, 6 edges) — if it does not, the
    chain is wrong and the run fails unknown, it does not proceed
    on a different chain."""
    started = monotonic()
    seeded = seed_exposure_chain(db, user_id=user_id, now=now)
    graph = seeded["graph"]
    nodes, edges = graph.get("nodes", []), graph.get("edges", [])
    output = {
        "chain_id": LAB_CHAIN_ID, "inventory_id": seeded["inventory_id"],
        "chain_sha256": seeded["chain_sha256"],
        "nodes": len(nodes), "edges": len(edges),
        "schema_version": graph.get("schema_version"),
    }
    if len(nodes) != 8 or len(edges) != 6:
        raise RuntimeError(
            f"L1 chain mismatch: projected {len(nodes)} nodes / "
            f"{len(edges)} edges, expected the P7 fixture's 8 / 6")
    record = _step("L1", "seed_exposure_chain", {"chain_id": LAB_CHAIN_ID},
                   output, verdict="holds_within_bounds", started=started)
    return record, seeded


def _l2_expose(db, graph: dict, edge_row_ids: dict) -> tuple[dict, dict]:
    """L2 — Expose: correlate the projected graph. The P7 case: 2
    release findings, 0 instance. Builds the P8 manifest for the
    GHSA finding (the L10 step's input) — the dependency hashes
    are the real rows' hashes, computed exactly as
    fetch_current_hashes computes them (edge rows, inventory
    payload, scan row), so the manifest is a true record of the
    chain at run time, not a restatement of the seed."""
    from .database import DomainRelationship
    started = monotonic()
    result = correlate_exposure(graph)
    findings = result.get("findings", [])
    release = [f for f in findings if f.get("level") == "release"]
    instance = [f for f in findings if f.get("level") == "instance"]
    output = {
        "findings": len(findings), "release": len(release),
        "instance": len(instance),
        "identities": [
            (f["vulnerability"]["advisory_id"],
             f["vulnerability"]["component"]["id"],
             f["evidence"]["scan_id"],
             f["evidence"]["release_node_id"]) for f in findings],
    }
    if len(findings) != 2 or len(release) != 2 or len(instance) != 0:
        raise RuntimeError(
            f"L2 mismatch: {len(findings)} findings "
            f"({len(release)} release / {len(instance)} instance), "
            "expected the P7 case 2 / 0")
    ghsa = next(f for f in findings
                if f["vulnerability"]["advisory_id"] == "GHSA-8q59-q68h-6hv4")
    # The manifest's hashes are the readers' hashes: an edge dep
    # hashes the stored row exactly as fetch_current_hashes does,
    # the inventory dep hashes the payload, the scan dep hashes
    # the row's id + status.
    deps: dict = {}
    for edge_id in ("e1", "e2", "e4", "e5"):
        row = db.get(DomainRelationship, edge_row_ids[edge_id])
        if row is None:
            raise RuntimeError(f"L2 manifest: edge row {edge_id} missing")
        deps[f"edge:{row.id}"] = {"sha256": _manifests.canonical_sha256({
            "id": row.id, "status": row.status,
            "evidence_id": row.evidence_id,
            "evidence_kind": row.evidence_kind,
            "producer": row.producer})}
    inventory = db.get(Inventory, LAB_INVENTORY_ID)
    deps["inventory:lab-inv-1"] = {
        "sha256": _manifests.canonical_sha256(inventory.payload)}
    scan = db.get(SbomScan, LAB_SCAN_ID)
    deps["scan:scan-1"] = {"sha256": _manifests.canonical_sha256(
        {"id": scan.id, "status": scan.status})}
    # The persisted row identifies drift; the projection identity binds the rerun.
    finding = db.scalars(select(VulnerabilityFinding).where(
        VulnerabilityFinding.scan_id == scan.id,
        VulnerabilityFinding.advisory_id == ghsa["vulnerability"]["advisory_id"],
    ).limit(2)).one()
    dep_id = f"finding:{finding.id}"
    from .requalification import advisory_finding_hash

    deps[dep_id] = {
        "sha256": advisory_finding_hash(finding),
        "advisory_id": ghsa["vulnerability"]["advisory_id"],
        "component": ghsa["vulnerability"]["component"]["id"],
        "scan_id": ghsa["evidence"]["scan_id"],
        "release_id": ghsa["evidence"]["release_node_id"]}
    manifest = _manifests.build_manifest(
        record=dep_id,
        record_kind="exposure_finding", dependencies=deps)
    manifest["verdict"] = "exposed"
    record = _step("L2", "correlate_exposure", {"graph_sha256": _manifests.canonical_sha256(graph)},
                   output, verdict="holds_within_bounds", started=started)
    return record, {"findings": findings, "manifest": manifest,
                    "ghsa": ghsa}


def _l3_violate() -> tuple[dict, dict]:
    """L3 — Violate: the checker says no, on the hand-built model.
    The expectations are hand-computed (T6), not read off the
    checker: possible holds, inevitable does NOT hold, avoids
    failure holds, no non-goal deadlocks. The symbolic check agrees
    (no failure reachable within the bound)."""
    started = monotonic()
    model = lab_l3_model()
    deadline = monotonic() + 30
    explicit = check_recovery_properties(model, deadline=deadline)
    symbolic = bounded_failure_check(model, steps=2, deadline=deadline)
    output = {
        "explicit_status": explicit.get("status"),
        "possible_recovery": explicit["possible_recovery"]["holds"],
        "inevitable_recovery": explicit["inevitable_recovery"]["holds"],
        "avoids_failure": explicit["avoids_failure"]["holds"],
        "non_goal_deadlocks": explicit["non_goal_deadlocks"],
        "lasso": explicit["inevitable_recovery"]["counterexample"],
        "symbolic_status": symbolic.get("status"),
    }
    if explicit.get("status") != "complete":
        raise RuntimeError(f"L3 checker incomplete: {explicit}")
    if (output["possible_recovery"] is not LAB_L3_EXPECTED["possible_recovery"]
            or output["inevitable_recovery"] is not LAB_L3_EXPECTED["inevitable_recovery"]
            or output["avoids_failure"] is not LAB_L3_EXPECTED["avoids_failure"]
            or output["non_goal_deadlocks"] != LAB_L3_EXPECTED["non_goal_deadlocks"]):
        raise RuntimeError(f"L3 mismatch with the hand-computed model: {output}")
    if symbolic.get("status") != "holds_within_bound":
        raise RuntimeError(f"L3 symbolic check disagrees: {symbolic}")
    record = _step("L3", "check_recovery_properties",
                   {"model": "lab-l3-hand-built"},
                   output, verdict="violation_found", started=started)
    return record, {"model": model, "explicit": explicit,
                    "symbolic": symbolic}


def _l4_replay(model, explicit: dict) -> tuple[dict, dict]:
    """L4 — Replay: the L3 counterexample replays through the real
    transitions (the lasso closes at the cycle), and a failure path
    that does not exist is correctly refused (the failure state is
    unreachable — replay_failure returns False, it does not invent
    a path)."""
    started = monotonic()
    lasso = explicit["inevitable_recovery"]["counterexample"]
    lasso_valid = replay_liveness_counterexample(model, lasso)
    failure_path = replay_failure(model, [0, 4])
    output = {"lasso_valid": lasso_valid, "failure_path_valid": failure_path,
              "lasso": lasso}
    if not lasso_valid:
        raise RuntimeError(f"L4 lasso did not replay: {lasso}")
    if failure_path:
        raise RuntimeError("L4 accepted a failure path to an unreachable state")
    record = _step("L4", "replay_liveness_counterexample",
                   {"lasso": lasso}, output,
                   verdict="violation_found", started=started)
    return record, output


def _lab_policy_compute(graph, findings, snapshot, contract, excessive, mapping, upgrades, *, deadline):
    from .worker import (
        _policy_synthesis_landed_controls, _policy_synthesis_plan_sets,
        _policy_synthesis_reverify, _policy_synthesis_trusted_principals,
    )
    model_contract = SimpleNamespace(id=LAB_CONTRACT_ID, body=contract)
    contracts = {LAB_CONTRACT_ID: model_contract}
    landed, landed_by_id = _policy_synthesis_landed_controls(snapshot, model_contract)
    return _p5.synthesize(
        graph, {"schema_version": 7, "scope": "vulnerability_exposure", "findings": findings},
        _policy_synthesis_plan_sets(snapshot, [model_contract], LAB_RECOVERY_BOUNDS),
        [*landed, *mapping, *upgrades, excessive],
        trusted_principals=_policy_synthesis_trusted_principals([model_contract]),
        reverify=_policy_synthesis_reverify(snapshot, contracts, LAB_RECOVERY_BOUNDS, landed_by_id),
        deadline_seconds=max(0.001, deadline - monotonic()))


def _lab_policy_trial(factory, user_id, graph, l2, inputs, checkpoint, *, rejected):
    from .database import Proposal
    from .verification_deadline import run_with_deadline
    from .worker import _policy_synthesis_mapping_controls, _policy_synthesis_upgrades, persist_proposal

    snapshot, contract, excessive = inputs["snapshot"], inputs["contract"], inputs["excessive"]
    findings = l2["findings"]
    with factory() as db:
        mapping = _policy_synthesis_mapping_controls({"findings": findings}, graph)
        upgrades, _ = _policy_synthesis_upgrades(db, {"findings": findings})
    synthesis = run_with_deadline(
        _lab_policy_compute, (graph, findings, snapshot, contract, excessive, mapping, upgrades),
        timeout_seconds=15, checkpoint=checkpoint)
    params = {"inventory_id": LAB_INVENTORY_ID, "contract_ids": [LAB_CONTRACT_ID],
              "bounds": LAB_RECOVERY_BOUNDS}
    candidates = synthesis.get("alternatives") or []
    closest = candidates[0] if candidates else {}
    excluded = next((entry["reason"] for entry in synthesis.get("excluded_controls", [])
                     if entry.get("control_id") == excessive["id"]), None)
    if not closest or synthesis["status"] != "verified" or excluded != "removes_repair_action":
        raise RuntimeError("Lab synthesis did not verify an alternative and exclude the excessive policy")
    with factory.begin() as db:
        job = Job(kind="policy_synthesis", status="succeeded", progress=100,
                  params={**params, "result": synthesis}, created_by=user_id)
        db.add(job)
        db.flush()
        if rejected:
            row = Proposal(job_id=job.id, inventory_id=LAB_INVENTORY_ID, contract_ids=[LAB_CONTRACT_ID],
                           graph_fingerprint=synthesis["graph_fingerprint"],
                           mapping_fingerprint=_p5.mapping_table_fingerprint(), status="rejected",
                           cut_ids=[excessive["id"]], verification="not re-verified", cost_total=excessive["cost"],
                           rejection_reason="Modeled restore permission removed; every recovery plan fails",
                           created_by=user_id)
            db.add(row)
            db.flush()
        else:
            proposal_id = persist_proposal(db, job, params, synthesis)
            row = db.get(Proposal, proposal_id) if proposal_id else None
            if row is None or row.status != "verified":
                raise RuntimeError("Verified lab policy was not retained by the proposal writer")
        evidence = {"id": row.id, "job_id": row.job_id, "status": row.status,
                    "verification": row.verification, "graph_fingerprint": row.graph_fingerprint,
                    "mapping_fingerprint": row.mapping_fingerprint, "cut_ids": row.cut_ids,
                    "cost_total": row.cost_total, "cost_is_lower_bound": row.cost_is_lower_bound,
                    "rejection_reason": row.rejection_reason, "verdicts": row.verdicts,
                    "scope": "disposable_fixture"}
    return synthesis, closest, evidence


def _l5_over_contain() -> tuple[dict, dict]:
    """L5 — Over-contain: synthesize (P5, in-process — the P5 routes
    land separately with the P5 integration patch, so the lab calls
    the module directly) an excessive policy that denies a repair
    action. The classifier must exclude it (removes_repair_action),
    and the engine under the denial must return Violation Found
    with the killing set naming the denied action's atoms."""
    started = monotonic()
    snapshot, contract = load_lab_snapshot()
    baseline = verify_recoverability(snapshot, contract, LAB_RECOVERY_BOUNDS)
    if baseline["verdict"] != "holds_within_bounds":
        raise RuntimeError(
            f"L5 baseline is not Holds: {baseline['verdict']}")
    excessive = {
        "id": "lab-excessive-deny-restore",
        "kind": "permissions_boundary_deny",
        "provenance": "mapping_table",
        "title": "Deny backup:StartRestoreJob for the RecoveryRole",
        "edge_ids": [],
        "denies_actions": [{
            "action": "backup:StartRestoreJob",
            "principal_arn": _RECOVERY, "resource_arn": None}],
        "falsifies_atoms": [], "cost": 1,
    }
    denied = deny_repair_action(snapshot, action="backup:StartRestoreJob")
    under_denial = verify_recoverability(
        denied, contract, LAB_RECOVERY_BOUNDS)
    killing = (under_denial.get("minimum_killing_set") or {}).get("atoms")
    output = {
        "baseline_verdict": baseline["verdict"],
        "plans": len(baseline["plans"]),
        "denied_verdict": under_denial["verdict"],
        "killing_set": killing,
    }
    if under_denial["verdict"] != "violation_found":
        raise RuntimeError(
            f"L5 engine did not return Violation Found under the denial: "
            f"{under_denial['verdict']}")
    if killing != ["recovery_authority:rp-a", "recovery_authority:rp-b",
                   "recovery_authority:rp-c"]:
        raise RuntimeError(f"L5 killing set does not name the denied "
                           f"action's atoms: {killing}")
    record = _step("L5", "verify_recoverability",
                   {"control": excessive["id"]}, output,
                   verdict="violation_found", started=started)
    return record, {"excessive": excessive,
                    "snapshot": snapshot, "contract": contract,
                    "baseline": baseline, "under_denial": under_denial}


def _l6_reject(excessive: dict, under_denial: dict) -> tuple[dict, dict]:
    """L6 — Reject: the excessive policy is recorded as rejected
    with the verdict + killing set as the reason, and it appears
    in no enforced-policy list. The lab keeps no enforced list in
    v1 (no apply endpoint exists anywhere in the lab) — the check
    is that the rejected hash is absent from the (empty) list."""
    started = monotonic()
    rejected = {
        "policy_id": excessive["id"],
        "policy_sha256": _manifests.canonical_sha256(excessive),
        "verdict": under_denial["verdict"],
        "killing_set": (under_denial.get("minimum_killing_set") or {}).get("atoms"),
        "reason": "denies repair action backup:StartRestoreJob for a "
                  "trusted actor (P5 removes_repair_action)",
    }
    enforced_policy_ids: list = []
    output = {**rejected,
              "in_enforced_list": rejected["policy_sha256"] in enforced_policy_ids}
    if output["in_enforced_list"]:
        raise RuntimeError("L6 rejected policy appears in an enforced list")
    record = _step("L6", "record_rejection",
                   {"policy_sha256": rejected["policy_sha256"]},
                   output, verdict="holds_within_bounds", started=started)
    return record, {"rejected": rejected}


def _l7_preserve(correlated, result, closest, proposal, *, started):
    findings_closed = set(closest.get("findings_closed") or [])
    expected = {finding["id"] for finding in correlated["findings"]}
    preserved = closest.get("preserves") or {}
    surviving = {record["plan"] for records in preserved.values() for record in records}
    if (result["status"] != "verified" or findings_closed != expected or not surviving
            or any(cut.get("provenance") != "mapping_table" for cut in closest.get("cuts", []))):
        raise RuntimeError("Lab synthesis failed to independently reverify a recovery-preserving alternative")
    output = {"findings_closed": sorted(findings_closed), "verdict": "holds_within_bounds",
              "surviving_plans": len(surviving), "proposal": proposal,
              "claim_scope": "modeled evidence cut and recovery recheck; no policy applied"}
    return _step("L7", "synthesize + persist_proposal", {"graph_sha256": proposal["graph_fingerprint"]},
                 output, verdict="holds_within_bounds", started=started)


def _l8_recover(adapters, checkpoint=None) -> tuple[dict, dict]:
    """L8 — Recover: the five discriminating scenarios on both
    adapters, via the 3.0 exercise (revoke writers -> restore ->
    validate business, containment before restore). Each bundle's
    independent check must be "verified", each run's outcome must
    match the allowlisted expectation, and the measured seconds +
    observed lost order counts are recorded per scenario and adapter. The predicted
    72 ms RTO is recorded separately and never quoted as the
    result."""
    started = monotonic()
    measured: dict = {}
    rows_lost = 0
    outcomes: dict = {}
    bundles: dict = {}
    for scenario, protect in LAB_SCENARIOS:
        for adapter in adapters:
            bundle = run_lab(
                True, adapter=adapter,
                backend="local" if adapter == "postgres" else None,
                scenario=scenario,
                progress=(lambda _p, _m: checkpoint()) if checkpoint else None)
            check = bundle.get("independent_check", {})
            if check.get("status") != "verified":
                raise RuntimeError(
                    f"L8 bundle not verified: {scenario}/{adapter} "
                    f"protect={protect}: {check}")
            runs = bundle["report"]["runs"]
            run = next(r for r in runs
                       if r["configuration"]["protect_backup"] is protect)
            expected = LAB_ADAPTER_UNSUPPORTED.get(
                (scenario, adapter), SCENARIO_OUTCOMES[scenario][protect])
            observed = run.get("outcome")
            measured.setdefault(scenario, {}).setdefault(
                f"protect={protect}", {})[adapter] = (
                run.get("measured_recovery_seconds"))
            validation = run.get("validation") or {}
            lost_ids = run.get("lost_order_ids")
            case_rows_lost = len(lost_ids) if validation.get("passed") and isinstance(lost_ids, list) else None
            if expected == "recovered" and case_rows_lost is None:
                raise RuntimeError(f"L8 has no verified order loss count: {scenario}/{adapter}")
            if case_rows_lost is not None:
                rows_lost += case_rows_lost
            case_id = f"{scenario}/{adapter}/protect={protect}"
            bundles[case_id] = bundle
            outcomes[case_id] = {
                "expected": expected, "observed": observed,
                "measured_seconds": run.get("measured_recovery_seconds"),
                "validation_passed": validation.get("passed"),
                "rows_lost": case_rows_lost,
            }
            if observed != expected:
                raise RuntimeError(
                    f"L8 outcome mismatch: {scenario}/{adapter} "
                    f"protect={protect}: expected {expected}, got {observed}")
            if run.get("measured_recovery_seconds") is None and expected == "recovered":
                raise RuntimeError(
                    f"L8 recovered run without measured seconds: "
                    f"{scenario}/{adapter}")
    output = {
        "measured_recovery_seconds": measured,
        "rows_lost": rows_lost,
        "predicted_rto_ms": LAB_PREDICTED_RTO_MS,
        "predicted_rto_is_not_the_result": True,
        "outcomes": outcomes,
        "recovery_bundles": bundles,
    }
    record = _step("L8", "run_lab",
                   {"scenarios": LAB_SCENARIOS, "adapters": adapters},
                   output, verdict="holds_within_bounds", started=started)
    return record, output


def _finding_snapshot(db, *, inventory_id: str) -> dict:
    """One snapshot of the chain's findings, keyed by the manifest
    dependency ids the P8 change detector consumes."""
    findings = db.query(VulnerabilityFinding).all()
    snapshot: dict = {"findings": {}}
    for finding in findings:
        record_id = f"finding:{finding.id}"
        from .requalification import advisory_finding_hash

        snapshot["findings"][record_id] = {
            "sha256": advisory_finding_hash(finding),
            "advisory_id": finding.advisory_id,
        }
    return snapshot


def _l9_drift(db, *, user_id: str) -> tuple[dict, dict]:
    """L9 — Drift: one real S3 change (the GHSA finding's
    fixed_version 5.4 -> 5.4.1, a real re-collection with changed
    content) plus the no-op case (a timestamp-only re-collection
    must invalidate nothing)."""
    started = monotonic()
    before = _finding_snapshot(db, inventory_id=LAB_INVENTORY_ID)
    ghsa = next(f for f in db.query(VulnerabilityFinding).all()
                if f.advisory_id == "GHSA-8q59-q68h-6hv4")
    ghsa.fixed_version = "5.4.1"
    db.flush()
    after = _finding_snapshot(db, inventory_id=LAB_INVENTORY_ID)
    drift = detect_changes(before, after)
    changes = drift.get("changes", [])
    s3 = [c for c in changes if c.get("family") == "S3"]
    output = {
        "changes": len(changes),
        "s3_changes": len(s3),
        "change_set": changes,
        "noise": drift.get("noise", []),
    }
    if len(changes) != 1 or len(s3) != 1:
        raise RuntimeError(f"L9 drift did not produce exactly one S3 "
                           f"change: {changes}")
    if changes[0].get("change") != "changed":
        raise RuntimeError(f"L9 change is not a change: {changes[0]}")
    # The no-op case: the same snapshot compared with itself is
    # noise only (a timestamp-only re-collection invalidates
    # nothing — P8 §8.3 step 5).
    noop = detect_changes(after, after)
    output["noop_changes"] = len(noop.get("changes", []))
    if noop.get("changes"):
        raise RuntimeError(f"L9 no-op drift invalidated something: "
                           f"{noop['changes']}")
    record = _step("L9", "detect_changes",
                   {"before_sha256": _manifests.canonical_sha256(before)},
                   output, verdict="holds_within_bounds", started=started)
    return record, {"change_set": changes, "before": before,
                    "after": after}


def _l10_requalify(session_factory, *, user_id: str, job_id: str,
                   manifest: dict, change_set: list, graph: dict,
                   original_graph: dict, now: float) -> tuple[dict, dict]:
    """L10 — Requalify: the P8 incremental run over the L9 change
    set (the finding manifest + the frozen-inputs binding), then
    the complete re-verification, compared exactly (the P8 §8.3
    soundness experiment: V_i == V_c'). Plus the multi-family case
    (an S3 change + an S1 change in one set: only the S3 record
    is affected)."""
    started = monotonic()
    manifests = [manifest]
    params = {
        "change_set": change_set, "manifests": manifests,
        "inputs_sha256": frozen_inputs_sha256(change_set, manifests),
        "trigger": "M3", "force_full": False, "force_full_reason": None,
    }
    outcome = run_p8_requalification(
        session_factory, user_id, params, job_id=job_id, now=now)
    rows = outcome.get("rows", [])
    if outcome.get("decision") != "incremental":
        raise RuntimeError(
            f"L10 decision is not incremental: {outcome.get('decision')}")
    if len(rows) != 1:
        raise RuntimeError(f"L10 re-ran {len(rows)} rows, expected 1")
    row = rows[0]
    if row.get("state_after") != "requalified":
        raise RuntimeError(f"L10 state_after is not requalified: {row}")
    if row.get("verdict_changed"):
        raise RuntimeError("L10 changed a verdict it re-ran")
    # The run-row dicts carry no id (the id is the DB default on
    # insert) — read the stored rows by job id to cite them.
    from .database import P8RequalificationRun
    with session_factory() as db:
        stored = db.query(P8RequalificationRun).filter(
            P8RequalificationRun.job_id == job_id).all()
        p8_row_ids = [r.id for r in stored]
    # Complete re-verification: a fresh correlation of the drifted
    # graph must produce the same verdict set (V_i == V_c').
    complete = correlate_exposure(graph)
    incremental_identities = {
        (row["re_run_output"]["output"]["vulnerability"]["advisory_id"],
         row["re_run_output"]["output"]["vulnerability"]["component"]["id"],
         row["re_run_output"]["output"]["evidence"]["scan_id"],
         row["re_run_output"]["output"]["evidence"]["release_node_id"])
        for row in rows}
    complete_identities = {
        (f["vulnerability"]["advisory_id"],
         f["vulnerability"]["component"]["id"],
         f["evidence"]["scan_id"],
         f["evidence"]["release_node_id"])
        for f in complete["findings"]}
    original_results = correlate_exposure(original_graph)["findings"]
    unchanged = {
        (f["vulnerability"]["advisory_id"], f["vulnerability"]["component"]["id"],
         f["evidence"]["scan_id"], f["evidence"]["release_node_id"])
        for f in original_results
        if f["vulnerability"]["advisory_id"] != "GHSA-8q59-q68h-6hv4"
    }
    verdict_sets_equal = (incremental_identities | unchanged) == complete_identities
    output = {
        "decision": outcome["decision"],
        "rows": [{"id": rid, "result_id": r["result_id"],
                  "state_before": r["state_before"],
                  "state_after": r["state_after"],
                  "verdict_changed": r["verdict_changed"]}
                 for r, rid in zip(rows, p8_row_ids)],
        "p8_row_ids": p8_row_ids,
        "verdict_sets_equal": verdict_sets_equal,
        "complete_findings": len(complete["findings"]),
    }
    if not verdict_sets_equal:
        raise RuntimeError(
            f"L10 soundness experiment failed: V_i != V_c' "
            f"({incremental_identities} vs {complete_identities})")
    # Multi-family: the same S3 change plus an S1 principal change
    # in one set — only the S3 record is affected.
    multi = list(change_set) + [{
        "dependency_id": "principal:arn:aws:iam::123456789012:user/deployer",
        "family": "S1", "change": "changed",
        "before_sha256": "a" * 64, "after_sha256": "b" * 64}]
    from .requalification import requalify, fetch_current_hashes
    current = fetch_current_hashes(session_factory, manifests)
    plan = requalify(multi, manifests, current, now=now)
    output["multi_family_affected"] = plan.get("affected", [])
    if plan.get("affected") != [manifest["record"]]:
        raise RuntimeError(
            f"L10 multi-family case affected the wrong records: "
            f"{plan.get('affected')}")
    record = _step("L10", "run_p8_requalification",
                   {"change_set_sha256": _manifests.canonical_sha256(change_set)},
                   output, verdict="holds_within_bounds", started=started)
    return record, {"p8_rows": rows, "complete": complete}


def _l11_replay(graph: dict, findings: list, explicit: dict,
                model) -> tuple[dict, dict]:
    """Recheck the same fixture inputs with the same engines."""
    started = monotonic()
    replayed = correlate_exposure(graph)
    replayed_identities = {
        (f["vulnerability"]["advisory_id"],
         f["vulnerability"]["component"]["id"],
         f["evidence"]["scan_id"],
         f["evidence"]["release_node_id"])
        for f in replayed["findings"]}
    original_identities = {
        (f["vulnerability"]["advisory_id"],
         f["vulnerability"]["component"]["id"],
         f["evidence"]["scan_id"],
         f["evidence"]["release_node_id"]) for f in findings}
    deadline = monotonic() + 30
    rechecked = check_recovery_properties(model, deadline=deadline)
    verdict_sets_equal = (
        replayed_identities == original_identities
        and rechecked["inevitable_recovery"]["holds"]
        == explicit["inevitable_recovery"]["holds"]
        and rechecked["possible_recovery"]["holds"]
        == explicit["possible_recovery"]["holds"])
    output = {
        "verdict_sets_equal": verdict_sets_equal,
        "replay_scope": "same_process_reproducibility",
        "findings_replayed": len(replayed["findings"]),
        "inevitable_recovery_replayed":
            rechecked["inevitable_recovery"]["holds"],
    }
    if not verdict_sets_equal:
        raise RuntimeError("L11 recheck did not reproduce "
                           "the verdict set")
    record = _step("L11", "correlate_exposure + check_recovery_properties",
                   {"graph_sha256": _manifests.canonical_sha256(graph)}, output,
                   verdict="holds_within_bounds", started=started)
    return record, output


# ---------------------------------------------------------------------------
# The lab run (worker entry) — D5(a), P8 §6.4 pattern
# ---------------------------------------------------------------------------

def _job_id_or_none(db, job_id: str | None) -> str | None:
    """The run row's job FK must name a real Job row (the worker's
    claimed job). A direct call with a made-up job id records the
    run with job_id None instead of failing the insert — the
    attempted id is in the audit details."""
    if job_id is None:
        return None
    from .database import Job
    return job_id if db.get(Job, job_id) is not None else None


def _audit_step(session_factory, *, user_id: str, job_id: str | None,
                step: dict) -> None:
    """One audit row per completed step (design §5.1: p9.lab.step).
    Each step gets its own short session so a step's audit survives
    even if a later step fails — the audit trail is evidence, not
    an afterthought written only on success."""
    with session_factory() as db:
        audit(db, user_id, "p9.lab.step", job_id,
              {"step": step["step"], "function": step["function"],
               "verdict": step["verdict"],
               "measured_seconds": step["measured_seconds"],
               "output_sha256": step["output_sha256"]})
        db.commit()


def _record_blocked_run(session_factory, *, user_id: str, job_id: str | None,
                        reason: str, inputs_sha256: str,
                        chain_sha256: str | None) -> str:
    """Record a run that never started (frozen inputs changed, or a
    step failed): verdict unknown, with the reason — a block is
    itself audit evidence, never a silent skip (design §5.1)."""
    run_id = uid()
    with session_factory() as db:
        db.add(P9LabRun(
            id=run_id, scenario=LAB_RUN_SCENARIO, chain_id=LAB_CHAIN_ID,
            chain_sha256=chain_sha256 or "", inputs_sha256=inputs_sha256,
            steps=[{"step": "blocked", "function": "run_p9_lab_run",
                    "inputs_sha256": inputs_sha256,
                    "output_sha256": _manifests.canonical_sha256(
                        {"reason": reason}),
                    "measured_seconds": 0.0, "verdict": "unknown",
                    "output": {"reason": reason}}],
            verdict="unknown", measured_recovery_seconds=None, rows_lost=None,
            manifest={"record": run_id, "record_kind": "lab_run",
                      "engine_commit": None,
                      "engine_fingerprint": _engine_fingerprint(),
                      "dependencies": {}, "state": "unknown"},
            state_before=None, state_after=None, verdict_changed=False,
            actor=user_id, job_id=_job_id_or_none(db, job_id), export_id=None,
            duration_seconds=0.0))
        audit(db, user_id, "p9.lab.blocked", job_id or run_id,
              {"reason": reason})
        db.commit()
    return run_id


# The reviewed extended fingerprint pin (ExposureCutSets pin
# correction, promoted 70bc8a53... -> 073d7e20... 2026-12-09 by the
# owner's explicit decision, MacBook independent review PASS): the
# pin the lab's manifests and exports cite. The engine commit is
# unrecorded in this VM copy (the work tree is a copy, not a
# checkout) — the export's cover page says so, and the Mac
# checkout's commit is recorded at landing.
_REVIEWED_EXTENDED_PIN = (
    "073d7e20ef785abaa6f7b487f6da1c9965ad9aa3f245f3ac794bbc2679e47671")


def run_p9_lab_run(session_factory, user, params, *, job_id,
                   now=None, export_dir=None, checkpoint=None) -> dict:
    """Execute one p9_lab_run job: the full L1–L11 series on the
    disposable chain, in order. The job's params bind the frozen
    inputs at queue time ({chain_id, scenarios, adapters,
    chain_sha256, demo_sha256, inputs_sha256,
    authorize_disposable_failure}); this function verifies the
    binding at execution time (P8 §6.4) and the owner gate (D4).
    A run whose frozen inputs changed fails unknown and is
    recorded as such; it does not re-read live state. A lab job
    never queues another lab job (the P8 no-self-requeue rule).
    Returns {"job_message", "run_id", "verdict", "export_id"}."""
    import time as _time
    now = now if now is not None else _time.time()
    user_id = user if isinstance(user, str) else getattr(user, "id", user)
    if params.get("authorize_disposable_failure") is not True:
        raise RuntimeError("Disposable lab authorization missing")
    if not _is_owner(session_factory, user_id):
        raise RuntimeError("Only the workspace owner can run the lab")
    chain_sha256 = _manifests.canonical_sha256(seed_exposure_chain_payload())
    demo_sha256 = demo_snapshot_sha256()
    inputs = frozen_inputs(
        chain_id=params.get("chain_id", LAB_CHAIN_ID),
        scenarios=params.get("scenarios", LAB_SCENARIOS),
        adapters=params.get("adapters", LAB_ADAPTERS),
        chain_sha256=chain_sha256, demo_sha256=demo_sha256)
    if (inputs["chain_id"] != LAB_CHAIN_ID
            or inputs["scenarios"] != [list(entry) for entry in LAB_SCENARIOS]
            or inputs["adapters"] not in (["sqlite"], list(LAB_ADAPTERS))):
        raise RuntimeError("Unsupported disposable lab configuration")
    expected_inputs = lab_inputs_sha256(inputs)
    if (params.get("inputs_sha256") != expected_inputs
            or params.get("chain_sha256") != chain_sha256
            or params.get("demo_sha256") != demo_sha256):
        run_id = _record_blocked_run(
            session_factory, user_id=user_id, job_id=job_id,
            reason="frozen_inputs_changed",
            inputs_sha256=params.get("inputs_sha256") or "",
            chain_sha256=params.get("chain_sha256"))
        return _export_run(session_factory, run_id, "unknown", export_dir=export_dir)
    started = monotonic()
    run_id = uid()
    steps: list = []
    failure: str | None = None
    l8: dict | None = None
    try:
        with session_factory() as db:
            audit(db, user_id, "p9.lab.started", job_id,
                  {"scenario": LAB_RUN_SCENARIO, "chain_sha256": chain_sha256})
            db.commit()
        with session_factory() as db:
            step, seeded = _l1_collect(db, user_id=user_id, now=now)
            steps.append(step)
            graph = seeded["graph"]
            db.commit()
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        with session_factory() as db:
            step, l2 = _l2_expose(db, graph, seeded["edge_row_ids"])
            steps.append(step)
            db.commit()
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        step, l3 = _l3_violate()
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        step, _ = _l4_replay(l3["model"], l3["explicit"])
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        policy_started = monotonic()
        step, l5 = _l5_over_contain()
        rejected_result, rejected_best, rejected = _lab_policy_trial(
            session_factory, user_id, graph, l2, l5, checkpoint, rejected=True)
        step["function"] = "verify_recoverability + synthesize"
        step["measured_seconds"] = round(monotonic() - policy_started, 3)
        step["output"].update(exclusion="removes_repair_action", proposal=rejected)
        step["output_sha256"] = _manifests.canonical_sha256(step["output"])
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        step, _ = _l6_reject(l5["excessive"], l5["under_denial"])
        step["output"]["proposal_id"] = rejected["id"]
        step["output_sha256"] = _manifests.canonical_sha256(step["output"])
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        policy_started = monotonic()
        result, closest, proposal = _lab_policy_trial(
            session_factory, user_id, graph, l2, l5, checkpoint, rejected=False)
        if (result["graph_fingerprint"] != rejected_result["graph_fingerprint"]
                or closest["cut_ids"] != rejected_best["cut_ids"]):
            raise RuntimeError("Lab policy synthesis could not reproduce its ranked alternative")
        step = _l7_preserve(l2, result, closest, proposal, started=policy_started)
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        step, l8 = _l8_recover(inputs["adapters"], checkpoint)
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        with session_factory() as db:
            step, l9 = _l9_drift(db, user_id=user_id)
            steps.append(step)
            db.commit()
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        # L10 re-reads the drifted graph (the projection after the
        # L9 drift) for its complete re-verification.
        with session_factory() as db:
            inventory = db.get(Inventory, LAB_INVENTORY_ID)
            drifted_graph = inventory_security_graph(db, inventory, now=now)
        step, l10 = _l10_requalify(
            session_factory, user_id=user_id, job_id=job_id,
            manifest=l2["manifest"], change_set=l9["change_set"],
            graph=drifted_graph, original_graph=graph, now=now)
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
        step, _ = _l11_replay(graph, l2["findings"], l3["explicit"],
                              l3["model"])
        steps.append(step)
        _audit_step(session_factory, user_id=user_id, job_id=job_id,
                    step=step)
        if checkpoint:
            checkpoint()
    except Exception as exc:  # noqa: BLE001 — a failed step is evidence
        if checkpoint:
            checkpoint()
        failure = f"{type(exc).__name__}: {exc}"
        steps.append({
            "step": "failed", "function": "run_p9_lab_run",
            "inputs_sha256": expected_inputs,
            "output_sha256": _manifests.canonical_sha256({"reason": failure}),
            "measured_seconds": round(monotonic() - started, 3),
            "verdict": "unknown", "output": {"reason": failure}})
    duration = monotonic() - started
    verdict = "unknown" if failure else "holds_within_bounds"
    dependencies = {
        "inventory:lab-inv-1": {
            "sha256": chain_sha256},
    }
    if not failure:
        # The run-record manifest keys the GHSA finding by its
        # persisted row id (L2's exact query), never by the advisory
        # id: the `finding:` reader does db.get by row id, so an
        # advisory-id key always reads DELETED (Addendum 385;
        # MacBook ruling 2026-12-08). Fail-closed on a successful
        # run: the finding resolved at L2, so an unresolvable row
        # here means the run's evidence is broken — raise rather
        # than record a manifest that mis-keys its own input. (A
        # failed run records no finding dep: its manifest is a
        # failure record, and a missing row must not mask the
        # original failure.)
        from .requalification import advisory_finding_hash

        with session_factory() as db:
            finding = db.scalars(select(VulnerabilityFinding).where(
                VulnerabilityFinding.scan_id == LAB_SCAN_ID,
                VulnerabilityFinding.advisory_id == "GHSA-8q59-q68h-6hv4",
            ).limit(2)).one()
            ghsa = l2["ghsa"]
            dependencies[f"finding:{finding.id}"] = {
                "sha256": advisory_finding_hash(finding),
                "advisory_id": ghsa["vulnerability"]["advisory_id"],
                "component": ghsa["vulnerability"]["component"]["id"],
                "scan_id": ghsa["evidence"]["scan_id"],
                "release_id": ghsa["evidence"]["release_node_id"]}
    manifest = _manifests.build_manifest(
        record=run_id, record_kind="lab_run",
        dependencies=dependencies,
        engine_commit=None, engine_fingerprint=_engine_fingerprint())
    # D1 join rule, corrected: the frozen inputs are
    # machine-independent — that is what lets a second agent on
    # another machine re-run the same frozen inputs (D8). The
    # machine that produced THIS run is recorded in the run record
    # instead, so a VM run and a Mac run of the same inputs are
    # distinguishable without changing the inputs.
    import platform as _platform
    manifest["platform"] = _platform.system()
    manifest["exposure_input_class"] = "synthetic_fixture"
    manifest["reviewed_fingerprint"] = _REVIEWED_EXTENDED_PIN
    manifest["review_state"] = (
        "reviewed" if manifest["engine_fingerprint"] == _REVIEWED_EXTENDED_PIN
        else "requalification_required"
    )
    with session_factory() as db:
        row = P9LabRun(
            id=run_id, scenario=LAB_RUN_SCENARIO, chain_id=LAB_CHAIN_ID,
            chain_sha256=chain_sha256, inputs_sha256=expected_inputs,
            steps=steps, verdict=verdict,
            measured_recovery_seconds=l8["measured_recovery_seconds"]
            if l8 is not None else None,
            rows_lost=l8["rows_lost"] if l8 is not None else None,
            manifest=manifest,
            state_before="stale" if not failure else None,
            state_after="requalified" if not failure else None,
            verdict_changed=False, actor=user_id,
            job_id=_job_id_or_none(db, job_id),
            export_id=None, duration_seconds=round(duration, 3))
        db.add(row)
        # finished_at is set after the flush that stamps
        # created_at — a timestamp captured before the insert can
        # land a few ms before the column default fires.
        db.flush()
        row.finished_at = _time.time()
        audit(db, user_id, "p9.lab.completed" if not failure else "p9.lab.blocked",
              job_id, {"run_id": run_id, "verdict": verdict,
                       "steps": len(steps),
                       **({"reason": failure} if failure else {})})
        db.commit()
    return _export_run(session_factory, run_id, verdict, export_dir=export_dir)


def _export_run(session_factory, run_id, verdict, *, export_dir):
    export_id, _path = build_lab_export(
        session_factory, run_id, export_dir=export_dir)
    with session_factory() as db:
        row = db.get(P9LabRun, run_id)
        row.export_id = export_id
        db.commit()
    return {"job_message": f"P9 lab run {run_id} complete: {verdict}",
            "run_id": run_id, "verdict": verdict, "export_id": export_id}


# ---------------------------------------------------------------------------
# Evidence export (§5.3, D10(a) zip + human-readable report)
# ---------------------------------------------------------------------------

def _run_view(session_factory, run_id: str) -> dict:
    from .database import P8RequalificationRun
    with session_factory() as db:
        row = db.get(P9LabRun, run_id)
        if row is None:
            raise RuntimeError(f"Unknown lab run: {run_id}")
        cited = db.query(P8RequalificationRun).filter(
            P8RequalificationRun.job_id == row.job_id).all()
        return {
            "id": row.id, "scenario": row.scenario,
            "chain_id": row.chain_id, "chain_sha256": row.chain_sha256,
            "inputs_sha256": row.inputs_sha256, "steps": row.steps,
            "verdict": row.verdict,
            "measured_recovery_seconds": row.measured_recovery_seconds,
            "rows_lost": row.rows_lost, "manifest": row.manifest,
            "state_before": row.state_before,
            "state_after": row.state_after,
            "verdict_changed": row.verdict_changed,
            "actor": row.actor, "job_id": row.job_id,
            "export_id": row.export_id,
            "duration_seconds": row.duration_seconds,
            "created_at": row.created_at, "finished_at": row.finished_at,
            "cited_p8_rows": [{
                "id": r.id, "trigger": r.trigger, "result_id": r.result_id,
                "result_kind": r.result_kind,
                "state_before": r.state_before,
                "state_after": r.state_after,
                "re_run_inputs_sha256": r.re_run_inputs_sha256,
                "re_run_output": r.re_run_output,
                "verdict_changed": r.verdict_changed,
                "job_id": r.job_id,
                "duration_ms": r.duration_ms,
                "created_at": r.created_at,
                "finished_at": r.finished_at} for r in cited],
        }


def _report_markdown(view: dict) -> str:
    lines = [
        "# P9 laboratory run",
        "",
        f"Run: {view['id']}",
        f"Chain: {view['chain_id']} (sha256 {view['chain_sha256']})",
        f"Verdict: {view['verdict']}",
        f"Duration: {view['duration_seconds']} s",
        "",
        "## Limits (this run's cover page)",
        "",
        "- Exposure and drift use a synthetic inventory and a fixed advisory fixture. "
        "Recovery timings and order counts come from actual disposable database exercises.",
        "- Fragment: " + LAB_FRAGMENT + ".",
        "- Gate 17 is OPEN: the 42+33 case agreement is finite "
        "evidence, not a general correctness proof.",
        "- Measured recovery seconds are recorded per scenario and "
        "adapter; the predicted 72 ms RTO is recorded separately "
        "and is never quoted as recovery time.",
        "- Results are finite evidence on this chain — never a "
        "general correctness claim.",
        "- Engine fingerprint: " + view["manifest"]["engine_fingerprint"],
        "- Previously reviewed fingerprint: " + _REVIEWED_EXTENDED_PIN,
        "",
        "## Steps",
        "",
    ]
    for step in view["steps"]:
        lines.append(
            f"- {step['step']}: {step['function']} — {step['verdict']} "
            f"({step['measured_seconds']} s)")
    lines += [
        "",
        "## Measured recovery (L8)",
        "",
        f"Rows lost: {view['rows_lost']}",
        "",
    ]
    for scenario, configs in (view["measured_recovery_seconds"] or {}).items():
        for config, adapters in configs.items():
            for adapter, seconds in adapters.items():
                lines.append(f"- {scenario} / {config} / {adapter}: {seconds} s")
    lines += [
        "",
        "## Cited P8 requalification rows",
        "",
    ]
    for row in view["cited_p8_rows"]:
        lines.append(
            f"- {row['id']}: {row['trigger']} {row['result_id']} "
            f"{row['state_before']} -> {row['state_after']} "
            f"(verdict_changed={row['verdict_changed']})")
    lines.append("")
    return "\n".join(lines)


def build_lab_export(session_factory, run_id: str, *,
                     export_dir=None) -> tuple[str, Path]:
    """Build the portable evidence export for one lab run (D10(a):
    a zip + a human-readable report). The export contains hashes
    and redacted ids only — no policy documents, no ARNs beyond
    the redacted ids the graph already returns, no payload bodies,
    no secret, no credential, no live endpoint. Immutable once
    written: a correction is a new export with a new id, never an
    edit of the old one — re-exporting the same run returns the
    existing export."""
    view = _run_view(session_factory, run_id)
    export_id = view["export_id"] or uid()
    root = Path(export_dir) if export_dir else (
        Path(__file__).resolve().parents[2] / "runtime" / "p9-exports")
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{export_id}.zip"
    if path.exists() and view["export_id"]:
        return export_id, path
    files = {
        "run.json": json.dumps(view, indent=2, sort_keys=True),
        "steps.json": json.dumps(view["steps"], indent=2, sort_keys=True),
        "manifests.json": json.dumps(
            {"run_manifest": view["manifest"],
             "cited_p8_rows": view["cited_p8_rows"]},
            indent=2, sort_keys=True),
        "report.md": _report_markdown(view),
    }
    with session_factory() as db:
        revision = db.scalar(text("SELECT version_num FROM alembic_version"))
    package_manifest = {
        "migration_head": revision,
        "export_id": export_id,
        "run_id": run_id,
        "engine_commit": None,
        "engine_fingerprint": view["manifest"]["engine_fingerprint"],
        "files": {},
    }
    for name, content in files.items():
        package_manifest["files"][name] = hashlib.sha256(
            content.encode()).hexdigest()
    files["package-manifest.json"] = json.dumps(
        package_manifest, indent=2, sort_keys=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return export_id, path


def queue_lab_run_params(*, postgres=False, chain_sha256=None, demo_sha256=None) -> dict:
    """The frozen-inputs binding the queue route binds at queue
    time (P8 §6.4 pattern)."""
    chain_sha256 = chain_sha256 or _manifests.canonical_sha256(
        seed_exposure_chain_payload())
    demo_sha256 = demo_sha256 or demo_snapshot_sha256()
    adapters = list(LAB_ADAPTERS) if postgres else ["sqlite"]
    inputs = frozen_inputs(
        chain_sha256=chain_sha256, demo_sha256=demo_sha256, adapters=adapters)
    return {
        "chain_id": LAB_CHAIN_ID,
        "scenarios": [list(entry) for entry in LAB_SCENARIOS],
        "adapters": adapters,
        "chain_sha256": chain_sha256,
        "demo_sha256": demo_sha256,
        "inputs_sha256": lab_inputs_sha256(inputs),
        "authorize_disposable_failure": True,
    }


def run_isolated_lab(factory, actor_id, params, *, job_id, checkpoint, guard):
    """Keep all fixture writers in a per-run SQLite database."""
    if not _is_owner(factory, actor_id):
        raise RuntimeError("Only the workspace owner can run the lab")
    with TemporaryDirectory(prefix="csx-p9-") as work_dir:
        root = Path(work_dir)
        engine, isolated = make_database(f"sqlite:///{root / 'fixture.db'}")
        try:
            migrate_database(str(engine.url))
            with isolated.begin() as db:
                db.add(User(id=actor_id, email="fixture@example.invalid",
                            name="Disposable operator", password_hash="disabled"))
                db.flush()
                db.add(Workspace(id="primary", admin_id=actor_id))
                db.add(Job(id=job_id, kind="p9_lab_run", status="running",
                           params=params, created_by=actor_id))
            result = run_p9_lab_run(isolated, actor_id, params, job_id=job_id,
                                    export_dir=root, checkpoint=checkpoint)
            with (root / f"{result['export_id']}.zip").open("rb") as export:
                content = export.read(8 * 1024 * 1024 + 1)
            if len(content) > 8 * 1024 * 1024:
                raise RuntimeError("Lab evidence exceeds the export size limit")
            with isolated() as db:
                row = db.get(P9LabRun, result["run_id"])
                make_transient(row)
        finally:
            engine.dispose()
    checkpoint()
    with factory.begin() as db:
        guard(db, row.id, result["job_message"])
        row.export_content = content
        db.add(row)
        for step in row.steps:
            audit(db, actor_id, "p9.lab.step", row.id,
                  {key: step[key] for key in ("step", "verdict", "output_sha256")})
        audit(db, actor_id, "p9.lab.completed", row.id, {"verdict": row.verdict})
    return result
