"""P5 policy synthesis: integration leg (stage tree, real paths only).

Real inventory graph (schema 6, Mac projection) -> real
``correlate_exposure`` findings -> real contracts -> synthesis ->
Stage 2 re-verification with the real 2.0 engine. Nothing here is
hand-built except the trap control's declared falsification (the
conflict input) and the transition-system scenario (the temporal
leg's explicit finite system); the graph, the findings, the plans
and the engine verdicts are all produced by the real code.
"""

import importlib.util
import json
from copy import deepcopy
from pathlib import Path

import pytest

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import _run_sbom_scan
from backend.app.exposure import correlate_exposure
from backend.app.policy_synthesis import check_stale, synthesize, synthesize_stage1, temporal_fields
from backend.app.relationships import canonical_resource_id
from backend.app.worker import (
    _policy_synthesis_plan_sets,
    _policy_synthesis_reverify,
    _policy_synthesis_trusted_principals,
)
from backend.tests.gate_helpers import drain, make_source, sign_in, sync_and_drain, workspace  # noqa: F401
from backend.tests.test_data_collection_g2_osv_correctness import (
    detail_fetcher_factory,
    minimal_batch,
)
from backend.tests.test_recoverability import (
    KEY_C,
    KEY_Y,
    complete_evidence,
    load,
    make_contract,
)
from backend.tests.test_v4_security_graph import _user_id
from backend.validation.external_recovery_model import (
    RecoveryScenario,
    build_transition_system,
)

MAC_READS = Path(__file__).resolve().parents[3] / "mac-reads"
ADVISORY = "GHSA-9hjg-9r4m-mvj7"


def _load_temporal_checker():
    """The temporal checker: on the Mac it is the landed
    ``backend/validation/recovery_properties.py``; in this stage
    tree it does not exist in backend/validation/, so it is loaded
    from the Mac file as it stands via importlib, exactly as the
    design's temporal leg specifies."""
    try:
        from backend.validation.recovery_properties import (
            bounded_failure_check,
            check_recovery_properties,
        )
        return check_recovery_properties, bounded_failure_check
    except ImportError:
        pass
    path = MAC_READS / "recovery_properties.py"
    spec = importlib.util.spec_from_file_location("mac_recovery_properties", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.check_recovery_properties, module.bounded_failure_check


def _pin_osv_branch(monkeypatch):
    """Pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner).
    Same body as test_v4_security_graph.py's fixture, as a plain
    helper: that file's version is a fixture and cannot be called
    directly."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


def _seed(client, app, settings, tmp_path, monkeypatch):
    """Seed through the real collection flow: the complete-evidence
    safe demo payload (plus a release artifact whose id is the
    release dir path, and a contains relationship from the workload
    i-payments to that release), imported via a cloud_import data
    source, then one real scan of the release dir with a stubbed OSV
    fetcher, producing one direct finding on the release.

    The collection flow — not POST /api/inventories/import — is
    used deliberately: an imported inventory creates no
    CollectedResource rows and promotes no payload relationships
    (main.py L7), so the projection would have no HAS_SCAN edge and
    no workload -> release CONTAINS edge. The collection flow is the
    app's own route for the same payload and creates both.

    There is deliberately only ONE scan, and only a DIRECT finding.
    The scan worker writes a HAS_SCAN edge only from a
    release_artifact CollectedResource row (service.py, the release
    lookup in the scan-completion step), so a scan of a non-release
    resource never produces a HAS_SCAN edge and its edges are never
    attributed to the inventory graph; the slice-1b followed-hop
    chain is therefore not producible through the real pipeline.
    The followed-hop path stays covered by the correlator suite's
    hand-built-graph tests and the P7 probe graph, not here."""
    _pin_osv_branch(monkeypatch)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    payload = complete_evidence(load("demo-inventory-safe.json")["payload"])
    payload["resources"].append(
        {"id": str(release_dir), "type": "release_artifact", "account_id": "123456789012",
         "region": "local", "name": "release", "properties": {}, "tags": {}, "evidence": {}})
    payload["relationships"].append(
        {"source": "i-payments", "target": str(release_dir), "kind": "contains"})
    inventory_path = tmp_path / "p5-inventory.json"
    inventory_path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "P5 seeded", path=str(inventory_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory_id = run["inventory_id"]
    contract_body = make_contract(["key-y", "key-c"], [KEY_Y, KEY_C])
    contract_body["snapshot_id"] = inventory_id
    created = client.post("/api/contracts", json=contract_body)
    assert created.status_code == 201, created.text
    contract = created.json()

    made = client.post("/api/sbom-scans", json={"target": str(release_dir)})
    assert made.status_code == 201, made.text
    scan_id = made.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, _user_id(app),
                   fetcher=lambda payload: minimal_batch([ADVISORY]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret="test-secret-" * 4)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["finding_count"] == 1, scan
    # Drain once so the scan's queued advisory refresh runs: it adds
    # real AFFECTS edges for the other advisories OSV knows for this
    # component, so the graph the test reads is the stabilized graph
    # the worker will see. The refresh is idempotent within the run
    # (a second drain runs no jobs); the finding count is live OSV
    # data, so the tests below derive their expectations from the
    # graph instead of pinning the count.
    drain(app)
    return {
        "inventory_id": inventory_id, "contract": contract,
        "contract_body": contract_body, "snapshot": payload,
        "release_dir": str(release_dir), "scan": scan_id,
    }


def _graph(client, inventory_id):
    response = client.get(f"/api/v4/inventories/{inventory_id}/security-graph")
    assert response.status_code == 200, response.text
    return response.json()


def _run_recoverability(client, app, contract_id):
    queued = client.post("/api/jobs/recoverability", json={"contract_id": contract_id})
    assert queued.status_code == 202, queued.text
    assert drain(app) >= 1
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    analysis = client.get(f"/api/analyses/{job['result_id']}").json()
    return analysis


def _propose_and_poll(client, app, seed):
    proposed = client.post("/api/v4/policy-synthesis/proposals", json={
        "inventory_id": seed["inventory_id"], "contract_ids": [seed["contract"]["id"]]})
    assert proposed.status_code == 202, proposed.text
    job_id = proposed.json()["id"]
    assert drain(app) >= 1
    polled = client.get(f"/api/v4/policy-synthesis/proposals/{job_id}")
    assert polled.status_code == 200, polled.text
    assert polled.json()["status"] == "succeeded", polled.json()
    return polled.json()["result"]


def test_verified_proposal_on_seeded_chain(workspace, tmp_path, monkeypatch):
    """The section 11.2 integration test, not weakened: at least one
    VERIFIED proposal on a seeded chain with a genuine exposure and
    a genuine surviving plan."""
    client, app, settings, _directory = workspace
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)

    # The baseline first: the recoverability job adds an ANALYSIS
    # node (and its edges) to the graph, so the graph the proposal
    # is checked against must be read AFTER it, or the recorded
    # fingerprint will not match the worker's graph.
    analysis = _run_recoverability(client, app, seed["contract"]["id"])
    assert analysis["result"]["verdict"] == "holds_within_bounds", analysis["result"]
    assert len(analysis["result"]["plans"]) == 3, analysis["result"]["plans"]

    graph = _graph(client, seed["inventory_id"])
    assert graph["schema_version"] == 7, graph
    assert graph["scope"] == "saved_inventory_evidence"
    findings_output = correlate_exposure(graph)
    assert findings_output["schema_version"] == 7
    # The correlator names the affected resource by its canonical
    # graph id (local://release_artifact/<dir>), not the raw dir
    # path the seed used, so match on level + kind, and check the
    # canonical id ends with the seeded dir. The seeded (stubbed)
    # advisory is pinned; the other findings are real OSV advisories
    # the refresh added for the same component, so their count is
    # live data and the expectations below are derived from the
    # graph rather than pinned.
    release_findings = [f for f in findings_output["findings"]
                        if f["level"] == "release"
                        and f["affected_resource"]["kind"] == "release_artifact"]
    assert release_findings, findings_output["findings"]
    assert all(f["affected_resource"]["id"].endswith(seed["release_dir"])
               for f in release_findings)
    direct = next(f for f in release_findings
                  if f["vulnerability"]["advisory_id"] == ADVISORY)
    assert direct["followed_hop"] is None
    assert len(direct["evidence"]["edge_ids"]) == 3
    all_ids = {f["id"] for f in release_findings}
    all_advisories = {f["vulnerability"]["advisory_id"] for f in release_findings}

    result = _propose_and_poll(client, app, seed)
    assert result["status"] == "verified", result
    assert result["method"] == "proven_optimum"
    top = result["alternatives"][0]
    assert set(top["findings_closed"]) == all_ids
    assert set(top["advisories_closed"]) == all_advisories
    assert top["verification"]["contracts"][seed["contract"]["id"]]["verdict"] == "holds_within_bounds"
    assert {p["plan"] for p in top["preserves"][seed["contract_body"]["workload_id"]]} == {
        "rp-a", "rp-b", "rp-c"}
    # Every cut traces to a stored edge id and a named control; every
    # closed finding traces to a broken chain edge.
    graph_edge_ids = {e["id"] for e in graph["edges"]}
    chain_edge_ids = set()
    for f in release_findings:
        chain_edge_ids |= set(f["evidence"]["edge_ids"])
    for cut in top["cuts"]:
        assert cut["edge_ids"] and all(e in graph_edge_ids for e in cut["edge_ids"])
        assert all(e in chain_edge_ids for e in cut["edge_ids"])
        assert cut["provenance"] == "mapping_table"
    workspace_record = result["workspace"]
    assert workspace_record["state"] == "verified"
    assert set(workspace_record["removed_exposures"]["findings_closed"]) == all_ids
    assert workspace_record["affected_dependencies"]["edges_removed"] == []
    assert workspace_record["supporting_evidence"]["graph_fingerprint"] == graph["attribution"]["projection_sha256"]
    assert result["statement"].startswith("Modeled correlation")


def test_saved_proposal_requires_requalification_after_contract_drift(workspace, tmp_path, monkeypatch):
    from backend.app.database import RecoveryContract

    client, app, settings, _ = workspace
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)
    result = _propose_and_poll(client, app, seed)
    assert result["status"] == "verified"
    history = client.get("/api/v4/policy-synthesis/proposals").json()["items"]
    assert len(history) == 1
    detail = f"/api/v4/policy-synthesis/proposals/by-id/{history[0]['id']}"
    assert client.get(detail).json()["validity"]["state"] == "current"
    with app.state.session_factory.begin() as db:
        contract = db.get(RecoveryContract, seed["contract"]["id"])
        contract.version += 1
        contract.body = {**contract.body, "rpo_minutes": contract.body["rpo_minutes"] + 1}
    updated = client.get(detail).json()
    assert updated["validity"]["state"] == "stale"
    assert updated["status"] == "verified"


def test_conflict_case_trap_control_stage1_unsat_and_stage2_agrees(
        workspace, tmp_path, monkeypatch):
    """Every cut breaks every plan: Stage 1 is UNSAT with the exact
    blocking explanation, and the real engine agrees — with the key
    the cut falsifies removed, recovery does not hold."""
    client, app, settings, _directory = workspace
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)
    graph = _graph(client, seed["inventory_id"])
    findings_output = correlate_exposure(graph)

    from backend.app.database import Inventory, RecoveryContract
    with app.state.session_factory() as db:
        inventory = db.get(Inventory, seed["inventory_id"])
        contract = db.get(RecoveryContract, seed["contract"]["id"])
        snapshot = deepcopy(inventory.payload)
        contract_body = deepcopy(contract.body)
    bounds = {"attack_depth": 2, "recovery_depth": 2, "max_states": 100, "timeout_seconds": 30}
    plan_sets = _policy_synthesis_plan_sets(snapshot, [contract], bounds)
    # Single-plan restriction: only the rp-a plan survives in the
    # input, so the trap cut (falsifying its key) breaks every plan.
    plan_sets[0]["plans"] = [p for p in plan_sets[0]["plans"] if p["backup_id"] == "rp-a"]
    assert len(plan_sets[0]["plans"]) == 1
    trap = {
        "id": "remove-key:key-x@release", "kind": "mapping_table",
        "provenance": "mapping_table", "edge_ids": [],
        "denies_actions": [], "falsifies_atoms": ["key:key-x"], "cost": None,
    }
    # The trap cut must name a chain edge to close a finding.
    release_findings = [f for f in findings_output["findings"]
                        if f["level"] == "release"
                        and f["affected_resource"]["kind"] == "release_artifact"]
    assert release_findings, release_findings
    direct = next(f for f in release_findings
                  if f["vulnerability"]["advisory_id"] == ADVISORY)
    contains_edge = next(
        e["id"] for e in graph["edges"]
        if e["id"] in direct["evidence"]["edge_ids"] and e["type"] == "CONTAINS")
    trap["edge_ids"] = [contains_edge]
    reverify = _policy_synthesis_reverify(
        snapshot, {contract.id: contract}, bounds, {})
    result = synthesize(graph, findings_output, plan_sets, [trap], reverify=reverify)
    assert result["status"] == "no_verified_proposal", result
    assert result["reason"] == "unsat"
    text = " ".join(result["conflict"]["blocking_subset"])
    assert "remove-key:key-x@release" in text
    assert "key:key-x" in text
    assert "rp-a" in text

    # Stage 2 agrees: with the falsified key removed from a snapshot
    # copy, the real engine does not hold recovery.
    from backend.app.engine.recoverability import verify_recoverability
    broken = deepcopy(snapshot)
    broken["resources"] = [r for r in broken["resources"] if r["id"] != "key-x"]
    verdict = verify_recoverability(broken, contract_body, bounds)["verdict"]
    assert verdict != "holds_within_bounds", verdict


def test_unknown_propagates_from_incomplete_evidence_and_timeout(
        workspace, tmp_path, monkeypatch):
    """An unknown baseline verdict propagates: no ranked proposal.
    A forced solver timeout is unknown with its reason, never a
    ranked proposal."""
    client, app, settings, _directory = workspace
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)
    graph = _graph(client, seed["inventory_id"])
    findings_output = correlate_exposure(graph)

    from backend.app.database import Inventory, RecoveryContract
    with app.state.session_factory() as db:
        inventory = db.get(Inventory, seed["inventory_id"])
        contract = db.get(RecoveryContract, seed["contract"]["id"])
        snapshot = deepcopy(inventory.payload)
    bounds = {"attack_depth": 2, "recovery_depth": 2, "max_states": 100, "timeout_seconds": 30}
    plan_sets = _policy_synthesis_plan_sets(snapshot, [contract], bounds)
    controls = [{
        "id": "remove-component:requests-2.28.0@release", "kind": "mapping_table",
        "provenance": "mapping_table",
        "edge_ids": [next(e["id"] for e in graph["edges"]
                          if e["id"] in next(
                              f for f in findings_output["findings"]
                              if f["vulnerability"]["advisory_id"] == ADVISORY
                          )["evidence"]["edge_ids"]
                          and e["type"] == "CONTAINS")],
        "denies_actions": [], "falsifies_atoms": [], "cost": None,
    }]
    # Incomplete evidence: drop the validation description, so the
    # engine cannot settle the validation atom.
    incomplete = deepcopy(contract.body)
    incomplete["validation"] = {"description": "", "evidence_status": "declared",
                                "required_actions": []}
    contracts_by_id = {contract.id: contract}

    def incomplete_reverify(candidate, plan_sets):
        from backend.app.engine.hardening import operational_checks
        from backend.app.engine.recoverability import verify_recoverability
        out = {}
        for plan_set in plan_sets:
            engine = verify_recoverability(snapshot, incomplete, bounds)
            ops, _ = operational_checks(snapshot, incomplete)
            out[plan_set["contract_id"]] = {
                "verdict": engine["verdict"], "witness": engine["witness"],
                "unknown_reasons": engine["unknown_reasons"],
                "required_operations": ops, "falsified_plans": []}
        return {"contracts": out}

    result = synthesize(graph, findings_output, plan_sets, controls,
                        reverify=incomplete_reverify)
    assert result["status"] == "no_verified_proposal", result
    assert result["reason"] == "stage2_unknown_all"
    assert result["alternatives"] == []
    assert result["unknown_candidates"]

    timed_out = synthesize_stage1(graph, findings_output, plan_sets, controls,
                                  deadline_seconds=0)
    assert timed_out["status"] == "unknown"
    assert timed_out["reason"]
    assert timed_out["alternatives"] == []


def test_staleness_after_rescan(workspace, tmp_path, monkeypatch):
    """A re-projected graph makes the old record stale with its reason."""
    client, app, settings, _directory = workspace
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)
    result = _propose_and_poll(client, app, seed)
    assert result["status"] == "verified", result
    old_record = result["workspace"]
    old_fingerprint = old_record["supporting_evidence"]["graph_fingerprint"]

    assert check_stale(old_record, graph_fingerprint=old_fingerprint)["state"] == "current"
    # A second scan on the release dir adds scan evidence, so the
    # projection fingerprint moves.
    _pin_osv_branch(monkeypatch)
    made = client.post("/api/sbom-scans", json={"target": seed["release_dir"]})
    assert made.status_code == 201, made.text
    _run_sbom_scan(app.state.session_factory, made.json()["id"], _user_id(app),
                   fetcher=lambda payload: minimal_batch([ADVISORY]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret="test-secret-" * 4)
    new_graph = _graph(client, seed["inventory_id"])
    new_fingerprint = new_graph["attribution"]["projection_sha256"]
    assert new_fingerprint != old_fingerprint, "re-scan did not move the fingerprint"
    stale = check_stale(old_record, graph_fingerprint=new_fingerprint)
    assert stale["state"] == "stale"
    assert "graph fingerprint changed" in stale["reasons"]


def test_temporal_leg_with_real_checker(workspace, tmp_path, monkeypatch):
    """Where a transition system exists, the temporal fields match
    the checker's own outputs; with no system they are unknown with
    that reason."""
    client, app, settings, _directory = workspace
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)
    check_fn, bounded_fn = _load_temporal_checker()
    scenario = RecoveryScenario("p5-temporal", (0, 1), (1, 2), (1, 2),
                                ("COMPLETED",), ("passed",), 16)
    system = build_transition_system(scenario)
    fields = temporal_fields(system, checker=(check_fn, bounded_fn))
    from time import monotonic
    expected = check_fn(system, deadline=monotonic() + 5.0)
    assert fields["possible_recovery"] == expected["possible_recovery"]
    assert fields["inevitable_recovery"] == expected["inevitable_recovery"]
    assert fields["avoids_failure"] == expected["avoids_failure"]
    assert fields["non_goal_deadlocks"] == expected["non_goal_deadlocks"]
    expected_bounded = bounded_fn(system, steps=32, deadline=monotonic() + 5.0)
    assert fields["bounded_failure_check"] == expected_bounded

    no_system = temporal_fields()
    assert all(v["status"] == "unknown" for v in no_system.values())
    assert no_system["possible_recovery"]["reason"] == "no transition system"


def _seed_followed_hop(client, app, settings, tmp_path, monkeypatch):
    """Seed the followed-hop chain end to end: the same demo inventory
    and contract as _seed, plus a real local_directory resource (the
    scanned workdir) with a stored CONTAINS edge to the release
    artifact, then a real scan of the workdir through the scan worker.
    The release itself is never scanned: every release finding must
    arrive via the one stored CONTAINS hop the producer writes the
    HAS_SCAN leg for. Returns the seed dict plus "workdir"."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    payload = complete_evidence(load("demo-inventory-safe.json")["payload"])
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    (workdir / "requirements.txt").write_text("requests==2.28.0\n")
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    payload["resources"].append({
        "id": str(release_dir), "type": "release_artifact",
        "account_id": "123456789012", "region": "local",
        "name": "release", "properties": {}, "tags": {}, "evidence": {}})
    payload["resources"].append({
        "id": str(workdir), "type": "local_directory",
        "account_id": "123456789012", "region": "local",
        "name": "workdir", "properties": {}, "tags": {}, "evidence": {}})
    payload["relationships"].append(
        {"source": "i-payments", "target": str(release_dir), "kind": "contains"})
    payload["relationships"].append(
        {"source": str(workdir), "target": str(release_dir), "kind": "contains"})
    inventory_path = tmp_path / "demo-inventory-followed-hop.json"
    inventory_path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Followed-hop chain",
                         path=str(inventory_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory_id = run["inventory_id"]

    created = client.post("/api/sbom-scans", json={"target": str(workdir)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, _user_id(app),
                   fetcher=lambda payload: minimal_batch([ADVISORY]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret="test-secret-" * 4)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    drain(app)  # Advisory refresh adds real AFFECTS edges; graph then stable.

    contract_body = make_contract(["key-y", "key-c"], [KEY_Y, KEY_C])
    contract_body["snapshot_id"] = inventory_id
    created = client.post("/api/contracts", json=contract_body)
    assert created.status_code == 201, created.text
    return {"inventory_id": inventory_id, "contract": created.json(),
            "contract_body": contract_body, "snapshot": payload,
            "workdir": str(workdir), "release_dir": str(release_dir)}


def test_verified_proposal_on_followed_hop_chain(workspace, tmp_path, monkeypatch):
    """End to end, no hand-built graph, no hand-seeded edge: a real
    scan of a non-release resource that CONTAINS a release artifact
    produces a followed-hop finding (followed_hop set, 4-edge chain,
    level release), and P5 synthesis verifies a proposal closing it.
    The scanned resource is a local_directory because the scanner
    only accepts absolute filesystem paths — a pure workload id fails
    at SBOM generation before Step 2a (pre-existing, out of scope)."""
    client, app, settings, _directory = workspace
    sign_in(client)
    seed = _seed_followed_hop(client, app, settings, tmp_path, monkeypatch)
    analysis = _run_recoverability(client, app, seed["contract"]["id"])
    assert analysis["result"]["verdict"] == "holds_within_bounds"
    assert len(analysis["result"]["plans"]) == 3
    graph = _graph(client, seed["inventory_id"])
    assert graph["schema_version"] == 7
    findings_output = correlate_exposure(graph)
    assert findings_output["schema_version"] == 7

    release_findings = [f for f in findings_output["findings"]
                        if f["level"] == "release"
                        and f["affected_resource"]["kind"] == "release_artifact"]
    assert release_findings, findings_output
    assert all(f["affected_resource"]["id"].endswith(seed["release_dir"])
               for f in release_findings)
    # The release was never scanned: every release finding arrived via
    # the one stored CONTAINS hop from the scanned workdir.
    assert all(f["followed_hop"] is not None for f in release_findings)
    followed = next(f for f in release_findings
                    if f["vulnerability"]["advisory_id"] == ADVISORY)
    assert len(followed["evidence"]["edge_ids"]) == 4
    hop = followed["followed_hop"]
    assert hop["rel_type"] == "CONTAINS"
    assert hop["intermediate_resource"]["id"] == canonical_resource_id(
        "local_directory", seed["workdir"])
    hop_edge = next(e for e in graph["edges"] if e["id"] == hop["edge_id"])
    assert hop_edge["type"] == "CONTAINS"
    assert hop_edge["id"] in followed["evidence"]["edge_ids"]
    assert followed["release_attribution"]["status"] == "attributed"

    all_ids = {f["id"] for f in release_findings}
    all_advisories = {f["vulnerability"]["advisory_id"] for f in release_findings}
    result = _propose_and_poll(client, app, seed)
    assert result["status"] == "verified", result
    assert result["method"] == "proven_optimum"
    top = result["alternatives"][0]
    assert set(top["findings_closed"]) == all_ids
    assert set(top["advisories_closed"]) == all_advisories
    assert top["verification"]["contracts"][seed["contract"]["id"]]["verdict"] == "holds_within_bounds"
    assert {p["plan"] for p in top["preserves"][seed["contract_body"]["workload_id"]]} == {
        "rp-a", "rp-b", "rp-c"}
    # Every cut traces to a stored edge id and a named control; every
    # closed finding traces to a broken chain edge.
    graph_edge_ids = {e["id"] for e in graph["edges"]}
    chain_edge_ids = set()
    for f in release_findings:
        chain_edge_ids |= set(f["evidence"]["edge_ids"])
    for cut in top["cuts"]:
        assert cut["edge_ids"] and all(e in graph_edge_ids for e in cut["edge_ids"])
        assert all(e in chain_edge_ids for e in cut["edge_ids"])
        assert cut["provenance"] == "mapping_table"
    workspace_record = result["workspace"]
    assert workspace_record["state"] == "verified"
    assert set(workspace_record["removed_exposures"]["findings_closed"]) == all_ids
    assert workspace_record["affected_dependencies"]["edges_removed"] == []
    assert workspace_record["supporting_evidence"]["graph_fingerprint"] == graph["attribution"]["projection_sha256"]
    assert result["statement"].startswith("Modeled correlation")
