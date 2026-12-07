"""P5 policy synthesis: core behaviour.

Fixtures are a small seeded inventory: one release with a scan chain
for GHSA-9hjg-9r4m-mvj7 (direct finding) and a followed-hop finding
onto a second release, two recovery plans for one protected resource,
and the worked-example controls from the module docstring.
"""

import hashlib
import json
from pathlib import Path

import pytest

import backend.app.policy_synthesis as ps
from backend.app.policy_synthesis import (
    SynthesisError,
    SynthesisLimitError,
    build_workspace,
    check_stale,
    classify_control,
    estimate_cost,
    mapping_table_fingerprint,
    rank_candidates,
    synthesize,
    synthesize_stage1,
    temporal_fields,
    validate_controls,
    validate_findings,
    validate_graph,
    validate_plan_sets,
)

RELEASE = "rel-1"
RELEASE_2 = "rel-2"
SCAN = "scan-1"
COMPONENT = "comp-requests-2.28.0"
ADVISORY = "GHSA-9hjg-9r4m-mvj7"


def make_graph():
    return {
        "schema_version": 7,
        "scope": "saved_inventory_evidence",
        "as_of": "2026-12-07T00:00:00Z",
        "inventory": {"id": "inv-1"},
        "attribution": {"projection_sha256": "graph-fingerprint-1"},
        "nodes": [
            {"id": RELEASE, "kind": "release_artifact"},
            {"id": RELEASE_2, "kind": "release_artifact"},
            {"id": SCAN, "kind": "sbom_scan"},
            {"id": COMPONENT, "kind": "component"},
            {"id": "adv-1", "kind": "advisory"},
        ],
        "edges": [
            {"id": "e-affects", "rel_type": "AFFECTS", "source_id": RELEASE, "target_id": "adv-1"},
            {"id": "e-contains", "rel_type": "CONTAINS", "source_id": RELEASE, "target_id": COMPONENT},
            {"id": "e-has-scan", "rel_type": "HAS_SCAN", "source_id": SCAN, "target_id": RELEASE},
            {"id": "e-followed", "rel_type": "CONTAINS", "source_id": COMPONENT, "target_id": RELEASE_2},
        ],
    }


def make_findings():
    return {
        "schema_version": 7,
        "scope": "vulnerability_exposure",
        "findings": [
            {
                "id": "f-direct",
                "vulnerability": {"advisory_id": ADVISORY},
                "affected_resource": {"id": RELEASE},
                "evidence": {
                    "edge_ids": ["e-affects", "e-contains", "e-has-scan"],
                    "evidence_ids": ["ev-1"],
                },
                "followed_hop": None,
                "provenance": {"scan": SCAN},
            },
            {
                "id": "f-followed",
                "vulnerability": {"advisory_id": ADVISORY},
                "affected_resource": {"id": RELEASE_2},
                "evidence": {
                    "edge_ids": ["e-affects", "e-contains", "e-has-scan", "e-followed"],
                    "evidence_ids": ["ev-2"],
                },
                "followed_hop": {
                    "intermediate_resource": COMPONENT,
                    "edge_id": "e-followed",
                    "rel_type": "CONTAINS",
                },
                "provenance": {"scan": SCAN},
            },
        ],
        "coverage": {
            "advisories_considered": 1,
            "advisories_skipped": 0,
            "findings_closed_by_followed_hop": 1,
        },
    }


def make_plan_sets():
    return [
        {
            "resource_id": "res-1",
            "contract_id": "contract-1",
            "baseline_verdict": "holds_within_bounds",
            "bounds": {"attack_depth": 2, "recovery_depth": 2, "max_states": 100, "timeout_seconds": 30},
            "plans": [
                {"backup_id": "bkp-1", "atoms": [
                    {"id": "key:key-x", "kind": "key", "resource_id": "res-1"},
                    {"id": "point:bkp-1", "kind": "recovery_point", "resource_id": "res-1"},
                ]},
                {"backup_id": "bkp-2", "atoms": [
                    {"id": "key:key-y", "kind": "key", "resource_id": "res-1"},
                    {"id": "point:bkp-2", "kind": "recovery_point", "resource_id": "res-1"},
                ]},
            ],
            "validation_actions": [],
        }
    ]


def control_remove_component(release=RELEASE, edge="e-contains", cost=1):
    return {
        "id": f"remove-component:requests-2.28.0@{release}",
        "kind": "mapping_table",
        "provenance": "mapping_table",
        "title": "Remove requests 2.28.0 from the release",
        "edge_ids": [edge],
        "denies_actions": [],
        "falsifies_atoms": [],
        "cost": cost,
    }


def control_protect_key():
    return {
        "id": "protect-key:key-x",
        "kind": "permissions_boundary_deny",
        "provenance": "landed",
        "title": "Protect KMS key key-x",
        "edge_ids": [],
        "denies_actions": [
            {"action": "kms:DisableKey", "principal_arn": "arn:aws:iam::123:role/compromised",
             "resource_arn": "arn:aws:kms:eu-west-1:123:key/key-x"},
        ],
        "falsifies_atoms": [],
        "cost": 4,
    }


def make_controls():
    return [control_remove_component(), control_remove_component(RELEASE_2, "e-followed", 2),
            control_protect_key()]


def holds_reverify(candidate, plan_sets):
    return {"contracts": {
        p["contract_id"]: {"verdict": "holds_within_bounds", "witness": None,
                           "unknown_reasons": [], "required_operations": "holds",
                           "falsified_plans": []}
        for p in plan_sets}}


# --- Worked example (Addendum 325, pinned) -----------------------------------


def test_worked_example_control_maps_to_graph_edge():
    """The worked example: a mapping-table control invalidates a stored
    CONTAINS chain edge, closes the finding, and touches no atom."""
    graph = validate_graph(make_graph())
    findings = validate_findings(make_findings(), graph["edges"])
    plan_sets = validate_plan_sets(make_plan_sets())
    plan_atoms = {a["id"]: a for p in plan_sets for plan in p["plans"] for a in plan["atoms"]}
    entry = classify_control(
        validate_controls([control_remove_component()])[0],
        graph_edges=graph["edges"], findings=findings, plan_atoms=plan_atoms,
        trusted_principals=None, validation_actions=[])
    assert entry["excluded_reason"] is None
    assert entry["findings_closed"] == ["f-direct", "f-followed"]
    assert entry["touches"] == set()
    assert entry["edge_ids"] == ["e-contains"]


def test_landed_control_names_no_edge_closes_no_finding():
    """The Addendum 325 finding made visible: the landed protect-key
    control names no graph edge and closes no finding."""
    graph = validate_graph(make_graph())
    findings = validate_findings(make_findings(), graph["edges"])
    plan_sets = validate_plan_sets(make_plan_sets())
    plan_atoms = {a["id"]: a for p in plan_sets for plan in p["plans"] for a in plan["atoms"]}
    entry = classify_control(
        validate_controls([control_protect_key()])[0],
        graph_edges=graph["edges"], findings=findings, plan_atoms=plan_atoms,
        trusted_principals=None, validation_actions=[])
    assert entry["excluded_reason"] is None
    assert entry["findings_closed"] == []
    assert entry["touches"] == set()


def test_stage1_top_candidate_closes_both_findings_proven_optimum():
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(), make_controls())
    assert result["status"] == "stage1_only"
    assert result["method"] == "proven_optimum"
    top = result["alternatives"][0]
    assert top["cut_ids"] == ["remove-component:requests-2.28.0@rel-1"]
    assert top["findings_closed"] == ["f-direct", "f-followed"]
    assert top["verification"] == "not re-verified"
    assert result["statement"] == ps.MODELED_STATEMENT


def test_full_synthesis_verified_proposal_and_workspace():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=holds_reverify)
    assert result["status"] == "verified"
    top = result["alternatives"][0]
    assert top["verification"]["contracts"]["contract-1"]["verdict"] == "holds_within_bounds"
    assert top["preserves"]["res-1"]  # both plans survive the edge cut
    assert {p["plan"] for p in top["preserves"]["res-1"]} == {"bkp-1", "bkp-2"}
    workspace = result["workspace"]
    assert workspace["state"] == "verified"
    assert workspace["removed_exposures"]["findings_closed"] == ["f-direct", "f-followed"]
    assert workspace["affected_dependencies"]["edges_invalidated"] == ["e-contains"]
    assert workspace["affected_dependencies"]["edges_removed"] == []
    assert workspace["proposed_config"]["controls"] == ["remove-component:requests-2.28.0@rel-1"]
    assert workspace["supporting_evidence"]["graph_fingerprint"] == "graph-fingerprint-1"
    assert result["coverage"]["findings_closed_by_followed_hop"] == 1
    assert result["coverage"]["synthesis"]["findings_in_scope"] == 2


def test_preview_without_reverify_is_stage1_only():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls())
    assert result["status"] == "stage1_only"
    assert result["alternatives"][0]["verification"] == "not re-verified"
    assert result["workspace"]["state"] == "draft"


# --- Validation ----------------------------------------------------------------


def test_validate_graph_rejects_wrong_schema_and_scope():
    bad = make_graph()
    bad["schema_version"] = 4
    with pytest.raises(SynthesisError):
        validate_graph(bad)
    bad = make_graph()
    bad["scope"] = "other"
    with pytest.raises(SynthesisError):
        validate_graph(bad)
    bad = make_graph()
    del bad["attribution"]
    with pytest.raises(SynthesisError):
        validate_graph(bad)


def test_validate_graph_counts_unparsable_records():
    graph = make_graph()
    graph["nodes"].append("not-a-node")
    graph["edges"].append({"no": "id"})
    view = validate_graph(graph)
    assert view["unparsable_nodes"] == 1
    assert view["unparsable_edges"] == 1


def test_validate_graph_bound():
    graph = make_graph()
    graph["nodes"] = [{"id": f"n-{i}"} for i in range(ps.MAX_GRAPH_NODES + 1)]
    with pytest.raises(SynthesisLimitError):
        validate_graph(graph)


def test_validate_findings_rejects_unknown_chain_edge():
    output = make_findings()
    output["findings"][0]["evidence"]["edge_ids"][1] = "e-missing"
    with pytest.raises(SynthesisError):
        validate_findings(output, validate_graph(make_graph())["edges"])


def test_validate_findings_rejects_four_edge_chain_without_followed_hop():
    output = make_findings()
    output["findings"][0]["evidence"]["edge_ids"] = ["e-affects", "e-contains", "e-has-scan", "e-followed"]
    output["findings"][0]["followed_hop"] = None
    with pytest.raises(SynthesisError):
        validate_findings(output, validate_graph(make_graph())["edges"])


def test_validate_findings_rejects_followed_hop_not_fourth_edge():
    output = make_findings()
    output["findings"][1]["followed_hop"]["edge_id"] = "e-contains"
    with pytest.raises(SynthesisError):
        validate_findings(output, validate_graph(make_graph())["edges"])


def test_validate_findings_bound():
    output = make_findings()
    output["findings"] = [dict(output["findings"][0], id=f"f-{i}") for i in range(ps.MAX_FINDINGS + 1)]
    with pytest.raises(SynthesisLimitError):
        validate_findings(output, validate_graph(make_graph())["edges"])


def test_validate_controls_rejects_duplicate_id_and_missing_provenance():
    controls = make_controls()
    controls.append(dict(controls[0]))
    with pytest.raises(SynthesisError):
        validate_controls(controls)
    bad = control_remove_component()
    del bad["provenance"]
    with pytest.raises(SynthesisError):
        validate_controls([bad])


def test_validate_plan_sets_rejects_missing_bounds():
    plan_sets = make_plan_sets()
    del plan_sets[0]["bounds"]["timeout_seconds"]
    with pytest.raises(SynthesisError):
        validate_plan_sets(plan_sets)


# --- Classification exclusions ---------------------------------------------------


def _classify(control, **overrides):
    graph = validate_graph(make_graph())
    findings = validate_findings(make_findings(), graph["edges"])
    plan_sets = validate_plan_sets(make_plan_sets())
    plan_atoms = {a["id"]: a for p in plan_sets for plan in p["plans"] for a in plan["atoms"]}
    kwargs = {"graph_edges": graph["edges"], "findings": findings,
              "plan_atoms": plan_atoms, "trusted_principals": None,
              "validation_actions": []}
    kwargs.update(overrides)
    return classify_control(validate_controls([control])[0], **kwargs)


def test_classify_unknown_edge():
    entry = _classify(control_remove_component(edge="e-missing"))
    assert entry["excluded_reason"] == "unknown_edge"


def test_classify_closes_no_finding():
    control = control_remove_component()
    control["edge_ids"] = ["e-followed"]
    # e-followed belongs to the followed finding's chain, so use an edge
    # that exists but is in no chain: add one to the graph instead.
    graph = make_graph()
    graph["edges"].append({"id": "e-unused", "rel_type": "CONTAINS",
                          "source_id": RELEASE, "target_id": "adv-1"})
    view = validate_graph(graph)
    findings = validate_findings(make_findings(), view["edges"])
    plan_sets = validate_plan_sets(make_plan_sets())
    plan_atoms = {a["id"]: a for p in plan_sets for plan in p["plans"] for a in plan["atoms"]}
    control["edge_ids"] = ["e-unused"]
    entry = classify_control(validate_controls([control])[0], graph_edges=view["edges"],
                             findings=findings, plan_atoms=plan_atoms,
                             trusted_principals=None, validation_actions=[])
    assert entry["excluded_reason"] == "closes_no_finding"


def test_classify_unmappable_effect():
    control = control_remove_component()
    control["falsifies_atoms"] = ["key:key-missing"]
    entry = _classify(control)
    assert entry["excluded_reason"] == "unmappable_effect"


def test_classify_touches_shared_atom():
    control = control_remove_component()
    control["falsifies_atoms"] = ["dest:dest-1"]
    # The destination atom must exist in the plans for the C2 check.
    plan_sets = make_plan_sets()
    plan_sets[0]["plans"][0]["atoms"].append(
        {"id": "dest:dest-1", "kind": "destination", "resource_id": "res-1"})
    graph = validate_graph(make_graph())
    findings = validate_findings(make_findings(), graph["edges"])
    plan_atoms = {a["id"]: a for p in validate_plan_sets(plan_sets)
                  for plan in p["plans"] for a in plan["atoms"]}
    entry = classify_control(validate_controls([control])[0], graph_edges=graph["edges"],
                             findings=findings, plan_atoms=plan_atoms,
                             trusted_principals=None, validation_actions=[])
    assert entry["excluded_reason"] == "touches_shared_atom"


def test_classify_removes_repair_action_for_trusted_principal():
    control = control_protect_key()
    control["id"] = "deny-repair"
    control["denies_actions"] = [
        {"action": "kms:EnableKey", "principal_arn": "arn:aws:iam::123:role/trusted",
         "resource_arn": None}]
    entry = _classify(control, trusted_principals={"arn:aws:iam::123:role/trusted"})
    assert entry["excluded_reason"] == "removes_repair_action"


def test_classify_repair_deny_for_untrusted_principal_is_admissible():
    control = control_protect_key()
    control["id"] = "deny-repair-untrusted"
    control["denies_actions"] = [
        {"action": "kms:EnableKey", "principal_arn": "arn:aws:iam::123:role/compromised",
         "resource_arn": None}]
    entry = _classify(control, trusted_principals={"arn:aws:iam::123:role/trusted"})
    assert entry["excluded_reason"] is None


def test_classify_repair_action_not_a_cut():
    control = control_protect_key()
    control["kind"] = "defender_repair"
    entry = _classify(control)
    assert entry["excluded_reason"] == "repair_action_not_a_cut"


def test_classify_no_effect():
    control = {"id": "no-op", "kind": "permissions_boundary_deny", "provenance": "landed",
               "edge_ids": [], "denies_actions": [], "falsifies_atoms": [], "cost": 1}
    entry = _classify(control)
    assert entry["excluded_reason"] == "no_effect"


def test_available_controls_list_excluded_reasons():
    controls = make_controls()
    denied = control_protect_key()
    denied["id"] = "deny-repair"
    denied["denies_actions"] = [
        {"action": "kms:EnableKey", "principal_arn": "arn:aws:iam::123:role/trusted",
         "resource_arn": None}]
    controls.append(denied)
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(), controls,
                               trusted_principals={"arn:aws:iam::123:role/trusted"})
    excluded = {e["control_id"]: e["reason"] for e in result["excluded_controls"]}
    assert excluded == {"deny-repair": "removes_repair_action"}
    available = {a["control_id"]: a for a in result["available_controls"]}
    assert available["protect-key:key-x"]["findings_closed"] == []
    assert available["protect-key:key-x"]["excluded_reason"] is None


# --- Mapping table pin -----------------------------------------------------------


def test_mapping_table_fingerprint_is_stable_and_content_bound():
    first = mapping_table_fingerprint()
    assert len(first) == 64 and all(c in "0123456789abcdef" for c in first)
    assert mapping_table_fingerprint() == first
    material = json.dumps(ps.MAPPING_TABLE, sort_keys=True, separators=(",", ":"))
    assert first == hashlib.sha256(material.encode("utf-8")).hexdigest()
    assert set(ps.MAPPING_TABLE) == {"recovery_point", "key", "recovery_authority",
                                     "association", "destination", "validation_contract"}


def test_no_minimal_core_wording_in_module():
    source = Path(ps.__file__).read_text()
    assert "minimal core" not in source


# --- Cost ------------------------------------------------------------------------


def test_estimate_cost_weights_and_unknown():
    cost = estimate_cost([control_remove_component(cost=1), control_protect_key()])
    assert cost["total_weight"] == 5
    assert cost["lower_bound"] is False
    assert cost["breakdown"][0]["weight"] == 1
    unweighted = estimate_cost([control_remove_component(cost=None)])
    assert unweighted["total_weight"] is None
    assert unweighted["lower_bound"] is True
    assert "Not a monetary" in unweighted["note"]


# --- Workspace and staleness -------------------------------------------------------


def test_build_workspace_draft_has_no_removed_edges():
    workspace = build_workspace(alternative=None, graph_fingerprint="fp-1", graph_as_of=None)
    assert workspace["state"] == "draft"
    assert workspace["affected_dependencies"]["edges_removed"] == []
    assert workspace["affected_dependencies"]["edges_invalidated"] == []
    assert workspace["removed_exposures"]["findings_closed"] == []
    assert workspace["estimated_remediation_cost"]["total_weight"] is None


def test_check_stale_on_graph_and_engine_fingerprint_change():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=holds_reverify, engine_fingerprint="engine-1")
    workspace = result["workspace"]
    assert check_stale(workspace, graph_fingerprint="graph-fingerprint-1",
                       engine_fingerprint="engine-1")["state"] == "current"
    stale = check_stale(workspace, graph_fingerprint="graph-fingerprint-2",
                        engine_fingerprint="engine-1")
    assert stale["state"] == "stale"
    assert "graph fingerprint changed" in stale["reasons"]
    stale = check_stale(workspace, graph_fingerprint="graph-fingerprint-1",
                        engine_fingerprint="engine-2")
    assert stale["state"] == "stale"
    assert "engine fingerprint changed" in stale["reasons"]


def test_workspace_diff_against_original_controls():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=holds_reverify,
                        original_controls=["protect-key:key-x"])
    diff = result["workspace"]["proposed_config"]["diff"]
    assert diff["added"] == ["remove-component:requests-2.28.0@rel-1"]
    assert diff["removed"] == ["protect-key:key-x"]


# --- Temporal fields ---------------------------------------------------------------


def test_temporal_fields_unknown_without_transition_system():
    fields = temporal_fields()
    assert all(v["status"] == "unknown" for v in fields.values())
    assert fields["possible_recovery"]["reason"] == "no transition system"


def test_temporal_fields_unknown_without_checker():
    fields = temporal_fields(object())
    assert fields["possible_recovery"]["reason"] == "checker unavailable"


def test_temporal_fields_passes_checker_outputs_through():
    system = object()

    def check_fn(transitions, *, deadline):
        assert transitions is system
        return {"status": "complete",
                "possible_recovery": {"status": "holds", "witness": ["s0", "s1"]},
                "inevitable_recovery": {"status": "violated", "counterexample": ["s0"]},
                "avoids_failure": {"status": "holds"},
                "non_goal_deadlocks": {"status": "holds", "deadlocks": []}}

    def bounded_fn(transitions, *, steps, deadline):
        return {"status": "complete", "failure_reachable_within_steps": False,
                "counterexample": None}

    fields = temporal_fields(system, checker=(check_fn, bounded_fn))
    assert fields["possible_recovery"] == {"status": "holds", "witness": ["s0", "s1"]}
    assert fields["inevitable_recovery"]["status"] == "violated"
    assert fields["bounded_failure_check"]["failure_reachable_within_steps"] is False


def test_temporal_fields_inconclusive_checker_is_unknown():
    def check_fn(transitions, *, deadline):
        return {"status": "unknown", "reason": "state bound exceeded"}

    fields = temporal_fields(object(), checker=(check_fn, lambda t, steps, deadline: {}))
    assert fields["possible_recovery"]["reason"] == "state bound exceeded"


def test_synthesize_carries_temporal_fields_for_each_contract():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=holds_reverify,
                        transition_systems={"contract-1": object()})
    formal = result["workspace"]["formal_verification_results"]["contract-1"]
    assert formal["verdict"] == "holds_within_bounds"
    assert formal["temporal"]["possible_recovery"]["reason"] == "checker unavailable"


# --- HTTP routes (design §11.1) ---------------------------------------------------


from backend.tests.gate_helpers import drain, sign_in, workspace  # noqa: E402,F401
from backend.tests.test_engine import configuration  # noqa: E402


def _import_and_contract(client):
    snapshot, contract = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "P5 route check", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    return imported.json(), created.json()


def test_preview_endpoint_labels_candidates_not_reverified(workspace):
    client, app, _settings, _tmp = workspace
    sign_in(client)
    result = client.post("/api/v4/policy-synthesis/preview", json={
        "graph": make_graph(), "findings": make_findings(),
        "plan_sets": make_plan_sets(), "controls": make_controls()})
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["status"] == "stage1_only"
    assert body["method"] == "proven_optimum"
    assert body["alternatives"]
    for alternative in body["alternatives"]:
        assert alternative["verification"] == "not re-verified"
    assert "verified" not in json.dumps(body).lower().replace("not re-verified", "")


def test_preview_endpoint_rejects_unsupported_graph(workspace):
    client, app, _settings, _tmp = workspace
    sign_in(client)
    graph = make_graph()
    graph["schema_version"] = 4
    result = client.post("/api/v4/policy-synthesis/preview", json={
        "graph": graph, "findings": make_findings(),
        "plan_sets": make_plan_sets(), "controls": make_controls()})
    assert result.status_code == 422, result.text


def test_preview_endpoint_requires_auth(workspace):
    client, app, _settings, _tmp = workspace
    result = client.post("/api/v4/policy-synthesis/preview", json={
        "graph": make_graph(), "findings": make_findings(),
        "plan_sets": make_plan_sets(), "controls": make_controls()})
    assert result.status_code == 401


def test_propose_and_poll_job_completes_unknown_without_correlator(workspace):
    client, app, _settings, _tmp = workspace
    sign_in(client)
    inventory, contract = _import_and_contract(client)
    proposed = client.post("/api/v4/policy-synthesis/proposals", json={
        "inventory_id": inventory["id"], "contract_ids": [contract["id"]]})
    assert proposed.status_code == 202, proposed.text
    job = proposed.json()
    assert job["kind"] == "policy_synthesis"
    assert job["status"] == "queued"
    polled = client.get(f"/api/v4/policy-synthesis/proposals/{job['id']}")
    assert polled.status_code == 200
    assert polled.json()["result"] is None
    assert drain(app) >= 1
    polled = client.get(f"/api/v4/policy-synthesis/proposals/{job['id']}")
    assert polled.status_code == 200
    body = polled.json()
    assert body["status"] == "succeeded"
    # The job's outcome depends on the build. dev-v4 has no exposure
    # correlator: the job completes with an unknown result stating so.
    # Where the correlator is landed (Mac), the real path runs — and
    # this seed has no scan evidence, so no finding exists to close
    # and the solver is UNSAT. Either way, never a ranked proposal.
    import importlib.util
    if importlib.util.find_spec("backend.app.exposure") is None:
        assert body["result"]["status"] == "unknown"
        assert body["result"]["reason"] == "exposure correlator unavailable in this build"
    else:
        assert body["result"]["status"] == "no_verified_proposal"
        assert body["result"]["reason"] == "unsat"
        assert body["result"]["conflict"]["blocking_subset"] == [
            "No candidate control names a chain edge of any finding: "
            "the action space contains no finding-closing cut."]
    assert body["result"]["alternatives"] == []


def test_propose_rejects_unknown_inventory_and_foreign_contract(workspace):
    client, app, _settings, _tmp = workspace
    sign_in(client)
    inventory, contract = _import_and_contract(client)
    missing = client.post("/api/v4/policy-synthesis/proposals", json={
        "inventory_id": "no-such-inventory", "contract_ids": [contract["id"]]})
    assert missing.status_code == 404
    missing_contract = client.post("/api/v4/policy-synthesis/proposals", json={
        "inventory_id": inventory["id"], "contract_ids": ["no-such-contract"]})
    assert missing_contract.status_code == 404
    unknown_poll = client.get("/api/v4/policy-synthesis/proposals/no-such-job")
    assert unknown_poll.status_code == 404
