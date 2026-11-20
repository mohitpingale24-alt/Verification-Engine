"""Fault injection at the conditional reuse theorem's enforcement boundaries."""
from copy import deepcopy
from dataclasses import replace

import pytest

from backend.tests.test_requalification import fixture, oracle
from backend.validation import certificates, requalification as reuse


def session_for(source, certificate):
    return reuse.ModelRequalificationSession(certificate, *source, dependency_mode="branch_dependencies")


def test_hidden_token_mismatch_forces_fresh_root_even_with_same_visible_observation():
    source, certificate = fixture(delay=1)
    session = session_for(source, certificate)
    capture = session._ModelRequalificationSession__branches
    root = certificate["root_node_id"]
    proof = capture.proofs[root]
    tick, budget, phase, belief, observation = proof.token
    different_belief = frozenset(replace(world, attacks_left=world.attacks_left + 1) for world in belief)
    # Inject a token mismatch, not a different proof result. Private cache
    # mutation is a test instrument and is outside the public trust boundary.
    capture.proofs[root] = replace(proof, token=(tick, budget, phase, different_belief, observation))
    result = session.requalify(*source)
    assert result["status"] == oracle(certificate, source)["status"] == "verified"
    assert result["branch_replay"]["recomputed_nodes"] == 1
    assert result["branch_replay"]["reused_nodes"] == len(certificate["nodes"]) - 1


def test_exported_objects_and_caller_graph_cannot_modify_branch_evidence():
    source, certificate = fixture(delay=1)
    saved_source, saved_certificate = deepcopy((source, certificate))
    session = session_for(source, certificate)
    certificate["nodes"][0]["branches"].clear()
    source[0]["principals"][1]["identity_policies"].clear()
    session.baseline_result["verified"] = False
    first = session.requalify(*saved_source)
    first["candidate_certificate"]["nodes"][0]["branches"].clear()
    again = session.requalify(*saved_source)
    assert again["candidate_certificate"] == saved_certificate
    assert again["branch_replay"]["recomputed_nodes"] == 0
    assert oracle(again["candidate_certificate"], saved_source)["verified"]


@pytest.mark.parametrize("fault", ["unreachable", "incompatible_merge"])
def test_global_graph_failure_cannot_commit_locally_successful_cache(fault):
    source, certificate = fixture(alternatives=2, delay=1)
    if fault == "unreachable":
        extra = deepcopy(certificate["nodes"][-1])
        extra["id"] = "unreachable-extra-node"
        certificate["nodes"].append(extra)
    else:
        valid = session_for(source, certificate)
        capture = valid._ModelRequalificationSession__branches
        identity, proof = next((identity, proof) for identity, proof in capture.proofs.items()
                               if len(proof.successors) > 1)
        first, second = (entry[0] for entry in proof.successors[:2])
        node = next(node for node in certificate["nodes"] if node["id"] == identity)
        next(branch for branch in node["branches"] if branch["target"] == second)["target"] = first
    session = session_for(source, certificate)
    assert session.baseline_result["status"] == "invalid"
    expected_reason = ("unreachable or extraneous" if fault == "unreachable" else "incompatible recomputed beliefs")
    assert expected_reason in session.baseline_result["reason"]
    assert session._ModelRequalificationSession__branches is None
    result = session.requalify(*source)
    assert result["status"] == "baseline_unverified"
    assert result["branch_replay"]["reused_nodes"] == 0


@pytest.mark.parametrize("fault", ["new_type", "unrepresentable_fact"])
def test_unmatched_reference_or_unrepresentable_fact_falls_back(monkeypatch, fault):
    source, certificate = fixture(delay=1)
    original = certificates._construct_reference
    replacement_type = type("EquivalentReference", (certificates._CertificateReference,), {})

    def construct(snapshot, contract, bounds):
        model = original(snapshot, contract, bounds)
        if contract["name"] == "trigger fallback":
            if fault == "new_type":
                model.__class__ = replacement_type
            else:
                model.future_fact = object()
        return model

    # Install before baseline capture so implementation fingerprint stays fixed.
    monkeypatch.setattr(certificates, "_construct_reference", construct)
    session = session_for(source, certificate)
    changed = deepcopy(source)
    changed[1]["name"] = "trigger fallback"
    result = session.requalify(*changed)
    assert result["status"] == oracle(certificate, changed)["status"] == "verified"
    assert result["branch_replay"]["reused_nodes"] == 0
    assert result["branch_replay"]["recomputed_nodes"] == len(certificate["nodes"])


class TraceModel:
    def __init__(self):
        self.switch = False
        self.outcomes = ["passed"]
        self.repair_cache = {"seed": "must be cleared"}
        self.safety_cache = {"seed": "must be cleared"}
        self.containment_cache = {"seed": "must be cleared"}


@pytest.mark.parametrize("mutation", ["control", "collection", "add_absent", "delete"])
def test_recorder_tracks_control_reads_whole_collections_and_absence(monkeypatch, mutation):
    def local(model, node, token):
        assert not model.repair_cache and not model.safety_cache and not model.containment_cache
        allowed = not model.switch and model.outcomes == ["passed"] and not getattr(model, "extra", False)
        return (), allowed

    monkeypatch.setattr(reuse, "_prove_node", local)
    baseline = TraceModel()
    capture = reuse._BranchCapture(baseline)
    assert capture.prove(baseline, {"id": "n"}, ()) == ((), True)
    proof = capture.proofs["n"]
    assert {"switch", "outcomes", "extra"} <= proof.dependencies
    updated = TraceModel()
    if mutation == "control":
        updated.switch = True
    elif mutation == "collection":
        updated.outcomes.append("failed")
    elif mutation == "add_absent":
        updated.extra = True
    else:
        del updated.outcomes
    changed = capture.changed_facts(updated)
    assert not proof.dependencies.isdisjoint(changed)


@pytest.mark.parametrize("escape", ["dictionary", "assignment"])
def test_detectable_untraceable_access_discards_local_proof(monkeypatch, escape):
    def local(model, node, token):
        if escape == "dictionary":
            result = model.__dict__["outcomes"] == ["passed"]
        else:
            model.switch = False
            result = True
        return (), result

    monkeypatch.setattr(reuse, "_prove_node", local)
    model = TraceModel()
    capture = reuse._BranchCapture(model)
    assert capture.prove(model, {"id": "n"}, ()) == ((), True)
    assert not capture.proofs
    assert type(model) is TraceModel


def test_bypassed_recorder_demonstrates_why_completeness_is_a_premise(monkeypatch):
    def untraceable(model, node, token):
        return (), object.__getattribute__(model, "outcomes") == ["passed"]

    monkeypatch.setattr(reuse, "_prove_node", untraceable)
    model = TraceModel()
    capture = reuse._BranchCapture(model)
    capture.prove(model, {"id": "n"}, ())
    updated = TraceModel()
    updated.outcomes.append("failed")
    proof = capture.proofs["n"]
    # This intentionally defective evaluator escapes the supported access
    # discipline. Demonstrate the counterexample rather than claim detection.
    assert proof.dependencies.isdisjoint(capture.changed_facts(updated))
    assert (proof.successors, proof.terminal) != untraceable(updated, {"id": "n"}, ())


def test_failed_local_evaluation_leaves_no_proof_and_restores_reference_type(monkeypatch):
    def fail(model, node, token):
        _ = model.outcomes
        raise certificates.InvalidCertificate("injected invalid obligation")

    monkeypatch.setattr(reuse, "_prove_node", fail)
    model = TraceModel()
    capture = reuse._BranchCapture(model)
    with pytest.raises(certificates.InvalidCertificate):
        capture.prove(model, {"id": "n"}, ())
    assert not capture.proofs
    assert type(model) is TraceModel
