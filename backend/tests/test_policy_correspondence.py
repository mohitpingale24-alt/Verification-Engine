"""Source grammar boundaries and complete selected hidden-state comparison."""
import ast
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys

import pytest

from backend.validation import policy_source as source_decoder
from backend.validation import policy_correspondence as correspondence
from scripts.validate_policy_refinement import configurations, inputs, omission_cases
from scripts.validate_policy_correspondence import FAULTS, faulty_mapper, source_mutations


@pytest.fixture(scope="module")
def traces():
    results = []
    for config in configurations():
        source, spec = inputs(config)
        certificate, captured = correspondence.capture(source)
        results.append((source, spec, certificate, captured))
    return results


@pytest.mark.parametrize("index", range(8))
def test_all_selected_hidden_beliefs_match_real_synthesis(traces, index):
    source, spec, certificate, captured = traces[index]
    assert source_decoder.decode(source) == spec
    result = correspondence.compare_states(source, certificate, captured)
    assert result["status"] == "passed"
    assert result["nodes"] == result["agreed"] == len(certificate["nodes"])
    assert all(row["expected"] == row["actual"] for row in result["rows"])


@pytest.mark.parametrize("case", list(source_mutations()), ids=lambda case: case[0])
def test_changed_or_unknown_semantic_source_facts_are_refused(case):
    _, source = case
    with pytest.raises(source_decoder.UnsupportedSource):
        source_decoder.decode(source)


@pytest.mark.parametrize("case", list(omission_cases()), ids=lambda case: case[0])
def test_actual_source_cannot_decode_to_the_optimistically_weakened_spec(case):
    _, source, actual, weak, _ = case
    decoded = source_decoder.decode(source)
    assert decoded == actual and decoded != weak


@pytest.mark.parametrize("fault", FAULTS)
def test_hidden_state_comparison_detects_unsound_projection(traces, fault):
    source, _, certificate, captured = traces[3]
    result = correspondence.compare_states(source, certificate, captured, mapper=faulty_mapper(fault))
    assert result["status"] == "failed"
    assert result["agreed"] < result["nodes"]


@pytest.mark.parametrize("field", ("resources", "principals", "relationships"))
def test_irrelevant_collection_order_does_not_change_decoded_meaning(field):
    source, spec = inputs({"shared": True, "child_held": True, "delayed": True})
    source["snapshot"][field].reverse()
    assert source_decoder.decode(source) == spec


def test_consistent_identity_renaming_is_not_a_fixture_hash_allowlist():
    source, _ = inputs({"shared": True, "child_held": True, "delayed": True})
    renamed = json.loads(json.dumps(source).replace("123456789012", "210987654321")
                         .replace("us-east-1", "eu-west-1").replace("Model", "Renamed"))
    spec = source_decoder.decode(renamed)
    assert all("210987654321" in key for key in spec.keys)
    assert correspondence.audit(renamed)["status"] == "passed"


@pytest.mark.parametrize("source", (None, [], {}, {"snapshot": []}, {"snapshot": {"account_id": None}}))
def test_malformed_documents_are_refused_as_unsupported(source):
    with pytest.raises(source_decoder.UnsupportedSource):
        source_decoder.decode(source)


def test_duplicate_encryption_edges_and_resources_are_not_collapsed():
    source, _ = inputs({"shared": False, "child_held": False, "delayed": False})
    for collection, index in (("resources", 1), ("relationships", 1), ("principals", 0)):
        altered = deepcopy(source)
        altered["snapshot"][collection].append(deepcopy(altered["snapshot"][collection][index]))
        with pytest.raises(source_decoder.UnsupportedSource):
            source_decoder.decode(altered)


def test_boolean_evidence_is_not_interchangeable_with_integer_one():
    source, _ = inputs({"shared": False, "child_held": False, "delayed": False})
    source["snapshot"]["principals"][0]["coverage"]["identity_policies_complete"] = 1
    with pytest.raises(source_decoder.UnsupportedSource):
        source_decoder.decode(source)


@pytest.mark.parametrize("field", ("deleted", "unlocked", "denied_keys", "changed_trust", "removed_boundaries"))
def test_adapter_cannot_silently_drop_new_mutable_state(traces, field):
    _, spec, certificate, captured = traces[0]
    phase, token = captured[certificate["root_node_id"]]
    state = next(iter(token[2])).state
    assert phase == 0
    with pytest.raises(correspondence.MappingError, match="Unmapped mutable state"):
        correspondence.map_frame(spec, replace(state, **{field: frozenset({"unexpected"})}), phase)


def test_adapter_refuses_unknown_keys_and_extra_held_authority(traces):
    _, spec, certificate, captured = traces[0]
    phase, token = captured[certificate["root_node_id"]]
    state = next(iter(token[2])).state
    for changed in (state.key_update(spec.keys[0], "Unknown"), replace(state, attacker_roles=state.attacker_roles | {spec.responder})):
        with pytest.raises(correspondence.MappingError):
            correspondence.map_frame(spec, changed, phase)


def test_adapter_refuses_an_unmapped_recovery_actor(traces):
    source, spec, _, captured = traces[0]
    phase, token = next(value for value in captured.values() if value[0] == 1)
    world = next(iter(token[2]))
    modified = token[:2] + (frozenset({replace(world, actors=world.actors | {spec.roles[0]})}), token[3])
    with pytest.raises(correspondence.MappingError, match="actor change"):
        correspondence.concretize(source, spec, phase, modified)


def test_missing_or_extra_captured_nodes_cannot_claim_complete_coverage(traces):
    source, _, certificate, captured = traces[0]
    missing = dict(captured)
    missing.pop(certificate["root_node_id"])
    with pytest.raises(KeyError):
        correspondence.compare_states(source, certificate, missing)
    extra = {**captured, "invented": next(iter(captured.values()))}
    with pytest.raises(correspondence.MappingError, match="coverage differs"):
        correspondence.compare_states(source, certificate, extra)


def test_capture_restores_profiler_after_failure(monkeypatch):
    original = sys.getprofile()
    source, _ = inputs({"shared": False, "child_held": False, "delayed": False})

    def fail(**kwargs):
        assert sys.getprofile() is not original
        raise RuntimeError("intentional synthesis failure")

    monkeypatch.setattr(correspondence, "analyze_inventory", fail)
    with pytest.raises(RuntimeError, match="intentional"):
        correspondence.capture(source)
    assert sys.getprofile() is original


def test_capture_does_not_replace_an_existing_profiler():
    source, _ = inputs({"shared": False, "child_held": False, "delayed": False})
    previous = sys.getprofile()
    marker = lambda *args: None
    try:
        sys.setprofile(marker)
        with pytest.raises(correspondence.MappingError, match="active profiler"):
            correspondence.capture(source)
        assert sys.getprofile() is marker
    finally:
        sys.setprofile(previous)


def test_source_decoder_imports_no_fixture_engine_or_other_reference():
    tree = ast.parse(Path(source_decoder.__file__).read_text())
    imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    imports |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert imports == {"json", "policy_kernel"}
