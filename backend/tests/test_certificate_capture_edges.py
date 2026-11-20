"""Producer capture boundaries using a real solved, small joint policy graph."""
from copy import deepcopy
import json

import pytest
from pydantic import ValidationError

from backend.app.engine import analyze_inventory
from backend.app.engine import certificates as producer
from backend.app.schemas import Analyze, Bounds
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.joint_recovery import _joint_fixture


@pytest.fixture(scope="module")
def solved_capture():
    snapshot, contract, bounds = _joint_fixture(1, False)
    bounds["strategy_certificate"] = True
    bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
    original_inputs = deepcopy((snapshot, contract, bounds))
    recorded = {}
    capture = producer.capture_strategy

    def record(*args, **kwargs):
        recorded["args"], recorded["kwargs"] = args, kwargs
        return capture(*args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(producer, "capture_strategy", record)
        timed = analyze_inventory(snapshot, contract, bounds)["strategy"]["timed_model"]
    envelope = timed["strategy_certificate"]
    assert timed["model_status"] == "winning_within_model"
    assert envelope["status"] == "available" and envelope["node_count"] > 2
    assert (snapshot, contract, bounds) == original_inputs
    return recorded["args"], recorded["kwargs"], envelope, original_inputs


def recapture(solved_capture, **limits):
    args, kwargs, _, _ = solved_capture
    return producer.capture_strategy(*args, **{**kwargs, **limits})


@pytest.mark.parametrize("limits,reason", [
    ({"max_nodes": 1}, "max_nodes"),
    ({"max_edges": 0}, "max_edges"),
    ({"max_bytes": 1}, "max_bytes"),
    ({"capture_seconds": -1}, "time limit"),
])
def test_capture_exhaustion_never_returns_a_partial_certificate(solved_capture, limits, reason):
    result = recapture(solved_capture, **limits)
    assert result["status"] == "incomplete" and not result["capture_complete"]
    assert reason in result["reason"]
    assert "certificate" not in result and "certificate_sha256" not in result


def test_certificate_metadata_also_counts_toward_byte_limit(solved_capture):
    envelope = solved_capture[2]
    node_bytes = sum(len(producer.canonical(node)) for node in envelope["certificate"]["nodes"])
    assert node_bytes < envelope["bytes"]
    result = recapture(solved_capture, max_bytes=node_bytes)
    assert result["status"] == "incomplete" and "size/time" in result["reason"]
    assert result["node_count"] == envelope["node_count"]
    assert "certificate" not in result


def test_capture_time_exhaustion_after_a_completed_node_discards_partial_graph(solved_capture, monkeypatch):
    clock = iter((0.0, 0.0, 2.0))
    monkeypatch.setattr(producer, "monotonic", lambda: next(clock))
    result = recapture(solved_capture, capture_seconds=1.0)
    assert result["status"] == "incomplete" and result["node_count"] == 1
    assert "time limit" in result["reason"]
    assert "certificate" not in result and "certificate_sha256" not in result


def test_exact_node_edge_and_byte_limits_retain_the_entire_policy(solved_capture):
    original = solved_capture[2]
    result = recapture(solved_capture, max_nodes=original["node_count"],
                       max_edges=original["edge_count"], max_bytes=original["bytes"])
    assert result["status"] == "available" and result["capture_complete"]
    assert result["certificate"] == original["certificate"]
    assert result["certificate_sha256"] == original["certificate_sha256"]
    assert verify_strategy_certificate(result["certificate"], *solved_capture[3])["verified"]


@pytest.mark.parametrize("change", ["losing", "unknown", "unfinished", "no_recovery"])
def test_unproved_joint_policy_cannot_be_captured(solved_capture, change):
    args, kwargs, _, _ = solved_capture
    args, kwargs = list(args), dict(kwargs)
    if change in ("losing", "unknown"):
        kwargs["outcome"] = change
    elif change == "unfinished":
        kwargs["completed"] = False
    else:
        args[4] = None
    result = producer.capture_strategy(*args, **kwargs)
    assert result["status"] == "unavailable" and not result["capture_complete"]
    assert "certificate" not in result and result["node_count"] == result["edge_count"] == 0


def test_unresolved_selected_leaf_is_refused_instead_of_truncated(solved_capture):
    args, kwargs, _, _ = solved_capture
    args = list(args)
    root = args[1]
    assert root in args[2] or root in args[3]
    args[2] = {token: choice for token, choice in args[2].items() if token != root}
    args[3] = {token: child for token, child in args[3].items() if token != root}
    result = producer.capture_strategy(*args, **kwargs)
    assert result["status"] == "incomplete" and "unresolved or unproved leaf" in result["reason"]
    assert "certificate" not in result


def test_colliding_selected_node_identifiers_cannot_be_exported(solved_capture, monkeypatch):
    from backend.app.engine import common_recovery

    monkeypatch.setattr(common_recovery, "node_id", lambda _: "duplicate-id")
    result = recapture(solved_capture, node_id=lambda _: "duplicate-id")
    assert result["status"] == "incomplete" and "not unique" in result["reason"]
    assert "certificate" not in result


def test_capture_binds_raw_source_before_engine_default_expansion(solved_capture):
    snapshot, contract, bounds = solved_capture[3]
    certificate = solved_capture[2]["certificate"]
    assert certificate["inputs_sha256"] == {
        "snapshot": canonical_sha256(snapshot), "contract": canonical_sha256(contract),
        "bounds": canonical_sha256(bounds)}
    # Explicit source fields remain part of the exact content binding, even
    # when removing the selector would preserve the underlying game semantics.
    changed_bounds = deepcopy(bounds)
    changed_bounds.pop("strategy_certificate")
    result = verify_strategy_certificate(certificate, snapshot, contract, changed_bounds)
    assert result["status"] == "invalid" and "bind" in result["reason"]


def test_source_omission_is_not_replaced_with_normalized_engine_defaults():
    snapshot, contract, bounds = _joint_fixture(1, False)
    bounds.pop("attack_depth")
    bounds["strategy_certificate"] = True
    original = deepcopy(bounds)
    envelope = analyze_inventory(snapshot, contract, bounds)["strategy"]["timed_model"]["strategy_certificate"]
    assert envelope["status"] == "available" and bounds == original
    certificate = envelope["certificate"]
    assert certificate["inputs_sha256"]["bounds"] == canonical_sha256(original)
    assert verify_strategy_certificate(certificate, snapshot, contract, original)["verified"]
    expanded = {"attack_depth": 3, **original}
    assert verify_strategy_certificate(certificate, snapshot, contract, expanded)["status"] == "invalid"


@pytest.mark.parametrize("nested", [False, True])
def test_omitted_legacy_selector_remains_omitted_in_persisted_json(nested):
    model = Analyze(contract_id="saved-contract") if nested else Bounds()
    dumped = model.model_dump(exclude_none=True)
    bounds = dumped["bounds"] if nested else dumped
    assert "strategy_certificate" not in bounds
    encoded = json.loads(model.model_dump_json(exclude_none=True))
    assert "strategy_certificate" not in (encoded["bounds"] if nested else encoded)


@pytest.mark.parametrize("value", ["true", "false", 0, 1, None, []])
def test_certificate_request_does_not_coerce_nonboolean_selectors(value):
    with pytest.raises(ValidationError):
        Bounds(strategy_certificate=value)


def test_explicit_false_selector_remains_part_of_persisted_request():
    model = Analyze(contract_id="saved-contract", bounds={"strategy_certificate": False})
    assert model.model_dump(exclude_none=True)["bounds"]["strategy_certificate"] is False


@pytest.mark.parametrize("context,verified", [
    ({}, True), ({"aws:SourceIp": "192.0.2.1"}, False),
    (None, False), (False, False), (0, False), ([], False), ("", False),
])
def test_only_explicit_empty_validation_context_is_normalized_after_binding(solved_capture, context, verified):
    snapshot, contract, bounds = deepcopy(solved_capture[3])
    certificate = deepcopy(solved_capture[2]["certificate"])
    contract["validation"]["required_actions"][0]["context"] = context
    certificate["inputs_sha256"]["contract"] = canonical_sha256(contract)
    original = deepcopy(contract)
    result = verify_strategy_certificate(certificate, snapshot, contract, bounds)
    assert result["verified"] is verified, result
    assert result["status"] == ("verified" if verified else "unsupported")
    assert contract == original
    # Removing a source context still changes the raw externally pinned facts.
    without_context = deepcopy(contract)
    without_context["validation"]["required_actions"][0].pop("context")
    assert verify_strategy_certificate(certificate, snapshot, without_context, bounds)["status"] == "invalid"
