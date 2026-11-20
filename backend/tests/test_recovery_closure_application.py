"""Persist and export explicit recovery-safety objectives through real jobs."""
from copy import deepcopy
import hashlib
import json

import pytest
from pydantic import ValidationError

from backend.app.database import Analysis
from backend.app.schemas import Bounds, ContainmentTiming
from backend.app.worker import Worker
from backend.tests.test_application import workspace, sign_in
from backend.tests.test_common_recovery import recovery_profile
from backend.tests.test_recovery_closure_edges import unused_dangerous_key
from backend.tests.test_timed_containment import timing


@pytest.mark.parametrize("mode,expected", [("conservative", "no_winning_strategy"),
                                           ("strategy_specific", "winning_within_model")])
def test_explicit_safety_objective_survives_job_freeze_storage_and_export(workspace, mode, expected):
    client, app, settings = workspace
    sign_in(client)
    snapshot, contract = unused_dangerous_key()
    snapshot["principals"][1]["identity_policies"].append({"Statement": [
        {"Effect": "Allow", "Action": "backup:DescribeRestoreJob", "Resource": "*"}]})
    for record in snapshot["resources"]:
        record["name"] = record["id"].rsplit("/", 1)[-1]
    for record in snapshot["principals"]:
        record["name"] = record["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Generated recovery-safety obligation", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    profile = timing(recovery=recovery_profile(deadline_ticks=4), recovery_containment=mode)
    original = deepcopy(profile)
    queued = client.post("/api/jobs/analyze", json={"contract_id": created.json()["id"],
                          "bounds": {"attack_depth": 0, "timeout_seconds": 10, "containment_timing": profile}})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    exported = client.get(f"/api/analyses/{job['result_id']}/export").json()
    content = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest() == exported["report_sha256"]
    timed = exported["result"]["strategy"]["timed_model"]
    assert timed["model_status"] == expected
    assert timed["profile"] == original == profile
    assert timed["handoff_durability"]["mode"] == mode
    assert timed["handoff_durability"]["recovery_prefix_containment_checked"] is (mode == "strategy_specific")
    assert timed["model_recovery_strategy_verified"] is (mode == "strategy_specific")
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["automatically_executable"] is False
    with app.state.session_factory() as db:
        persisted = db.get(Analysis, job["result_id"])
        assert persisted.bounds["containment_timing"] == original
        assert persisted.result["strategy"]["timed_model"] == timed


def test_legacy_omitted_mode_stays_omitted_and_explicit_modes_are_not_invented():
    legacy = timing(recovery=recovery_profile())
    parsed = ContainmentTiming.model_validate(legacy)
    assert parsed.recovery_containment == "conservative"
    assert parsed.model_dump(exclude_none=True) == legacy
    assert Bounds.model_validate({"containment_timing": legacy}).model_dump(
        exclude_none=True)["containment_timing"] == legacy
    for mode in ("conservative", "strategy_specific"):
        selected = {**legacy, "recovery_containment": mode}
        assert ContainmentTiming.model_validate(selected).model_dump(exclude_none=True) == selected


@pytest.mark.parametrize("selection", [None, True, "current_attack_only", "always_safe", "strategy-specific"])
def test_unsupported_recovery_safety_modes_are_rejected(selection):
    with pytest.raises(ValidationError):
        ContainmentTiming.model_validate(timing(recovery=recovery_profile(), recovery_containment=selection))


def test_strategy_specific_requires_a_recovery_workflow():
    with pytest.raises(ValidationError, match="requires a recovery workflow"):
        ContainmentTiming.model_validate(timing(recovery_containment="strategy_specific"))


def test_prefix_check_evidence_is_false_when_recovery_was_never_evaluated():
    from backend.tests.test_engine import configuration
    from backend.tests.test_recovery_closure_edges import closure_result

    snapshot, contract = configuration(state="Deleted")
    timed = closure_result(snapshot, contract)
    assert timed["model_status"] == "no_winning_strategy"
    assert timed["recovery_workflow"]["containment_safety"]["evaluated_checks"] == 0
    assert timed["handoff_durability"]["recovery_prefix_containment_checked"] is False
