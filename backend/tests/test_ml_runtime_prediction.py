"""ML-Assisted Verification Runtime Prediction tests.

The prediction is advisory only: it never determines a verdict, changes
bounds, or affects verification. These tests prove that contract.
"""
from backend.app import ml_runtime_prediction
from backend.tests.test_application import sign_in, workspace

MODEL_PATH = "/api/v4/formal/models"
KNOWN = MODEL_PATH + "/synchronous_restore_failure"


def test_runtime_prediction_returns_valid_results(workspace):
    client, _, _ = workspace
    assert client.get(KNOWN + "/runtime-prediction").status_code == 401
    sign_in(client)
    result = client.get(KNOWN + "/runtime-prediction", params={"steps": 4})
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["model_id"] == "synchronous_restore_failure"
    assert body["steps"] == 4
    assert body["available"] is True
    assert isinstance(body["predicted_seconds"], float)
    assert body["predicted_seconds"] > 0
    assert body["model"] == "Random Forest"
    assert body["model_version"] == "ml-runtime-prediction-v1"
    assert isinstance(body["held_out_mae_seconds"], float)
    assert body["held_out_mae_seconds"] >= 0
    assert isinstance(body["limitations"], list)
    assert len(body["limitations"]) > 0


def test_runtime_prediction_rejects_unknown_model_and_bad_steps(workspace):
    client, _, _ = workspace
    sign_in(client)
    assert client.get(MODEL_PATH + "/missing/runtime-prediction").status_code == 404
    assert client.get(KNOWN + "/runtime-prediction", params={"steps": 33}).status_code == 422
    assert client.get(KNOWN + "/runtime-prediction", params={"steps": -1}).status_code == 422


def test_missing_artifact_reports_unavailable_and_check_still_works(workspace, tmp_path, monkeypatch):
    client, _, _ = workspace
    sign_in(client)
    missing = tmp_path / "no-such-model.pkl"
    monkeypatch.setattr(ml_runtime_prediction, "_ARTIFACT", missing)
    monkeypatch.setattr(ml_runtime_prediction, "_METADATA", tmp_path / "no-such-meta.json")
    monkeypatch.setattr(ml_runtime_prediction, "_cache",
                        {"model": None, "meta": None, "loaded": False})
    try:
        body = client.get(KNOWN + "/runtime-prediction", params={"steps": 4}).json()
        assert body["available"] is False
        assert body["predicted_seconds"] is None
        assert body["reason"] == "prediction model unavailable"
    finally:
        monkeypatch.setattr(ml_runtime_prediction, "_cache",
                            {"model": None, "meta": None, "loaded": False})
    # verification is unaffected by the missing artifact
    result = client.get(KNOWN + "/check", params={"steps": 4})
    assert result.status_code == 200, result.text
    assert result.json()["explicit"]["possible_recovery"]["holds"] is True


def test_check_includes_duration_and_verdict_unchanged(workspace):
    client, _, _ = workspace
    sign_in(client)
    result = client.get(KNOWN + "/check", params={"steps": 4})
    assert result.status_code == 200, result.text
    body = result.json()
    assert isinstance(body["duration_ms"], float)
    assert body["duration_ms"] > 0
    # verdict fields unchanged by the ML work
    assert body["explicit"]["possible_recovery"]["holds"] is True
    assert body["explicit"]["inevitable_recovery"]["holds"] is False
    assert body["bounded_failure"]["status"] == "counterexample"
    assert body["fairness"] == "none"
    assert body["semantics"]["evidence"] == "declared_model_outcomes"


def test_prediction_does_not_change_verdict(workspace):
    client, _, _ = workspace
    sign_in(client)
    before = client.get(KNOWN + "/check", params={"steps": 4}).json()
    prediction = client.get(KNOWN + "/runtime-prediction", params={"steps": 4}).json()
    after = client.get(KNOWN + "/check", params={"steps": 4}).json()
    assert prediction["available"] is True
    assert before["explicit"] == after["explicit"]
    assert before["bounded_failure"] == after["bounded_failure"]
    assert before["transition_sha256"] == after["transition_sha256"]
