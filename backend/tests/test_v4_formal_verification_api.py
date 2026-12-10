from backend.tests.test_application import sign_in, workspace


def test_formal_models_check_and_independently_replay_counterexample(workspace):
    client, _, _ = workspace
    model_path = "/api/v4/formal/models"
    assert client.get(model_path).status_code == 401
    sign_in(client)
    listed = client.get(model_path).json()["models"]
    assert sum(row["family"] == "analytical" for row in listed) == 42
    assert sum(row["family"] == "extended" for row in listed) == 33
    path = model_path + "/synchronous_restore_failure"
    result = client.get(path + "/check", params={"steps": 4})
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["explicit"]["possible_recovery"]["holds"] is True
    assert body["explicit"]["inevitable_recovery"]["holds"] is False
    assert body["bounded_failure"]["status"] == "counterexample"
    assert body["fairness"] == "none"
    assert body["semantics"]["evidence"] == "declared_model_outcomes"
    assert body["semantics"]["inevitable_recovery"] == "CTL AF validated over the declared model"
    lasso = body["explicit"]["inevitable_recovery"]["counterexample"]
    lasso["transition_sha256"] = body["transition_sha256"]
    stale = client.post(path + "/replay", json={**lasso, "transition_sha256": "0" * 64})
    assert stale.status_code == 409
    assert client.post(path + "/replay", json=lasso).json()["valid"] is True
    lasso["states"][0] = -1
    assert client.post(path + "/replay", json=lasso).json()["valid"] is False
    assert client.get(path + "/check?steps=33").status_code == 422
    assert client.get(model_path + "/missing/check").status_code == 404
