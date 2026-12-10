from backend.tests.gate_helpers import add_collaborator, login_as, sign_in, workspace
from backend.tests.test_p5_policy_synthesis_integration import ADVISORY, _seed


def test_exposure_chains_and_counterfactual_use_saved_evidence(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    assert client.get("/api/v4/inventories/missing/exposure-chains").status_code == 401
    sign_in(client)
    seed = _seed(client, app, settings, tmp_path, monkeypatch)
    url = f"/api/v4/inventories/{seed['inventory_id']}"
    baseline = client.get(f"{url}/exposure-chains")
    assert baseline.status_code == 200, baseline.text
    baseline = baseline.json()
    assert baseline["status"] == "complete", baseline
    finding = next(item for item in baseline["findings"]
                   if item["vulnerability"]["advisory_id"] == ADVISORY)
    assert finding["level"] == "release"
    assert finding["provenance"]
    invalid = client.post(f"{url}/cut-sets", json={"advisory_id": ADVISORY, "max_set_size": 4})
    assert invalid.status_code == 422
    cut = client.post(f"{url}/cut-sets", json={"advisory_id": ADVISORY})
    assert cut.status_code == 200 and cut.json()["status"] == "complete", cut.text
    first = cut.json()["cut_sets"][0]
    assert first["verified"] == {"eliminates": True, "minimal": True, "by_rerun": True}

    body = {"remove_edge_ids": [first["edges"][0]["edge_id"]]}
    simulate = f"{url}/counterfactual?advisory_id={ADVISORY}"
    result = client.post(simulate, json=body)
    assert result.status_code == 200, result.text
    assert result.json()["coverage"]["findings_after"] == 0
    assert result.json()["coverage"]["findings_before"] > 0
    assert client.get(f"{url}/exposure-chains").json() == baseline

    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get(f"{url}/exposure-chains").status_code == 200
    assert client.post(f"{url}/cut-sets", json={"advisory_id": ADVISORY}).status_code == 403
    assert client.post(simulate, json=body).status_code == 403
