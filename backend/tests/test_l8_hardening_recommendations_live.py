"""L8 (Phase 6 verdict §4) — HardeningRecommendation rows are produced live.

Harden jobs succeeded but the engine selected no controls for the
`unknown`-verdict input the qualifier used, so the persist function
(worker.persist_hardening_recommendations) was wired but its write path
was never demonstrated end to end. This test constructs the input the
engine DOES select controls for — test_engine's hardening fixture
(attacker with kms:PutKeyPolicy + backup:DeleteRecoveryPoint, unlocked
vault): synthesize_hardening selects protect-key + protect-backup at
total cost 7 — runs a real analysis job (violation) and then a real
harden job through the worker, and asserts the rows persist and are
served by GET /api/hardening-recommendations. No controls are
fabricated: the rows are exactly the engine's selected_controls.
"""
from backend.app.worker import Worker
from backend.tests.gate_helpers import drain, sign_in, workspace
from backend.tests.test_engine import KEY, RP, configuration


def test_l8_harden_job_persists_recommendation_rows(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    snapshot, contract = configuration(
        ["kms:PutKeyPolicy", "backup:DeleteRecoveryPoint"], locked=False)
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import",
                           json={"name": "L8 import", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text

    # Baseline analysis: the engine finds the violation.
    assert client.get("/api/hardening-recommendations").json()["items"] == []
    queued = client.post("/api/jobs/analyze",
                         json={"contract_id": created.json()["id"],
                               "bounds": {"timeout_seconds": 60}})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once() is True
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    analysis = client.get(f"/api/analyses/{job['result_id']}").json()
    assert analysis["status"] == "violation", analysis
    # A plain analysis selects no controls: still no rows (honest).
    assert client.get("/api/hardening-recommendations").json()["items"] == []

    # Harden job on that analysis: the engine selects controls, the
    # worker persists one row per selected control.
    harden = client.post("/api/jobs/harden",
                         json={"analysis_id": analysis["id"]})
    assert harden.status_code == 202, harden.text
    assert Worker(app.state.session_factory, settings).run_once() is True
    harden_job = client.get(f"/api/jobs/{harden.json()['id']}").json()
    assert harden_job["status"] == "succeeded", harden_job
    hardened = client.get(
        f"/api/analyses/{harden_job['result_id']}").json()
    assert hardened["result"]["hardening"]["status"] == "verified_candidate"
    selected = hardened["result"]["hardening"]["selected_controls"]
    assert {c["id"] for c in selected} == {
        f"protect-key:{KEY}", f"protect-backup:{RP}"}
    assert hardened["result"]["hardening"]["total_cost"] == 7

    rows = client.get("/api/hardening-recommendations",
                      params={"analysis_id": harden_job["result_id"]}).json()["items"]
    assert {r["control_id"] for r in rows} == {
        f"protect-key:{KEY}", f"protect-backup:{RP}"}, rows
    assert all(r["status"] == "proposed" for r in rows)
    assert {r["cost"] for r in rows} == {4.0, 3.0}
    # The baseline analysis still has no rows: rows attach to the
    # hardening run that selected them, never to the baseline.
    assert client.get("/api/hardening-recommendations",
                      params={"analysis_id": analysis["id"]}).json()["items"] == []
