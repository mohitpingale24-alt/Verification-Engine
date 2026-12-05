"""U03 API probe leg 3: flag-stale (correct scan/component pair), contract
edit remainder, delete flow, incident API spot checks, requalify labelling.
Appends to evidence.json."""
import json
import sqlite3
import sys

import httpx

sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated")

BASE = "http://127.0.0.1:8031"
DB = "/var/tmp/u03/run1/workspace.db"
EVIDENCE = "/var/tmp/u03/evidence.json"

seed = json.load(open("/var/tmp/u03/seed.json"))
checks = []


def check(name, passed, detail=""):
    checks.append({"name": name, "passed": bool(passed), "detail": str(detail)[:600]})
    print(("PASS " if passed else "FAIL ") + name + ((" | " + str(detail)[:200]) if detail else ""))


def db(query, args=()):
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        return con.execute(query, args).fetchall()
    finally:
        con.close()


def db1(query, args=()):
    rows = db(query, args)
    return rows[0] if rows else None


def login(email, pw):
    c = httpx.Client(base_url=BASE, trust_env=False, timeout=30)
    r = c.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return c


def main():
    owner = login(seed["owner"]["email"], seed["owner"]["password"])
    collab = login(seed["collab"]["email"], seed["collab"]["password"])
    reviewer = login(seed["reviewer"]["email"], seed["reviewer"]["password"])
    contract_id = seed["contract_id"]
    op_incident = seed["operator_incident"]

    # --- Flag-stale with the correct pair: fresh completed scan 63f077b1 ---
    fresh = "63f077b1-e03b-42ab-81ac-2e8e6958c950"
    comp = db1("SELECT id FROM sbom_components WHERE scan_id=? LIMIT 1", (fresh,))
    check("fresh completed scan has a component", comp is not None, str(comp))
    if comp:
        r = collab.post(f"/api/sbom-scans/{fresh}/components/{comp[0]}/flag-stale")
        check("collaborator flag-stale -> 403 (matrix 7.4)", r.status_code == 403, r.text[:150])
        r = owner.post(f"/api/sbom-scans/{fresh}/components/{comp[0]}/flag-stale")
        check("owner flag-stale -> 200", r.status_code == 200, r.text[:200])
        n = db1("SELECT COUNT(*) FROM domain_relationships "
                "WHERE invalidation_reason='component_flagged_stale'")
        check("stale edges recorded in DB (>=2 total incl. earlier run)",
              n and n[0] >= 2, str(n))
    # --- Requalify labelling: the three earlier completed scans are unknown
    # with a correction notice (G2 design, not a defect) ---
    row = db1("SELECT status, advisory_stale, correction_notice FROM sbom_scans WHERE id=?",
              ("706b8e34-cbb9-42da-9291-99f3b359aabf",))
    check("requalified scan labelled unknown + stale + notice",
          row and row[0] == "unknown" and row[1] in (1, True) and
          row[2] and "G2 correction" in row[2], str(row)[:200])
    api = owner.get("/api/sbom-scans/706b8e34-cbb9-42da-9291-99f3b359aabf").json()
    check("API exposes unknown status + correction_notice",
          api.get("status") == "unknown" and api.get("advisory_stale") is True and
          "G2 correction" in (api.get("correction_notice") or ""), str(api)[:250])

    # --- Contract edit remainder (edit already landed v2/rpo 30) ---
    row = db1("SELECT version, body FROM recovery_contracts WHERE id=?", (contract_id,))
    body = json.loads(row[1])
    check("edited rpo persisted in contract body JSON",
          row[0] == 2 and body.get("rpo_minutes") == 30, f"v={row[0]} rpo={body.get('rpo_minutes')}")
    from backend.tests.test_engine import configuration
    _, contract = configuration()
    contract["snapshot_id"] = seed["snapshot_id"]
    edit = dict(contract)
    edit["rpo_minutes"] = 30
    r = owner.put(f"/api/contracts/{contract_id}", json=edit, headers={"If-Match": "1"})
    check("stale If-Match 1 after v2 -> 409", r.status_code == 409, r.text[:150])
    r = owner.put(f"/api/contracts/{contract_id}", json=edit)
    check("edit without If-Match -> 400", r.status_code == 400, r.text[:150])
    r = collab.put(f"/api/contracts/{contract_id}", json=edit, headers={"If-Match": "2"})
    check("collaborator edit contract -> 403 (matrix 10.2)", r.status_code == 403, r.text[:150])
    r = owner.get(f"/api/contracts/{contract_id}")
    check("contract detail read 200 + version 2",
          r.status_code == 200 and r.json().get("version") == 2, r.text[:200])
    r = owner.post("/api/contracts", json=contract)
    c2 = r.json()["id"] if r.status_code == 201 else None
    check("second contract created for delete test", c2 is not None, r.text[:150])
    if c2:
        r = collab.delete(f"/api/contracts/{c2}")
        check("collaborator delete contract -> 403 (matrix 10.3)", r.status_code == 403, r.text[:150])
        r = owner.delete(f"/api/contracts/{c2}")
        check("owner delete contract -> 204", r.status_code == 204, r.text[:150])
        r = owner.get(f"/api/contracts/{c2}")
        check("deleted contract -> 404", r.status_code == 404, r.text[:150])

    # --- Incidents API spot checks (F09 verified in depth) ---
    r = collab.post(f"/api/incidents/{op_incident}/status", json={"status": "investigating"})
    check("collaborator incident status -> 403", r.status_code == 403, r.text[:150])
    r = owner.post(f"/api/incidents/{op_incident}/status", json={"status": "investigating"})
    check("owner status open->investigating 200", r.status_code == 200, r.text[:150])
    r = owner.post(f"/api/incidents/{op_incident}/status", json={"status": "open"})
    check("illegal investigating->open -> 409", r.status_code == 409, r.text[:150])
    r = owner.post(f"/api/incidents/{op_incident}/status", json={"status": "resolved"})
    check("owner status investigating->resolved 200", r.status_code == 200, r.text[:150])
    row = db1("SELECT status, resolved_at FROM incidents WHERE id=?", (op_incident,))
    check("resolved_at set on resolve", row and row[0] == "resolved" and row[1] is not None, str(row))
    r = owner.post(f"/api/incidents/{op_incident}/status", json={"status": "open"})
    check("owner reopen resolved->open 200", r.status_code == 200, r.text[:150])
    row = db1("SELECT status, resolved_at FROM incidents WHERE id=?", (op_incident,))
    check("resolved_at cleared on reopen", row and row[0] == "open" and row[1] is None, str(row))
    r = owner.post(f"/api/incidents/{op_incident}/evidence",
                   json={"kind": "note", "label": "U03 evidence", "url": "https://example.test/run/1"})
    check("owner evidence attach 200", r.status_code == 200, r.text[:200])
    row = db1("SELECT details FROM incidents WHERE id=?", (op_incident,))
    check("evidence_links persisted", row and "evidence_links" in (row[0] or ""), str(row)[:200])
    r = collab.post(f"/api/incidents/{op_incident}/evidence",
                    json={"kind": "note", "label": "x", "url": "https://example.test/x"})
    check("collaborator evidence attach -> 403", r.status_code == 403, r.text[:150])
    r = owner.post(f"/api/incidents/{op_incident}/recovery-decision",
                   json={"decision": "restore", "note": "U03 decision"})
    check("owner recovery decision 200", r.status_code in (200, 201), r.text[:200])
    r = collab.post(f"/api/incidents/{op_incident}/recovery-decision",
                    json={"decision": "restore", "note": "x"})
    check("collaborator recovery decision -> 403", r.status_code == 403, r.text[:150])
    r = reviewer.post("/api/incidents", json={"kind": "operational", "severity": "low",
                                              "title": "reviewer incident", "message": "x"})
    check("reviewer create incident -> 403 (matrix 12.1)", r.status_code == 403, r.text[:150])

    ev = json.load(open(EVIDENCE))
    ev["checks"].extend(checks)
    ev["summary"] = {"total": len(ev["checks"]),
                     "passed": sum(1 for c in ev["checks"] if c["passed"]),
                     "failed": sum(1 for c in ev["checks"] if not c["passed"])}
    with open(EVIDENCE, "w") as f:
        json.dump(ev, f, indent=1)
    print(f"API LEGS TOTAL: {ev['summary']}")


if __name__ == "__main__":
    main()
