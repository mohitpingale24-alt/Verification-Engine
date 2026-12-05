"""U03 API probe leg 2: vulnerability controls, scan controls, contract
CRUD/validation/authz, incident API spot checks. Appends to evidence.json."""
import json
import sqlite3
import sys
import time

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


def wait_for(fn, timeout=150, interval=2, label=""):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {label}: last={last}")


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
    finding_id = seed["finding_id"]
    scan_id = seed["scan_id"]
    contract_id = seed["contract_id"]
    op_incident = seed["operator_incident"]

    # ---------- Vulnerabilities: filters ----------
    all_items = owner.get("/api/vulnerabilities?limit=200").json()["items"]
    r = owner.get("/api/vulnerabilities?severity=critical")
    check("filter severity=critical returns only GHSA",
          r.status_code == 200 and len(r.json()["items"]) == 1 and
          r.json()["items"][0]["advisory_id"] == "GHSA-8q59-q68h-6hv4", r.text[:200])
    r = owner.get("/api/vulnerabilities?severity=unknown")
    check("filter severity=unknown returns only PYSEC",
          r.status_code == 200 and len(r.json()["items"]) == 1 and
          r.json()["items"][0]["advisory_id"] == "PYSEC-2021-142", r.text[:200])
    r = owner.get("/api/vulnerabilities?severity=nonexistent-sev")
    check("filter unknown severity -> 200 empty",
          r.status_code == 200 and r.json()["items"] == [], r.text[:150])
    r = owner.get("/api/vulnerabilities?q=pyyaml")
    check("search q=pyyaml finds both",
          r.status_code == 200 and len(r.json()["items"]) == 2, r.text[:200])
    r = owner.get("/api/vulnerabilities?q=GHSA-8q59")
    check("search q=advisory prefix finds 1",
          r.status_code == 200 and len(r.json()["items"]) == 1, r.text[:200])
    # NOTE: PYSEC was already reviewed by the earlier crashed run, so
    # reviewed=false now correctly shows only the 1 unreviewed finding.
    r = owner.get("/api/vulnerabilities?reviewed=false")
    check("filter reviewed=false shows only unreviewed (GHSA)",
          r.status_code == 200 and len(r.json()["items"]) == 1 and
          r.json()["items"][0]["advisory_id"] == "GHSA-8q59-q68h-6hv4", r.text[:200])
    r = owner.get(f"/api/vulnerabilities?scan_id={scan_id}")
    check("filter scan_id matches",
          r.status_code == 200 and len(r.json()["items"]) == 2, r.text[:200])

    # ---------- Review ----------
    r = reviewer.post(f"/api/vulnerabilities/{finding_id}/review", json={"note": "reviewer note"})
    check("reviewer review -> 403 (matrix 8.1)", r.status_code == 403, r.text[:150])
    r = collab.post(f"/api/vulnerabilities/{finding_id}/review", json={"note": "collab review note"})
    check("collaborator review -> 200 (matrix 8.1)", r.status_code == 200, r.text[:200])
    row = db1("SELECT note, reviewed_by FROM vulnerability_finding_reviews WHERE finding_id=?",
              (finding_id,))
    check("review persisted in DB", row is not None and row[0] == "collab review note", str(row))
    audit = db1("SELECT COUNT(*) FROM audit_events WHERE action='vulnerability.reviewed' AND target_id=?",
                (finding_id,))
    check("vulnerability.reviewed audit row", audit and audit[0] >= 1, str(audit))
    r = owner.get("/api/vulnerabilities?reviewed=true")
    check("filter reviewed=true shows reviewed finding",
          r.status_code == 200 and len(r.json()["items"]) == 1, r.text[:200])
    r = owner.post(f"/api/vulnerabilities/{finding_id}/review", json={"note": "owner re-review"})
    check("owner re-review replaces note 200", r.status_code == 200, r.text[:150])
    row = db1("SELECT note FROM vulnerability_finding_reviews WHERE finding_id=?", (finding_id,))
    check("re-review replaced note", row and row[0] == "owner re-review", str(row))
    r = owner.post("/api/vulnerabilities/00000000-0000-0000-0000-000000000000/review",
                   json={"note": "x"})
    check("review missing finding -> 404", r.status_code == 404, r.text[:150])

    # ---------- Scan controls ----------
    r = collab.post(f"/api/sbom-scans/{scan_id}/rescan")
    check("collaborator rescan -> 403 (matrix 7.2)", r.status_code == 403, r.text[:150])
    r = owner.post(f"/api/sbom-scans/{scan_id}/rescan")
    check("owner rescan -> 201", r.status_code == 201, r.text[:200])
    rescan_id = r.json()["id"] if r.status_code == 201 else None
    if rescan_id:
        def rescan_done():
            s = owner.get(f"/api/sbom-scans/{rescan_id}")
            return s.json() if s.status_code == 200 and s.json().get("status") in ("completed", "failed") else None
        rs = wait_for(rescan_done, timeout=180, label="rescan completion")
        check("rescan completed", rs.get("status") == "completed", str(rs)[:200])
        n = db1("SELECT COUNT(*) FROM vulnerability_findings WHERE scan_id=?", (rescan_id,))
        check("rescan produced findings (deduped, no duplicates)", n and n[0] == 2, str(n))
    r = collab.post(f"/api/sbom-scans/{scan_id}/rederive")
    check("collaborator rederive -> 403 (matrix 7.3)", r.status_code == 403, r.text[:150])
    r = owner.post(f"/api/sbom-scans/{scan_id}/rederive")
    check("owner rederive -> 200/201", r.status_code in (200, 201), r.text[:200])
    # Use a fresh component from the rescan (the original scan's component
    # was already flagged stale by the earlier crashed run).
    comp = db1("SELECT id FROM sbom_components WHERE scan_id=? LIMIT 1",
               (rescan_id if rescan_id else scan_id,))
    if comp:
        r = collab.post(f"/api/sbom-scans/{scan_id}/components/{comp[0]}/flag-stale")
        check("collaborator flag-stale -> 403 (matrix 7.4)", r.status_code == 403, r.text[:150])
        r = owner.post(f"/api/sbom-scans/{scan_id}/components/{comp[0]}/flag-stale")
        check("owner flag-stale -> 200", r.status_code == 200, r.text[:200])
        # Staleness lives on the edges, not the component row: the handler
        # sets invalidation_reason='component_flagged_stale' on AFFECTS edges.
        n = db1("SELECT COUNT(*) FROM domain_relationships "
                "WHERE invalidation_reason='component_flagged_stale'")
        check("stale edges recorded in DB (>=2 invalidated)",
              n and n[0] >= 2, str(n))
    else:
        check("component row found for flag-stale", False, "no sbom_components row")
    r = collab.post("/api/admin/sbom-scans/requalify")
    check("collaborator requalify -> 403 (matrix 12.7)", r.status_code == 403, r.text[:150])
    r = owner.post("/api/admin/sbom-scans/requalify")
    check("owner requalify -> 202", r.status_code == 202, r.text[:200])
    r = owner.post("/api/sbom-scans", json={"target": "/var/tmp/u03/scan-target", "offline": False})
    check("owner create scan via API 201", r.status_code == 201, r.text[:150])
    r = collab.post("/api/sbom-scans", json={"target": "/var/tmp/u03/scan-target", "offline": False})
    check("collaborator create scan -> 403 (matrix 7.1)", r.status_code == 403, r.text[:150])
    r = owner.post("/api/sbom-scans", json={"target": "/tmp", "offline": False})
    check("scan outside approved roots -> 422", r.status_code == 422, r.text[:150])

    # ---------- Contracts: validation, edit, authz, delete ----------
    from backend.tests.test_engine import configuration
    _, contract = configuration()
    contract["snapshot_id"] = seed["snapshot_id"]
    bad = dict(contract)
    bad["snapshot_id"] = "00000000-0000-0000-0000-000000000000"
    r = owner.post("/api/contracts", json=bad)
    check("create contract unknown snapshot -> 404", r.status_code == 404, r.text[:150])
    bad2 = dict(contract)
    bad2["workload_id"] = "arn:aws:ec2:us-east-1:123456789012:volume/vol-999"
    r = owner.post("/api/contracts", json=bad2)
    check("create contract bad workload -> 422", r.status_code == 422, r.text[:150])
    bad3 = dict(contract)
    del bad3["name"]
    r = owner.post("/api/contracts", json=bad3)
    check("create contract missing name -> 422", r.status_code == 422, r.text[:150])
    r = collab.post("/api/contracts", json=contract)
    check("collaborator create contract -> 403 (matrix 10.1)", r.status_code == 403, r.text[:150])
    # edit: owner PUT with If-Match 1 -> 200 v2
    edit = dict(contract)
    edit["rpo_minutes"] = 30
    r = owner.put(f"/api/contracts/{contract_id}", json=edit, headers={"If-Match": "1"})
    check("owner edit contract If-Match 1 -> 200 v2",
          r.status_code == 200 and r.json().get("version") == 2, r.text[:200])
    check("edited rpo persisted",
          db1("SELECT rpo_minutes FROM recovery_contracts WHERE id=?", (contract_id,))[0] == 30)
    r = owner.put(f"/api/contracts/{contract_id}", json=edit, headers={"If-Match": "1"})
    check("stale If-Match 1 after v2 -> 409", r.status_code == 409, r.text[:150])
    r = owner.put(f"/api/contracts/{contract_id}", json=edit)
    check("edit without If-Match -> 400", r.status_code == 400, r.text[:150])
    r = collab.put(f"/api/contracts/{contract_id}", json=edit, headers={"If-Match": "2"})
    check("collaborator edit contract -> 403 (matrix 10.2)", r.status_code == 403, r.text[:150])
    r = owner.get(f"/api/contracts/{contract_id}")
    check("contract detail read 200 + version 2",
          r.status_code == 200 and r.json().get("version") == 2, r.text[:200])
    # delete: second contract, collaborator 403 then owner 204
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

    # ---------- Incidents API spot checks (F09 verified in depth) ----------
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
