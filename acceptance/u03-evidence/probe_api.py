"""U03 API probe: setup, users, data source, live OSV scan, inventory +
contract, incidents. Disposable DB + server on 8031. Writes evidence.json."""
import json
import sqlite3
import sys
import time

import httpx

sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated")

BASE = "http://127.0.0.1:8031"
DB = "/var/tmp/u03/run1/workspace.db"
EVIDENCE = "/var/tmp/u03/evidence.json"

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


def main():
    owner = httpx.Client(base_url=BASE, trust_env=False, timeout=30)
    r = owner.post("/api/auth/setup", json={
        "name": "U03 Owner", "email": "owner@u03.test", "password": "Strong owner passphrase 42"})
    check("setup owner 201", r.status_code == 201, r.text[:200])
    owner.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    owner_id = r.json()["user"]["id"]

    # Team: collaborator + reviewer
    for name, email, role in [("U03 Collab", "collab@u03.test", "collaborator"),
                              ("U03 Reviewer", "reviewer@u03.test", "reviewer")]:
        r = owner.post("/api/team", json={"name": name, "email": email,
                                          "password": "Strong member passphrase 42", "role": role})
        check(f"team create {role} 201", r.status_code == 201, r.text[:200])

    def login(email):
        c = httpx.Client(base_url=BASE, trust_env=False, timeout=30)
        r = c.post("/api/auth/login", json={"email": email, "password": "Strong member passphrase 42"})
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        return c

    collab = login("collab@u03.test")
    reviewer = login("reviewer@u03.test")
    # owner login client for the browser leg password reference
    owner_pw = "Strong owner passphrase 42"

    # --- Collection root first (scan targets must sit under an approved root) ---
    r = owner.post("/api/collection-roots", json={"path": "/var/tmp/u03/scan-target"})
    check("collection root create 201", r.status_code == 201, r.text[:200])

    # --- Data source (local directory, approved root) ---
    r = owner.post("/api/data-sources", json={
        "kind": "local_directory", "name": "U03 scan target", "path": "/var/tmp/u03/scan-target"})
    check("data source create 201", r.status_code == 201, r.text[:200])
    source_id = r.json()["id"] if r.status_code == 201 else None

    # --- Live OSV SBOM scan (pyyaml==5.3.1, offline=false) ---
    r = owner.post("/api/sbom-scans", json={
        "target": "/var/tmp/u03/scan-target", "offline": False, "source_id": source_id})
    check("sbom scan create 201", r.status_code == 201, r.text[:300])
    scan_id = r.json()["id"] if r.status_code == 201 else None
    job_id = None
    if scan_id:
        def scan_done():
            s = owner.get(f"/api/sbom-scans/{scan_id}")
            return s.json() if s.status_code == 200 and s.json().get("status") in ("completed", "failed") else None
        scan = wait_for(scan_done, timeout=180, label="scan completion")
        check("scan completed (not failed)", scan.get("status") == "completed", str(scan)[:300])
        job_id = scan.get("job_id")

    findings = owner.get("/api/vulnerabilities?limit=200").json()
    items = findings.get("items", [])
    check("vulnerabilities listed", len(items) >= 2, f"count={len(items)}")
    advisories = sorted(f["advisory_id"] for f in items)
    check("advisory attribution GHSA-8q59-q68h-6hv4",
          "GHSA-8q59-q68h-6hv4" in advisories, str(advisories))
    check("advisory attribution PYSEC-2021-142",
          "PYSEC-2021-142" in advisories, str(advisories))
    db_rows = db("SELECT id, advisory_id, component_name, component_version, severity, fixed_version "
                 "FROM vulnerability_findings ORDER BY created_at DESC, id DESC")
    check("vuln list count == DB", len(items) == len(db_rows),
          f"api={len(items)} db={len(db_rows)}")
    mismatch = 0
    for it, row in zip(items, db_rows):
        exp = {"id": row[0], "advisory_id": row[1], "component_name": row[2],
               "component_version": row[3], "severity": row[4], "fixed_version": row[5]}
        for k, v in exp.items():
            if it.get(k) != v:
                mismatch += 1
    check("vuln list fields == DB (all fields)", mismatch == 0, f"mismatches={mismatch}")
    finding_id = items[0]["id"]

    # --- Inventory import + recovery contract (genuine test_engine config) ---
    from backend.tests.test_engine import configuration
    snapshot, contract = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    r = owner.post("/api/inventories/import", json={"name": "U03 export", "payload": snapshot})
    check("inventory import 201", r.status_code == 201, r.text[:200])
    snap_id = r.json()["id"] if r.status_code == 201 else None
    contract["snapshot_id"] = snap_id
    r = owner.post("/api/contracts", json=contract)
    check("contract create 201", r.status_code == 201, r.text[:300])
    contract_id = r.json()["id"] if r.status_code == 201 else None
    check("contract version 1", r.json().get("version") == 1, str(r.json().get("version")))

    # --- Incidents: three paths ---
    r = owner.post("/api/incidents", json={
        "kind": "operational", "severity": "high", "title": "U03 operator incident",
        "message": "Reported by the U03 operator probe", "source_id": source_id})
    check("operator incident 201", r.status_code == 201, r.text[:200])
    op_incident = r.json()["id"] if r.status_code == 201 else None
    r = owner.post(f"/api/vulnerabilities/{finding_id}/incidents", json={
        "title": "U03 finding incident", "message": "Linked from GHSA finding",
        "severity": "high"})
    check("finding-linked incident 201", r.status_code == 201, r.text[:300])
    linked_incident = r.json()["id"] if r.status_code == 201 else None
    if linked_incident:
        row = db1("SELECT finding_id FROM incidents WHERE id=?", (linked_incident,))
        check("finding-linked incident finding_id persisted",
              row and row[0] == finding_id, str(row))
    # scan-failure incident: scan a nonexistent path under the approved root
    r = owner.post("/api/sbom-scans", json={
        "target": "/var/tmp/u03/scan-target/nonexistent", "offline": False, "source_id": source_id})
    check("failing scan create 201", r.status_code == 201, r.text[:200])
    fail_scan_id = r.json()["id"] if r.status_code == 201 else None
    if fail_scan_id:
        def fail_done():
            s = owner.get(f"/api/sbom-scans/{fail_scan_id}")
            return s.json() if s.status_code == 200 and s.json().get("status") in ("completed", "failed") else None
        fail_scan = wait_for(fail_done, timeout=120, label="failing scan completion")
        check("failing scan status failed", fail_scan.get("status") == "failed",
              str(fail_scan)[:300])
        rows = db("SELECT id FROM incidents WHERE kind='scan_failure' OR title LIKE '%SBOM%'")
        check("scan-failure incident exists", len(rows) >= 1, f"rows={rows}")

    # --- Persist seed facts for the browser leg ---
    seed = {"owner": {"email": "owner@u03.test", "password": owner_pw, "id": owner_id},
            "collab": {"email": "collab@u03.test", "password": "Strong member passphrase 42"},
            "reviewer": {"email": "reviewer@u03.test", "password": "Strong member passphrase 42"},
            "source_id": source_id, "scan_id": scan_id, "finding_id": finding_id,
            "contract_id": contract_id, "snapshot_id": snap_id,
            "operator_incident": op_incident, "linked_incident": linked_incident,
            "advisories": advisories}
    with open("/var/tmp/u03/seed.json", "w") as f:
        json.dump(seed, f, indent=1)

    ev = {"checks": checks, "seed": seed,
          "summary": {"total": len(checks), "passed": sum(1 for c in checks if c["passed"]),
                      "failed": sum(1 for c in checks if not c["passed"])}}
    with open(EVIDENCE, "w") as f:
        json.dump(ev, f, indent=1)
    print(f"API LEGS: {ev['summary']}")


if __name__ == "__main__":
    main()
