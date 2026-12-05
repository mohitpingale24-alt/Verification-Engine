"""U03B API probe: severity filter (D1), contract PUT If-Match (O1), incident status filter.
Credentials come from the environment (U03B_OWNER_PW etc.); the disposable DBs are deleted after.
Run: U03B_OWNER_PW=... U03B_COLLAB_PW=... U03B_REVIEW_PW=... python probe_u03b.py
"""
import json
import os
import sqlite3
import sys
import time

import httpx

sys.path.insert(0, os.path.expanduser("~/workspace/eri_data_collection/integrated"))
sys.path.insert(0, os.path.expanduser("~/workspace/eri_data_collection/integrated/backend/tests"))
from test_engine import configuration  # noqa: E402  (in-tree snapshot + contract body)

BASE = "http://127.0.0.1:8032"
DB = "/var/tmp/u03b/run1/cloudsentinel.db"
OWNER_PW = os.environ["U03B_OWNER_PW"]
COLLAB_PW = os.environ["U03B_COLLAB_PW"]
REVIEW_PW = os.environ["U03B_REVIEW_PW"]

checks = []


def check(name, expected, observed, detail=""):
    ok = expected == observed
    checks.append({"name": name, "expected": expected, "observed": observed,
                   "status": "pass" if ok else "FAIL", "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + f" | expected={expected!r} observed={observed!r} {detail}")
    return ok


def db_findings():
    con = sqlite3.connect(DB)
    rows = con.execute("select advisory_id, component_name, component_version, severity, fixed_version from vulnerability_findings order by advisory_id").fetchall()
    con.close()
    return rows


def db_one(sql, args=()):
    con = sqlite3.connect(DB)
    row = con.execute(sql, args).fetchone()
    con.close()
    return row


def db_all(sql, args=()):
    con = sqlite3.connect(DB)
    rows = con.execute(sql, args).fetchall()
    con.close()
    return rows


def login(client, email, password):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    s = client.get("/api/auth/session").json()
    return s.get("csrf_token", "")


def auth_client(email, password):
    c = httpx.Client(base_url=BASE, trust_env=False, timeout=60)
    token = login(c, email, password)
    c.headers["X-CSRF-Token"] = token
    return c


def main():
    anon = httpx.Client(base_url=BASE, trust_env=False, timeout=60)
    # --- setup ---
    r = anon.post("/api/auth/setup", json={"name": "Owner", "email": "owner@example.test", "password": OWNER_PW})
    check("S1 setup owner", 201, r.status_code, r.text[:200])
    owner = auth_client("owner@example.test", OWNER_PW)
    r = owner.post("/api/team", json={"name": "Collab", "email": "collab@example.test", "password": COLLAB_PW, "role": "collaborator"})
    check("S2a create collaborator", 201, r.status_code, r.text[:200])
    r = owner.post("/api/team", json={"name": "Review", "email": "review@example.test", "password": REVIEW_PW, "role": "reviewer"})
    check("S2b create reviewer", 201, r.status_code, r.text[:200])
    # --- collection root + data source + real OSV scan ---
    r = owner.post("/api/collection-roots", json={"path": "/var/tmp/u03b/scan-target"})
    check("S3 approve collection root", 201, r.status_code, r.text[:200])
    r = owner.post("/api/data-sources", json={"kind": "local_directory", "name": "u03b target", "path": "/var/tmp/u03b/scan-target"})
    check("S4 create data source", 201, r.status_code, r.text[:200])
    source_id = r.json()["id"]
    r = owner.post("/api/sbom-scans", json={"source_id": source_id, "target": "/var/tmp/u03b/scan-target"})
    check("S5a create SBOM scan", 201, r.status_code, r.text[:200])
    scan_id = r.json()["id"]
    status = None
    for _ in range(60):
        time.sleep(2)
        status = owner.get(f"/api/sbom-scans/{scan_id}").json().get("status")
        if status in ("completed", "failed"):
            break
    check("S5b scan completed", "completed", status)
    rows = db_findings()
    check("S5c exactly 2 findings in DB", 2, len(rows), str(rows))
    check("S5d advisories are the genuine OSV pair",
          ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"], [r[0] for r in rows])
    check("S5e stored severities lowercase", ["critical", "unknown"], [r[3] for r in rows])

    def sev(q):
        resp = owner.get("/api/vulnerabilities", params={"severity": q})
        return resp.status_code, resp.json().get("items", [])

    # --- severity filter, all capitalised values (D1) ---
    for q, exp_count, exp_adv in [
            ("Critical", 1, "GHSA-8q59-q68h-6hv4"),
            ("High", 0, None), ("Medium", 0, None), ("Low", 0, None),
            ("Negligible", 0, None), ("Unknown", 1, "PYSEC-2021-142")]:
        code, items = sev(q)
        check(f"A severity={q} status", 200, code)
        check(f"A severity={q} count", exp_count, len(items))
        if exp_adv:
            check(f"A severity={q} advisory", exp_adv, items[0]["advisory_id"] if items else None)
    code, items = sev("critical")
    check("A7 lowercase critical still works", (200, 1), (code, len(items)))
    code, items = sev("cRiTiCaL")
    check("A8 mixed-case cRiTiCaL", (200, 1), (code, len(items)))
    code, items = sev(" Critical ")
    check("A9 whitespace-padded ' Critical '", (200, 1), (code, len(items)))
    code, items = sev("bogus")
    check("A10 unknown value bogus", (200, 0), (code, len(items)))
    code, items = sev("CRITICAL")
    check("A11 all-caps CRITICAL", (200, 1), (code, len(items)))
    r = owner.get("/api/vulnerabilities")
    items = r.json()["items"]
    check("A12 unfiltered count", 2, len(items))
    db_rows = {row[0]: row for row in rows}
    mism = [f for f in items if db_rows[f["advisory_id"]][1:] !=
            (f["component_name"], f["component_version"], f["severity"], f["fixed_version"])]
    check("A13 unfiltered fields match DB", 0, len(mism), str(mism))

    # --- inventory + contract (O1) ---
    snapshot, contract_body = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    r = owner.post("/api/inventories/import", json={"name": "u03b snapshot", "payload": snapshot})
    check("S6a import inventory", 201, r.status_code, r.text[:200])
    snap_id = r.json()["id"]
    contract_body["snapshot_id"] = snap_id
    r = owner.post("/api/contracts", json=contract_body)
    check("S6b create contract", 201, r.status_code, r.text[:200])
    contract = r.json()
    cid = contract["id"]
    check("S6c contract version 1", 1, contract["version"])

    def put(body, headers=None, client=None):
        # Per-call headers extend the client's (CSRF) headers; omitting
        # If-Match sends no If-Match at all (client carries none by default).
        c = client or owner
        return c.put(f"/api/contracts/{cid}", json=body, headers=headers)

    body2 = dict(contract_body, rpo_minutes=30)
    r = put(body2, headers={"X-CSRF-Token": owner.headers["X-CSRF-Token"]})
    # NOTE: httpx merges per-call headers with client headers; to send NO If-Match we just omit it.
    check("C1 PUT missing If-Match", 400, r.status_code, r.text[:200])
    check("C1 detail names the header", True, "If-Match header is required" in r.text)
    check("C1 version unchanged after 400", 1,
          owner.get(f"/api/contracts/{cid}").json()["version"])
    r = put(body2, headers={"If-Match": "abc"})
    check("C2 PUT non-digit If-Match", 400, r.status_code, r.text[:200])
    r = put(body2, headers={"If-Match": "1"})
    check("C3 PUT correct If-Match", 200, r.status_code, r.text[:200])
    check("C3 version bumped to 2", 2, r.json().get("version"))
    check("C3 rpo persisted", 30, r.json().get("rpo_minutes"))
    r = put(dict(contract_body, rpo_minutes=45), headers={"If-Match": "1"})
    check("C4 PUT stale If-Match", 409, r.status_code, r.text[:200])
    collab = auth_client("collab@example.test", COLLAB_PW)
    r = put(dict(contract_body, rpo_minutes=45), headers={"If-Match": "2"}, client=collab)
    check("C5 collaborator PUT (correct header)", 403, r.status_code, r.text[:200])
    r = owner.put("/api/contracts/no-such-contract", json=contract_body)
    check("C6 missing contract PUT", 404, r.status_code, r.text[:200])
    reviewer = auth_client("review@example.test", REVIEW_PW)
    r = put(dict(contract_body, rpo_minutes=45), headers={"If-Match": "2"}, client=reviewer)
    check("C7 reviewer PUT", 403, r.status_code, r.text[:200])

    # --- incidents: status filter (other-selects check) ---
    r = owner.post("/api/incidents", json={"kind": "manual", "severity": "high",
                                            "title": "U03B probe incident",
                                            "message": "created by the U03B fix probe"})
    check("I1 operator incident create", 201, r.status_code, r.text[:200])
    inc_id = r.json()["id"]
    r = owner.get("/api/incidents", params={"status": "open"})
    check("I2 status=open finds it", True,
          any(i["id"] == inc_id for i in r.json()["items"]))
    r = owner.get("/api/incidents", params={"status": "resolved"})
    check("I3 status=resolved empty", 0, len(r.json()["items"]))
    r = owner.get("/api/incidents", params={"status": "Open"})
    check("I4 status=Open (capitalised) returns 0 — exact-match filter fed lowercase by UI",
          0, len(r.json()["items"]))

    out = {"summary": {"total": len(checks),
                       "passed": sum(1 for c in checks if c["status"] == "pass"),
                       "failed": sum(1 for c in checks if c["status"] == "FAIL")},
           "checks": checks,
           "ids": {"scan_id": scan_id, "contract_id": cid, "incident_id": inc_id, "snapshot_id": snap_id}}
    with open("/var/tmp/u03b/evidence_api.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out["summary"]))


if __name__ == "__main__":
    main()
