"""U03C API setup probe: owner setup on both disposable servers, one real
operator incident on server 1 (open status), API status-filter cross-checks.
Credentials come from the environment (U03C_OWNER_PW); disposable DBs are
deleted after. Run: U03C_OWNER_PW=... python probe_setup.py
"""
import json
import os
import sqlite3

import httpx

BASE1 = "http://127.0.0.1:8034"
BASE2 = "http://127.0.0.1:8035"
DB1 = "/var/tmp/u03c/run1/cloudsentinel.db"
DB2 = "/var/tmp/u03c/run2/cloudsentinel.db"
OWNER_EMAIL = "owner@u03c.test"
OWNER_PW = os.environ["U03C_OWNER_PW"]

checks = []


def check(name, observed, expected, detail=""):
    ok = observed == expected
    checks.append({"name": name, "expected": expected, "observed": observed,
                   "status": "pass" if ok else "FAIL", "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + f" | expected={expected!r} observed={observed!r} {detail}")
    return ok


def db_one(db, sql, args=()):
    con = sqlite3.connect(db)
    row = con.execute(sql, args).fetchone()
    con.close()
    return row[0] if row else None


def main():
    for base in (BASE1, BASE2):
        c = httpx.Client(base_url=base, trust_env=False, timeout=30)
        r = c.post("/api/auth/setup", json={
            "name": "U03C Owner", "email": OWNER_EMAIL, "password": OWNER_PW})
        check(f"setup owner 201 on {base}", r.status_code, 201, r.text[:200])

    owner = httpx.Client(base_url=BASE1, trust_env=False, timeout=30)
    r = owner.post("/api/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW})
    assert r.status_code == 200, r.text
    owner.headers["X-CSRF-Token"] = r.json()["csrf_token"]

    # One genuine operator incident, status open (the default).
    r = owner.post("/api/incidents", json={
        "kind": "operational", "severity": "high",
        "title": "U03C operator incident",
        "message": "Reported by the U03C probe to exercise the empty state"})
    check("operator incident 201", r.status_code, 201, r.text[:200])
    inc_id = r.json()["id"] if r.status_code == 201 else None

    if inc_id:
        check("incident persisted with status open",
              db_one(DB1, "SELECT status FROM incidents WHERE id=?", (inc_id,)), "open")
        check("DB holds exactly 1 incident",
              db_one(DB1, "SELECT COUNT(*) FROM incidents"), 1)

    # API status-filter cross-check (the filter itself, not the empty text).
    r = owner.get("/api/incidents", params={"status": "open"})
    check("API ?status=open returns the incident",
          (r.status_code, len(r.json()["items"])) if r.status_code == 200 else (r.status_code, r.text[:100]),
          (200, 1))
    r = owner.get("/api/incidents", params={"status": "resolved"})
    check("API ?status=resolved returns 0 items",
          (r.status_code, len(r.json()["items"])) if r.status_code == 200 else (r.status_code, r.text[:100]),
          (200, 0))
    r = owner.get("/api/incidents")
    check("API unfiltered returns 1 item",
          (r.status_code, len(r.json()["items"])) if r.status_code == 200 else (r.status_code, r.text[:100]),
          (200, 1))

    check("empty-DB server holds 0 incidents",
          db_one(DB2, "SELECT COUNT(*) FROM incidents"), 0)

    failed = [c for c in checks if c["status"] == "FAIL"]
    with open("/var/tmp/u03c/evidence_api.json", "w") as f:
        json.dump({"checks": checks,
                   "summary": {"total": len(checks), "passed": len(checks) - len(failed),
                               "failed": len(failed)}}, f, indent=2)
    print(f"TOTAL {len(checks)} passed {len(checks) - len(failed)} failed {len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
