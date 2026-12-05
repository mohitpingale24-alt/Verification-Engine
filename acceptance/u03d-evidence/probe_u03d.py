"""U03D API probe: GET /api/incidents?q= search fix (D2).
Disposable server on 127.0.0.1:8036, DB at /var/tmp/u03d/run1.
Credentials come from the environment only (U03D_OWNER_PW etc.).
Writes evidence_api.json next to this script's evidence dir.
"""
import json
import os
import sys

import httpx

PORT = 8036
BASE = f"http://127.0.0.1:{PORT}"
EVIDENCE = os.path.expanduser(
    "~/workspace/eri_data_collection/integrated/acceptance/u03d-evidence/evidence_api.json")

OWNER_PW = os.environ["U03D_OWNER_PW"]
COLLAB_PW = os.environ["U03D_COLLAB_PW"]
REVIEW_PW = os.environ["U03D_REVIEW_PW"]

checks = []


def check(name, ok, detail=""):
    checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:300]})
    print(("PASS " if ok else "FAIL ") + name + (f" :: {detail}" if detail and not ok else ""))


def titles(items):
    return sorted(i["title"] for i in items)


def login_client(email, password):
    c = httpx.Client(base_url=BASE, trust_env=False, timeout=30)
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return c


def main():
    anon = httpx.Client(base_url=BASE, trust_env=False, timeout=30)
    r = anon.post("/api/auth/setup", json={
        "name": "Owner", "email": "owner@example.test", "password": OWNER_PW})
    check("setup owner 201", r.status_code == 201, r.status_code)
    owner = login_client("owner@example.test", OWNER_PW)
    check("owner login 200", True, "")

    for name, email, pw, role in (
            ("Collab", "collab@example.test", COLLAB_PW, "collaborator"),
            ("Review", "review@example.test", REVIEW_PW, "reviewer")):
        r = owner.post("/api/team", json={
            "name": name, "email": email, "password": pw, "role": role})
        check(f"create {role} 201", r.status_code == 201, r.status_code)

    collab = login_client("collab@example.test", COLLAB_PW)
    check("collaborator login 200", True, "")
    reviewer = login_client("review@example.test", REVIEW_PW)
    check("reviewer login 200", True, "")

    # --- seed: 5 genuine operator incidents with distinct titles/kinds ---
    seeds = [
        ("U03D pump failure", "operational", "high"),
        ("U03D sensor drift", "telemetry", "medium"),
        ("U03D backup overdue", "backup", "critical"),
        ("U03D valve leak", "operational", "low"),
        ("U03D network outage", "network", "high"),
    ]
    ids = {}
    for title, kind, severity in seeds:
        r = owner.post("/api/incidents", json={
            "kind": kind, "severity": severity, "title": title, "message": "U03D seed"})
        check(f"create incident {title!r} 201", r.status_code == 201, r.status_code)
        if r.status_code == 201:
            ids[title] = r.json()["id"]
    # move the telemetry incident to investigating, for combined q+status checks
    r = owner.post(f"/api/incidents/{ids['U03D sensor drift']}/status",
                   json={"status": "investigating"})
    check("move sensor drift to investigating 200", r.status_code == 200, r.status_code)

    def get(client, params):
        return client.get("/api/incidents", params=params)

    # --- search behaviour ---
    r = get(owner, {})
    check("unfiltered returns 5 items", r.status_code == 200 and len(r.json()["items"]) == 5,
          f"{r.status_code} {len(r.json().get('items', []))}")
    r = get(owner, {"q": "pump"})
    check("q=pump (title match) returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D pump failure"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(owner, {"q": "PUMP"})
    check("q=PUMP (case-insensitive) returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D pump failure"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(owner, {"q": "telemetry"})
    check("q=telemetry (kind match) returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D sensor drift"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    prefix = ids["U03D backup overdue"][:8]
    r = get(owner, {"q": prefix})
    check(f"q=id-prefix {prefix!r} returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D backup overdue"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(owner, {"q": "zzz-no-such-incident"})
    check("q=zzz-no-such returns 0 items", r.status_code == 200 and len(r.json()["items"]) == 0,
          f"{r.status_code} {len(r.json().get('items', []))}")
    r = get(owner, {"q": "operational"})
    check("q=operational (kind, 2 rows) returns 2 items", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D pump failure", "U03D valve leak"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(owner, {"q": "U03D"})
    check("q=U03D returns all 5 items", r.status_code == 200 and len(r.json()["items"]) == 5,
          f"{r.status_code} {len(r.json().get('items', []))}")

    # --- status filter still works, combined q+status ---
    r = get(owner, {"status": "investigating"})
    check("status=investigating returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D sensor drift"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(owner, {"q": "operational", "status": "open"})
    check("q=operational + status=open returns 2 items", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D pump failure", "U03D valve leak"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(owner, {"q": "telemetry", "status": "open"})
    check("q=telemetry + status=open returns 0 items (both filters apply)",
          r.status_code == 200 and len(r.json()["items"]) == 0,
          f"{r.status_code} {len(r.json().get('items', []))}")
    r = get(owner, {"q": "sensor", "status": "investigating"})
    check("q=sensor + status=investigating returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D sensor drift"],
          f"{r.status_code} {titles(r.json().get('items', []))}")

    # --- SQL metacharacters are literal (autoescape) ---
    r = get(owner, {"q": "%"})
    check("q=% is literal, returns 0 items", r.status_code == 200 and len(r.json()["items"]) == 0,
          f"{r.status_code} {len(r.json().get('items', []))}")
    r = get(owner, {"q": "U03_"})
    check("q=U03_ is literal (not a wildcard), returns 0 items",
          r.status_code == 200 and len(r.json()["items"]) == 0,
          f"{r.status_code} {len(r.json().get('items', []))}")
    r = get(owner, {"q": "_"})
    check("q=_ is literal, returns 0 items", r.status_code == 200 and len(r.json()["items"]) == 0,
          f"{r.status_code} {len(r.json().get('items', []))}")

    # --- role reads still work with q ---
    r = get(collab, {"q": "pump"})
    check("collaborator q=pump returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D pump failure"],
          f"{r.status_code} {titles(r.json().get('items', []))}")
    r = get(reviewer, {"q": "pump"})
    check("reviewer q=pump returns 1 item", r.status_code == 200
          and titles(r.json()["items"]) == ["U03D pump failure"],
          f"{r.status_code} {titles(r.json().get('items', []))}")

    # --- cursor pagination + scoping ---
    r = get(owner, {"limit": 2})
    p1 = r.json()
    check("limit=2 unfiltered page 1 has 2 items + next_cursor",
          r.status_code == 200 and len(p1["items"]) == 2 and p1["has_more"] and p1["next_cursor"],
          f"{r.status_code} {len(p1.get('items', []))} has_more={p1.get('has_more')}")
    r = get(owner, {"limit": 2, "cursor": p1["next_cursor"]})
    p2 = r.json()
    check("unfiltered page 2 has 2 items", r.status_code == 200 and len(p2["items"]) == 2,
          f"{r.status_code} {len(p2.get('items', []))}")
    r = get(owner, {"limit": 2, "cursor": p2["next_cursor"]})
    p3 = r.json()
    check("unfiltered page 3 has 1 item, has_more false",
          r.status_code == 200 and len(p3["items"]) == 1 and not p3["has_more"],
          f"{r.status_code} {len(p3.get('items', []))} has_more={p3.get('has_more')}")
    seen = [i["id"] for i in p1["items"] + p2["items"] + p3["items"]]
    check("pagination covers all 5 distinct ids", len(set(seen)) == 5, f"{len(set(seen))}")

    r = get(owner, {"q": "operational", "limit": 1})
    fq = r.json()
    check("q=operational limit=1 page 1 has 1 item + next_cursor",
          r.status_code == 200 and len(fq["items"]) == 1 and fq["has_more"] and fq["next_cursor"],
          f"{r.status_code} {len(fq.get('items', []))}")
    r = get(owner, {"q": "operational", "limit": 1, "cursor": fq["next_cursor"]})
    fq2 = r.json()
    check("same q+cursor continues to the 2nd operational row",
          r.status_code == 200 and len(fq2["items"]) == 1
          and fq2["items"][0]["id"] != fq["items"][0]["id"],
          f"{r.status_code} {len(fq2.get('items', []))}")
    r = get(owner, {"q": "pump", "cursor": fq["next_cursor"]})
    check("cursor from q=operational reused with q=pump -> 422",
          r.status_code == 422 and r.json().get("detail") == "Invalid collection cursor",
          f"{r.status_code} {r.json()}")
    r = get(owner, {"q": "pump", "cursor": p1["next_cursor"]})
    check("cursor from unfiltered page reused with q=pump -> 422",
          r.status_code == 422 and r.json().get("detail") == "Invalid collection cursor",
          f"{r.status_code} {r.json()}")
    r = get(owner, {"status": "open", "limit": 2})
    fs = r.json()
    check("status=open limit=2 page 1 has 2 items + next_cursor",
          r.status_code == 200 and len(fs["items"]) == 2 and fs["has_more"] and fs["next_cursor"],
          f"{r.status_code} {len(fs.get('items', []))}")
    r = get(owner, {"cursor": fs["next_cursor"]})
    check("cursor from status=open page reused unfiltered -> 422",
          r.status_code == 422 and r.json().get("detail") == "Invalid collection cursor",
          f"{r.status_code} {r.json()}")
    r = get(owner, {"q": "operational", "cursor": fq["next_cursor"], "status": "open"})
    check("cursor from q-only page reused with q+status -> 422",
          r.status_code == 422 and r.json().get("detail") == "Invalid collection cursor",
          f"{r.status_code} {r.json()}")
    r = get(owner, {"status": "open", "limit": 2, "cursor": fs["next_cursor"]})
    fs2 = r.json()
    check("same status+cursor continues page 2 (2 items)",
          r.status_code == 200 and len(fs2["items"]) == 2,
          f"{r.status_code} {len(fs2.get('items', []))}")

    summary = {"total": len(checks), "passed": sum(c["passed"] for c in checks),
               "failed": sum(not c["passed"] for c in checks)}
    with open(EVIDENCE, "w") as f:
        json.dump({"summary": summary, "checks": checks, "incident_ids": ids}, f, indent=2)
    print(f"\nAPI: {summary['passed']}/{summary['total']} passed, {summary['failed']} failed")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
