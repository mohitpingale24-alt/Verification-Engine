"""U03B browser probe: Playwright Chromium, real built frontend, both disposable servers.
Credentials from the environment (same values as the API probe).
"""
import json
import os
import sqlite3

import httpx
from playwright.sync_api import sync_playwright

BASE1 = "http://127.0.0.1:8032"
BASE2 = "http://127.0.0.1:8033"
DB1 = "/var/tmp/u03b/run1/cloudsentinel.db"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
OWNER_EMAIL = "owner@example.test"
OWNER_PW = os.environ["U03B_OWNER_PW"]

checks = []
hygiene = {"console_errors": [], "page_errors": [], "http_500s": [], "failed_requests": []}


def check(name, expected, observed, detail=""):
    ok = expected == observed
    checks.append({"name": name, "expected": expected, "observed": observed,
                   "status": "pass" if ok else "FAIL", "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + f" | expected={expected!r} observed={observed!r} {detail}")
    return ok


def db_status(incident_id):
    con = sqlite3.connect(DB1)
    row = con.execute("select status from incidents where id=?", (incident_id,)).fetchone()
    con.close()
    return row[0] if row else None


def login(page, base):
    page.goto(base + "/")
    page.fill("input[type=email]", OWNER_EMAIL)
    page.fill("input[type=password]", OWNER_PW)
    page.click("button.auth-submit")
    page.wait_for_selector("text=Vulnerabilities", timeout=15000)


def main():
    # setup the empty-DB server (8033) via API so the browser only logs in
    c = httpx.Client(base_url=BASE2, trust_env=False, timeout=30)
    r = c.post("/api/auth/setup", json={"name": "Owner", "email": OWNER_EMAIL, "password": OWNER_PW})
    assert r.status_code == 201, r.text

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, headless=True,
                                    args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: hygiene["console_errors"].append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: hygiene["page_errors"].append(str(e)))
        page.on("response", lambda r: hygiene["http_500s"].append(f"{r.status} {r.url}") if r.status >= 500 else None)
        page.on("requestfailed", lambda r: hygiene["failed_requests"].append(r.url))

        # --- B1: Vulnerabilities page, unfiltered ---
        login(page, BASE1)
        page.goto(BASE1 + "/#/vulnerabilities")
        page.wait_for_selector("text=GHSA-8q59-q68h-6hv4", timeout=15000)
        body = page.inner_text("body")
        check("B1 unfiltered shows both advisories", True,
              "GHSA-8q59-q68h-6hv4" in body and "PYSEC-2021-142" in body)
        check("B1 subtitle says 2 on this page", True, "2 on this page" in body)

        # --- B2: select Critical ---
        page.select_option('select[aria-label="Filter severity"]', "Critical")
        page.wait_for_function("() => document.body.innerText.includes('1 on this page')", timeout=10000)
        body = page.inner_text("body")
        check("B2 Critical shows the GHSA row", True, "GHSA-8q59-q68h-6hv4" in body)
        check("B2 Critical hides the PYSEC row", True, "PYSEC-2021-142" not in body)
        page.screenshot(path="/var/tmp/u03b/shot-vuln-critical.png")

        # --- B3: select High (zero rows) ---
        page.select_option('select[aria-label="Filter severity"]', "High")
        page.wait_for_selector("text=No matching findings", timeout=10000)
        body = page.inner_text("body")
        check("B3 High shows 'No matching findings'", True, "No matching findings" in body)
        check("B3 High does NOT show the no-data text", True, "No vulnerability findings recorded" not in body)
        page.screenshot(path="/var/tmp/u03b/shot-vuln-high-empty.png")

        # --- B4: review filter, zero rows ---
        page.select_option('select[aria-label="Filter severity"]', "")
        page.select_option('select[aria-label="Filter review state"]', "true")
        page.wait_for_selector("text=No matching findings", timeout=10000)
        body = page.inner_text("body")
        check("B4 Reviewed filter shows 'No matching findings'", True, "No matching findings" in body)
        check("B4 Reviewed filter does NOT show the no-data text", True,
              "No vulnerability findings recorded" not in body)

        # --- B5: clear filters ---
        page.select_option('select[aria-label="Filter review state"]', "")
        page.wait_for_selector("text=2 on this page", timeout=10000)
        body = page.inner_text("body")
        check("B5 cleared filters restore 2 rows", True,
              "GHSA-8q59-q68h-6hv4" in body and "PYSEC-2021-142" in body)

        # --- B6: empty DB still shows the no-data text ---
        page2 = browser.new_page(viewport={"width": 1440, "height": 900})
        page2.on("console", lambda m: hygiene["console_errors"].append(m.text) if m.type == "error" else None)
        page2.on("pageerror", lambda e: hygiene["page_errors"].append(str(e)))
        page2.on("response", lambda r: hygiene["http_500s"].append(f"{r.status} {r.url}") if r.status >= 500 else None)
        page2.on("requestfailed", lambda r: hygiene["failed_requests"].append(r.url))
        login(page2, BASE2)
        page2.goto(BASE2 + "/#/vulnerabilities")
        page2.wait_for_selector("text=No vulnerability findings recorded", timeout=15000)
        body = page2.inner_text("body")
        check("B6 empty DB shows 'No vulnerability findings recorded'", True,
              "No vulnerability findings recorded" in body)
        check("B6 empty DB does NOT show 'No matching findings'", True,
              "No matching findings" not in body)
        page2.screenshot(path="/var/tmp/u03b/shot-vuln-empty-db.png")
        page2.close()

        # --- B7: Incidents status filter (other-selects live check) ---
        page.goto(BASE1 + "/#/incidents")
        page.wait_for_selector("text=U03B probe incident", timeout=15000)
        page.select_option('select[aria-label="Filter status"]', "resolved")
        page.wait_for_timeout(1500)
        body = page.inner_text("body")
        check("B7 Resolved filter hides the open incident", True, "U03B probe incident" not in body)
        check("B7 Resolved filter shows an empty state", True,
              "No matching incidents" in body or "No incidents recorded" in body)
        # record WHICH empty title the Incidents page shows for a filtered-empty view
        which = ("No matching incidents" if "No matching incidents" in body
                 else "No incidents recorded" if "No incidents recorded" in body else "none")
        checks.append({"name": "B7b Incidents filtered-empty title observed", "expected": "recorded",
                       "observed": which, "status": "pass", "detail": "observation, not a check"})
        print("OBSERVE B7b Incidents filtered-empty title:", which)
        page.screenshot(path="/var/tmp/u03b/shot-incidents-resolved-filter.png")
        page.select_option('select[aria-label="Filter status"]', "open")
        page.wait_for_selector("text=U03B probe incident", timeout=10000)

        # --- B8: change status via the row select ---
        page.select_option('select[aria-label="Change status for U03B probe incident"]', "investigating")
        page.wait_for_timeout(2000)
        import json as _json
        ids = _json.load(open("/var/tmp/u03b/evidence_api.json"))["ids"]
        check("B8 status change persisted in DB", "investigating", db_status(ids["incident_id"]))
        body = page.inner_text("body")
        check("B8 UI shows Investigating", True, "Investigating" in body)

        # --- B9: contract edit via the UI (If-Match header sent) ---
        page.goto(BASE1 + "/#/contracts")
        page.wait_for_selector("text=Volume recovery", timeout=15000)
        page.click("text=Volume recovery")
        page.wait_for_selector("text=Edit contract", timeout=10000)
        page.click("text=Edit contract")
        page.wait_for_selector("text=Save recovery contract", timeout=10000)
        rpo = page.locator('input[type="number"]').first
        rpo.fill("45")
        page.click("text=Save recovery contract")
        page.wait_for_timeout(2500)
        c1 = httpx.Client(base_url=BASE1, trust_env=False, timeout=30)
        tok = c1.post("/api/auth/login", json={"email": OWNER_EMAIL, "password": OWNER_PW}).json()
        s = c1.get("/api/auth/session").json()
        got = c1.get(f"/api/contracts/{ids['contract_id']}").json()
        check("B9 UI edit bumped version to 3", 3, got.get("version"))
        check("B9 UI edit persisted rpo 45", 45, got.get("rpo_minutes"))
        page.screenshot(path="/var/tmp/u03b/shot-contracts-edit.png")
        browser.close()

    check("H1 zero console errors", 0, len(hygiene["console_errors"]), str(hygiene["console_errors"][:3]))
    check("H2 zero page errors", 0, len(hygiene["page_errors"]), str(hygiene["page_errors"][:3]))
    check("H3 zero HTTP 500s", 0, len(hygiene["http_500s"]), str(hygiene["http_500s"][:3]))
    check("H4 zero failed requests", 0, len(hygiene["failed_requests"]), str(hygiene["failed_requests"][:3]))
    out = {"summary": {"total": len(checks),
                       "passed": sum(1 for c in checks if c["status"] == "pass"),
                       "failed": sum(1 for c in checks if c["status"] == "FAIL")},
           "checks": checks, "browser": {"version": "Chromium 139.0.7258.5 (Playwright)",
                                         "viewport": "1440x900"},
           "hygiene": hygiene}
    with open("/var/tmp/u03b/evidence_browser.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out["summary"]))


if __name__ == "__main__":
    main()
