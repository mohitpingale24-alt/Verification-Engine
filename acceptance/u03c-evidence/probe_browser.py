"""U03C browser probe: Playwright Chromium, real built frontend, both disposable
servers. Verifies the Incidents empty-state fix in the states the UI can
actually reach, and documents defect D2 (search box sends q=, which the
Incidents list endpoint ignores).
Credentials from the environment (U03C_OWNER_PW).
"""
import json
import os

from playwright.sync_api import sync_playwright

BASE1 = "http://127.0.0.1:8034"
BASE2 = "http://127.0.0.1:8035"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
OWNER_EMAIL = "owner@u03c.test"
OWNER_PW = os.environ["U03C_OWNER_PW"]
SHOTS = "/var/tmp/u03c"

checks = []
hygiene = {"console_errors": [], "page_errors": [], "http_500s": [], "failed_requests": []}
incident_requests = []


def check(name, expected, observed, detail=""):
    ok = expected == observed
    checks.append({"name": name, "expected": expected, "observed": observed,
                   "status": "pass" if ok else "FAIL", "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + f" | expected={expected!r} observed={observed!r} {detail}")
    return ok


def login(page, base):
    page.goto(base + "/")
    page.fill("input[type=email]", OWNER_EMAIL)
    page.fill("input[type=password]", OWNER_PW)
    page.click("button.auth-submit")
    page.wait_for_selector("text=Incidents", timeout=15000)


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, headless=True,
                                    args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: hygiene["console_errors"].append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: hygiene["page_errors"].append(str(e)))
        page.on("response", lambda r: hygiene["http_500s"].append(f"{r.status} {r.url}") if r.status >= 500 else None)
        page.on("requestfailed", lambda r: hygiene["failed_requests"].append(r.url))
        page.on("request", lambda r: incident_requests.append(r.url) if "/api/incidents" in r.url else None)

        # --- Server 1: one open incident ---
        login(page, BASE1)
        page.goto(BASE1 + "/#/incidents")
        page.wait_for_selector("text=U03C operator incident", timeout=15000)
        body = page.inner_text("body")
        check("B1 unfiltered shows the incident row", True, "U03C operator incident" in body)
        check("B1 footer says 1 records shown", True, "1 records shown" in body)

        # --- B2: status filter Resolved -> zero rows, must say "No matching incidents" ---
        page.select_option('select[aria-label="Filter status"]', "resolved")
        page.wait_for_selector("text=No matching incidents", timeout=10000)
        body = page.inner_text("body")
        check("B2 Resolved filter shows 'No matching incidents'", True, "No matching incidents" in body)
        check("B2 'No incidents recorded' is absent under the filter", True, "No incidents recorded" not in body)
        page.screenshot(path=f"{SHOTS}/shot-incidents-resolved-filter.png")

        # --- B3: clear the filter -> row returns ---
        page.select_option('select[aria-label="Filter status"]', "")
        page.wait_for_selector("text=U03C operator incident", timeout=10000)
        body = page.inner_text("body")
        check("B3 clearing the filter restores the row", True, "U03C operator incident" in body)

        # --- B4: search box (defect D2 evidence, not an empty-state check) ---
        # The hook sends q=, but GET /api/incidents has no q parameter and
        # ignores it, so the row stays visible. The search-zero-rows empty
        # state is therefore NOT VERIFIABLE through the UI.
        page.fill('input[aria-label="Search incidents"]', "zzz-no-such-incident")
        page.wait_for_timeout(3000)
        body = page.inner_text("body")
        q_sent = any("q=zzz-no-such-incident" in u for u in incident_requests)
        check("B4a search issues a q= request", True, q_sent,
              f"requests={incident_requests}")
        check("B4b row stays visible after the search (D2: q is ignored)", True,
              "U03C operator incident" in body)

        # --- Server 2: empty DB -> "No incidents recorded" with the report action ---
        login(page, BASE2)
        page.goto(BASE2 + "/#/incidents")
        page.wait_for_selector("text=No incidents recorded", timeout=15000)
        body = page.inner_text("body")
        check("B5 empty DB shows 'No incidents recorded'", True, "No incidents recorded" in body)
        check("B5 'No matching incidents' absent on empty DB", True, "No matching incidents" not in body)
        check("B5 'Report your first incident' action present", True, "Report your first incident" in body)
        page.screenshot(path=f"{SHOTS}/shot-incidents-empty-db.png")

        browser.close()

    failed = [c for c in checks if c["status"] == "FAIL"]
    with open(f"{SHOTS}/evidence_browser.json", "w") as f:
        json.dump({"checks": checks, "hygiene": hygiene,
                   "incident_requests": incident_requests,
                   "summary": {"total": len(checks), "passed": len(checks) - len(failed),
                               "failed": len(failed)},
                   "browser": {"version": "Chromium 139.0.7258.5 (Playwright)",
                               "viewport": "1440x900"}}, f, indent=2)
    print(f"TOTAL {len(checks)} passed {len(checks) - len(failed)} failed {len(failed)}")
    print("hygiene:", json.dumps({k: len(v) for k, v in hygiene.items()}))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
