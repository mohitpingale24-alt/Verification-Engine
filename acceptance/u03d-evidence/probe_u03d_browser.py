"""U03D browser probe: Playwright Chromium, real built frontend, disposable
server on 127.0.0.1:8036. Verifies the Incidents search fix (D2) in the
browser, including the search path to "No matching incidents" that U03C
recorded as NOT VERIFIED.
Credentials from the environment (U03D_OWNER_PW). Screenshots to /var/tmp/u03d.
"""
import json
import os

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8036"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
OWNER_EMAIL = "owner@example.test"
OWNER_PW = os.environ["U03D_OWNER_PW"]
SHOTS = "/var/tmp/u03d"
EVIDENCE_DIR = os.path.expanduser(
    "~/workspace/eri_data_collection/integrated/acceptance/u03d-evidence")

checks = []
hygiene = {"console_errors": [], "page_errors": [], "http_500s": [], "failed_requests": []}
incident_requests = []

TITLES = ["U03D pump failure", "U03D sensor drift", "U03D backup overdue",
          "U03D valve leak", "U03D network outage"]


def check(name, ok, detail=""):
    checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:300]})
    print(("PASS " if ok else "FAIL ") + name + (f" :: {detail}" if detail and not ok else ""))


def visible(body, title):
    return title in body


def main():
    api = json.load(open(os.path.join(EVIDENCE_DIR, "evidence_api.json")))
    backup_prefix = api["incident_ids"]["U03D backup overdue"][:8]

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, headless=True,
                                    args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: hygiene["console_errors"].append(m.text)
                if m.type == "error" else None)
        page.on("pageerror", lambda e: hygiene["page_errors"].append(str(e)))
        page.on("response", lambda r: hygiene["http_500s"].append(f"{r.status} {r.url}")
                if r.status >= 500 else None)
        page.on("requestfailed", lambda r: hygiene["failed_requests"].append(r.url))
        page.on("request", lambda r: incident_requests.append(r.url)
                if "/api/incidents" in r.url else None)

        page.goto(BASE + "/")
        page.fill("input[type=email]", OWNER_EMAIL)
        page.fill("input[type=password]", OWNER_PW)
        page.click("button.auth-submit")
        page.wait_for_selector("text=Incidents", timeout=15000)
        page.goto(BASE + "/#/incidents")
        page.wait_for_selector("text=U03D pump failure", timeout=15000)

        body = page.inner_text("body")
        check("B1 unfiltered shows all 5 rows",
              all(visible(body, t) for t in TITLES),
              [t for t in TITLES if t not in body])
        check("B1 footer says 5 records shown", "5 records shown" in body, "")

        # --- B2: search by title ---
        page.fill('input[aria-label="Search incidents"]', "pump")
        page.wait_for_load_state("networkidle", timeout=10000)
        page.wait_for_timeout(500)
        body = page.inner_text("body")
        check("B2 search 'pump' shows only the pump row",
              visible(body, "U03D pump failure")
              and not any(visible(body, t) for t in TITLES if t != "U03D pump failure"),
              [t for t in TITLES if visible(body, t)])
        check("B2 search fired a q=pump request",
              any("q=pump" in u for u in incident_requests), "")

        # --- B3: search by kind ---
        page.fill('input[aria-label="Search incidents"]', "telemetry")
        page.wait_for_load_state("networkidle", timeout=10000)
        page.wait_for_timeout(500)
        body = page.inner_text("body")
        check("B3 search 'telemetry' (kind) shows only the sensor row",
              visible(body, "U03D sensor drift")
              and not any(visible(body, t) for t in TITLES if t != "U03D sensor drift"),
              [t for t in TITLES if visible(body, t)])

        # --- B4: non-matching search -> "No matching incidents" (was NOT VERIFIED in U03C) ---
        page.fill('input[aria-label="Search incidents"]', "zzz-no-such-incident")
        page.wait_for_selector("text=No matching incidents", timeout=10000)
        body = page.inner_text("body")
        check("B4 non-matching search shows 'No matching incidents'",
              "No matching incidents" in body, "")
        check("B4 'No incidents recorded' is absent under the search",
              "No incidents recorded" not in body, "")
        check("B4 no incident rows visible under the search",
              not any(visible(body, t) for t in TITLES),
              [t for t in TITLES if visible(body, t)])
        page.screenshot(path=f"{SHOTS}/shot-search-no-match.png")

        # --- B5: clear search -> all rows return ---
        page.fill('input[aria-label="Search incidents"]', "")
        page.wait_for_selector("text=U03D pump failure", timeout=10000)
        page.wait_for_timeout(1500)
        body = page.inner_text("body")
        check("B5 clearing the search restores all 5 rows",
              all(visible(body, t) for t in TITLES),
              [t for t in TITLES if t not in body])

        # --- B6: search by id prefix ---
        page.fill('input[aria-label="Search incidents"]', backup_prefix)
        page.wait_for_load_state("networkidle", timeout=10000)
        page.wait_for_timeout(500)
        body = page.inner_text("body")
        check(f"B6 search by id prefix {backup_prefix!r} shows only the backup row",
              visible(body, "U03D backup overdue")
              and not any(visible(body, t) for t in TITLES if t != "U03D backup overdue"),
              [t for t in TITLES if visible(body, t)])

        # --- B7: status filter still works (U03C branch re-confirmed) ---
        page.fill('input[aria-label="Search incidents"]', "")
        page.wait_for_selector("text=U03D pump failure", timeout=10000)
        page.select_option('select[aria-label="Filter status"]', "resolved")
        page.wait_for_selector("text=No matching incidents", timeout=10000)
        body = page.inner_text("body")
        check("B7 status filter Resolved shows 'No matching incidents'",
              "No matching incidents" in body, "")
        page.screenshot(path=f"{SHOTS}/shot-status-resolved-filter.png")

        # --- B8: combined search + status ---
        page.select_option('select[aria-label="Filter status"]', "open")
        page.fill('input[aria-label="Search incidents"]', "operational")
        page.wait_for_load_state("networkidle", timeout=10000)
        page.wait_for_timeout(500)
        body = page.inner_text("body")
        check("B8 search 'operational' + status open shows the 2 operational rows",
              visible(body, "U03D pump failure") and visible(body, "U03D valve leak")
              and not any(visible(body, t) for t in TITLES
                          if t not in ("U03D pump failure", "U03D valve leak")),
              [t for t in TITLES if visible(body, t)])
        page.fill('input[aria-label="Search incidents"]', "telemetry")
        page.wait_for_selector("text=No matching incidents", timeout=10000)
        body = page.inner_text("body")
        check("B8 search 'telemetry' + status open shows 'No matching incidents'",
              "No matching incidents" in body, "")
        page.fill('input[aria-label="Search incidents"]', "")
        page.select_option('select[aria-label="Filter status"]', "")
        page.wait_for_selector("text=U03D pump failure", timeout=10000)

        # --- hygiene ---
        check("H1 zero console errors", len(hygiene["console_errors"]) == 0,
              hygiene["console_errors"][:3])
        check("H2 zero page errors", len(hygiene["page_errors"]) == 0,
              hygiene["page_errors"][:3])
        check("H3 zero HTTP 500s", len(hygiene["http_500s"]) == 0,
              hygiene["http_500s"][:3])
        check("H4 zero failed requests", len(hygiene["failed_requests"]) == 0,
              hygiene["failed_requests"][:3])

        browser.close()

    summary = {"total": len(checks), "passed": sum(c["passed"] for c in checks),
               "failed": sum(not c["passed"] for c in checks)}
    with open(os.path.join(EVIDENCE_DIR, "evidence_browser.json"), "w") as f:
        json.dump({"summary": summary, "checks": checks, "hygiene": hygiene,
                   "browser": "Chromium 139.0.7258.5 (Playwright)",
                   "viewport": "1440x900",
                   "incident_requests": incident_requests}, f, indent=2)
    print(f"\nBrowser: {summary['passed']}/{summary['total']} passed, {summary['failed']} failed")
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
