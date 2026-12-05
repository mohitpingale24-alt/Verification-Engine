"""U03 DEFECT CONFIRMATION (focused browser leg only).

Defect: Vulnerabilities severity filter is non-functional in the UI.
The UI select sends capitalised values (?severity=Critical) while the API
does exact case-sensitive matching against lowercase stored severities,
so every severity choice returns 0 rows. This script confirms the
user-visible symptom only. No other legs are run (defect protocol: STOP).
"""
import json
import sqlite3

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8031"
DB = "/var/tmp/u03/run1/workspace.db"
SHOTS = "/var/tmp/u03/shots"
seed = json.load(open("/var/tmp/u03/seed.json"))
checks = []


def check(name, passed, detail=""):
    checks.append({"name": name, "passed": bool(passed), "detail": str(detail)[:500]})
    print(("PASS " if passed else "FAIL ") + name + ((" | " + str(detail)[:200]) if detail else ""))


def db1(query, args=()):
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        rows = con.execute(query, args).fetchall()
        return rows[0] if rows else None
    finally:
        con.close()


def main():
    console_errors, page_errors, failed = [], [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path="/home/hatch/.cache/ms-playwright/chrome-linux/chrome", args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.on("response", lambda r: failed.append(f"{r.status} {r.url}") if r.status >= 500 else None)
        page.goto(BASE + "/#/vulnerabilities", wait_until="networkidle")
        page.get_by_label("Email address").fill(seed["owner"]["email"])
        page.get_by_label("Password").fill(seed["owner"]["password"])
        page.get_by_role("button", name="Sign in").click()
        page.locator("aside[aria-label='Main navigation']").wait_for(timeout=15000)
        page.locator("aside[aria-label='Main navigation'] a[aria-label='Vulnerabilities']").click()
        page.get_by_role("heading", name="Findings").wait_for(timeout=15000)
        page.wait_for_timeout(1500)
        body = page.locator("main").inner_text()
        n_db = db1("SELECT COUNT(*) FROM vulnerability_findings")[0]
        rows_shown = body.count("GHSA-8q59-q68h-6hv4") + body.count("PYSEC-2021-142")
        check("unfiltered list shows all findings from DB",
              rows_shown == n_db, f"rows shown={rows_shown} db={n_db}")
        page.screenshot(path=f"{SHOTS}/defect-vuln-unfiltered.png")
        page.get_by_label("Filter severity").select_option("Critical")
        page.wait_for_timeout(1500)
        body2 = page.locator("main").inner_text()
        # NOTE: the empty state shown is "No vulnerability findings recorded"
        # (the page shows that whenever items is empty and no search query is
        # set) — i.e. the filter does not merely return nothing, it tells the
        # user no findings exist at all.
        check("DEFECT: severity=Critical shows NO rows despite critical findings in DB",
              "GHSA-8q59" not in body2 and
              ("No vulnerability findings recorded" in body2 or "No matching findings" in body2),
              body2[:300].replace("\n", " "))
        page.screenshot(path=f"{SHOTS}/defect-vuln-severity-critical-empty.png")
        n_crit = db1("SELECT COUNT(*) FROM vulnerability_findings WHERE severity='critical'")[0]
        check("DB holds critical findings the filter hides",
              n_crit >= 1, f"critical rows in DB={n_crit}")
        # Clear the filter: rows come back (proves the filter, not the data).
        page.get_by_label("Filter severity").select_option("")
        page.wait_for_timeout(1500)
        body3 = page.locator("main").inner_text()
        check("clearing the filter restores the rows",
              "GHSA-8q59-q68h-6hv4" in body3, body3[:200].replace("\n", " "))
        check("browser hygiene during defect leg: no console errors",
              not console_errors, str(console_errors[:3]))
        check("browser hygiene during defect leg: no page errors",
              not page_errors, str(page_errors[:3]))
        check("browser hygiene during defect leg: no HTTP 500s",
              not failed, str(failed[:3]))
        browser.close()
    ev = json.load(open("/var/tmp/u03/evidence.json"))
    ev["checks"].extend(checks)
    ev["browser"] = {"version": "Chromium 139.0.7258.5 (Playwright)",
                     "viewport": "1440x900",
                     "console_errors": console_errors, "page_errors": page_errors,
                     "http_500s": failed}
    live = [c for c in ev["checks"] if "superseded" not in c]
    ev["summary"] = {"total_live": len(live),
                     "passed": sum(1 for c in live if c["passed"]),
                     "failed": sum(1 for c in live if not c["passed"]),
                     "superseded": len(ev["checks"]) - len(live)}
    with open("/var/tmp/u03/evidence.json", "w") as f:
        json.dump(ev, f, indent=1)
    print(f"TOTAL: {ev['summary']}")


if __name__ == "__main__":
    main()
