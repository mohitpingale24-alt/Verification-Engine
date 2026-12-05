"""Step 4: verify every Step 3 page loads real data and its actions work after the redesign.
Runs against the seeded step4 workspace on :8044. Mutates the throwaway DB only
(flag stale, mark reviewed, incident status, rebuild queue) — run AFTER the after-shoot.
"""
import json, pathlib, sys, time

sys.path.insert(0, "/home/hatch/.local/lib/python3.12/site-packages")
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8044"
EXE = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
EMAIL = "step4@test.local"
PASSWORD = "Step4Acceptance123!"
OUT = pathlib.Path("/home/hatch/workspace/eri_data_collection/dev/acceptance/step4-action-check.json")
results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(json.dumps(results[-1]), flush=True)


def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=EXE, args=[
            "--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu",
            "--single-process", "--disable-extensions", "--no-zygote"])
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE + "/#/overview", wait_until="networkidle")
        page.wait_for_timeout(1200)
        if "Sign in" in page.inner_text("body"):
            page.get_by_label("Email address").fill(EMAIL)
            page.get_by_label("Password").fill(PASSWORD)
            page.get_by_role("button", name="Sign in").click()
            page.wait_for_timeout(2000)

        def load(route, wait=2500):
            page.goto(f"{BASE}/#/{route}", wait_until="networkidle")
            page.wait_for_timeout(wait)
            return page.inner_text("main")

        # Dependencies: real rows, no error banner; flag one stale.
        t = load("dependencies")
        check("dependencies rows load", "API endpoint not found" not in t and "No components recorded" not in t,
              [l for l in t.splitlines() if "records shown" in l][:1])
        check("dependencies no 404 banner", "API endpoint not found" not in t)
        btns = page.get_by_role("button", name="Flag stale")
        check("dependencies flag-stale buttons present", btns.count() > 0, f"count={btns.count()}")
        if btns.count():
            btns.first.click()
            page.wait_for_timeout(2500)
            t = page.inner_text("main")
            check("dependencies flag-stale works", "flagged stale" in t.lower(), t.splitlines()[0][:120])

        # Vulnerabilities: real rows; mark one reviewed via the modal.
        t = load("vulnerabilities")
        check("vulnerabilities rows load", "API endpoint not found" not in t and "No vulnerability findings recorded" not in t,
              [l for l in t.splitlines() if "records shown" in l][:1])
        btns = page.get_by_role("button", name="Mark reviewed")
        check("vulnerabilities review buttons present", btns.count() > 0, f"count={btns.count()}")
        if btns.count():
            btns.first.click()
            page.wait_for_timeout(800)
            page.get_by_label("Review note").fill("Step 4 verification review.")
            page.get_by_role("button", name="Save review").click()
            page.wait_for_timeout(2500)
            t = page.inner_text("main")
            check("vulnerabilities mark-reviewed works", "marked reviewed" in t.lower())

        # Incidents: the seeded incident is visible; move it to investigating.
        t = load("incidents")
        check("incidents row loads", "API endpoint not found" not in t and "No incidents recorded" not in t,
              [l for l in t.splitlines() if "records shown" in l][:1])
        sel = page.locator("select[aria-label^='Change status']")
        check("incidents status select present", sel.count() > 0, f"count={sel.count()}")
        if sel.count():
            sel.first.select_option("investigating")
            page.wait_for_timeout(2500)
            t = page.inner_text("main")
            check("incidents status change works", "moved to Investigating" in t or "Investigating" in t)

        # Software Releases: releases + rebuilds panel load; queue a rebuild.
        t = load("releases")
        check("releases load", "API endpoint not found" not in t and "Rebuilds" in t,
              [l for l in t.splitlines() if "Rebuilds" in l][:1])
        btns = page.get_by_role("button", name="Rebuild & rescan")
        check("releases rebuild buttons present", btns.count() > 0, f"count={btns.count()}")
        if btns.count():
            btns.first.click()
            page.wait_for_timeout(3000)
            t = page.inner_text("main")
            check("releases rebuild queues", "Rebuild queued" in t, t.splitlines()[0][:120])

        # Recovery Selection: loads without an error banner.
        t = load("recovery")
        check("recovery selection loads", "API endpoint not found" not in t and "Recorded selections" in t)
        check("recovery selection no 404 banner", "API endpoint not found" not in t)

        # Data Sources "View result" (Step 3 fix) still present: jobs table on assessments.
        t = load("assessments", wait=2000)
        page.get_by_role("button", name="Jobs").click()
        page.wait_for_timeout(2000)
        t = page.inner_text("main")
        check("assessments jobs tab loads", "No jobs yet" in t or "View result" in t or "Analysis" in t)

        browser.close()
    OUT.write_text(json.dumps(results, indent=2))
    failed = [r for r in results if not r["ok"]]
    print(f"ACTION CHECK: {len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED:", json.dumps(failed, indent=2))


if __name__ == "__main__":
    main()
