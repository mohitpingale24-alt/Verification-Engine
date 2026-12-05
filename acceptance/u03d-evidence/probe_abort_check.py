"""Focused re-run: flip filters/search in quick succession; count failed requests."""
import os
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8036"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
failed, statuses = [], []
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-proxy-server"])
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    pg.on("requestfailed", lambda r: failed.append(r.url))
    pg.on("response", lambda r: statuses.append(r.status) if "/api/incidents" in r.url else None)
    pg.goto(BASE + "/")
    pg.fill("input[type=email]", "owner@example.test")
    pg.fill("input[type=password]", os.environ["U03D_OWNER_PW"])
    pg.click("button.auth-submit")
    pg.wait_for_selector("text=Incidents", timeout=15000)
    pg.goto(BASE + "/#/incidents")
    pg.wait_for_selector("text=U03D pump failure", timeout=15000)
    for st in ["resolved", "open", "investigating", ""]:
        pg.select_option('select[aria-label="Filter status"]', st)
    for q in ["pump", "telemetry", "operational", ""]:
        pg.fill('input[aria-label="Search incidents"]', q)
    pg.wait_for_load_state("networkidle", timeout=10000)
    pg.wait_for_timeout(1000)
    print("failed requests:", len(failed))
    for u in failed:
        print("  FAILED:", u)
    print("incident responses:", len(statuses), "all 200:", all(s == 200 for s in statuses))
    b.close()
