"""Focused check: capture the failure reason of any failed request on the
Vulnerabilities page while filters change (is the H4 entry an abort?)."""
import json
import os

from playwright.sync_api import sync_playwright

BASE1 = "http://127.0.0.1:8032"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
failed = []

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-proxy-server"])
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.on("requestfailed", lambda r: failed.append({"url": r.url, "failure": r.failure}))
    page.goto(BASE1 + "/")
    page.fill("input[type=email]", "owner@example.test")
    page.fill("input[type=password]", os.environ["U03B_OWNER_PW"])
    page.click("button.auth-submit")
    page.wait_for_selector("text=Vulnerabilities", timeout=15000)
    page.goto(BASE1 + "/#/vulnerabilities")
    page.wait_for_selector("text=GHSA-8q59-q68h-6hv4", timeout=15000)
    # switch filters in quick succession, as the main probe did
    for value in ("Critical", "High", "Unknown", ""):
        page.select_option('select[aria-label="Filter severity"]', value)
        page.wait_for_timeout(300)
    page.wait_for_timeout(2000)
    browser.close()

print(json.dumps(failed, indent=1))
print("failed-request count:", len(failed))
