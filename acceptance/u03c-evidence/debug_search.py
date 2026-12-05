import os
from playwright.sync_api import sync_playwright
BASE1 = "http://127.0.0.1:8034"
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/home/hatch/.cache/ms-playwright/chrome-linux/chrome", headless=True, args=["--no-proxy-server"])
    page = b.new_page(viewport={"width": 1440, "height": 900})
    reqs = []
    page.on("request", lambda r: reqs.append(r.url) if "/api/incidents" in r.url else None)
    page.goto(BASE1 + "/")
    page.fill("input[type=email]", "owner@u03c.test")
    page.fill("input[type=password]", os.environ["U03C_OWNER_PW"])
    page.click("button.auth-submit")
    page.wait_for_selector("text=Incidents", timeout=15000)
    page.goto(BASE1 + "/#/incidents")
    page.wait_for_selector("text=U03C operator incident", timeout=15000)
    page.fill('input[aria-label="Search incidents"]', "zzz-no-such-incident")
    page.wait_for_timeout(4000)
    body = page.inner_text("body")
    print("--- body after search (first 1200 chars):")
    print(body[:1200])
    print("--- incident API requests seen:")
    for u in reqs: print(" ", u)
    b.close()
