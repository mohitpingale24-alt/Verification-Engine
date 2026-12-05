"""Probe: is the missing revoked badge on the data-source detail page a
stale-render artifact or a real defect? Signs in as the owner against
the live :8047 scratch server, forces a FULL reload of the detail URL,
and reports the badge/banner/button state."""
import json, pathlib, sys

sys.path.insert(0, "/home/hatch/.local/lib/python3.12/site-packages")
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8047"
OUT = pathlib.Path("/home/hatch/workspace/eri_data_collection/dev/acceptance/allowlist-browser")
EXE = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=EXE, args=[
        "--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu",
        "--single-process", "--disable-extensions", "--no-zygote"])
    page = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
    page.goto(BASE + "/#/overview", wait_until="networkidle")
    page.wait_for_timeout(1500)
    page.get_by_label("Email address").fill("allowlist-owner@test.local")
    page.get_by_label("Password").fill("AllowlistOwner123!")
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_timeout(2000)
    sess = page.evaluate("""async () => {
      const r = await fetch('/api/auth/session');
      const j = await r.json(); window.__csrf = j.csrf_token || '';
      return j; }""")
    print("session:", json.dumps(sess))
    srcs = page.evaluate("""async () => {
      const r = await fetch('/api/data-sources', {headers: {'X-CSRF-Token': window.__csrf}});
      return r.json(); }""")
    print("sources API:", json.dumps(srcs))
    sid = srcs["items"][0]["id"]
    print("source destination_revoked (API):", srcs["items"][0].get("destination_revoked"))
    # Full reload of the detail URL (not a hash-only navigation).
    page.goto(BASE + f"/#/data-sources/{sid}", wait_until="networkidle")
    page.wait_for_timeout(1500)
    page.reload(wait_until="networkidle")
    page.wait_for_timeout(2500)
    try:
        page.wait_for_selector(".page-loading", state="detached", timeout=8000)
    except Exception:
        pass
    page.wait_for_timeout(500)
    body = page.inner_text("body")
    print("badge present after full reload:", "Destination revoked" in body)
    print("banner present after full reload:",
          "Test and sync are disabled until the destination is approved again" in body)
    print("Test disabled:", page.get_by_role("button", name="Test", exact=True).is_disabled())
    print("Sync disabled:", page.get_by_role("button", name="Sync", exact=True).is_disabled())
    page.screenshot(path=str(OUT / "probe-detail-after-reload-light.png"))
    browser.close()
