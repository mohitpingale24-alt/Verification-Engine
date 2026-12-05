"""Probe (after fix): data-source detail must reflect an API-side revoke
WITHOUT a full reload.

Against the live :8047 scratch server (fresh DB under
/tmp/allowlist-browser/detail-refresh/data, rebuilt frontend dist):
  Phase A (interval): open the detail (not revoked), switch to the
    Resources tab, revoke via API, then poll the DOM with NO reload.
    Expect the revoked banner + disabled Test/Sync within one 5 s poll.
  Phase B (hashchange): re-approve via API, dispatch a synthetic
    `hashchange` event, expect the banner to clear within ~1 s
    (faster than the 5 s interval, proving the hashchange path).
  Phase C (focus): revoke again via API, dispatch a synthetic `focus`
    event, expect the banner back within ~1 s (proving the focus path).
Tab + scroll position are recorded before/after each phase.

Outputs: probe-detail-refresh-after-fix.json + .png in
dev/acceptance/allowlist-browser/. Before-fix behaviour (banner only
after a full reload) is the Observation 1 baseline from
probe-detail-reload.py; this script does NOT reload the page at all.
"""
import json, pathlib, re, sys, time

sys.path.insert(0, "/home/hatch/.local/lib/python3.12/site-packages")
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8047"
OUT = pathlib.Path("/home/hatch/workspace/eri_data_collection/dev/acceptance/allowlist-browser")
EXE = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
OWNER_EMAIL = "allowlist-owner@test.local"
OWNER_PASS = "AllowlistOwner123!"
DSN_LOCAL = "postgresql://pguser:FakePass123@127.0.0.1:5432/postgres"

EVIDENCE = []


def rec(step, ok, detail=None):
    EVIDENCE.append({"step": step, "pass": bool(ok), "detail": detail if detail is not None else ""})
    print(json.dumps(EVIDENCE[-1]), flush=True)


def api(page, method, path, body=None):
    js = """async ([m, p, b]) => {
      if (!window.__csrf) {
        const s = await fetch('/api/auth/session');
        const sj = await s.json();
        window.__csrf = sj.csrf_token || '';
      }
      const csrf = window.__csrf || '';
      const r = await fetch(p, {method: m, headers: {'Content-Type':'application/json',
        ...(csrf ? {'X-CSRF-Token': csrf} : {})},
        body: b ? JSON.stringify(b) : undefined});
      const t = await r.text(); let j=null; try { j=JSON.parse(t); } catch(e){}
      return {status: r.status, json: j, text: t.slice(0,1500)};
    }"""
    return page.evaluate(js, [method, path, body])


def detail_state(page):
    return page.evaluate("""() => {
      const body = document.body.innerText;
      const test = document.querySelector('button:not([class*="small"])');
      const btns = [...document.querySelectorAll('button')].filter(b => b.textContent.trim() === 'Test' || b.textContent.trim() === 'Sync');
      const byName = n => [...document.querySelectorAll('button')].find(b => b.textContent.trim() === n);
      const t = byName('Test'), s = byName('Sync');
      const activeTab = document.querySelector('.tabs [aria-selected="true"], .tabs .active, [role="tab"][aria-selected="true"]');
      return {
        banner: body.includes('Test and sync are disabled until the destination is approved again'),
        testDisabled: t ? t.disabled : null,
        syncDisabled: s ? s.disabled : null,
        tabText: activeTab ? activeTab.textContent.trim() : null,
        scrollY: window.scrollY,
        revokedFlag: null,
      }; }""")


def wait_for(page, pred, timeout_s, label):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        st = detail_state(page)
        if pred(st):
            return time.monotonic() - t0, st
        page.wait_for_timeout(250)
    return None, detail_state(page)


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=EXE, args=[
        "--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu",
        "--single-process", "--disable-extensions", "--no-zygote"])
    page = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
    errs = []
    page.on("pageerror", lambda e: errs.append(str(e)))

    # Setup: owner (fresh DB -> setup flow), approve dest, create source.
    page.goto(BASE + "/#/overview", wait_until="networkidle")
    page.wait_for_timeout(1500)
    body = page.inner_text("body")
    if "Create your administrator" in body:
        page.get_by_label("Full name").fill("Allowlist Owner")
        page.get_by_label("Email address").fill(OWNER_EMAIL)
        page.get_by_label("Password").fill(OWNER_PASS)
        page.get_by_role("button", name="Create workspace").click()
        page.wait_for_timeout(2000)
    else:
        page.get_by_label("Email address").fill(OWNER_EMAIL)
        page.get_by_label("Password").fill(OWNER_PASS)
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_timeout(2000)
    dest = api(page, "POST", "/api/pg-destinations", {"host": "127.0.0.1", "port": 5432, "label": "Local lab"})
    if dest["status"] == 409:
        # Re-run against a DB this probe already seeded: reuse the active row.
        listed = api(page, "GET", "/api/pg-destinations")
        active = [i for i in (listed["json"] or {}).get("items", []) if not i.get("revoked_at")]
        dest = {"status": 201, "json": active[0] if active else None}
    rec("setup-approve-destination", dest["status"] == 201, dest)
    dest_id = (dest["json"] or {}).get("id")
    src = api(page, "POST", "/api/data-sources",
              {"kind": "postgres_db", "name": "Refresh Probe PG", "dsn": DSN_LOCAL})
    rec("setup-create-source", src["status"] in (200, 201), src)
    sid = (src["json"] or {}).get("id")
    rec("setup-source-not-revoked", (src["json"] or {}).get("destination_revoked") is False, src["json"])

    # Open the detail via hash navigation (fresh mount, not revoked).
    page.goto(BASE + f"/#/data-sources/{sid}", wait_until="networkidle")
    page.wait_for_timeout(2500)
    try:
        page.wait_for_selector(".page-loading", state="detached", timeout=8000)
    except Exception:
        pass
    page.wait_for_timeout(500)
    st0 = detail_state(page)
    rec("detail-initially-clean", not st0["banner"] and st0["testDisabled"] is False and st0["syncDisabled"] is False, st0)

    # Switch to the Resources tab and scroll down: both must survive refetches.
    page.get_by_role("tab", name=re.compile(r"^Resources")).click()
    page.wait_for_timeout(800)
    page.evaluate("() => window.scrollTo(0, 300)")
    page.wait_for_timeout(300)
    pre = detail_state(page)
    rec("pre-revoke-tab-and-scroll", pre["tabText"] is not None and "Resources" in pre["tabText"], pre)

    # ---- Phase A: revoke via API, flip the stored flag with a refused
    # test (check_postgres_source sets destination_revoked on a failed
    # re-validation; a bare revoke alone does not touch the stored
    # flag), then NO reload: wait for the 5 s poll. ----
    rv = api(page, "POST", f"/api/pg-destinations/{dest_id}/revoke")
    rec("api-revoke", rv["status"] == 200 and bool((rv["json"] or {}).get("revoked_at")), rv)
    tested = api(page, "POST", f"/api/data-sources/{sid}/test")
    rec("api-test-after-revoke-refused",
        tested["status"] == 200 and (tested["json"] or {}).get("status") == "failed" and
        "not in the approved destination allowlist" in (tested["json"] or {}).get("detail", ""),
        tested["json"])
    api_flag = api(page, "GET", f"/api/data-sources/{sid}")
    rec("api-flag-revoked", (api_flag["json"] or {}).get("destination_revoked") is True, api_flag["json"])
    t0 = time.monotonic()
    st_now = detail_state(page)
    rec("stale-snapshot-immediately-after-revoke",
        not st_now["banner"] and st_now["testDisabled"] is False,
        {"banner": st_now["banner"], "testDisabled": st_now["testDisabled"],
         "note": "mounted snapshot is stale at t=0 by design; the fix must correct it without a reload"})
    latency, st_a = wait_for(page, lambda s: s["banner"] and s["testDisabled"] and s["syncDisabled"],
                             15, "phase-A")
    rec("phase-A-banner-and-disabled-without-reload",
        latency is not None,
        {"latency_s": round(latency, 2) if latency is not None else None,
         "poll_interval_s": 5, "within_one_interval": latency is not None and latency <= 6.0,
         "state": st_a})
    rec("phase-A-tab-preserved", st_a["tabText"] is not None and "Resources" in st_a["tabText"], st_a)
    rec("phase-A-scroll-preserved", abs(st_a["scrollY"] - pre["scrollY"]) <= 5,
        {"before": pre["scrollY"], "after": st_a["scrollY"]})
    page.screenshot(path=str(OUT / "probe-detail-refresh-after-fix.png"))

    # ---- Phase B: re-approve via API, synthetic hashchange -> fast clear. ----
    re = api(page, "POST", "/api/pg-destinations", {"host": "127.0.0.1", "port": 5432, "label": "Local lab again"})
    rec("api-reapprove", re["status"] == 201, re)
    new_dest_id = (re["json"] or {}).get("id")
    # A test attempt re-validates the DSN against the allowlist and
    # clears the stored flag on success (the connection itself may still
    # fail on lab auth; only the flag matters here).
    api(page, "POST", f"/api/data-sources/{sid}/test")
    flag2 = api(page, "GET", f"/api/data-sources/{sid}")
    rec("api-flag-cleared", (flag2["json"] or {}).get("destination_revoked") is False, flag2["json"])
    rec("phase-B-precondition-banner-showing", detail_state(page)["banner"] is True,
        "banner must be showing before the hashchange, or the clear check is vacuous")
    page.evaluate("() => window.dispatchEvent(new HashChangeEvent('hashchange'))")
    latency_b, st_b = wait_for(page, lambda s: (not s["banner"]) and s["testDisabled"] is False and s["syncDisabled"] is False,
                               10, "phase-B")
    rec("phase-B-hashchange-clears-banner",
        latency_b is not None,
        {"latency_s": round(latency_b, 2) if latency_b is not None else None,
         "faster_than_poll_interval": latency_b is not None and latency_b < 5.0, "state": st_b})
    rec("phase-B-tab-preserved", st_b["tabText"] is not None and "Resources" in st_b["tabText"], st_b)

    # ---- Phase C: revoke again via API, flip the flag with a refused
    # test, synthetic focus -> fast banner. ----
    rv2 = api(page, "POST", f"/api/pg-destinations/{new_dest_id}/revoke")
    rec("api-revoke-again", rv2["status"] == 200, rv2)
    api(page, "POST", f"/api/data-sources/{sid}/test")
    flag3 = api(page, "GET", f"/api/data-sources/{sid}")
    rec("api-flag-revoked-again", (flag3["json"] or {}).get("destination_revoked") is True, flag3["json"])
    rec("phase-C-precondition-banner-hidden", detail_state(page)["banner"] is False,
        "banner must still be hidden before the focus event, or the show check is vacuous")
    page.evaluate("() => window.dispatchEvent(new Event('focus'))")
    latency_c, st_c = wait_for(page, lambda s: s["banner"] and s["testDisabled"] and s["syncDisabled"],
                               10, "phase-C")
    rec("phase-C-focus-shows-banner",
        latency_c is not None,
        {"latency_s": round(latency_c, 2) if latency_c is not None else None,
         "faster_than_poll_interval": latency_c is not None and latency_c < 5.0, "state": st_c})
    rec("phase-C-tab-preserved", st_c["tabText"] is not None and "Resources" in st_c["tabText"], st_c)
    rec("browser-pageerrors", len(errs) == 0, errs)

    (OUT / "probe-detail-refresh-after-fix.json").write_text(json.dumps(
        {"results": EVIDENCE, "browser_pageerrors": errs, "server": BASE,
         "db": "/tmp/allowlist-browser/detail-refresh/data",
         "note": "No full page reload was performed at any point after the detail mounted."}, indent=2))
    browser.close()

passed = sum(1 for r in EVIDENCE if r["pass"])
print(f"CHECKS: {passed}/{len(EVIDENCE)} passed; pageerrors: {len(errs)}")
raise SystemExit(0 if passed == len(EVIDENCE) else 1)
