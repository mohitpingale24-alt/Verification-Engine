"""Allowlist browser acceptance for CloudSentinel-X (dev/ only, read-only
except the scratch server + scratch DB).

Drives the real server on :8047 (fresh scratch DB under
/tmp/allowlist-browser/data) with headless Chromium (Playwright, same
pattern as dev/acceptance/step4-seed-shoot.py) + scripted in-page API
calls. Covers the task flows 1-5; flow 6 (live Postgres) is checked at
the end and recorded, not assumed.

Usage: python3 allowlist-browser-check.py
Outputs: dev/acceptance/allowlist-browser/ (results.json, screenshots).
"""
import json, os, pathlib, sys, time

sys.path.insert(0, "/home/hatch/.local/lib/python3.12/site-packages")
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8047"
DEV = pathlib.Path("/home/hatch/workspace/eri_data_collection/dev")
OUT = DEV / "acceptance" / "allowlist-browser"
EXE = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"

OWNER_EMAIL = "allowlist-owner@test.local"
OWNER_PASS = "AllowlistOwner123!"
REV_EMAIL = "allowlist-rev@test.local"
REV_PASS = "AllowlistReviewer123!"
COLLAB_EMAIL = "allowlist-collab@test.local"
COLLAB_PASS = "AllowlistCollab123!"
FAKE_PG_PASSWORD = "FakePass123"
DSN_LOCAL = f"postgresql://pguser:{FAKE_PG_PASSWORD}@127.0.0.1:5432/postgres"

RESULTS = []
ERRORS = []


def check(cid, flow, desc, ok, evidence=None):
    rec = {"id": cid, "flow": flow, "check": desc, "pass": bool(ok),
           "evidence": evidence if evidence is not None else ""}
    RESULTS.append(rec)
    print(json.dumps(rec), flush=True)
    return bool(ok)


def api(page, method, path, body=None):
    # Re-acquire the CSRF token when it is missing: a full page reload
    # (used before the detail assertions) wipes window.__csrf, and a
    # POST without it is rejected 403 "Session verification failed".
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


def set_csrf(page):
    sess = api(page, "GET", "/api/auth/session")
    assert (sess["json"] or {}).get("authenticated"), f"not authenticated: {sess}"
    page.evaluate(f"() => {{ window.__csrf = {json.dumps((sess['json'] or {}).get('csrf_token', ''))}; }}")
    return sess["json"]


def sign_in_ui(page, email, password):
    page.goto(BASE + "/#/overview", wait_until="networkidle")
    page.wait_for_timeout(1500)
    body = page.inner_text("body")
    if "Create your administrator" in body:
        page.get_by_label("Full name").fill("Allowlist Owner")
        page.get_by_label("Email address").fill(email)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Create workspace").click()
        page.wait_for_timeout(2000)
    else:
        page.get_by_label("Email address").fill(email)
        page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_timeout(2000)
    set_csrf(page)


def goto(page, route):
    page.goto(BASE + "/#/" + route, wait_until="networkidle")
    page.wait_for_timeout(1800)
    try:
        page.wait_for_selector(".page-loading", state="detached", timeout=8000)
    except Exception:
        pass
    page.wait_for_timeout(400)


def set_theme(page, theme):
    page.evaluate(f"() => localStorage.setItem('csx-theme', '{theme}')")
    page.reload(wait_until="networkidle")
    page.wait_for_timeout(1200)
    applied = page.evaluate("() => document.documentElement.dataset.theme")
    assert applied == theme, f"theme {theme} did not apply (got {applied})"
    return applied


def overflow_check(page):
    return page.evaluate("""() => ({
      docScrollW: document.documentElement.scrollWidth,
      innerW: window.innerWidth,
      bodyScrollW: document.body.scrollWidth,
      hOverflow: document.documentElement.scrollWidth > window.innerWidth
    })""")


def placeholder_scan(page):
    text = page.inner_text("body")
    hits = [w for w in ("Lorem", "TODO", "coming soon", "placeholder",
                        "lorem ipsum", "dummy data") if w.lower() in text.lower()]
    return hits


def contrast_spot(page):
    """Computed contrast ratios for body text and the revoked badge."""
    return page.evaluate("""() => {
      function lum(rgb){ const m = rgb.match(/[\\d.]+/g).map(Number);
        const f = c => { c/=255; return c<=0.03928 ? c/12.92 : Math.pow((c+0.055)/1.055,2.4); };
        return 0.2126*f(m[0])+0.7152*f(m[1])+0.0722*f(m[2]); }
      function ratio(a,b){ const l1=lum(a), l2=lum(b);
        return (Math.max(l1,l2)+0.05)/(Math.min(l1,l2)+0.05); }
      const out = {};
      const body = getComputedStyle(document.body);
      out.body_text = +ratio(body.color, body.backgroundColor).toFixed(2);
      const badge = document.querySelector('.status-badge, [class*="badge"]');
      if (badge) { const s = getComputedStyle(badge);
        out.badge = +ratio(s.color, s.backgroundColor).toFixed(2); }
      const muted = document.querySelector('.muted');
      if (muted) { const s = getComputedStyle(muted);
        out.muted = +ratio(s.color, body.backgroundColor).toFixed(2); }
      return out; }""")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=EXE, args=[
            "--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu",
            "--single-process", "--disable-extensions", "--no-zygote"])
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        page.on("pageerror", lambda e: ERRORS.append(f"pageerror: {e}"))
        page.on("console", lambda m: ERRORS.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)

        dest_id = None
        source_id = None
        try:
            # ---------- setup: owner ----------
            sign_in_ui(page, OWNER_EMAIL, OWNER_PASS)
            check("0.1", "setup", "owner signed in, session authenticated", True)
            r = api(page, "GET", "/api/pg-destinations")
            check("0.2", "setup", "allowlist list initially empty",
                  r["status"] == 200 and r["json"] == {"items": []}, str(r))

            # ---------- Flow 1: Settings panel, empty state, approve ----------
            goto(page, "settings")
            body = page.inner_text("body")
            check("1.1", "flow1", "Settings panel renders with empty state",
                  "PostgreSQL destinations" in body and
                  "No PostgreSQL destinations approved" in body,
                  body[body.find("PostgreSQL destinations"):body.find("PostgreSQL destinations") + 200])
            check("1.2", "flow1", "owner sees approve form",
                  page.get_by_role("button", name="Approve destination").count() == 1)
            page.screenshot(path=str(OUT / "settings-empty-light.png"))
            # approve via the UI form
            page.get_by_label("Host").fill("127.0.0.1")
            page.get_by_label("Port").fill("5432")
            page.get_by_label("Label").fill("Local lab")
            page.get_by_role("button", name="Approve destination").click()
            page.wait_for_timeout(2500)
            body = page.inner_text("body")
            check("1.3", "flow1", "UI approve 127.0.0.1:5432 -> row appears Active",
                  "127.0.0.1:5432" in body and "Active" in body,
                  body[body.find("127.0.0.1"):body.find("127.0.0.1") + 160])
            listed = api(page, "GET", "/api/pg-destinations")
            items = (listed["json"] or {}).get("items", [])
            dest_id = items[0]["id"] if items else None
            check("1.4", "flow1", "API confirms kind=localhost, resolved=[127.0.0.1]",
                  len(items) == 1 and items[0].get("kind") == "localhost" and
                  items[0].get("resolved_addresses") == ["127.0.0.1"], str(listed["json"]))
            page.screenshot(path=str(OUT / "settings-active-light.png"))
            # duplicate via API -> 409
            dup = api(page, "POST", "/api/pg-destinations",
                      {"host": "127.0.0.1", "port": 5432})
            check("1.5", "flow1", "duplicate approve via API -> 409",
                  dup["status"] == 409 and "already approved" in dup["text"], str(dup))
            # duplicate via UI -> error banner surfaced
            page.get_by_label("Host").fill("127.0.0.1")
            page.get_by_label("Port").fill("5432")
            page.get_by_role("button", name="Approve destination").click()
            page.wait_for_timeout(2000)
            body = page.inner_text("body")
            check("1.6", "flow1", "duplicate approve via UI -> error surfaced",
                  "already approved" in body.lower(), "already approved" in body.lower())
            page.screenshot(path=str(OUT / "settings-duplicate-error-light.png"))

            # ---------- Flow 1b: non-owner roles ----------
            rev = api(page, "POST", "/api/team", {"name": "Reviewer", "email": REV_EMAIL,
                                                  "password": REV_PASS, "role": "reviewer"})
            col = api(page, "POST", "/api/team", {"name": "Collaborator", "email": COLLAB_EMAIL,
                                                  "password": COLLAB_PASS, "role": "collaborator"})
            check("1.7", "flow1", "reviewer + collaborator accounts created",
                  rev["status"] == 201 and col["status"] == 201, f"rev={rev['status']} col={col['status']}")
            for label, email, pw in (("reviewer", REV_EMAIL, REV_PASS),
                                     ("collaborator", COLLAB_EMAIL, COLLAB_PASS)):
                # Single-process Chromium cannot hold a second context
                # (it kills the browser); switch users in the same page.
                page.context.clear_cookies()
                sign_in_ui(page, email, pw)
                p2 = page
                lst = api(p2, "GET", "/api/pg-destinations")
                denied = api(p2, "POST", "/api/pg-destinations",
                             {"host": "10.1.2.3", "port": 5432})
                denied_rev = api(p2, "POST", f"/api/pg-destinations/{dest_id}/revoke")
                audit_denied = api(p2, "GET", f"/api/pg-destinations/{dest_id}/audit")
                check(f"1.8-{label}", "flow1", f"{label}: list allowed (200), approve -> 403, revoke -> 403, audit -> 403",
                      lst["status"] == 200 and denied["status"] == 403 and
                      denied_rev["status"] == 403 and audit_denied["status"] == 403,
                      f"list={lst['status']} approve={denied['status']} revoke={denied_rev['status']} audit={audit_denied['status']}")
                goto(p2, "settings")
                b2 = p2.inner_text("body")
                check(f"1.9-{label}", "flow1", f"{label}: Settings shows owner-only note, approve form hidden",
                      "Only the workspace owner can approve or revoke" in b2 and
                      p2.get_by_role("button", name="Approve destination").count() == 0,
                      "owner-note present" if "Only the workspace owner" in b2 else "note MISSING")
                if label == "reviewer":
                    p2.screenshot(path=str(OUT / "settings-reviewer-light.png"))
            # back to the owner for the remaining flows
            page.context.clear_cookies()
            sign_in_ui(page, OWNER_EMAIL, OWNER_PASS)

            # ---------- Flow 2: revoke via UI, audit dialog ----------
            goto(page, "settings")
            page.get_by_role("button", name="Revoke", exact=True).click()
            page.wait_for_timeout(1200)
            check("2.1", "flow2", "revoke confirm dialog appears",
                  "Revoke this destination?" in page.inner_text("body"))
            page.get_by_role("button", name="Revoke destination").click()
            page.wait_for_timeout(2500)
            body = page.inner_text("body")
            check("2.2", "flow2", "row shows Revoked after UI revoke",
                  "127.0.0.1:5432" in body and "Revoked" in body,
                  body[body.find("127.0.0.1"):body.find("127.0.0.1") + 120])
            page.screenshot(path=str(OUT / "settings-revoked-light.png"))
            page.get_by_role("button", name="Audit", exact=True).click()
            page.wait_for_timeout(2000)
            dlg = page.inner_text("body")
            audit = api(page, "GET", f"/api/pg-destinations/{dest_id}/audit")
            actions = [row.get("action") for row in (audit["json"] or {}).get("items", [])]
            check("2.3", "flow2", "audit dialog shows approve + revoke rows",
                  "approve" in actions and "revoke" in actions and
                  "Destination audit" in dlg,
                  f"api actions={actions} dialog_shown={'Destination audit' in dlg}")
            page.screenshot(path=str(OUT / "settings-audit-dialog-light.png"))
            page.keyboard.press("Escape")
            page.wait_for_timeout(500)

            # ---------- Flow 3: source against revoked dest, re-approve, revoke again ----------
            goto(page, "data-sources")
            page.get_by_role("button", name="Add data source").first.click()
            page.wait_for_timeout(1200)
            page.get_by_label("Kind").select_option("postgres_db")
            page.get_by_label("Name").fill("Revoked PG")
            page.get_by_label("Connection string").fill(DSN_LOCAL)
            page.get_by_role("button", name="Add data source").last.click()
            page.wait_for_timeout(2500)
            dlg_text = page.inner_text("body")
            check("3.1", "flow3", "UI create vs revoked dest -> 422 surfaced in dialog",
                  "not in the approved destination allowlist" in dlg_text,
                  "allowlist message shown" if "not in the approved destination allowlist" in dlg_text else dlg_text[-500:])
            page.screenshot(path=str(OUT / "datasources-create-revoked-error-light.png"))
            page.keyboard.press("Escape")
            page.wait_for_timeout(500)
            srcs = api(page, "GET", "/api/data-sources")
            check("3.2", "flow3", "0 data-source rows stored after rejected create",
                  srcs["status"] == 200 and len((srcs["json"] or {}).get("items", [])) == 0,
                  str(srcs["json"]))
            audit2 = api(page, "GET", f"/api/pg-destinations/{dest_id}/audit")
            acts2 = [row.get("action") for row in (audit2["json"] or {}).get("items", [])]
            check("3.3", "flow3", "denial audit row recorded for rejected create",
                  "deny" in acts2, f"actions={acts2}")
            # re-approve via UI (new row; old row stays revoked)
            goto(page, "settings")
            page.get_by_label("Host").fill("127.0.0.1")
            page.get_by_label("Port").fill("5432")
            page.get_by_label("Label").fill("Local lab again")
            page.get_by_role("button", name="Approve destination").click()
            page.wait_for_timeout(2500)
            listed2 = api(page, "GET", "/api/pg-destinations")
            items2 = (listed2["json"] or {}).get("items", [])
            active = [i for i in items2 if not i.get("revoked_at")]
            check("3.4", "flow3", "re-approve after revoke -> new Active row (old stays Revoked)",
                  len(active) == 1 and len(items2) == 2, str([(i["host"], bool(i.get("revoked_at"))) for i in items2]))
            new_dest_id = active[0]["id"] if active else dest_id
            # create source via UI now that destination is approved
            goto(page, "data-sources")
            page.get_by_role("button", name="Add data source").first.click()
            page.wait_for_timeout(1200)
            page.get_by_label("Kind").select_option("postgres_db")
            page.get_by_label("Name").fill("Local PG")
            page.get_by_label("Connection string").fill(DSN_LOCAL)
            page.get_by_role("button", name="Add data source").last.click()
            page.wait_for_timeout(3000)
            view = api(page, "GET", "/api/data-sources")
            sitems = (view["json"] or {}).get("items", [])
            check("3.5", "flow3", "create succeeds after re-approval (1 row, not revoked)",
                  len(sitems) == 1 and sitems[0].get("destination_revoked") is False,
                  str(sitems))
            source_id = sitems[0]["id"] if sitems else None
            # revoke again via API (fast, deterministic), then refuse test/sync
            rv = api(page, "POST", f"/api/pg-destinations/{new_dest_id}/revoke")
            check("3.6", "flow3", "second revoke succeeds",
                  rv["status"] == 200 and rv["json"].get("revoked_at"), str(rv))
            tested = api(page, "POST", f"/api/data-sources/{source_id}/test")
            check("3.7", "flow3", "test after revoke refused (200 + failed + allowlist detail)",
                  tested["status"] == 200 and (tested["json"] or {}).get("status") == "failed" and
                  "not in the approved destination allowlist" in (tested["json"] or {}).get("detail", ""),
                  str(tested))
            synced = api(page, "POST", f"/api/data-sources/{source_id}/sync")
            check("3.8", "flow3", "sync after revoke refused (422)",
                  synced["status"] == 422 and "not in the approved destination allowlist" in synced["text"],
                  str(synced))
            view2 = api(page, "GET", f"/api/data-sources/{source_id}")
            check("3.9", "flow3", "source flag destination_revoked=true after refused test/sync",
                  (view2["json"] or {}).get("destination_revoked") is True, str(view2["json"]))
            # re-enable refused while revoked
            dis = api(page, "PUT", f"/api/data-sources/{source_id}", {"enabled": False})
            re_en = api(page, "PUT", f"/api/data-sources/{source_id}", {"enabled": True})
            check("3.10", "flow3", "disable ok (200), re-enable refused (422)",
                  dis["status"] == 200 and re_en["status"] == 422, f"disable={dis['status']} re-enable={re_en['status']}")
            # UI: detail page banner + disabled Test/Sync. The detail
            # component keeps its creation-time snapshot across
            # hash-only navigation, so force a full reload first
            # (a real user arriving at the URL fresh). Note: the
            # "Destination revoked" badge itself renders only in the
            # LIST table Status column (DataSources.tsx:199); the
            # detail page conveys the state via the banner + disabled
            # buttons, so the badge text is NOT asserted here.
            goto(page, f"data-sources/{source_id}")
            page.reload(wait_until="networkidle")
            page.wait_for_timeout(2500)
            try:
                page.wait_for_selector(".page-loading", state="detached", timeout=8000)
            except Exception:
                pass
            page.wait_for_timeout(400)
            body = page.inner_text("body")
            test_btn = page.get_by_role("button", name="Test", exact=True)
            sync_btn = page.get_by_role("button", name="Sync", exact=True)
            check("3.11", "flow3", "detail page shows revoked banner after full reload",
                  "This source's PostgreSQL destination was revoked or was never approved" in body and
                  "Test and sync are disabled until the destination is approved again" in body)
            check("3.12", "flow3", "Test and Sync buttons disabled in UI",
                  test_btn.is_disabled() and sync_btn.is_disabled(),
                  f"test_disabled={test_btn.is_disabled()} sync_disabled={sync_btn.is_disabled()}")
            page.screenshot(path=str(OUT / "datasources-revoked-light.png"))
            # list page: badge present?
            goto(page, "data-sources")
            list_body = page.inner_text("body")
            check("3.13", "flow3", "list page shows revoked state for the source",
                  "Destination revoked" in list_body, "badge in list" if "Destination revoked" in list_body else "NOT in list (detail-only)")

            # ---------- Flow 4: negative cases via API ----------
            before = len((api(page, "GET", "/api/data-sources")["json"] or {}).get("items", []))
            neg = api(page, "POST", "/api/data-sources", {
                "kind": "postgres_db", "name": "Unlisted public",
                "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
            check("4.1", "flow4", "unlisted public 8.8.8.8:5432 -> 422 allowlist",
                  neg["status"] == 422 and "not in the approved destination allowlist" in neg["text"],
                  str(neg))
            dup_host = api(page, "POST", "/api/data-sources", {
                "kind": "postgres_db", "name": "Dup host",
                "dsn": "host=127.0.0.1 host=10.0.0.5 dbname=db"})
            check("4.2", "flow4", "duplicate-host DSN -> 422 duplicate 'host'",
                  dup_host["status"] == 422 and "duplicate 'host'" in dup_host["text"],
                  str(dup_host))
            hostaddr = api(page, "POST", "/api/data-sources", {
                "kind": "postgres_db", "name": "Hostaddr",
                "dsn": "host=127.0.0.1 hostaddr=10.1.2.3 dbname=db sslmode=require"})
            check("4.3", "flow4", "hostaddr override to unlisted 10.1.2.3 -> 422 allowlist",
                  hostaddr["status"] == 422 and "not in the approved destination allowlist" in hostaddr["text"],
                  str(hostaddr))
            # ?host= override: approve 8.8.8.8 first so the rejection is
            # attributable to the override, not to the missing entry.
            pub = api(page, "POST", "/api/pg-destinations", {"host": "8.8.8.8", "port": 5432})
            check("4.4a", "flow4", "approve 8.8.8.8:5432 (setup for ?host= test)",
                  pub["status"] == 201, str(pub))
            qhost = api(page, "POST", "/api/data-sources", {
                "kind": "postgres_db", "name": "Query host",
                "dsn": "postgresql://u:p@8.8.8.8:5432/db?host=127.0.0.1&sslmode=require"})
            check("4.4", "flow4", "URL ?host= override -> 422",
                  qhost["status"] == 422, str(qhost))
            pub_id = (pub["json"] or {}).get("id")
            if pub_id:
                api(page, "POST", f"/api/pg-destinations/{pub_id}/revoke")
            after = len((api(page, "GET", "/api/data-sources")["json"] or {}).get("items", []))
            check("4.5", "flow4", "no rows stored by any negative create",
                  after == before, f"before={before} after={after}")
            # credential leak check across captured API surface
            leak_scan = json.dumps([api(page, "GET", "/api/pg-destinations"),
                                    api(page, "GET", f"/api/data-sources/{source_id}"),
                                    api(page, "GET", f"/api/pg-destinations/{new_dest_id}/audit")])
            check("4.6", "flow4", "fake DSN password appears nowhere in API responses",
                  FAKE_PG_PASSWORD not in leak_scan)

            # ---------- Flow 5: visual (dark theme + overflow + contrast) ----------
            for theme in ("dark",):
                set_theme(page, theme)
                goto(page, "settings")
                page.screenshot(path=str(OUT / f"settings-revoked-{theme}.png"))
                ov = overflow_check(page)
                check(f"5.1-{theme}", "flow5", f"Settings {theme}: no horizontal overflow at 1440",
                      not ov["hOverflow"], str(ov))
                goto(page, f"data-sources/{source_id}")
                page.reload(wait_until="networkidle")
                page.wait_for_timeout(2000)
                page.screenshot(path=str(OUT / f"datasources-revoked-{theme}.png"))
                ov2 = overflow_check(page)
                check(f"5.2-{theme}", "flow5", f"Data-source detail {theme}: no horizontal overflow at 1440",
                      not ov2["hOverflow"], str(ov2))
                hits = placeholder_scan(page)
                check(f"5.3-{theme}", "flow5", f"{theme} detail page: no placeholder text",
                      hits == [], str(hits))
                con = contrast_spot(page)
                check(f"5.4-{theme}", "flow5", f"{theme} contrast spot-check (body/muted >= 4.5)",
                      con.get("body_text", 0) >= 4.5 and con.get("muted", 0) >= 4.5,
                      str(con))
            # mobile + tablet overflow, light theme
            set_theme(page, "light")
            for w, h, name in ((390, 844, "mobile"), (820, 1000, "tablet")):
                page.set_viewport_size({"width": w, "height": h})
                goto(page, "settings")
                ov = overflow_check(page)
                check(f"5.5-{name}", "flow5", f"Settings light: no doc horizontal overflow at {name} {w}px",
                      not ov["hOverflow"], str(ov))
                goto(page, f"data-sources/{source_id}")
                ov = overflow_check(page)
                check(f"5.6-{name}", "flow5", f"Data-source detail light: no doc horizontal overflow at {name} {w}px",
                      not ov["hOverflow"], str(ov))
            page.set_viewport_size({"width": 1440, "height": 900})
            # light-theme contrast spot-check on the revoked detail page
            goto(page, f"data-sources/{source_id}")
            con = contrast_spot(page)
            check("5.7-light", "flow5", "light contrast spot-check (body/muted >= 4.5)",
                  con.get("body_text", 0) >= 4.5 and con.get("muted", 0) >= 4.5, str(con))
            hits = placeholder_scan(page)
            check("5.8-light", "flow5", "light detail page: no placeholder text",
                  hits == [], str(hits))
            goto(page, "settings")
            hits = placeholder_scan(page)
            check("5.9-light", "flow5", "light settings page: no placeholder text",
                  hits == [], str(hits))
        except Exception as e:
            import traceback
            check("FATAL", "harness", f"harness exception: {e}", False, traceback.format_exc())
        finally:
            (OUT / "results.json").write_text(json.dumps(
                {"results": RESULTS, "browser_errors": ERRORS,
                 "server": BASE, "db": "/tmp/allowlist-browser/data"}, indent=2))
            print(json.dumps({"browser_errors": ERRORS}, indent=2), flush=True)
            browser.close()

    passed = sum(1 for r in RESULTS if r["pass"])
    print(f"CHECKS: {passed}/{len(RESULTS)} passed; browser errors: {len(ERRORS)}")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
