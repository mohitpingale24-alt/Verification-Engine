"""Step 4 screenshot harness for CloudSentinel-X (dev/ only).

Seeds a FRESH workspace (dev/acceptance/step4-work/data) with honest demo data
via the real API/UI, then captures the 18 nav pages at 3 viewports x 2 themes.

Usage:
  python3.12 step4-seed-shoot.py seed        # seed only (idempotent-ish; run once per fresh DB)
  python3.12 step4-seed-shoot.py shoot <outdir>   # screenshots only (assumes seeded server up)
  python3.12 step4-seed-shoot.py all <outdir>     # seed + shoot

Server (started separately):
  cd dev && CSX_DATA_DIR=$PWD/acceptance/step4-work/data \
    CSX_ALLOWED_ORIGINS=http://127.0.0.1:8044,http://localhost:8044 \
    CSX_PORT=8044 .venv/bin/python -m uvicorn backend.app.main:app \
    --host 127.0.0.1 --port 8044 --no-server-header
"""
import json, os, pathlib, sys, time

sys.path.insert(0, "/home/hatch/.local/lib/python3.12/site-packages")
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8044"
DEV = pathlib.Path("/home/hatch/workspace/eri_data_collection/dev")
WORK = DEV / "acceptance" / "step4-work"
EXE = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
EMAIL = "step4@test.local"
PASSWORD = "Step4Acceptance123!"

PAGES = ["overview", "inventories", "twin", "assessments", "lab", "data-sources",
         "releases", "dependencies", "vulnerabilities", "contracts", "recovery",
         "containment", "hardening", "monitoring", "evidence", "incidents",
         "activity", "settings"]
VIEWPORTS = {"desktop": (1440, 900), "tablet": (820, 1000), "mobile": (390, 844)}

LOG = []


def log(step, **kw):
    rec = {"t": time.strftime("%H:%M:%S"), "step": step, **kw}
    LOG.append(rec)
    print(json.dumps(rec), flush=True)


def api(page, method, path, body=None):
    js = """async ([m, p, b, csrf]) => {
      const r = await fetch(p, {method: m, headers: {'Content-Type':'application/json',
        ...(csrf ? {'X-CSRF-Token': csrf} : {})},
        body: b ? JSON.stringify(b) : undefined});
      const t = await r.text(); let j=null; try { j=JSON.parse(t); } catch(e){}
      return {status: r.status, json: j, text: t.slice(0,1500)};
    }"""
    csrf = page.evaluate("() => window.__csrf || ''")
    return page.evaluate(js, [method, path, body, csrf])


def wait_for(fn, timeout=300, poll=3, desc=""):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:
            last = str(e)
        time.sleep(poll)
    raise TimeoutError(f"timeout {desc}: last={last}")


def seed(page):
    page.goto(BASE + "/#/overview", wait_until="networkidle")
    page.wait_for_timeout(1500)
    body = page.inner_text("body")
    if "Create your administrator" in body:
        page.get_by_label("Full name").fill("Step4 Tester")
        page.get_by_label("Email address").fill(EMAIL)
        page.get_by_label("Password").fill(PASSWORD)
        page.get_by_role("button", name="Create workspace").click()
        page.wait_for_timeout(2000)
        log("admin_setup", done=True)
    else:
        page.get_by_label("Email address").fill(EMAIL)
        page.get_by_label("Password").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_timeout(2000)
        log("admin_setup", done=False, note="already set up, signed in")
    sess = api(page, "GET", "/api/auth/session")
    assert (sess["json"] or {}).get("authenticated"), f"not authenticated: {sess}"
    page.evaluate(f"() => {{ window.__csrf = {json.dumps((sess['json'] or {}).get('csrf_token',''))}; }}")
    log("session", authenticated=True)

    # 1. Import both demo inventories (honest demo data shipped in dev/).
    inv_ids = {}
    for fname in ("demo-inventory.json", "demo-inventory-safe.json"):
        demo = json.loads((DEV / fname).read_text())
        r = api(page, "POST", "/api/inventories/import",
                {"name": demo["name"], "payload": demo["payload"]})
        assert r["status"] in (200, 201), f"import {fname}: {r}"
        inv_ids[fname] = r["json"]["id"]
        log("import", file=fname, id=r["json"]["id"], name=r["json"].get("name"))
    snap_id = inv_ids["demo-inventory.json"]

    # 2. Recovery contract against the shared-key-trap inventory.
    contract = {
        "name": "Payments recovery — shared-key trap demo",
        "snapshot_id": snap_id,
        "workload_id": "i-payments",
        "compromised_principal_arn": "arn:aws:iam::123456789012:role/DevOpsRole",
        "recovery_principal_arn": "arn:aws:iam::123456789012:role/RecoveryRole",
        "backup_ids": ["rp-a", "rp-b"],
        "required_key_ids": ["key-x"],
        "rpo_minutes": 60, "rto_minutes": 240,
        "incident_at": "2026-11-01T00:00:00Z",
        "destination": {"account_id": "123456789012", "region": "ap-south-1"},
        "validation": {"description": "Restore PaymentsServer from BackupA and verify the payments service responds.",
                       "evidence_status": "declared"},
        "required_operations": [],
    }
    r = api(page, "POST", "/api/contracts", contract)
    assert r["status"] in (200, 201), f"contract: {r}"
    contract_id = r["json"]["id"]
    log("contract", id=contract_id)

    # 3. Run an assessment (embedded worker); wait for the saved analysis.
    r = api(page, "POST", "/api/jobs/analyze", {"contract_id": contract_id})
    assert r["status"] in (200, 202), f"analyze: {r}"
    job_id = r["json"]["id"]
    log("analyze_job", id=job_id)

    def analysis_done():
        rr = api(page, "GET", "/api/analyses?limit=50")
        items = (rr["json"] or {}).get("items", [])
        mine = [a for a in items if a.get("contract_id") == contract_id]
        return mine[0] if mine else None
    analysis = wait_for(analysis_done, timeout=600, poll=5, desc="analysis")
    log("analysis", id=analysis["id"], status=analysis.get("status"))
    plans = ((analysis.get("result") or {}).get("recovery_plans")
             or (analysis.get("result") or {}).get("plans") or [])
    log("analysis_plans", count=len(plans))

    # 4. SBOM scan of a small fixture (inside the data dir = approved root).
    fixture = WORK / "data" / "sbom-fixture"
    fixture.mkdir(parents=True, exist_ok=True)
    (fixture / "requirements.txt").write_text(
        "django==3.2.0\nurllib3==1.26.5\nrequests==2.26.0\nflask==2.0.1\n")
    r = api(page, "POST", "/api/sbom-scans",
            {"target": str(fixture), "offline": False})
    if r["status"] in (200, 201):
        scan_id = r["json"]["id"]
        log("sbom_scan", id=scan_id, target=str(fixture))

        def scan_done():
            rr = api(page, "GET", f"/api/sbom-scans/{scan_id}")
            st = (rr["json"] or {}).get("status")
            return rr["json"] if st in ("succeeded", "failed", "unsupported", "completed") else None
        try:
            scan = wait_for(scan_done, timeout=600, poll=5, desc="sbom scan")
            log("sbom_scan_done", status=scan.get("status"),
                findings=len(scan.get("findings") or []))
        except TimeoutError as e:
            log("sbom_scan_timeout", error=str(e))
    else:
        log("sbom_scan_failed", status=r["status"], text=r["text"])

    comps = api(page, "GET", "/api/components?limit=50")
    vulns = api(page, "GET", "/api/vulnerabilities?limit=50")
    log("components", count=len((comps["json"] or {}).get("items", [])))
    log("vulnerabilities", count=len((vulns["json"] or {}).get("items", [])))

    # 5. One incident linked to the first finding if any, else a manual report.
    items = (vulns["json"] or {}).get("items", [])
    if items:
        f = items[0]
        r = api(page, "POST", f"/api/vulnerabilities/{f['id']}/incidents",
                {"title": f"{f['advisory_id']} in {f['component_name']} {f['component_version']}",
                 "severity": (f.get("severity") or "medium").lower()
                 if (f.get("severity") or "").lower() in ("low", "medium", "high", "critical") else "medium",
                 "message": "Seeded operator incident linked to a real scan finding for screenshot verification."})
        log("incident_from_finding", status=r["status"], finding=f["advisory_id"])
    else:
        r = api(page, "POST", "/api/incidents",
                {"kind": "manual", "severity": "high",
                 "title": "Demo incident — payments API latency",
                 "message": "Seeded operator report for screenshot verification; no scan findings were recorded."})
        log("incident_manual", status=r["status"])

    # 6. Recovery selection from the assessment plan, if one exists.
    if plans:
        alt = plans[0].get("backup_id")
        r = api(page, "POST", "/api/recovery-selections",
                {"source": "analysis", "analysis_id": analysis["id"],
                 "alternative_id": alt, "rationale": "Seeded selection for screenshot verification."})
        log("recovery_selection", status=r["status"], alternative=alt)

    (WORK / "seed-state.json").write_text(json.dumps(
        {"contract_id": contract_id, "analysis_id": analysis["id"],
         "inventories": inv_ids}, indent=2))
    log("seed_complete")


def shoot(page, outdir: pathlib.Path, themes=("light", "dark")):
    outdir.mkdir(parents=True, exist_ok=True)
    manifest = []
    try:
        manifest = json.loads((outdir / "manifest.json").read_text())
    except Exception:
        manifest = []
    manifest = [m for m in manifest if m["theme"] not in themes]
    # login first (light theme default)
    page.goto(BASE + "/#/overview", wait_until="networkidle")
    page.wait_for_timeout(1200)
    if "Sign in" in page.inner_text("body"):
        page.get_by_label("Email address").fill(EMAIL)
        page.get_by_label("Password").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_timeout(2000)
    state = {}
    try:
        state = json.loads((WORK / "seed-state.json").read_text())
    except Exception:
        pass
    extra = []
    if state.get("inventories"):
        extra.append(("inventory-detail", f"inventories/{list(state['inventories'].values())[0]}"))
    if state.get("analysis_id"):
        extra.append(("assessment-detail", f"assessments/{state['analysis_id']}"))
    targets = [(p, p) for p in PAGES] + extra
    only = os.environ.get("STEP4_PAGES")
    if only:
        wanted = {x.strip() for x in only.split(",") if x.strip()}
        targets = [t for t in targets if t[0] in wanted]
        log("shoot_filtered", pages=sorted(wanted))
    for theme in themes:
        for vp_name, (w, h) in VIEWPORTS.items():
            page.set_viewport_size({"width": w, "height": h})
            # Hash-only navigation does NOT remount the app, so the theme
            # state would never re-read localStorage: force a full reload
            # after setting the theme, and verify the applied theme.
            page.evaluate(f"() => localStorage.setItem('csx-theme', '{theme}')")
            page.reload(wait_until="networkidle")
            page.wait_for_timeout(1200)
            applied = page.evaluate("() => document.documentElement.dataset.theme")
            log("theme_applied", requested=theme, applied=applied, viewport=vp_name)
            assert applied == theme, f"theme {theme} did not apply (got {applied})"
            for slug, route in targets:
                page.goto(f"{BASE}/#/{route}", wait_until="networkidle")
                page.wait_for_timeout(2200)
                try:
                    page.wait_for_selector(".page-loading", state="detached", timeout=8000)
                except Exception:
                    pass
                page.wait_for_timeout(400)
                name = f"{slug}-{vp_name}-{theme}.png"
                page.screenshot(path=str(outdir / name), full_page=False)
                manifest.append({"file": name, "page": slug, "route": route,
                                 "viewport": vp_name, "width": w, "height": h,
                                 "theme": theme})
                log("shot", file=name)
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    log("shoot_complete", outdir=str(outdir), count=len(manifest))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    outdir = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=EXE, args=[
            "--disable-dev-shm-usage", "--no-sandbox", "--disable-gpu",
            "--single-process", "--disable-extensions", "--no-zygote"])
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        page.on("console", lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
        try:
            if mode in ("seed", "all"):
                seed(page)
            if mode in ("shoot", "all"):
                assert outdir, "shoot needs an outdir"
                themes = (sys.argv[3],) if len(sys.argv) > 3 else ("light", "dark")
                shoot(page, outdir, themes)
        finally:
            log("browser_errors", count=len(errors), errors=errors[:20])
            browser.close()
    (WORK / f"step4-{mode}-log.json").write_text(json.dumps(LOG, indent=2))


if __name__ == "__main__":
    main()
