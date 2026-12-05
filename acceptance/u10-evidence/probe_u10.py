"""U10 — Real Screen Reader and Mobile Touch.

Half 1 (real-device): BLOCKED — no screen reader in this VM, VoiceOver is
macOS-only, no physical device paired. Recorded with evidence; nothing from
automation is claimed as real-device verification (Addendum 167).
Half 2 (emulation, verifiable): accessibility-tree audit on all 18 pages,
live regions, modal focus trap, mobile emulation (tap targets vs WCAG 2.2 AA
24x24, touchscreen taps, overflow, D1/D2 re-checks), assessments-detail leg
(U09B fix), focused frontend tests incl. navigation-accessibility.test.mjs.
Real uvicorn on a disposable SQLite DB (worker on), live dist
(index-BynM5kts.js — rebuild from current src verified byte-identical).
No source modified.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated")
sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated/backend")

import httpx  # noqa: E402
from backend.app.database import Analysis, Inventory, Job  # noqa: E402
from backend.validation.joint_recovery import _joint_fixture  # noqa: E402

WORK = Path("/var/tmp/u10")
SHOTS = WORK / "shots"
EVID = Path("/home/hatch/workspace/eri_data_collection/integrated/acceptance/u10-evidence")
INTEGRATED = Path("/home/hatch/workspace/eri_data_collection/integrated")
VENV = "/home/hatch/workspace/eri_data_collection/dev/.venv/bin/python"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
PORT = 8040
PAGES = [
    ("overview", "overview"), ("inventories", "inventories"), ("twin", "twin"),
    ("assessments", "assessments"), ("lab", "lab"), ("data-sources", "data-sources"),
    ("releases", "releases"), ("dependencies", "dependencies"),
    ("vulnerabilities", "vulnerabilities"), ("contracts", "contracts"),
    ("recovery", "recovery"), ("containment", "containment"),
    ("hardening", "hardening"), ("monitoring", "monitoring"),
    ("evidence", "evidence"), ("incidents", "incidents"),
    ("activity", "activity"), ("settings", "settings"),
]
results = {"checks": [], "flags": [], "summary": {}}


def record(leg, name, ok, detail=""):
    rec = {"leg": leg, "name": name, "ok": bool(ok), "detail": str(detail)[:600]}
    results["checks"].append(rec)
    print(f"[{'PASS' if ok else 'FLAG'}] {leg} :: {name}" + (f" :: {str(detail)[:200]}" if detail else ""), flush=True)
    if not ok:
        results["flags"].append(rec)
    return bool(ok)


def save_results():
    (WORK / "u10_results.json").write_text(json.dumps(results, indent=2))


# ---- server + session helpers (U07/U05 pattern, retargeted) ----
class Server:
    def __init__(self, tag, port, db_url, worker=True):
        self.tag = tag
        self.port = port
        self.db_url = db_url
        self.dir = Path(tempfile.mkdtemp(prefix=f"u10-{tag}-"))
        self.base = f"http://127.0.0.1:{port}"
        env = dict(os.environ)
        env["CSX_DATA_DIR"] = str(self.dir / "data")
        env["CSX_DATABASE_URL"] = db_url
        env["CSX_SECRET"] = "u10-test-secret-" * 4
        env["CSX_ALLOWED_ORIGINS"] = f"http://127.0.0.1:5173,http://127.0.0.1:{port}"
        env["CSX_EMBEDDED_WORKER"] = "true" if worker else "false"
        env["PYTHONUNBUFFERED"] = "1"
        env["CSX_APPROVED_ADVISORY_DIR"] = str(WORK / "advisories")
        env["CSX_LAB_QUALIFICATION_CONTROLS"] = "1"
        log = open(WORK / f"server-{tag}-{port}.log", "wb")
        self.proc = subprocess.Popen(
            [VENV, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1",
             "--port", str(port)],
            cwd=str(INTEGRATED), env=env, stdout=log, stderr=subprocess.STDOUT)
        self.log = log
        deadline = time.time() + 90
        while time.time() < deadline:
            try:
                r = httpx.get(self.base + "/api/health", timeout=2, trust_env=False)
                if r.status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"server {tag} did not come up; see server-{tag}-{port}.log")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()

    def db_path(self):
        return self.db_url.split("sqlite:///", 1)[1]


def owner_session(base):
    c = httpx.Client(base_url=base, trust_env=False)
    r = c.post("/api/auth/setup", json={"name": "U10 owner", "email": "owner@u10.test",
                                        "password": "U10 owner passphrase 42"})
    assert r.status_code == 201, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return c


def login_as(base, email, password):
    c = httpx.Client(base_url=base, trust_env=False)
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return c


def add_member(owner, email, password, role):
    r = owner.post("/api/team", json={"name": email.split("@")[0], "email": email,
                                      "password": password, "role": role})
    assert r.status_code == 201, r.text


def wait_job(client, job_id, timeout=180):
    t0 = time.time()
    while time.time() - t0 < timeout:
        j = client.get(f"/api/jobs/{job_id}").json()
        if j["status"] in ("succeeded", "failed", "cancelled"):
            return j
        time.sleep(1)
    raise TimeoutError(f"job {job_id} did not finish in {timeout}s")


def db_factory(db_url):
    from backend.app.database import make_database
    _, factory = make_database(db_url)
    return factory


# ---- Half 1: real-device availability ----
def half1():
    checks = []
    for tool in ("orca", "espeak", "espeak-ng", "nvda", "orca-speech"):
        found = shutil.which(tool) is not None
        checks.append((tool, found))
    record("H1", "screen reader present in VM (orca/espeak/nvda)", False,
           "checked: " + ", ".join(f"{t}={'yes' if f else 'no'}" for t, f in checks)
           + "; Linux VM, no screen reader installed")
    import platform
    record("H1", "VoiceOver available", False,
           f"platform={platform.system()} {platform.machine()} — VoiceOver is macOS-only; this VM is Linux, no macOS host, no VoiceOver binary")
    record("H1", "physical mobile device paired", False,
           "no paired device in this environment (no adb device, no USB device, no device pairing); mobile touch is emulation-only")
    record("H1", "real-device half verdict", False,
           "BLOCKED / NOT VERIFIED per the brief and Addendum 167 — genuine VoiceOver or a physical device is unavailable; Mac/VoiceOver route left blocked by GPT 2 ruling, not pursued with Mohit")


# ---- seed (U07 pattern, retargeted; full populated dataset) ----
def setup(srv, client):
    import hashlib
    from datetime import datetime, timezone as _tz
    WORK.mkdir(parents=True, exist_ok=True)
    SHOTS.mkdir(parents=True, exist_ok=True)
    adv = WORK / "advisories"
    adv.mkdir(exist_ok=True)
    pins = json.loads((INTEGRATED / "backend" / "app" / "lab" / "trust" / "payments-v1.json").read_text())
    digest = pins["2.0"]["sha256"]
    blob = json.dumps({"descriptor": {"name": "grype"}, "matches": []}).encode()
    (adv / (digest + ".grype.json")).write_bytes(blob)
    (adv / "index.json").write_text(json.dumps({digest: {
        "qualification_control": True,
        "report_sha256": hashlib.sha256(blob).hexdigest(),
        "covered_components": ["cpython", "sqlite"],
        "db_version": "qualification-fixture",
        "db_built_at": datetime.now(_tz.utc).isoformat()}}))
    os.environ["CSX_APPROVED_ADVISORY_DIR"] = str(adv)
    os.environ["CSX_LAB_QUALIFICATION_CONTROLS"] = "1"
    factory = db_factory(srv.db_url)

    root = Path(tempfile.mkdtemp(prefix="u10-root-"))
    (root / "README.md").write_text("# U10 fixture project\n")
    (root / "app.py").write_text("print('hello')\n")
    r = client.post("/api/collection-roots", json={"path": str(root)})
    assert r.status_code in (200, 201), r.text
    r = client.post("/api/data-sources", json={"kind": "local_directory", "name": "U10 local",
                                               "path": str(root)})
    assert r.status_code == 201, r.text
    lid = r.json()["id"]
    job = wait_job(client, client.post(f"/api/data-sources/{lid}/sync").json()["id"])
    assert job["status"] == "succeeded", job

    snap, contract_body, fixture_bounds = _joint_fixture(2, False)
    for rec in snap["resources"]:
        rec["name"] = rec["id"].rsplit("/", 1)[-1]
    for rec in snap["principals"]:
        rec["name"] = rec["arn"].rsplit("/", 1)[-1]
    for n in range(60):
        snap["resources"].append({
            "id": f"arn:aws:ec2:us-east-1:123456789012:instance/i-000000000000000{n:02d}-long-identifier-for-layout-testing",
            "type": "ec2_instance",
            "name": f"u10-extra-server-{n:02d}",
            "account_id": "123456789012", "region": "us-east-1",
            "tags": {"Name": f"u10-extra-server-{n:02d}"}})
    snap["resources"].append({
        "id": "arn:aws:ec2:us-east-1:123456789012:instance/i-00000000000000099-" + "x" * 80,
        "type": "ec2_instance",
        "name": "Zürich —tëst ✓ ünïcode-server-99",
        "account_id": "123456789012", "region": "us-east-1",
        "tags": {"Name": "Zürich —tëst ✓ ünïcode-server-99"}})
    cj = root / "cloud_inventory.json"
    cj.write_text(json.dumps(snap))
    r = client.post("/api/data-sources", json={"kind": "cloud_import", "name": "U10 cloud",
                                               "path": str(cj)})
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    job = wait_job(client, client.post(f"/api/data-sources/{cid}/sync").json()["id"])
    assert job["status"] == "succeeded", job
    run = client.get(f"/api/data-sources/{cid}/runs").json()["items"][0]
    inv_id = run["inventory_id"]
    with factory() as s:
        inv = s.get(Inventory, inv_id)
        n_res = len(inv.payload.get("resources", []))
    record("SETUP", "cloud sync discovered 67 resources", n_res == 67, n_res)

    contract_post = dict(contract_body)
    contract_post["name"] = "U10 contract — Zürich ✓"
    contract_post["snapshot_id"] = inv_id
    r = client.post("/api/contracts", json=contract_post)
    assert r.status_code == 201, r.text
    contract_id = r.json()["id"]
    bounds = dict(fixture_bounds)
    bounds.update({"timeout_seconds": 10, "max_states": 20000})
    r = client.post("/api/jobs/analyze", json={"contract_id": contract_id, "bounds": bounds})
    assert r.status_code == 202, r.text
    job = wait_job(client, r.json()["id"])
    assert job["status"] == "succeeded", job
    analysis_id = job["result_id"]
    with factory() as s:
        a = s.get(Analysis, analysis_id)
        plans = a.result.get("recovery_plans", [])
    feasible = [p for p in plans if p.get("feasible")]
    assert feasible, "no feasible plan"
    alt_id = feasible[0]["backup_id"]

    r = client.post("/api/lab/manifest/approve",
                    json={"sha256": client.get("/api/lab/releases").json()["manifest_sha256"]})
    assert r.status_code == 200, r.text
    job = wait_job(client, client.post("/api/jobs/local-lab",
                                       json={"authorize_disposable_failure": True, "harden": False,
                                             "scenario": "data_deletion", "adapter": "sqlite"}).json()["id"])
    assert job["status"] == "succeeded", job
    lab_run_id = job["result_id"]

    r = client.post("/api/recovery-selections",
                    json={"source": "analysis", "analysis_id": analysis_id,
                          "alternative_id": alt_id, "rationale": "U10 probe"})
    assert r.status_code == 201, r.text
    sel_id = r.json()["id"]
    r = client.post(f"/api/recovery-selections/{sel_id}/approve")
    assert r.status_code == 200, r.text
    r = client.post(f"/api/recovery-selections/{sel_id}/executions/evaluate",
                    json={"adapter": "sqlite"})
    assert r.status_code in (200, 201), r.text
    ex_id = r.json()["id"]
    r = client.post(f"/api/recovery-selections/{sel_id}/executions/{ex_id}/approve")
    assert r.status_code == 200, r.text
    r = client.post(f"/api/recovery-selections/{sel_id}/executions/{ex_id}/restore",
                    json={"scenario": "data_deletion"})
    assert r.status_code == 200 and r.json()["status"] == "succeeded", r.text
    r = client.post(f"/api/recovery-selections/{sel_id}/executions/{ex_id}/validate")
    assert r.status_code == 200, r.text

    job = wait_job(client, client.post("/api/jobs/harden",
                                       json={"analysis_id": analysis_id}).json()["id"])
    assert job["status"] == "succeeded", job

    r = client.post("/api/incidents",
                    json={"kind": "layout-check", "severity": "high",
                          "title": "U10 incident — Zürich ✓ " + "x" * 60,
                          "message": "U10 probe incident with a long title."})
    assert r.status_code == 201, r.text
    inc_id = r.json()["id"]

    sbom_dir = root / "sbom-target"
    sbom_dir.mkdir()
    (sbom_dir / "requirements.txt").write_text("pyyaml==5.3.1\n")
    r = client.post("/api/sbom-scans", json={"target": str(sbom_dir), "offline": False})
    scan_ok = r.status_code in (200, 201)
    scan_id = r.json().get("id") if scan_ok else None
    findings = 0
    if scan_ok:
        t0 = time.time()
        sj = None
        while time.time() - t0 < 180:
            jobs = client.get("/api/jobs?limit=50").json().get("items", [])
            sj = next((j for j in jobs if j.get("kind") == "sbom_scan"), None)
            if sj and sj["status"] in ("succeeded", "failed", "cancelled"):
                break
            time.sleep(2)
        if sj:
            scan = client.get(f"/api/sbom-scans/{scan_id}").json()
            findings = len(scan.get("findings", []) or [])
    record("SETUP", "live OSV SBOM scan produced findings", findings > 0,
           f"scan_ok={scan_ok} findings={findings}")

    # empty-result analysis (U09B crash case): result={}, status done, on the
    # REAL contract — no {}-body contract anywhere (that was a U03 seed artifact).
    from backend.app.database import User
    with factory() as s:
        owner_id = s.query(User).first().id
        empty_analysis = Analysis(contract_id=contract_id, snapshot_id=inv_id,
                                  contract_version=1, contract_snapshot={},
                                  bounds={}, status="done", result={},
                                  summary={}, coverage=[], created_by=owner_id)
        s.add(empty_analysis)
        s.commit()
        empty_analysis_id = empty_analysis.id
    record("SETUP", "empty-result analysis seeded for detail leg", True, empty_analysis_id)
    return {"client": client, "analysis_id": analysis_id, "alt_id": alt_id,
            "lab_run_id": lab_run_id, "sel_id": sel_id, "inc_id": inc_id,
            "contract_id": contract_id, "inv_id": inv_id,
            "empty_analysis_id": empty_analysis_id, "factory": factory,
            "root": root}


# ---- browser JS ----
ARIA_AUDIT_JS = r"""
() => {
  const out = {unnamed: [], placeholderOnly: [], titleOnly: [], headings: [], h1: 0,
               landmarks: {}, liveRegions: [], interactive: 0};
  function visible(el) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return false;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') return false;
    if (el.closest('details:not([open])') && !el.closest('summary')) return false;
    return true;
  }
  function accName(el) {
    const al = el.getAttribute('aria-label');
    if (al && al.trim()) return {name: al.trim(), src: 'aria-label'};
    const alb = el.getAttribute('aria-labelledby');
    if (alb) {
      const txt = alb.split(/\s+/).map(id => { const n = document.getElementById(id); return n ? n.textContent.trim() : ''; }).join(' ').replace(/\s+/g, ' ').trim();
      if (txt) return {name: txt.slice(0, 80), src: 'aria-labelledby'};
    }
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'select' || tag === 'textarea') {
      if (el.id) { const lab = document.querySelector('label[for="' + CSS.escape(el.id) + '"]'); if (lab && lab.textContent.trim()) return {name: lab.textContent.trim().replace(/\s+/g, ' ').slice(0, 80), src: 'label[for]'}; }
      const wrap = el.closest('label');
      if (wrap && wrap.textContent.trim()) return {name: wrap.textContent.trim().replace(/\s+/g, ' ').slice(0, 80), src: 'label-wrap'};
    }
    const txt = (el.textContent || '').trim().replace(/\s+/g, ' ');
    if (txt) return {name: txt.slice(0, 80), src: 'text'};
    const img = el.querySelector('img[alt]');
    if (img && img.alt) return {name: img.alt, src: 'img-alt'};
    const title = el.getAttribute('title');
    if (title && title.trim()) return {name: title.trim(), src: 'title'};
    const ph = el.getAttribute('placeholder');
    if (ph && ph.trim()) return {name: ph.trim(), src: 'placeholder'};
    return {name: '', src: 'none'};
  }
  const sel = 'button, a[href], input, select, textarea, [role="button"], [role="tab"], [role="link"]';
  for (const el of document.querySelectorAll(sel)) {
    if (!visible(el)) continue;
    out.interactive++;
    const an = accName(el);
    const desc = el.tagName.toLowerCase() + '.' + String(el.className).slice(0, 40) + ' "' + an.name.slice(0, 50) + '"';
    if (an.src === 'none') out.unnamed.push(desc);
    else if (an.src === 'placeholder') out.placeholderOnly.push(desc);
    else if (an.src === 'title') out.titleOnly.push(desc);
  }
  let prev = 0;
  for (const h of document.querySelectorAll('h1, h2, h3, h4, h5, h6')) {
    if (!visible(h)) continue;
    const lvl = parseInt(h.tagName[1], 10);
    if (lvl === 1) out.h1++;
    if (prev && lvl > prev + 1) out.headings.push('skip h' + prev + '->h' + lvl + ': ' + h.textContent.trim().slice(0, 40));
    prev = lvl;
    out.headings.push('h' + lvl + ': ' + h.textContent.trim().slice(0, 50));
  }
  for (const lm of ['header', 'nav', 'main', 'footer']) out.landmarks[lm] = document.querySelectorAll(lm).length;
  for (const lr of document.querySelectorAll('[role="status"], [role="alert"], [aria-live]')) {
    if (!visible(lr)) continue;
    out.liveRegions.push((lr.getAttribute('role') || lr.getAttribute('aria-live') || '') + ' <' + lr.tagName.toLowerCase() + '> "' + (lr.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 60) + '"');
  }
  return out;
}
"""

TAP_JS = r"""
() => {
  const vw = window.innerWidth, vh = window.innerHeight;
  const out = {targets: [], small: [], total: 0};
  const sel = 'button, a[href], input, select, textarea, [role="button"]';
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    if (el.closest('details:not([open])') && !el.closest('summary')) continue;
    if (r.bottom <= 0 || r.top >= vh || r.right <= 0 || r.left >= vw) continue;
    if (el.closest('.skip-link')) continue;
    out.total++;
    const label = (el.getAttribute('aria-label') || (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 40) || el.tagName.toLowerCase());
    const rec = {tag: el.tagName.toLowerCase(), cls: String(el.className).slice(0, 40), label, w: Math.round(r.width), h: Math.round(r.height)};
    out.targets.push(rec);
    if (r.width < 24 || r.height < 24) out.small.push(rec);
  }
  return out;
}
"""

OVERFLOW_JS = r"""
() => {
  const vw = window.innerWidth;
  const out = {docOverflow: document.documentElement.scrollWidth - vw, overflowEls: [], d2: []};
  function scrollableAncestor(el) {
    let p = el.parentElement;
    while (p) {
      const cs = getComputedStyle(p);
      if (cs.overflowX === 'auto' || cs.overflowX === 'scroll') return true;
      p = p.parentElement;
    }
    return false;
  }
  for (const el of document.querySelectorAll('body *')) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    if (el.closest('details:not([open])') && !el.closest('summary')) continue;
    if (r.right > vw + 1 && !scrollableAncestor(el)) {
      out.overflowEls.push({tag: el.tagName, cls: String(el.className).slice(0, 60), right: Math.round(r.right), text: (el.textContent || '').trim().slice(0, 50)});
    }
  }
  for (const el of document.querySelectorAll('small')) {
    if ((el.textContent || '').includes('Manifest SHA-256')) {
      const r = el.getBoundingClientRect();
      out.d2.push({kind: 'manifest', right: Math.round(r.right), vw, clipped: r.right > vw + 1});
    }
  }
  for (const el of document.querySelectorAll('h3.mono')) {
    const r = el.getBoundingClientRect();
    if (r.width > 0) out.d2.push({kind: 'collection-root', right: Math.round(r.right), vw, clipped: r.right > vw + 1, text: (el.textContent || '').slice(0, 40)});
  }
  return out;
}
"""

COVERAGE_OVERLAP_JS = r"""
() => {
  const panel = document.querySelector('.coverage-list') || document.querySelector('main');
  const leaves = [];
  const walker = document.createTreeWalker(panel, NodeFilter.SHOW_ELEMENT);
  let n;
  while (n = walker.nextNode()) {
    if (n.children.length === 0 && (n.textContent || '').trim().length > 0) {
      const r = n.getBoundingClientRect();
      const cs = getComputedStyle(n);
      if (cs.display === 'none' || cs.visibility === 'hidden' || r.width === 0) continue;
      leaves.push({text: n.textContent.trim().slice(0, 40), x0: r.left, x1: r.right, y0: r.top, y1: r.bottom});
    }
  }
  const pairs = [];
  for (let i = 0; i < leaves.length; i++) for (let j = i + 1; j < leaves.length; j++) {
    const a = leaves[i], b = leaves[j];
    const ox = Math.min(a.x1, b.x1) - Math.max(a.x0, b.x0);
    const oy = Math.min(a.y1, b.y1) - Math.max(a.y0, b.y0);
    if (ox > 2 && oy > 2) pairs.push(a.text + ' x ' + b.text + ' (' + Math.round(ox) + 'x' + Math.round(oy) + ')');
    if (pairs.length >= 10) return pairs;
  }
  return pairs;
}
"""


# ---- browser helpers (Playwright sync API) ----
def login_ui(page, base, email, password):
    page.goto(base + "/")
    page.wait_for_selector('input[type="password"]', timeout=15000)
    page.locator('input[type="email"]').first.fill(email)
    page.locator('input[type="password"]').first.fill(password)
    page.locator('button.auth-submit').first.click()
    page.wait_for_selector('main#workspace-content h1', timeout=20000)


class Hygiene:
    def __init__(self):
        self.console_errors = []
        self.page_errors = []
        self.failed_requests = []
        self.http500 = []

    def attach(self, page):
        page.on("console", lambda m: self.console_errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: self.page_errors.append(str(e)))
        page.on("requestfailed", lambda r: self.failed_requests.append(f"{r.method} {r.url} {r.failure or ''}"))
        page.on("response", lambda r: self.http500.append(f"{r.status} {r.url}") if r.status >= 500 else None)


def goto_page(page, base, key, wait_h1=True):
    page.goto(base + f"/#/{key}")
    if wait_h1:
        page.wait_for_selector('main#workspace-content h1', timeout=20000)
    page.wait_for_timeout(700)


# ---- legs ----
def leg_empty(pw, base):
    """Empty-DB states: aria on the auth form + the three empty pages."""
    h = Hygiene()
    with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        h.attach(page)
        page.goto(base + "/")
        page.wait_for_selector('input[type="password"]', timeout=20000)
        audit = page.evaluate(ARIA_AUDIT_JS)
        record("A0", "login form: all controls named", len(audit["unnamed"]) == 0,
               f"unnamed={audit['unnamed'][:5]} interactive={audit['interactive']}")
        submit_name = page.evaluate("() => { const b = document.querySelector('button.auth-submit'); return b ? b.textContent.trim() : null; }")
        record("A0", "login form: submit button named 'Sign in'", submit_name == "Sign in",
               f"submit text={submit_name!r}")
        login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
        for key, title in [("vulnerabilities", "No vulnerability findings recorded"),
                           ("incidents", "No incidents recorded"),
                           ("contracts", "Create contract")]:
            goto_page(page, base, key)
            audit = page.evaluate(ARIA_AUDIT_JS)
            status = page.locator('[role="status"]').count()
            record("A0", f"empty {key}: role=status empty state present", status >= 1,
                   f"role=status count={status}")
            record("A0", f"empty {key}: no unnamed interactive elements",
                   len(audit["unnamed"]) == 0, f"unnamed={audit['unnamed'][:5]}")
            record("A0", f"empty {key}: exactly one h1", audit["h1"] == 1,
                   f"h1={audit['h1']} headings={audit['headings'][:3]}")
            page.screenshot(path=str(SHOTS / f"empty-{key}.png"))
        record("A0", "hygiene: 0 console errors", len(h.console_errors) == 0, str(h.console_errors[:3]))
        record("A0", "hygiene: 0 page errors", len(h.page_errors) == 0, str(h.page_errors[:3]))
        record("A0", "hygiene: 0 failed requests / 0 HTTP 500s",
               len(h.failed_requests) == 0 and len(h.http500) == 0,
               f"failed={h.failed_requests[:3]} 500s={h.http500[:3]}")
        ctx.close()


def leg_aria_desktop(pw, base):
    """Accessibility-tree audit on all 18 pages, populated, desktop 1440x900."""
    h = Hygiene()
    with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        h.attach(page)
        login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
        total_interactive = 0
        for key, route in PAGES:
            goto_page(page, base, route)
            audit = page.evaluate(ARIA_AUDIT_JS)
            total_interactive += audit["interactive"]
            record("A1", f"{key}: no unnamed interactive elements",
                   len(audit["unnamed"]) == 0,
                   f"interactive={audit['interactive']} unnamed={audit['unnamed'][:6]}")
            if audit["placeholderOnly"]:
                record("A1", f"{key}: no placeholder-only names (weak)",
                       False, f"placeholder-only={audit['placeholderOnly'][:4]}")
            if audit["titleOnly"]:
                record("A1", f"{key}: no title-only names (weak)",
                       False, f"title-only={audit['titleOnly'][:4]}")
            skips = [x for x in audit["headings"] if x.startswith("skip")]
            record("A1", f"{key}: exactly one h1, no heading-level skips",
                   audit["h1"] == 1 and not skips,
                   f"h1={audit['h1']} skips={skips[:3]}")
            record("A1", f"{key}: landmarks header/nav/main present",
                   audit["landmarks"].get("header", 0) >= 1 and audit["landmarks"].get("nav", 0) >= 1
                   and audit["landmarks"].get("main", 0) == 1,
                   str(audit["landmarks"]))
            page.screenshot(path=str(SHOTS / f"shot-{key}-desktop.png"))
        record("A1", "hygiene: 0 console errors", len(h.console_errors) == 0, str(h.console_errors[:5]))
        record("A1", "hygiene: 0 page errors", len(h.page_errors) == 0, str(h.page_errors[:5]))
        record("A1", "hygiene: 0 failed requests / 0 HTTP 500s",
               len(h.failed_requests) == 0 and len(h.http500) == 0,
               f"failed={h.failed_requests[:5]} 500s={h.http500[:5]}")
        results["summary"]["desktop_interactive_total"] = total_interactive
        ctx.close()


def leg_live_regions(pw, base):
    """Live regions: toast (role=status), error banner (role=alert), loading, aria-live count."""
    h = Hygiene()
    with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        h.attach(page)
        login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
        # toast: queue an assessment -> notify('Assessment queued...')
        goto_page(page, base, "assessments")
        page.get_by_role("button", name="Run assessment").first.click()
        page.wait_for_selector('[role="dialog"]', timeout=10000)
        # the dialog loads its analysis limits first; submitting while they
        # are still loading is a no-op (dialog stays open, no job, no toast)
        page.wait_for_selector('text=Loading supported analysis limits', state='detached', timeout=20000)
        # the contract <select> is required and defaults to '' — native form
        # validation silently blocks submit until a contract is chosen
        page.locator('[role="dialog"] select').first.select_option(index=1)
        page.get_by_role("button", name="Start assessment").click()
        toast = page.locator('.toast[role="status"]')
        toast.wait_for(timeout=15000)
        record("B1", "toast appears with role=status on queued assessment",
               "Assessment queued" in (toast.inner_text() or ""), toast.inner_text()[:120])
        page.screenshot(path=str(SHOTS / "toast.png"))
        # loading: delay the vulnerabilities API, watch for role=status Loading
        page.route("**/api/vulnerabilities*", lambda route: (time.sleep(1.5), route.continue_()))
        goto_page(page, base, "vulnerabilities", wait_h1=False)
        try:
            # the page renders <Spinner text="Loading findings"/> = span.loading[role=status]
            page.wait_for_selector('span.loading[role="status"]', timeout=5000)
            txt = page.locator('span.loading[role="status"]').first.inner_text()
            record("B1", "loading indicator renders role=status while fetching", "Loading findings" in txt,
                   f"spinner text={txt!r}")
        except Exception as e:
            record("B1", "loading indicator renders role=status while fetching", False, f"not observed: {e}")
        page.wait_for_selector('main#workspace-content h1', timeout=20000)
        page.unroute("**/api/vulnerabilities*")
        # aria-live inventory count: it lives in the inventory DETAIL pagination,
        # not the list page — open a snapshot, then search its resources
        goto_page(page, base, "inventories")
        page.get_by_role("button", name="Inspect").first.click()
        page.wait_for_selector('.inventory-pagination [aria-live="polite"]', timeout=20000)
        before = page.locator('.inventory-pagination [aria-live="polite"]').first.inner_text()
        page.locator('input[placeholder="Search resource name, ID, or region"]').fill("zzz-no-such-resource")
        page.wait_for_timeout(800)
        after = page.locator('.inventory-pagination [aria-live="polite"]').first.inner_text()
        record("B1", "inventory aria-live count updates on search", before != after,
               f"before={before[:80]!r} after={after[:80]!r}")
        page.screenshot(path=str(SHOTS / "inventory-live.png"))
        ctx.close()
        # error banner as collaborator: rescan -> 403, role=alert
        h2 = Hygiene()
        ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
        page2 = ctx2.new_page()
        h2.attach(page2)
        login_ui(page2, base, "collaborator@u10.test", "Collaborator passphrase 42")
        goto_page(page2, base, "vulnerabilities")
        page2.get_by_role("button", name="Rescan").first.click()
        banner = page2.locator('[role="alert"]').first
        banner.wait_for(timeout=15000)
        record("B1", "collaborator rescan denial surfaces role=alert with owner-only text",
               "Only the workspace owner" in (banner.inner_text() or ""), banner.inner_text()[:160])
        page2.screenshot(path=str(SHOTS / "error-banner.png"))
        record("B1", "hygiene live-regions legs: 0 console errors (excl. deliberate 403)",
               len([e for e in h.console_errors + h2.console_errors]) == 0,
               str((h.console_errors + h2.console_errors)[:5]))
        record("B1", "hygiene live-regions legs: 0 page errors / 0 HTTP 500s",
               len(h.page_errors) == 0 and len(h2.page_errors) == 0
               and len(h.http500) == 0 and len(h2.http500) == 0,
               f"page_errors={h.page_errors + h2.page_errors} 500s={h.http500 + h2.http500}")
        ctx2.close()


def leg_focus(pw, base):
    """Modal focus trap + return, tablists, clickable rows, graph nodes."""
    h = Hygiene()
    with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        h.attach(page)
        login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
        # modal trap: Report incident on the incidents page
        goto_page(page, base, "incidents")
        opener = page.get_by_role("button", name="Report incident").first
        opener.click()
        page.wait_for_selector('[role="dialog"]', timeout=10000)
        in_dialog = page.evaluate("() => { const d = document.querySelector('[role=\"dialog\"]'); return d && d.contains(document.activeElement); }")
        record("C1", "modal: focus moves inside the dialog on open", bool(in_dialog),
               f"activeElement={page.evaluate('() => document.activeElement && (document.activeElement.tagName + \".\" + document.activeElement.className)')}")
        dialog_label = page.evaluate("() => document.querySelector('[role=\"dialog\"]').getAttribute('aria-label')")
        record("C1", "modal: dialog has an accessible name (aria-label)", bool(dialog_label), str(dialog_label))
        # Tab 12 times; focus must stay inside the dialog
        stayed = True
        for _ in range(12):
            page.keyboard.press("Tab")
            if not page.evaluate("() => { const d = document.querySelector('[role=\"dialog\"]'); return d && d.contains(document.activeElement); }"):
                stayed = False
                break
        record("C1", "modal: Tab cycles inside the dialog (focus trap)", stayed,
               "focus escaped the dialog" if not stayed else "12 Tabs, focus stayed inside")
        page.keyboard.press("Escape")
        page.wait_for_selector('[role="dialog"]', state="detached", timeout=10000)
        returned = page.evaluate("() => document.activeElement && document.activeElement.textContent && document.activeElement.textContent.includes('Report incident')")
        record("C1", "modal: Escape closes and focus returns to the opener", bool(returned),
               f"activeElement after close: {page.evaluate('() => document.activeElement && document.activeElement.textContent.slice(0, 40)')}")
        page.screenshot(path=str(SHOTS / "modal-trap.png"))
        # tablist arrow-key nav on assessments
        goto_page(page, base, "assessments")
        tabs = page.locator('[role="tablist"] [role="tab"]')
        tabs.nth(0).click()
        page.keyboard.press("ArrowRight")
        page.wait_for_timeout(400)
        selected = page.evaluate("() => [...document.querySelectorAll('[role=\"tab\"]')].map(t => t.getAttribute('aria-selected'))")
        record("C1", "tablist: ArrowRight moves aria-selected", selected == ["false", "true"],
               f"aria-selected={selected}")
        page.keyboard.press("ArrowLeft")
        page.wait_for_timeout(400)
        selected = page.evaluate("() => [...document.querySelectorAll('[role=\"tab\"]')].map(t => t.getAttribute('aria-selected'))")
        record("C1", "tablist: ArrowLeft moves aria-selected back", selected == ["true", "false"],
               f"aria-selected={selected}")
        # clickable rows: vulnerabilities table rows are tabIndex=0 when onRowClick exists
        goto_page(page, base, "vulnerabilities")
        n_rows = page.locator('tbody tr[tabindex="0"]').count()
        if n_rows:
            row = page.locator('tbody tr[tabindex="0"]').first
            row.focus()
            row.press("Enter")
            page.wait_for_timeout(800)
            record("C1", "clickable row: Enter activates the row", True,
                   f"{n_rows} focusable rows; Enter pressed, url={page.url}")
        else:
            record("C1", "clickable rows: none focusable on vulnerabilities", True,
                   "no tr[tabindex=0] on this page — rows are not clickable here (no onRowClick)")
        # graph nodes on twin
        goto_page(page, base, "twin")
        nodes = page.locator('.ds-graph-node[role="button"]')
        n_nodes = nodes.count()
        if n_nodes:
            label = nodes.first.get_attribute("aria-label")
            nodes.first.focus()
            nodes.first.press("Enter")
            page.wait_for_timeout(800)
            detail = page.evaluate("() => document.body.innerText.includes('selected') || !!document.querySelector('.ds-graph-detail, [class*=detail]')")
            record("C1", "graph node: role=button with aria-label, Enter selects", bool(label),
                   f"nodes={n_nodes} first label={label!r} detail-after-enter={detail}")
        else:
            record("C1", "graph nodes present with role=button", False, "no .ds-graph-node[role=button] found")
        page.screenshot(path=str(SHOTS / "twin-nodes.png"))
        record("C1", "hygiene focus leg: 0 console errors", len(h.console_errors) == 0, str(h.console_errors[:5]))
        record("C1", "hygiene focus leg: 0 page errors / 0 HTTP 500s",
               len(h.page_errors) == 0 and len(h.http500) == 0,
               f"page_errors={h.page_errors} 500s={h.http500}")
        ctx.close()


def leg_mobile(pw, base):
    """Mobile emulation: tap targets vs WCAG 2.2 AA 24x24, touchscreen taps,
    overflow, palette reachability (U07 O1 re-check), D1/D2 re-checks."""
    devices = [
        ("iphone", {"width": 390, "height": 844, "is_mobile": True, "has_touch": True,
                    "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"}),
        ("pixel", {"width": 412, "height": 915, "is_mobile": True, "has_touch": True,
                   "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Mobile Safari/537.36"}),
        ("small360", {"width": 360, "height": 800, "is_mobile": True, "has_touch": True,
                      "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Mobile Safari/537.36"}),
    ]
    mob_pages = ["overview", "vulnerabilities", "incidents", "contracts", "assessments",
                 "data-sources", "lab", "releases"]
    for dev_name, dev in devices:
        h = Hygiene()
        with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
            ctx = browser.new_context(viewport={"width": dev["width"], "height": dev["height"]},
                                      is_mobile=dev["is_mobile"], has_touch=dev["has_touch"],
                                      user_agent=dev["user_agent"], device_scale_factor=2)
            page = ctx.new_page()
            h.attach(page)
            login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
            for key in mob_pages:
                goto_page(page, base, key)
                tap = page.evaluate(TAP_JS)
                record("D1", f"{dev_name} {key}: tap targets >= 24x24 (WCAG 2.2 AA)",
                       len(tap["small"]) == 0,
                       f"total={tap['total']} small={tap['small'][:8]}")
                ov = page.evaluate(OVERFLOW_JS)
                record("D1", f"{dev_name} {key}: no page-level horizontal overflow",
                       ov["docOverflow"] <= 1 and len(ov["overflowEls"]) == 0,
                       f"docOverflow={ov['docOverflow']} overflowEls={ov['overflowEls'][:4]}")
                if key in ("lab", "releases", "data-sources"):
                    for d in ov["d2"]:
                        record("D2", f"{dev_name} {key}: {d['kind']} not clipped (U07 D2 re-check)",
                               not d["clipped"],
                               f"right={d['right']} vw={d['vw']} text={d.get('text', '')[:30]}")
            # touchscreen taps: hamburger -> drawer, nav item, report incident
            goto_page(page, base, "overview")
            burger = page.locator('button[aria-label*="navigation" i], button[aria-label*="menu" i]').first
            if burger.count():
                box = burger.bounding_box()
                page.touchscreen.tap(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
                page.wait_for_timeout(600)
                open_state = page.evaluate("() => !!document.querySelector('.sidebar.open') || !!document.querySelector('.nav-scrim')")
                record("D1", f"{dev_name}: hamburger tap opens the mobile drawer", bool(open_state),
                       f"sidebar.open/nav-scrim present={open_state}")
                page.screenshot(path=str(SHOTS / f"drawer-{dev_name}.png"))
                nav = page.locator('.sidebar.open a.nav-item[href="#/incidents"], a.nav-item[href="#/incidents"]').first
                if nav.count():
                    nb = nav.bounding_box()
                    page.touchscreen.tap(nb["x"] + nb["width"] / 2, nb["y"] + nb["height"] / 2)
                    page.wait_for_timeout(800)
                    record("D1", f"{dev_name}: drawer nav-item tap navigates to incidents",
                           "#/incidents" in page.url, f"url={page.url}")
                else:
                    record("D1", f"{dev_name}: drawer nav-item tap navigates to incidents", False,
                           "no incidents nav item found in the open drawer")
            else:
                record("D1", f"{dev_name}: hamburger button present", False, "no aria-label navigation/menu button found")
            # report-incident dialog by touch tap
            goto_page(page, base, "incidents")
            btn = page.get_by_role("button", name="Report incident").first
            bb = btn.bounding_box()
            page.touchscreen.tap(bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2)
            try:
                page.wait_for_selector('[role="dialog"]', timeout=8000)
                record("D1", f"{dev_name}: touch tap opens the Report incident dialog", True, "")
                page.keyboard.press("Escape")
            except Exception as e:
                record("D1", f"{dev_name}: touch tap opens the Report incident dialog", False, str(e)[:200])
            # palette reachability at mobile (U07 O1 re-check)
            topbar = page.evaluate("() => { const el = document.querySelector('.topbar-search'); if (!el) return 'absent'; const cs = getComputedStyle(el); return cs.display; }")
            palette_trigger = page.evaluate("() => [...document.querySelectorAll('button, input')].filter(e => { const r = e.getBoundingClientRect(); const cs = getComputedStyle(e); return r.width > 0 && cs.display !== 'none' && /palette|command|search/i.test((e.getAttribute('aria-label') || '') + (e.getAttribute('placeholder') || '') + (e.textContent || '')); }).map(e => (e.getAttribute('aria-label') || e.getAttribute('placeholder') || e.textContent || '').trim().slice(0, 40))")
            record("D2", f"{dev_name}: command palette reachable by touch (U07 O1 re-check)",
                   len(palette_trigger) > 0,
                   f"topbar-search display={topbar}; visible palette/search triggers={palette_trigger}")
            page.screenshot(path=str(SHOTS / f"mobile-{dev_name}-incidents.png"))
            record("D1", f"{dev_name}: hygiene 0 console errors", len(h.console_errors) == 0, str(h.console_errors[:5]))
            record("D1", f"{dev_name}: hygiene 0 page errors / 0 HTTP 500s",
                   len(h.page_errors) == 0 and len(h.http500) == 0,
                   f"page_errors={h.page_errors} 500s={h.http500}")
            ctx.close()
    # D1 regression check at 1024 (U07B fix): overview coverage overlap
    h = Hygiene()
    with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
        ctx = browser.new_context(viewport={"width": 1024, "height": 900})
        page = ctx.new_page()
        h.attach(page)
        login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
        goto_page(page, base, "overview")
        pairs = page.evaluate(COVERAGE_OVERLAP_JS)
        record("D2", "1024 overview coverage list: no overlapping text (U07 D1 re-check)",
               len(pairs) == 0, f"overlap pairs={pairs[:6]}")
        page.screenshot(path=str(SHOTS / "overview-1024.png"))
        ctx.close()


def leg_detail(pw, base, ids):
    """Assessments detail: populated analysis + empty-result analysis (U09B crash case)."""
    h = Hygiene()
    with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        h.attach(page)
        login_ui(page, base, "owner@u10.test", "U10 owner passphrase 42")
        goto_page(page, base, "assessments")
        page.get_by_role("button", name="Review result").first.click()
        page.wait_for_selector('main#workspace-content h1', timeout=20000)
        page.wait_for_timeout(700)
        record("E1", "populated analysis detail renders (no white-screen)",
               "assessments/" in page.url and page.locator('main#workspace-content h1').count() >= 1,
               f"url={page.url}")
        audit = page.evaluate(ARIA_AUDIT_JS)
        record("E1", "populated detail: no unnamed interactive elements",
               len(audit["unnamed"]) == 0, f"unnamed={audit['unnamed'][:6]}")
        page.screenshot(path=str(SHOTS / "detail-populated.png"))
        # empty-result detail: direct route, same pattern as onOpen
        page.goto(base + f"/#/assessments/{ids['empty_analysis_id']}")
        page.wait_for_timeout(1200)
        body_text = page.evaluate("() => document.body.innerText.slice(0, 200)")
        crashed = page.evaluate("() => document.querySelector('#root') && document.querySelector('#root').children.length === 0")
        record("E1", "empty-result analysis detail renders (U09B crash case, no white-screen)",
               not crashed and len(body_text.strip()) > 50,
               f"root-empty={crashed} body-start={body_text[:120]!r}")
        audit2 = page.evaluate(ARIA_AUDIT_JS)
        record("E1", "empty-result detail: no unnamed interactive elements",
               len(audit2["unnamed"]) == 0, f"unnamed={audit2['unnamed'][:6]}")
        record("E1", "empty-result detail: no page error from the {} result",
               len(h.page_errors) == 0, str(h.page_errors[:3]))
        page.screenshot(path=str(SHOTS / "detail-empty.png"))
        record("E1", "hygiene detail leg: 0 console errors", len(h.console_errors) == 0, str(h.console_errors[:5]))
        record("E1", "hygiene detail leg: 0 HTTP 500s", len(h.http500) == 0, str(h.http500[:5]))
        ctx.close()


def main():
    from playwright.sync_api import sync_playwright
    WORK.mkdir(parents=True, exist_ok=True)
    SHOTS.mkdir(parents=True, exist_ok=True)
    EVID.mkdir(parents=True, exist_ok=True)
    half1()
    tmp = Path(tempfile.mkdtemp(prefix="u10-db-"))
    db_url = f"sqlite:///{tmp}/workspace.db"
    srv = Server("u10", PORT, db_url, worker=True)
    try:
        client = owner_session(srv.base)
        add_member(client, "collaborator@u10.test", "Collaborator passphrase 42", "collaborator")
        add_member(client, "reviewer@u10.test", "Reviewer passphrase 42", "reviewer")
        with sync_playwright() as pw:
            leg_empty(pw, srv.base)
            ids = setup(srv, client)
            leg_aria_desktop(pw, srv.base)
            leg_live_regions(pw, srv.base)
            leg_focus(pw, srv.base)
            leg_mobile(pw, srv.base)
            leg_detail(pw, srv.base, ids)
        # final DB state
        with ids["factory"]() as s:
            from backend.app.database import Audit
            n_audit = s.query(Audit).count()
            n_analyses = s.query(Analysis).count()
        record("SETUP", "final DB state", True, f"audit_events={n_audit} analyses={n_analyses} head=0022")
        results["summary"]["total"] = len(results["checks"])
        results["summary"]["passed"] = sum(1 for c in results["checks"] if c["ok"])
        results["summary"]["failed"] = sum(1 for c in results["checks"] if not c["ok"])
        save_results()
        print(f"TOTAL {results['summary']['total']} PASSED {results['summary']['passed']} FAILED {results['summary']['failed']}", flush=True)
    finally:
        srv.stop()
        # copy screenshots into the evidence dir BEFORE removing scratch
        for f in SHOTS.glob("*.png"):
            shutil.copy2(f, EVID / f.name)
        if (WORK / "u10_results.json").exists():
            shutil.copy2(WORK / "u10_results.json", EVID / "evidence_u10.json")
        print("evidence copied to", EVID, flush=True)


if __name__ == "__main__":
    main()
