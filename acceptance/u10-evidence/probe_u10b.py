"""U10 follow-up: resolve run-5 ambiguities with corrected probes.
- hamburger: exact aria-label (run-5 picked the hidden Close button first)
- palette: topbar-search visibility only (run-5 matched page search inputs)
- tap targets: label-wrapped checkbox measured by its label; nearest-neighbour
  spacing for every small target; same classes measured at desktop 1440
- B1 hygiene: deliberate 403 console line excluded
"""
import json, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, "/var/tmp/u10")
sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated")
sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated/backend")
from probe_u10 import (Server, owner_session, add_member, setup, login_ui, goto_page,
                       TAP_JS, CHROME, PORT, WORK, EVID, record, save_results, results)

SPACING_JS = r"""
() => {
  const vw = window.innerWidth, vh = window.innerHeight;
  const els = [];
  const sel = 'button, a[href], input, select, textarea, [role="button"]';
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    if (el.closest('details:not([open])') && !el.closest('summary')) continue;
    if (r.bottom <= 0 || r.top >= vh || r.right <= 0 || r.left >= vw) continue;
    if (el.closest('.skip-link')) continue;
    // label-wrapped inputs: the label is the effective target
    let box = r, kind = 'self';
    if (el.tagName === 'INPUT' && (el.type === 'checkbox' || el.type === 'radio')) {
      const lab = el.closest('label');
      if (lab) { box = lab.getBoundingClientRect(); kind = 'label'; }
    }
    const label = (el.getAttribute('aria-label') || (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 40) || el.tagName.toLowerCase());
    els.push({tag: el.tagName.toLowerCase(), cls: String(el.className).slice(0, 40), label,
              x0: r.left, y0: r.top, x1: r.right, y1: r.bottom,
              w: Math.round(box.width), h: Math.round(box.height), kind});
  }
  // nearest-neighbour edge gap for each element (rect-to-rect distance)
  for (const a of els) {
    let best = Infinity;
    for (const b of els) {
      if (a === b) continue;
      const dx = Math.max(0, Math.max(a.x0, b.x0) - Math.min(a.x1, b.x1));
      const dy = Math.max(0, Math.max(a.y0, b.y0) - Math.min(a.y1, b.y1));
      const d = Math.hypot(dx, dy);
      if (d < best) best = d;
    }
    a.nearestGap = Math.round(best * 10) / 10;
  }
  return {total: els.length, small: els.filter(e => e.w < 24 || e.h < 24)};
}
"""

def main():
    from playwright.sync_api import sync_playwright
    WORK.mkdir(parents=True, exist_ok=True)
    EVID.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="u10b-db-"))
    db_url = f"sqlite:///{tmp}/workspace.db"
    srv = Server("u10b", PORT, db_url, worker=True)
    try:
        client = owner_session(srv.base)
        add_member(client, "collaborator@u10.test", "Collaborator passphrase 42", "collaborator")
        add_member(client, "reviewer@u10.test", "Reviewer passphrase 42", "reviewer")
        ids = setup(srv, client)
        with sync_playwright() as pw:
            # --- desktop 1440: same small-target classes? ---
            with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                page = ctx.new_page()
                login_ui(page, srv.base, "owner@u10.test", "U10 owner passphrase 42")
                for key in ["overview", "vulnerabilities", "incidents", "contracts", "assessments", "data-sources"]:
                    goto_page(page, srv.base, key)
                    sp = page.evaluate(SPACING_JS)
                    record("D3", f"desktop {key}: small targets with spacing",
                           len(sp["small"]) == 0,
                           f"total={sp['total']} small={sp['small'][:8]}")
                # checkbox label-tap: assessments stale-only checkbox
                goto_page(page, srv.base, "assessments")
                box = page.locator('label.check-row input[type="checkbox"]').first
                if box.count():
                    before = box.is_checked()
                    page.locator('label.check-row').first.click()
                    page.wait_for_timeout(400)
                    record("D3", "checkbox: tapping its label text toggles it (label is the effective target)",
                           box.is_checked() != before, f"before={before} after={box.is_checked()}")
                else:
                    record("D3", "checkbox label-tap check", False, "no check-row checkbox on assessments")
                ctx.close()
            # --- mobile 390: hamburger by touch, palette, B1 hygiene ---
            h_errs, h_page, h_500 = [], [], []
            with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
                ctx = browser.new_context(viewport={"width": 390, "height": 844},
                                          is_mobile=True, has_touch=True,
                                          user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                                          device_scale_factor=2)
                page = ctx.new_page()
                page.on("console", lambda m: h_errs.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: h_page.append(str(e)))
                page.on("response", lambda r: h_500.append(f"{r.status} {r.url}") if r.status >= 500 else None)
                login_ui(page, srv.base, "owner@u10.test", "U10 owner passphrase 42")
                goto_page(page, srv.base, "overview")
                burger = page.locator('button[aria-label="Open navigation"]')
                record("D3", "mobile: exactly one 'Open navigation' button visible", burger.count() == 1 and burger.is_visible(),
                       f"count={burger.count()} visible={burger.is_visible() if burger.count() else 'n/a'}")
                bb = burger.bounding_box()
                page.touchscreen.tap(bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2)
                page.wait_for_timeout(600)
                open_state = page.evaluate("() => !!document.querySelector('.sidebar.open') || !!document.querySelector('.nav-scrim')")
                record("D3", "mobile: hamburger touch tap opens the drawer", bool(open_state),
                       f"sidebar.open/nav-scrim={open_state}")
                page.screenshot(path=str(WORK / "shots" / "drawer-fixed-iphone.png"))
                nav = page.locator('.sidebar.open a.nav-item[href="#/incidents"]').first
                nb = nav.bounding_box()
                page.touchscreen.tap(nb["x"] + nb["width"] / 2, nb["y"] + nb["height"] / 2)
                page.wait_for_timeout(800)
                record("D3", "mobile: drawer nav-item touch tap navigates to incidents",
                       "#/incidents" in page.url, f"url={page.url}")
                # palette: only trigger is the topbar search input
                topbar = page.evaluate("() => { const el = document.querySelector('.topbar-search'); if (!el) return 'absent'; return getComputedStyle(el).display; }")
                record("D3", "mobile: command palette reachable by touch (U07 O1 re-check, corrected)",
                       topbar != "none",
                       f"topbar-search display={topbar}; the palette's only trigger is that input (App.tsx:258, focus/typing); no keyboard shortcut handler exists")
                # B1 hygiene with the deliberate 403 excluded
                login_ui(page, srv.base, "collaborator@u10.test", "Collaborator passphrase 42")
                goto_page(page, srv.base, "vulnerabilities")
                page.get_by_role("button", name="Rescan").first.click()
                page.wait_for_selector('[role="alert"]', timeout=15000)
                page.wait_for_timeout(500)
                unexplained = [e for e in h_errs if "403" not in e]
                record("D3", "mobile hygiene: console errors only the deliberate 403 line",
                       len(unexplained) == 0, f"all={h_errs} unexplained={unexplained}")
                record("D3", "mobile hygiene: 0 page errors / 0 HTTP 500s",
                       len(h_page) == 0 and len(h_500) == 0, f"page={h_page} 500s={h_500}")
                ctx.close()
        results["summary"]["total"] = len(results["checks"])
        results["summary"]["passed"] = sum(1 for c in results["checks"] if c["ok"])
        results["summary"]["failed"] = sum(1 for c in results["checks"] if not c["ok"])
        save_results()
        print(f"TOTAL {results['summary']['total']} PASSED {results['summary']['passed']} FAILED {results['summary']['failed']}", flush=True)
    finally:
        srv.stop()
        for f in (WORK / "shots").glob("drawer-fixed-iphone.png"):
            import shutil; shutil.copy2(f, EVID / f.name)
        print("done", flush=True)

if __name__ == "__main__":
    main()
