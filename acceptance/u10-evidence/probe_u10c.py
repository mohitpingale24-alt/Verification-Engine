"""U10 follow-up 2: full small-target lists (label-aware), desktop + mobile
(drawer closed AND open). Results written to disk after each page."""
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/var/tmp/u10")
sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated")
sys.path.insert(0, "/home/hatch/workspace/eri_data_collection/integrated/backend")
from probe_u10 import (Server, owner_session, add_member, setup, login_ui, goto_page,
                       CHROME, PORT, WORK)
from probe_u10b import SPACING_JS

def main():
    from playwright.sync_api import sync_playwright
    WORK.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="u10c-db-"))
    db_url = f"sqlite:///{tmp}/workspace.db"
    srv = Server("u10c", PORT, db_url, worker=True)
    try:
        client = owner_session(srv.base)
        add_member(client, "collaborator@u10.test", "Collaborator passphrase 42", "collaborator")
        add_member(client, "reviewer@u10.test", "Reviewer passphrase 42", "reviewer")
        setup(srv, client)
        out = {}
        with sync_playwright() as pw:
            with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
                ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                page = ctx.new_page()
                login_ui(page, srv.base, "owner@u10.test", "U10 owner passphrase 42")
                for key in ["overview", "vulnerabilities", "incidents", "contracts", "assessments", "data-sources"]:
                    goto_page(page, srv.base, key)
                    sp = page.evaluate(SPACING_JS)
                    out[f"desktop-{key}"] = sp
                    print(f"desktop {key}: total={sp['total']} small={len(sp['small'])}", flush=True)
                    for s in sp["small"]:
                        print("   SMALL", s, flush=True)
                (WORK / "u10c_desktop.json").write_text(json.dumps({k: v for k, v in out.items() if k.startswith("desktop")}, indent=2))
                ctx.close()
            with pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) as browser:
                ctx = browser.new_context(viewport={"width": 390, "height": 844},
                                          is_mobile=True, has_touch=True,
                                          user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                                          device_scale_factor=2)
                page = ctx.new_page()
                login_ui(page, srv.base, "owner@u10.test", "U10 owner passphrase 42")
                for key in ["overview", "vulnerabilities", "incidents", "contracts", "assessments", "data-sources", "lab", "releases"]:
                    goto_page(page, srv.base, key)
                    sp = page.evaluate(SPACING_JS)
                    out[f"mobile-{key}"] = sp
                    print(f"mobile {key}: total={sp['total']} small={len(sp['small'])}", flush=True)
                    for s in sp["small"]:
                        print("   SMALL", s, flush=True)
                (WORK / "u10c_mobile.json").write_text(json.dumps({k: v for k, v in out.items() if k.startswith("mobile")}, indent=2))
                # drawer open at 390
                goto_page(page, srv.base, "overview")
                burger = page.locator('button[aria-label="Open navigation"]')
                bb = burger.bounding_box()
                page.touchscreen.tap(bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2)
                page.wait_for_timeout(600)
                sp = page.evaluate(SPACING_JS)
                out["mobile-drawer-open"] = sp
                print(f"mobile drawer-open: total={sp['total']} small={len(sp['small'])}", flush=True)
                for s in sp["small"]:
                    print("   SMALL", s, flush=True)
                (WORK / "u10c_drawer.json").write_text(json.dumps(sp, indent=2))
                page.screenshot(path=str(WORK / "shots" / "drawer-open-390.png"))
                ctx.close()
        print("done", flush=True)
    finally:
        srv.stop()

if __name__ == "__main__":
    main()
