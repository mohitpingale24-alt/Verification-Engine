#!/usr/bin/env python3
"""B2 dry-run: ExposureManagement findings-row focus test (Hold 16/17 focus-pause).

VM only, mock harness. Vite serving run-h15-17/ on 5173, mock backend on 8020
(recorded P7 probe graph, 2 release-level findings). Playwright Chromium 139.
No source edits, no Mac touch. The mock is a TEST HARNESS, not a live backend.

Checks (per B2-EXPOSURE-FOCUS-PREP.md, corrected for the Hold 16/17 focus-pause):
  1. Page loads, Findings tab shows 2 rows.
  2. Click the first findings row -> row focused, inspector shows that finding.
  3. WHILE FOCUSED (6 s, past one 5 s tick): NO /security-graph fetch occurs.
  4. FOCUS HOLDS (same-node, U08C Leg 2): activeElement is the stored row node,
     isConnected=true; inspector still shows the same finding; 2 rows; no spinner.
  5. FOCUS-LEAVE: click the "Exposure findings" panel title -> focus leaves the row.
  6. POLL RESUMES (6 s): a /security-graph fetch occurs after focus-leave.

Fetch counts come from the per-run mock log (CLICK_LOG_FILE) AND from Playwright
request tracking; both must agree.
"""
import re
import sys

sys.path.insert(0, "/home/hatch/workspace/v4-work/p11-live-click-p7")

from playwright.sync_api import sync_playwright  # noqa: E402

BASE = "http://127.0.0.1:5173"
CHROME = "/home/hatch/.cache/ms-playwright/chrome-linux/chrome"
MOCK_LOG = "/home/hatch/workspace/v4-work/frontend-qualification/browser-qualification/mock-backend-b2.log"
LOG = "/home/hatch/workspace/v4-work/frontend-qualification/browser-qualification/B2-DRYRUN-LOG.md"

RESULTS = []  # (name, ok, detail)


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("ok: " if ok else "FAIL: ") + name + ((" — " + detail) if detail else ""))


def mock_graph_fetches():
    """Count GET /api/v4/inventories/*/security-graph -> 200 lines in the mock log."""
    try:
        with open(MOCK_LOG) as f:
            text = f.read()
    except OSError:
        return -1
    return len(re.findall(r"GET /api/v4/inventories/[^ ]+/security-graph -> 200", text))


def main():
    errors = []
    pageerrors = []
    graph_requests = []  # Playwright-tracked security-graph request URLs
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox", "--disable-gpu"])
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: pageerrors.append(str(e)))
        page.on("request", lambda r: graph_requests.append(r.url) if "/security-graph" in r.url else None)

        # ---- Step 1: load the page, Findings tab shows 2 rows ----
        page.goto(BASE + "/#/exposure", wait_until="domcontentloaded")
        try:
            page.wait_for_selector("h1:has-text('Exposure Management')", timeout=15000)
            page.wait_for_selector("tr.ds-row-clickable", timeout=15000)
            check("b2: page loads (heading + findings table)", True)
        except Exception as e:  # noqa: BLE001
            check("b2: page loads (heading + findings table)", False, str(e)[:200])
            browser.close()
            return finish(errors, pageerrors, graph_requests)
        rows = page.locator("tr.ds-row-clickable").count()
        check("b2: Findings tab shows 2 rows", rows == 2, f"rows={rows}")
        if rows != 2:
            browser.close()
            return finish(errors, pageerrors, graph_requests)
        page.wait_for_timeout(1000)  # let the initial load settle

        # ---- Step 2: click the first findings row ----
        first_row = page.locator("tr.ds-row-clickable").first
        advisory_before = first_row.locator("td").first.inner_text().strip()
        first_row.click()
        page.wait_for_timeout(500)
        focused = page.evaluate("""() => {
          const el = document.activeElement;
          window.__b2_row = el;
          const insp = document.querySelector('.finding-heading h3');
          return {
            tag: el ? el.tagName : null,
            cls: el ? (el.className.baseVal ?? el.className) : null,
            isRow: el ? el.classList.contains('ds-row-clickable') : false,
            inspectorAdvisory: insp ? insp.textContent.trim() : null,
          };
        }""")
        check("b2: click focuses the first findings row",
              focused["isRow"], f"tag={focused['tag']} cls={focused['cls']}")
        check("b2: inspector shows the clicked finding",
              focused["inspectorAdvisory"] is not None and advisory_before.split("\n")[0] in focused["inspectorAdvisory"],
              f"row advisory={advisory_before.split(chr(10))[0]!r} inspector={focused['inspectorAdvisory']!r}")
        inspector_advisory = focused["inspectorAdvisory"]

        # ---- Step 3: baseline fetch counts, then wait 6 s while focused ----
        mock_before = mock_graph_fetches()
        pw_before = len(graph_requests)
        page.wait_for_timeout(6000)

        # ---- Step 4: pause while focused + focus holds (same-node) ----
        mock_after_focused = mock_graph_fetches()
        pw_after_focused = len(graph_requests)
        check("b2: NO fetch while focused (tick skipped by design)",
              mock_after_focused == mock_before,
              f"mock fetches before={mock_before} after={mock_after_focused}")
        check("b2: Playwright agrees — no security-graph request while focused",
              pw_after_focused == pw_before,
              f"playwright requests before={pw_before} after={pw_after_focused}")
        held = page.evaluate("""() => {
          const el = document.activeElement;
          const row = window.__b2_row;
          const insp = document.querySelector('.finding-heading h3');
          return {
            sameNode: el === row,
            connected: row ? row.isConnected : false,
            activeTag: el ? el.tagName : null,
            inspectorAdvisory: insp ? insp.textContent.trim() : null,
            rowCount: document.querySelectorAll('tr.ds-row-clickable').length,
            spinner: !!document.querySelector('.panel-padding') &&
              document.body.innerText.includes('Refreshing graph'),
          };
        }""")
        check("b2: focus holds — activeElement is the SAME row node (U08C Leg 2)",
              held["sameNode"] and held["connected"],
              f"sameNode={held['sameNode']} connected={held['connected']} activeTag={held['activeTag']}")
        check("b2: inspector still shows the same finding after the tick",
              held["inspectorAdvisory"] == inspector_advisory,
              f"inspector={held['inspectorAdvisory']!r} expected={inspector_advisory!r}")
        check("b2: findings count still 2, no Refreshing spinner",
              held["rowCount"] == 2 and not held["spinner"],
              f"rows={held['rowCount']} spinner={held['spinner']}")

        # ---- Step 6: focus-leave — click the "Exposure findings" panel title ----
        page.locator("section.panel header.panel-heading h2:has-text('Exposure findings')").click()
        page.wait_for_timeout(500)
        left = page.evaluate("""() => {
          const el = document.activeElement;
          const row = window.__b2_row;
          return { activeTag: el ? el.tagName : null, isRow: el === row };
        }""")
        check("b2: focus leaves the row after clicking the panel title",
              not left["isRow"], f"activeTag={left['activeTag']} isRow={left['isRow']}")

        # ---- Step 7: poll resumes — wait 6 s, expect a fetch ----
        page.wait_for_timeout(6000)
        mock_after_leave = mock_graph_fetches()
        pw_after_leave = len(graph_requests)
        check("b2: poll resumes — a fetch occurs after focus-leave",
              mock_after_leave > mock_after_focused,
              f"mock fetches focused={mock_after_focused} after-leave={mock_after_leave}")
        check("b2: Playwright agrees — a security-graph request after focus-leave",
              pw_after_leave > pw_after_focused,
              f"playwright requests focused={pw_after_focused} after-leave={pw_after_leave}")

        browser.close()
        return finish(errors, pageerrors, graph_requests)


def finish(errors, pageerrors, graph_requests):
    failed = [n for n, ok, _ in RESULTS if not ok]
    real_errors = list(pageerrors)
    non404 = [e for e in errors if "404" not in e]
    real_errors += ["console: " + e for e in non404]
    if real_errors:
        print("FAIL: console/page errors during the run:")
        for e in real_errors:
            print("  - " + e)
        failed.append("no console/page errors")
    total = len(RESULTS)
    passed = total - len([n for n, ok, _ in RESULTS if not ok])
    print(f"B2 DRY-RUN: {passed}/{total} passed")
    if failed:
        print("FAILED: " + "; ".join(failed))
    with open(LOG, "w") as f:
        f.write("# B2 dry-run — ExposureManagement findings-row focus test (Hold 16/17 focus-pause)\n\n")
        f.write("Run: 2026-12-08 ~15:0x IST. Harness: Vite serving run-h15-17/ on 5173, mock backend\n")
        f.write("(recorded P7 probe graph, 2 release-level findings) on 8020, Playwright Chromium 139.\n")
        f.write("The mock is a TEST HARNESS, not a live backend. No source edits, no Mac touch.\n\n")
        for n, ok, d in RESULTS:
            f.write(("ok: " if ok else "FAIL: ") + n + ((" — " + d) if d else "") + "\n")
        f.write(f"\nB2 DRY-RUN: {passed}/{total} passed\n")
        if real_errors:
            f.write("real errors:\n")
            for e in real_errors:
                f.write("  - " + e + "\n")
        f.write(f"\nPlaywright-tracked security-graph requests total: {len(graph_requests)}\n")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
