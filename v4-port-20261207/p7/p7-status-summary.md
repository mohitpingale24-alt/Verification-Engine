# P7 status summary — all nine pages, one place

**Date:** 2026-12-07 ~19:45 IST. Mac offline; file sizes + md5s below
are from the VM copies, re-verified fresh for this summary
(inventory `mac-frontend/` snapshot, page work dirs, review `mac/`
copies). Nothing invented. VM only, no Mac touch.

| Page | File — size — md5 | State | Verification | Gate |
|---|---|---|---|---|
| Exposure Management | `ExposureManagement.tsx` — 77,106 B — `5fd0f93cd43ddfc480edf012111de51b` | **Landed** (commit `1691755`, reworked to the P3 shared-evidence contract) | VM-verified: derivation 102/102, browser 49/49, wired 9/9. **Do NOT transfer:** the Mac file drifted (+39-line DefensivePreview posting the slice-5 counterfactual endpoint, Addendum 356) | Gap 5 as-shipped verification — drifted controls live on the Mac; MacBook rules |
| Identity Security | `IdentitySecurity.tsx` — 41,566 B — `b225647a1072751b40cb3a9e0302fc84` | **Landed** (imported in the Mac App) | VM-verified: 32/32, 31/31, 11/11. **Do NOT transfer:** the Mac file drifted (whole Services tab over SERVICE_IDENTITY, migration 0026) | Gap 5 as-shipped verification — Services tab live against the landed projection; MacBook rules |
| Threat Intelligence | `ThreatIntelligence.tsx` — 46,207 B — `60d52530039c6fdec2847fb2af98d433` | **Landed** (P6 wiring `f165966`, Addendum 328) | VM-verified: 72/72, 43/43, 11/11. **Do NOT transfer:** the Mac file drifted (stale/unknown counting, KEV "Membership unknown", race guards) | Gap 5 as-shipped verification — drifted controls live; MacBook rules |
| Formal Verification | `FormalVerification.tsx` — 6,694 B — `0cc44597c5a95cf5cf54dec90d66a073` | **Landed** (workbench, Mac HEAD `e91ee6d`) | First checks DONE (Sun Burn, VM only): FV 39 + Auth 23 checks, 0 failed, 0 console errors, light+dark; wired formal 10/10; wired expiry 3/3. **No Addendum yet** | Gap 6 live-Mac leg + the session-expiry finding (message set in `App.tsx:177` but never shown) — fixed or explicitly accepted before the gap closes; MacBook rules in its own Addendum |
| Blast Radius | `BlastRadius.tsx` — 85,209 B — `3cea792ef90a2ee44862c3aa1c7a71cf` | **Landed** (Holds 11–13, byte-identical to the VM-verified copy) | VM-verified: derivation 137/137, browser 44/44, wired 10/10, typecheck 0. No separate page-build Addendum in the notes | None open on the page itself; covered by Gap 1 live click test + B1 |
| Security Posture | `SecurityPosture.tsx` — 29,481 B — `8115bad6f71aadd2e594f43c90398009` (landed; the inventory copy is the pre-fix 29,464 B / `84c538d8…`) | **Landed** (Holds 11–13, +17 B header fix) | VM-verified: derivation 54/54, browser 30/30, wired 14/14, typecheck 0. No separate page-build Addendum in the notes | None open on the page itself; covered by Gap 1 + B1 |
| Network Topology | `NetworkTopology.tsx` — 47,177 B — `d0dd4b53e0bf6b37dd5b36944d0ba91e` | **Landed** (Holds 11–13, byte-identical to the VM-verified copy) | VM-verified: derivation 73/73, browser 46/46, wired 13/13, typecheck 0. No separate page-build Addendum in the notes | None open on the page itself; covered by Gap 1 + B1 |
| Microsegmentation | `Microsegmentation.tsx` — 61,143 B — `14906dbfcde287a705bf1a4acfe73b63` | **Landed** (Addendum 362 PASS; design Addendum 351 PASS) | Derivation 90/90, browser 43/43, wired 10/10, typecheck 0 | None open on the page itself; covered by Gap 1 + B1 — **but in neither the inventory nor the runbook's P7 list** (see below) |
| Exposure Chains | `ExposureChains.tsx` — 156,647 B — `d9085aaba0486cadc5223b7078ab1d7a` | **Built, VM only — awaiting MacBook verification** | Design Addendum 346 PASS. Derivation 687/687, browser 63/63, wired 11/11 (×3 on the rebased tree), typecheck 0. **D2 gate FAILS** (cut-set enumeration ~48–65 s vs the 5 s gate on a 2,000-node / 4,000-edge graph; hybrid endpoints designed, not built) | MacBook verification Addendum for the build + Mac back online + landing per `landing-instructions.md` (rebased patch 2,882 B / `e93c21bb…`; base App.tsx 56,255 B / `adef9162…`; patched 56,472 B / `5dcca858…`) |

**The shared staleness, in one place.** The inventory (Addendum 365:
30 pages / 25 nav routes / 578 controls / 36 files, snapshot
2026-12-07 ~18:13–18:25 IST) and the runbook's P7 list both omit
Microsegmentation (landed) and Exposure Chains (unlanded) — the two
lists agree exactly because both predate the Microsegmentation
landing. When refreshed: **30 → 31 pages, 25 → 26 nav routes
(Operate 15 → 16), 578 → 578 + N controls** (N counted fresh by the
extractor, not guessed); Exposure Chains landing makes it **32 pages
/ 27 routes (Operate 16 → 17)**. The inventory's Operate nav order
(exposure, topology, security-posture, blast-radius, threat-intel,
identity) is likewise pre-Microsegmentation; current Mac order
inserts microsegmentation after topology, and Exposure Chains would
sit after exposure. Detail: `runbook-crosscheck.md` (F1–F4) and
`p7-list-crosscheck.md`. Landing state of the whole programme:
Mac HEAD `e91ee6d`; full Mac suite last recorded 6,305 passed / 0
failed / 34 skipped (before the re-pin; no full suite since).
